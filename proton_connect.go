package main

// Proton exit: the connect pipeline. Mirrors the OpenVPN exit's runner
// (connect.go runConnectOpenVPN): the base protocol's cached endpoints on one
// axis, Proton free servers on the other, one startAndVerify per pair, dead
// endpoints and dead servers remembered across the loop. What differs is the
// exit pool — an authenticated API rather than a public CSV — so the account,
// the server list and the certificate are prepared before the pair loop, on
// a route that works even when the API is blocked directly.

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/xhwarp/warp-client/internal/core"
)

// protonDeviceName is what the certificate is issued for ("vegsh/<ver>").
func protonDeviceName() string {
	return "vegsh " + shortVersion() + " (" + runtime.GOOS + ")"
}

// protonPrepare is the account side of a Proton connect: it answers a usable
// session, the free-server candidates and a key pair with a certificate, or
// an error. The API is first tried directly; when the direct route does not
// reach it (the blocked-network case this program exists for), a temporary
// base session is brought up on the first cached endpoint and every call —
// and the captcha dialog, which follows the system proxy — goes through it.
// The temporary session is torn down again before the pair loop starts, so
// the real connect finds the core's ports free.
func protonPrepare(ctx context.Context, opts options, cands []cachedEndpoint, run protoRun, bin, cDir, label string) (protonAccount, []protonServer, *protonKeyPair, error) {
	direct := newProtonClient(0)
	viaCore := 0
	if !direct.reachable(ctx) {
		if len(cands) == 0 {
			return protonAccount{}, nil, nil, errors.New("Proton API 直连不可达，且没有可用的基础端点")
		}
		stageMsg(fmt.Sprintf("[%s] Proton API 直连不通：先建立基础隧道，再经它访问…", label))
		tmpOpts := opts
		tmpOpts.protonMode = false
		tmpOpts.protonServer = nil
		tmpOpts.openvpnMode = false
		tmpOpts.psiphonMode = false
		tmpOpts.speedGate = false
		var tmp clientState
		var terr error
		for _, ce := range cands {
			tmp, terr = startAndVerify(ctx, tmpOpts, ce, run, bin, cDir, label, nil)
			if terr == nil {
				break
			}
			if ctx.Err() != nil {
				return protonAccount{}, nil, nil, ctx.Err()
			}
			if localCoreError(terr) {
				return protonAccount{}, nil, nil, fmt.Errorf("本地内核无法启动：%v（请关闭占用同一端口的其它代理客户端后重试）", terr)
			}
		}
		if terr != nil {
			return protonAccount{}, nil, nil, fmt.Errorf("基础隧道建立失败，无法访问 Proton API: %w", terr)
		}
		viaCore = tmp.MixedPort
		defer func() {
			// Torn down before the caller's pair loop: the core's ports and
			// the system proxy both go back to where they were.
			_ = stopRecordedCore(tmp)
			restoreHostProxy(tmp)
			tmp.Connected = false
			tmp.CorePID = 0
			_ = saveState(tmp)
		}()
	}
	c := newProtonClient(viaCore)
	acct, err := protonEnsureSession(ctx, c)
	if err != nil {
		return protonAccount{}, nil, nil, err
	}
	servers, err := protonFetchServers(ctx, c, &acct)
	if err != nil {
		// A cached list still connects when the live fetch is refused: the
		// entries are addresses and keys that rarely change.
		if cached := protonCachedServers(); len(cached) > 0 {
			stageMsg(fmt.Sprintf("[%s] 服务器列表刷新失败（%v），沿用缓存", label, err))
			servers = cached
		} else {
			return protonAccount{}, nil, nil, err
		}
	}
	kp, err := newProtonKeyPair()
	if err != nil {
		return protonAccount{}, nil, nil, fmt.Errorf("Proton 密钥生成失败: %w", err)
	}
	if _, err := protonFetchCert(ctx, c, &acct, kp, protonDeviceName()); err != nil {
		// The certificate only matters to Proton's local agent, which a
		// mihomo wireguard outbound never talks to. A refusal here (a
		// brand-new account before its VPN user record exists, a transient
		// API error) must not block a connect that does not need it.
		stageMsg(fmt.Sprintf("[%s] 证书获取失败（%v），继续（WireGuard 出站不依赖证书）", label, err))
	}
	last := ""
	if l, ok := loadLastGoodProton(); ok {
		last = l.ID
	}
	candidates := protonCandidates(servers, opts.protonRegion, last)
	stageMsg(fmt.Sprintf("[%s] Proton 出口候选：%d 个免费服务器（首选地区 %s）", label, len(candidates), regionNameOrAuto(opts.protonRegion)))
	return acct, candidates, kp, nil
}

func regionNameOrAuto(cc string) string {
	if cc == "" {
		return tr("自动选择")
	}
	return regionName(cc)
}

// protonSubscriptionCandidates is the subscription mode's account side: the
// imported node is the base, so there is no endpoint list to bring a
// temporary session up on when the API is blocked directly. The live core
// (if a session is already up) is used instead; otherwise the API is tried
// direct. Returns the key pair too, through opts (protonPrivKey), since the
// subscription renderer reads it from there.
func protonSubscriptionCandidates(ctx context.Context, opts options, ce cachedEndpoint, run protoRun, bin, cDir, label string) ([]protonServer, string, error) {
	direct := newProtonClient(0)
	viaCore := 0
	if !direct.reachable(ctx) {
		if st, err := loadState(); err == nil && st.Connected && st.MixedPort > 0 {
			viaCore = st.MixedPort
			stageMsg(fmt.Sprintf("[%s] Proton API 直连不通：经当前会话（端口 %d）访问…", label, viaCore))
		} else {
			stageMsg(fmt.Sprintf("[%s] Proton API 直连不通：尝试直接访问（可能失败）…", label))
		}
	}
	c := newProtonClient(viaCore)
	acct, err := protonEnsureSession(ctx, c)
	if err != nil {
		return nil, "", err
	}
	servers, err := protonFetchServers(ctx, c, &acct)
	if err != nil {
		if cached := protonCachedServers(); len(cached) > 0 {
			stageMsg(fmt.Sprintf("[%s] 服务器列表刷新失败（%v），沿用缓存", label, err))
			servers = cached
		} else {
			return nil, "", err
		}
	}
	kp, err := newProtonKeyPair()
	if err != nil {
		return nil, "", fmt.Errorf("Proton 密钥生成失败: %w", err)
	}
	if _, err := protonFetchCert(ctx, c, &acct, kp, protonDeviceName()); err != nil {
		stageMsg(fmt.Sprintf("[%s] 证书获取失败（%v），继续（WireGuard 出站不依赖证书）", label, err))
	}
	last := ""
	if l, ok := loadLastGoodProton(); ok {
		last = l.ID
	}
	cands := protonCandidates(servers, opts.protonRegion, last)
	if len(cands) == 0 {
		return nil, "", errors.New("Proton 没有可用的免费服务器，请稍后重试")
	}
	return cands, base64Std(kp.X25519Priv), nil
}

// runConnectProton is the WARP-mode Proton exit: base protocol endpoints ×
// Proton servers, verified pair by pair.
func runConnectProton(ctx context.Context, opts options) error {
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// The exit rides the base protocol, so a nested base would need a third
	// outbound for no benefit. Refuse it here, exactly like the other exits.
	if protoChained(opts.proto) || opts.through != "" {
		return fmt.Errorf("Proton 出口暂不支持与嵌套协议（GOOL / MASQUE in MASQUE）组合：请用 wg / awg / masque 作为基础协议")
	}
	// The exit is rendered IPv4-only: Proton's client address is a v4 /32 and
	// the server list's entry addresses are v4. Forcing v4 keys the scan
	// cache correctly and keeps verifyTunnel from demanding a v6 round-trip.
	opts.family = famV4
	opts.ipv6 = false
	outer = nil

	label := protoLabel(opts.proto) + "+Proton"
	stageMsg(fmt.Sprintf("[%s] 开始连接：先起基础协议，再经 Proton 服务器出站…", label))

	if err := ensureAccount(ctx, opts); err != nil {
		return fmt.Errorf("account: %w", err)
	}
	stageMsg(fmt.Sprintf("[%s] 账号就绪，读取/扫描基础端点…", label))
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}
	var cands []cachedEndpoint
	if opts.pick != "" {
		best, ok := pickForced(results, opts.pick)
		if !ok {
			return fmt.Errorf("endpoint %q not in the cached scan (is -proto correct? try --scan-now)", opts.pick)
		}
		cands = []cachedEndpoint{best}
	} else {
		for _, ce := range results {
			if ce.Working && ce.Endpoint != "" {
				cands = append(cands, ce)
			}
		}
		if len(cands) > connectMaxAttempts {
			cands = cands[:connectMaxAttempts]
		}
		if len(cands) == 1 && !opts.skipAvailabilityCheck {
			stageMsg(fmt.Sprintf("[%s] 缓存里只有 1 个基础端点，先确认它能转发数据…", label))
			if berr := probeBaseEndpoint(ctx, opts, cands[0], run); berr != nil {
				stageMsg(fmt.Sprintf("[%s] %v，重新扫描…", label, berr))
				markEndpointDead(opts, cands[0])
				cands = nil
			}
		}
		if len(cands) == 0 {
			if !opts.scanNow {
				stageMsg(fmt.Sprintf("[%s] 无可用基础端点，重新扫描…", label))
				opts.scanNow = true
				return runConnectProton(ctx, opts)
			}
			return fmt.Errorf("no working endpoint found")
		}
	}
	stageMsg(fmt.Sprintf("[%s] 基础端点 %d 个可用", label, len(cands)))

	cDir, err := coreDir()
	if err != nil {
		return err
	}
	stageMsg(fmt.Sprintf("[%s] 准备 Clash 核心…", label))
	syncBundledResources(cDir)
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		return fmt.Errorf("Clash 核心不可用（应位于 %s）：%w；请放入 mihomo.exe 或用底栏「核心」按钮下载", core.CoreInDir(cDir), err)
	}
	if !protoSupportedBy(bin, cDir, opts.proto) {
		return fmt.Errorf("当前 Core 不支持 %s 协议配置，请升级 Core（Mihomo 官方最新版）", protoLabel(opts.proto))
	}
	stageMsg(fmt.Sprintf("[%s] Clash 核心就绪，协议配置校验通过", label))
	reapStaleSession(cDir, opts)

	// The account side. A temporary base session may be running inside
	// protonPrepare on a blocked network; it is gone again by the time the
	// pair loop below starts its first core.
	acct, servers, kp, err := protonPrepare(ctx, opts, cands, run, bin, cDir, label)
	if err != nil {
		var api *protonAPIError
		if errors.As(err, &api) && api.Code == protonCodeHVRequired {
			return fmt.Errorf("Proton 注册需要人机验证，但未能完成: %w", err)
		}
		return fmt.Errorf("Proton 账号/服务器准备失败: %w", err)
	}
	if len(servers) == 0 {
		if opts.protonRegion != "" {
			return fmt.Errorf("Proton 当前没有 %s 地区的免费服务器，请换一个出口地区", opts.protonRegion)
		}
		return fmt.Errorf("Proton 没有可用的免费服务器，请稍后重试")
	}
	stageMsg(fmt.Sprintf("[%s] 出口候选：%d 个基础端点 × %d 个 Proton 服务器（最多尝试 %d 组）",
		label, len(cands), len(servers), min(protonMaxServers*2, len(cands)*len(servers))))

	type pair struct {
		ce  cachedEndpoint
		idx int
	}
	var pairs []pair
	for _, ce := range cands {
		for i := range servers {
			pairs = append(pairs, pair{ce: ce, idx: i})
		}
	}
	maxAttempts := protonMaxServers * 2
	total := min(maxAttempts, len(pairs))

	var lastErr error
	tried := 0
	deadCE := map[string]bool{}
	deadServer := map[int]bool{}
	baseChecked := map[string]bool{}
	for _, pr := range pairs {
		if tried >= maxAttempts {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadCE[pr.ce.Endpoint] || deadServer[pr.idx] {
			continue
		}
		ce := pr.ce
		i := pr.idx
		tried++
		srv := servers[i]
		opts.protonServer = &srv
		opts.protonPrivKey = base64Std(kp.X25519Priv)
		opts.protonDevice = protonDeviceName()
		stageMsg(fmt.Sprintf("[%s] 基础端点 %s + Proton %s（%s，组合 %d/%d）…",
			label, ce.Endpoint, srv.label(), srv.ExitCountry, tried, total))
		state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, label, nil)
		if serr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if localCoreError(serr) {
				return fmt.Errorf("本地内核无法启动：%v（请关闭占用同一端口的其它代理客户端后重试）", serr)
			}
			// A dead base endpoint fails EVERY server identically, and a
			// WireGuard tunnel to a dead peer still "starts" — prove the base
			// once, before spending the rest of the budget on it.
			if !opts.skipAvailabilityCheck && !baseChecked[ce.Endpoint] {
				baseChecked[ce.Endpoint] = true
				stageMsg(fmt.Sprintf("[%s] 自检基础端点 %s（确认它能转发数据）…", label, ce.Endpoint))
				if berr := probeBaseEndpoint(ctx, opts, ce, run); berr != nil {
					stageMsg(fmt.Sprintf("[%s] %v，换下一个基础端点…", label, berr))
					deadCE[ce.Endpoint] = true
					markEndpointDead(opts, ce)
					lastErr = berr
					continue
				}
				stageMsg(fmt.Sprintf("[%s] 基础端点正常，问题在 Proton 服务器 %s，换下一个服务器…", label, srv.label()))
			}
			lastErr = serr
			deadServer[pr.idx] = true
			fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("组合 %s + %s: %v", ce.Endpoint, srv.label(), serr)))
			continue
		}
		rememberLastGoodProton(srv)
		if err := saveState(state); err != nil {
			fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
		}
		stageMsg(fmt.Sprintf("[%s] 连接成功（出口 = Proton %s，账号 %s）", label, srv.label(), acct.Username))
		if opts.protonRegion != "" && !strings.EqualFold(srv.ExitCountry, opts.protonRegion) {
			stageMsg(fmt.Sprintf("[%s] 注意：所选地区 %s 的服务器都没连上，本次已改用 %s（%s）",
				label, opts.protonRegion, srv.ExitCountry, srv.label()))
		}
		fmt.Fprintln(os.Stderr, errPal.ok(state.statusLine()))
		if opts.tunMode {
			fmt.Fprintln(os.Stderr, errPal.warn("TUN mode requires running with administrator rights"))
		}
		if !opts.noGuard {
			ensureSessionGuard(state, opts.followDataGuardSetting)
		}
		return nil
	}
	if opts.pick == "" && !opts.scanNow {
		stageMsg(fmt.Sprintf("[%s] 全部组合失败，重新扫描基础端点并刷新 Proton 服务器…", label))
		opts.scanNow = true
		return runConnectProton(ctx, opts)
	}
	return fmt.Errorf("connect failed: Proton 出口在 %d 个组合上均未通过验证: %w", tried, lastErr)
}

// base64Std is the one-liner the connect uses to hand the x25519 key to the
// renderer (which stores it as a string in state).
func base64Std(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// CLI: proton-register / proton-logout
// ---------------------------------------------------------------------------

// runProtonRegisterCmd registers the guest account ahead of a connect, so the
// first Proton connect does not have to (and so a user can see the captcha
// step on its own). Reuses the connect's preparation, including the
// blocked-network fallback, but with no pair loop afterwards.
func runProtonRegisterCmd(ctx context.Context, opts options) error {
	if a, ok := loadProtonAccount(); ok && !opts.freshAccount {
		fmt.Fprintf(os.Stderr, errPal.ok("已保存 Proton 账号 %s（%s）：%s\n"), a.Username, a.CreatedAt, protonAccountFile())
		fmt.Fprintln(os.Stderr, "如需重新注册，请先运行 proton-logout。")
		return nil
	}
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	resolveCorePorts(&opts)
	// Only needed for the blocked-network fallback below; a direct route never
	// touches the base protocol.
	var cands []cachedEndpoint
	var run protoRun
	var bin, cDir string
	direct := newProtonClient(0)
	if !direct.reachable(ctx) {
		if err := ensureAccount(ctx, opts); err != nil {
			return fmt.Errorf("account: %w", err)
		}
		results, r, err := runCachedScan(ctx, opts)
		if err != nil {
			return fmt.Errorf("scan failed: %w", err)
		}
		run = r
		for _, ce := range results {
			if ce.Working && ce.Endpoint != "" {
				cands = append(cands, ce)
			}
		}
		if len(cands) == 0 {
			return errors.New("Proton API 直连不可达，且没有可用的基础端点")
		}
		if cDir, err = coreDir(); err != nil {
			return err
		}
		syncBundledResources(cDir)
		if bin, err = core.EnsureBinary(cDir, opts.corePath); err != nil {
			return err
		}
	}
	acct, _, _, err := protonPrepare(ctx, opts, cands, run, bin, cDir, "Proton")
	if err != nil {
		var api *protonAPIError
		if errors.As(err, &api) && api.Code == protonCodeHVRequired {
			return fmt.Errorf("Proton 注册需要人机验证，但未能完成: %w", err)
		}
		return err
	}
	fmt.Fprintf(os.Stderr, errPal.ok("Proton 账号已保存：%s（%s）\n"), acct.Username, protonAccountFile())
	return nil
}

// protonAccountFile is the account file's path for messages ("" when the
// app directory cannot be resolved).
func protonAccountFile() string {
	p, _ := protonAccountPath()
	return p
}

// runProtonLogoutCmd forgets the account and the cached server list.
func runProtonLogoutCmd(ctx context.Context, opts options) error {
	if err := deleteProtonAccount(); err != nil {
		return err
	}
	if p, err := protonCachePath(); err == nil {
		_ = os.Remove(p)
	}
	if p, err := protonLastPath(); err == nil {
		_ = os.Remove(p)
	}
	fmt.Fprintln(os.Stderr, errPal.ok("已删除 Proton 账号（下次连接时重新注册）"))
	return nil
}

// protonRefreshServers is the GUI's manual refresh: fetch the free-server list
// with the stored account (through the live core when one is up), so the
// region picker reflects what Proton offers right now. Returns the list.
func protonRefreshServers(ctx context.Context, mixedPort int) ([]protonServer, error) {
	if _, ok := loadProtonAccount(); !ok {
		return nil, errors.New("尚未注册 Proton 账号：请先连接一次 Proton 出口，或运行 proton-register")
	}
	c := newProtonClient(mixedPort)
	acct, err := protonSession(ctx, c)
	if err != nil {
		return nil, err
	}
	return protonFetchServers(ctx, c, &acct)
}
