package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"vegsh/internal/core"
)

// runConnectOpenVPN wires the V2 OpenVPN exit into the same two-axis shape as
// Psiphon: the base protocol (WG/AWG/MASQUE) comes up first and carries the
// exit's dials, then mihomo's native openvpn outbound — pointed at one VPN Gate
// relay — becomes the client's final egress. No external OpenVPN binary and no
// sidecar SOCKS port: dialer-proxy chains the outbounds inside one core.
func runConnectOpenVPN(ctx context.Context, opts options) error {
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// The relay rides the base protocol, so a nested base would need a third
	// outbound for no benefit. Refuse it here, exactly like Psiphon does.
	if protoChained(opts.proto) || opts.through != "" {
		return fmt.Errorf("OpenVPN 出口暂不支持与嵌套协议（GOOL / MASQUE in MASQUE）组合：请用 wg / awg / masque 作为基础协议")
	}
	// VPN Gate relays are IPv4-only, and mihomo's openvpn outbound cannot carry
	// an IPv6 tunnel. Forcing v4 here also keys the scan cache correctly and
	// keeps verifyTunnel from demanding an IPv6 round-trip the exit cannot do.
	opts.family = famV4
	opts.ipv6 = false
	outer = nil
	// An interactive connect shops for a usable exit; the health repair builds
	// its own options and deliberately leaves this off. The settings switch
	// that disables availability verification turns it off too — a slow relay
	// then stays selected instead of being rotated past.
	opts.openvpnSpeedGate = !opts.skipAvailabilityCheck

	label := protoLabel(opts.proto) + "+OpenVPN"
	stageMsg(fmt.Sprintf("[%s] 开始连接：先起基础协议，再经 VPN Gate 节点出站…", label))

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
		// A single cached endpoint is where a dead peer costs the most: every
		// combination rides it, so one bad endpoint looks like "all relays are
		// dead" for minutes. Verify it before spending a warmup on it — unless
		// availability verification is off, in which case the user asked for
		// the connect to go straight at the node.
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
				return runConnectOpenVPN(ctx, opts)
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
	// A read-only install falls back to %APPDATA% for writable data. Restore
	// the core/geodata shipped next to the exe before probing for them, or the
	// first launch would try (and often fail) to download a 60 MB core.
	syncBundledResources(cDir)
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		return fmt.Errorf("Clash 核心不可用（应位于 %s）：%w；请放入 mihomo.exe 或用底栏「核心」按钮下载", core.CoreInDir(cDir), err)
	}
	if !protoSupportedBy(bin, cDir, opts.proto) {
		return fmt.Errorf("当前 Core 不支持 %s 协议配置，请升级 Core（Mihomo 官方最新版）", protoLabel(opts.proto))
	}
	if !protoSupportedBy(bin, cDir, probeOpenVPNProto) {
		return fmt.Errorf("当前 Core 不支持 OpenVPN 出站配置，请升级 Core（Mihomo 官方最新版）")
	}
	stageMsg(fmt.Sprintf("[%s] Clash 核心就绪，协议配置校验通过", label))
	// Reap anything a previous session left behind: the core outlives the CLI,
	// and its pid would otherwise keep the mixed port and the state file busy.
	if st, lerr := loadState(); lerr == nil {
		if st.Connected && !st.TUN && len(st.ProxySnap) > 0 {
			var snap core.ProxySnapshot
			if json.Unmarshal(st.ProxySnap, &snap) == nil {
				_ = core.UnsetSystemProxy(&snap)
			}
		}
		if st.CorePID > 0 {
			if kerr := core.KillByPID(st.CorePID, core.CoreInDir(cDir)); kerr == nil {
				fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("killed stale core (pid %d)", st.CorePID)))
			}
		}
	}

	// The relay pool: cached list first, live fetch otherwise. VPN Gate is often
	// blocked from this network directly, so the fetch can ride the base scan's
	// netstack (fetchVPNGateViaWARP) before any session exists.
	nodes, err := vpnGateNodesFor(ctx, results, run, opts.scanNow)
	if err != nil {
		return fmt.Errorf("获取 VPN Gate 节点失败: %w", err)
	}
	relays := vpnGateCandidates(ctx, nodes, opts.openvpnRegion, opts.openvpnNodePin, vpnGateConnectNodes)
	// Reconnects should reuse the relay that last carried traffic instead of
	// walking the class/latency ladder again. A manual pin always wins, and a
	// region that still has relays of its own is not overridden.
	relays = preferLastGoodVPNGate(relays, opts.openvpnNodePin, opts.openvpnRegion)
	if len(relays) == 0 {
		if opts.openvpnRegion != "" {
			return fmt.Errorf("VPN Gate 当前没有 %s 地区的可用节点，请换一个出口地区", opts.openvpnRegion)
		}
		return fmt.Errorf("VPN Gate 节点列表为空，请稍后重试")
	}
	measured := 0
	for _, n := range relays {
		if n.MeasuredBps > 0 {
			measured++
		}
	}
	if measured > 0 {
		stageMsg(fmt.Sprintf("[%s] 中继速度记忆：%d 个有实测记录，排序已按实测速度优先", label, measured))
	}
	stageMsg(fmt.Sprintf("[%s] 出口候选：%d 个基础端点 × %d 个 VPN Gate 节点（最多尝试 %d 组）",
		label, len(cands), len(relays), min(openvpnMaxAttempts, len(cands)*len(relays))))

	// Attempt order. A pinned relay is the user's explicit choice, so it gets
	// every base endpoint before anything else is considered: the old nested
	// loop gave it exactly one combination, and a single unlucky handshake
	// silently replaced the user's pick with the next relay in the list.
	type ovpnPair struct {
		ce  cachedEndpoint
		idx int
	}
	var pairs []ovpnPair
	pinned := opts.openvpnNodePin != "" && len(relays) > 0 && relays[0].id() == opts.openvpnNodePin
	if opts.openvpnNodePin != "" && !pinned {
		stageMsg(fmt.Sprintf("[%s] 固定节点 %s 不在当前 VPN Gate 列表中，本次按排序自动选点", label, opts.openvpnNodePin))
	}
	if pinned {
		for _, ce := range cands {
			pairs = append(pairs, ovpnPair{ce: ce, idx: 0})
		}
		for i := 1; i < len(relays); i++ {
			for _, ce := range cands {
				pairs = append(pairs, ovpnPair{ce: ce, idx: i})
			}
		}
	} else {
		for _, ce := range cands {
			for i := range relays {
				pairs = append(pairs, ovpnPair{ce: ce, idx: i})
			}
		}
	}
	// A pinned relay spends one attempt per base endpoint, so give the run two
	// extra slots for the fallback relays instead of starving them.
	maxAttempts := openvpnMaxAttempts
	if pinned {
		maxAttempts += 2
	}
	total := min(maxAttempts, len(pairs))

	var lastErr error
	tried := 0
	slowRejects := 0
	deadCE := map[string]bool{}
	deadRelay := map[int]bool{}
	baseChecked := map[string]bool{}
	pinGaveUp := false
	{
		for _, pr := range pairs {
			if tried >= maxAttempts {
				break
			}
			// A cancelled attempt must stop the retry loop here: without this
			// the loop kept going, started core after core, and finally
			// reported success for an attempt the user had already abandoned.
			if err := ctx.Err(); err != nil {
				return err
			}
			// A dead underlay fails every relay; skip it instead of burning the
			// remaining combinations on it. A relay that rejected the handshake
			// (AUTH_FAILED) fails on every underlay the same way — skip it too.
			if deadCE[pr.ce.Endpoint] || deadRelay[pr.idx] {
				continue
			}
			ce := pr.ce
			i := pr.idx
			tried++
			node := relays[i]
			opts.openvpnNode = &node
			stageMsg(fmt.Sprintf("[%s] 基础端点 %s + 出口节点 %s（%s，组合 %d/%d）…",
				label, ce.Endpoint, node.id(), node.CountryShort, tried, total))
			state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, label, nil)
			if serr != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				// A local failure (port taken by another client, core never
				// bound) fails identically on every candidate. Say so once and
				// stop: eight 5-second attempts and a rescan loop turn a
				// one-line environment problem into "all nodes failed".
				if localCoreError(serr) {
					return fmt.Errorf("本地内核无法启动：%v（请关闭占用同一端口的其它代理客户端后重试）", serr)
				}
				var auth *authRejectError
				if errors.As(serr, &auth) {
					// The relay itself refused the credentials. The handshake
					// reached it, so the base endpoint is proven healthy — no
					// self-check — and another base would relay the same refusal,
					// so this relay is done for the whole run. One attempt, then
					// straight to the next relay: this is what turns a pinned
					// node's rejection from a five-base, multi-minute walk into a
					// two-second hand-off.
					deadRelay[i] = true
					lastErr = serr
					markVPNGateFailed(node.id())
					if pinned && node.id() == opts.openvpnNodePin && !pinGaveUp {
						pinGaveUp = true
						stageMsg(fmt.Sprintf("[%s] 固定节点 %s 被中继拒绝（AUTH_FAILED），本次改用其他节点；你的固定选择仍保留",
							label, node.id()))
					} else {
						stageMsg(fmt.Sprintf("[%s] 中继 %s 拒绝认证（AUTH_FAILED），换下一个中继…", label, node.id()))
					}
					continue
				}
				var slow *slowRelayError
				if errors.As(serr, &slow) {
					// The relay works; only its throughput is unusable. Keep it
					// out of the failure memory — the speed memory already ranks
					// it behind everything else — and spend the next attempt on a
					// different relay.
					lastErr = serr
					slowRejects++
					stageMsg(fmt.Sprintf("[%s] 出口速度过慢（≈%d KB/s），换下一个中继…", label, slow.bps/1024))
					if slowRejects >= openvpnSpeedRetries {
						opts.openvpnAcceptSlow = true
						stageMsg(fmt.Sprintf("[%s] 已连续 %d 个中继偏慢，后续优先保持连接、不再因速度换节点", label, slowRejects))
					}
					continue
				}
				// A dead base endpoint fails EVERY relay identically, and a
				// WireGuard tunnel to a dead peer still "starts" — so the relay
				// gets blamed for eight attempts in a row. Prove the base once,
				// before spending the rest of the budget on it.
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
					stageMsg(fmt.Sprintf("[%s] 基础端点正常，问题在中继 %s，换下一个中继…", label, node.id()))
				}
			}
			if serr == nil {
				clearVPNGateFailure(node.id())
				rememberLastGoodVPNGate(node)
				if err := saveState(state); err != nil {
					fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
				}
				stageMsg(fmt.Sprintf("[%s] 连接成功（出口 = VPN Gate %s）", label, node.CountryShort))
				// A pin that could not connect must not look like it was used:
				// name the relay that actually carried the session, and keep the
				// user's pick in settings instead of silently unpinning it.
				if opts.openvpnNodePin != "" && node.id() != opts.openvpnNodePin {
					stageMsg(fmt.Sprintf("[%s] 注意：固定节点 %s 本次未能连接，实际出口 = %s（你的固定选择仍保留）",
						label, opts.openvpnNodePin, node.id()))
				}
				// Say it out loud when the session landed somewhere else: the
				// region is a preference, so a fallback is legitimate — but a
				// silent one looks like the selector is broken.
				if opts.openvpnRegion != "" && !strings.EqualFold(node.CountryShort, opts.openvpnRegion) {
					stageMsg(fmt.Sprintf("[%s] 注意：所选地区 %s 的节点都没连上，本次已改用 %s",
						label, opts.openvpnRegion, node.CountryShort))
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
			lastErr = serr
			fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("组合 %s + %s: %v", ce.Endpoint, node.id(), serr)))
			// Deliberately NOT markEndpointDead: a relay failure says nothing
			// about the WARP underlay, and evicting a healthy endpoint here would
			// poison the scan cache for every later session.
			if strings.Contains(serr.Error(), "base endpoint") {
				deadCE[ce.Endpoint] = true
				continue
			}
			// The relay itself failed; the phone client's 10-minute memory keeps
			// the next attempt (or the automatic retry scan) off this node. A
			// local failure never reaches this point, so the pool stays honest.
			if !localCoreError(serr) {
				markVPNGateFailed(node.id())
			}
			if pinned && node.id() == opts.openvpnNodePin && !pinGaveUp && tried >= len(cands) {
				// The user's pick has now failed on every base endpoint. Say so
				// before rotating — a silent switch looks like the pin is ignored.
				pinGaveUp = true
				stageMsg(fmt.Sprintf("[%s] 固定节点 %s 在 %d 个基础端点上都没握手成功，改试其他节点…",
					label, node.id(), len(cands)))
			}
		}
	}
	// Every combination failed: the snapshot may be stale on both axes. One
	// fresh scan and a forced VPN Gate refetch, then report honestly.
	if opts.pick == "" && !opts.scanNow {
		stageMsg(fmt.Sprintf("[%s] 全部组合失败，重新扫描基础端点并刷新 VPN Gate 节点…", label))
		opts.scanNow = true
		return runConnectOpenVPN(ctx, opts)
	}
	return fmt.Errorf("connect failed: OpenVPN 出口在 %d 个组合上均未通过验证: %w", tried, lastErr)
}

// warmupOpenVPN keeps triggering the chained exit outbound (OpenVPN relay or
// Proton WireGuard entry — kind names it in the stage logs) until it really
// carries a request. mihomo's inbound gives up on a dial after 5s while the
// outbound keeps its handshake alive for handshake-timeout seconds, so the
// first requests through a fresh session are expected to fail; verifyTunnel
// would otherwise see a dead-looking tunnel on a perfectly healthy relay.
func warmupOpenVPN(ctx context.Context, mixedPort int, label, kind string) error {
	if kind == "" {
		kind = "OpenVPN 中继"
	}
	proxyURL := mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))
	client := &http.Client{
		Timeout: openvpnWarmupReqTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
	}
	// Plain HTTP on purpose: the exit only has to prove it forwards bytes, and
	// a TLS handshake through a 1s-RTT relay adds time to every attempt.
	target := "http://www.gstatic.com/generate_204"
	deadline := time.Now().Add(openvpnWarmupWindow)
	started := time.Now()
	attempts := 0
	var lastErr error
	for time.Now().Before(deadline) {
		if err := ctx.Err(); err != nil {
			return err
		}
		attempts++
		resp, err := client.Get(target)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent || (resp.StatusCode >= 200 && resp.StatusCode < 400) {
				stageMsg(fmt.Sprintf("[%s] %s握手完成（第 %d 次探测，%ds）", label, kind, attempts, int(time.Since(started).Seconds())))
				return nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		lastErr = err
		if attempts%3 == 0 {
			stageMsg(fmt.Sprintf("[%s] %s握手中…（%ds）", label, kind, int(time.Since(started).Seconds())))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("没有请求完成")
	}
	return fmt.Errorf("%s握手超时（%s 内未建链）: %w", kind, openvpnWarmupWindow, lastErr)
}

// watchOpenVPNLogs follows mihomo's log stream and reports a terminal relay
// failure. The warm-up's HTTP requests only see an opaque 502 when the
// outbound refuses the credentials, so the reason has to come from the core's
// own log. The stream disappearing (old core, no API) is harmless: warm-up
// then falls back to its time window.
func watchOpenVPNLogs(ctx context.Context, apiPort int) (<-chan string, func()) {
	fatal := make(chan string, 1)
	streamCtx, cancel := context.WithCancel(ctx)
	go func() {
		url := "http://127.0.0.1:" + strconv.Itoa(apiPort) + "/logs?level=info"
		req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, url, nil)
		if err != nil {
			return
		}
		client := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}}
		resp, err := client.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return
		}
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 4096), 1<<20)
		for sc.Scan() {
			if reason := vpnAuthFailure(sc.Text()); reason != "" {
				select {
				case fatal <- reason:
				default:
				}
				return
			}
		}
	}()
	return fatal, cancel
}

// vpnAuthFailure recognises a definitive OpenVPN credential rejection. This
// must stay narrow: a handshake timeout may still succeed on a retry, an
// AUTH_FAILED never does.
func vpnAuthFailure(line string) string {
	low := strings.ToLower(line)
	if strings.Contains(low, "auth_failed") || strings.Contains(low, "openvpn authentication failed") {
		return "AUTH_FAILED"
	}
	return ""
}
