package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/xhwarp/warp-client/internal/core"
)

func extractProtonCaptchaToken(rawURL, originalHV string) (string, bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", false
	}
	lower := strings.ToLower(rawURL)
	if strings.HasPrefix(lower, "protoncaptcha://") || strings.Contains(lower, "human_verification") ||
		strings.Contains(lower, "captcha/success") || strings.Contains(lower, "verify.proton") {
		u, err := url.Parse(rawURL)
		if err == nil {
			for _, k := range []string{"token", "Token", "response", "captchaToken", "verificationToken"} {
				if v := strings.TrimSpace(u.Query().Get(k)); v != "" && v != originalHV {
					return v, true
				}
			}
			if hostTok := strings.TrimPrefix(u.Path, "/"); hostTok != "" && !strings.Contains(hostTok, "/") {
				return hostTok, true
			}
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	for _, k := range []string{"token", "Token", "response", "captchaToken"} {
		v := strings.TrimSpace(u.Query().Get(k))
		if v != "" && v != originalHV && len(v) >= 8 {
			// The captcha page itself carries Token=<hv>; ignore that one.
			if strings.Contains(lower, "/captcha") && v == originalHV {
				continue
			}
			if strings.Contains(lower, "/captcha?") && u.Query().Get("Token") == v {
				continue
			}
			return v, true
		}
	}
	return "", false
}

// runConnectProton chains a Proton WireGuard exit behind the base protocol,
// matching runConnectOpenVPN's two-axis shape (underlay × exit candidates).
func runConnectProton(ctx context.Context, opts options) error {
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	if protoChained(opts.proto) || opts.through != "" {
		return fmt.Errorf("Proton 出口暂不支持与嵌套协议（GOOL / MASQUE in MASQUE）组合：请用 wg / awg / masque 作为基础协议")
	}
	opts.family = famV4
	opts.ipv6 = false
	outer = nil
	opts.openvpnSpeedGate = !opts.skipAvailabilityCheck

	label := protoLabel(opts.proto) + "+Proton"
	stageMsg(fmt.Sprintf("[%s] 开始连接：先起基础协议，再经 Proton VPN 出站…", label))

	acct, err := ensureProtonAccount(ctx)
	if err != nil {
		return fmt.Errorf("Proton 账号: %w", err)
	}
	opts.protonAccount = &acct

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
	syncBundledResources(cDir)
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		return fmt.Errorf("Clash 核心不可用（应位于 %s）：%w；请放入 mihomo.exe 或用底栏「核心」按钮下载", core.CoreInDir(cDir), err)
	}
	if !protoSupportedBy(bin, cDir, opts.proto) {
		return fmt.Errorf("当前 Core 不支持 %s 协议配置，请升级 Core（Mihomo 官方最新版）", protoLabel(opts.proto))
	}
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

	nodes, err := protonNodesFor(ctx, results, run, acct, opts.scanNow)
	if err != nil {
		return fmt.Errorf("获取 Proton 节点失败: %w", err)
	}
	relays := protonCandidates(ctx, nodes, opts.protonRegion, opts.protonNodePin, protonConnectNodes)
	relays = preferLastGoodProton(relays, opts.protonNodePin, opts.protonRegion)
	if len(relays) == 0 {
		if opts.protonRegion != "" {
			return fmt.Errorf("Proton 当前没有 %s 地区的可用免费节点，请换一个出口地区", opts.protonRegion)
		}
		return fmt.Errorf("Proton 节点列表为空，请稍后重试")
	}
	stageMsg(fmt.Sprintf("[%s] 出口候选：%d 个基础端点 × %d 个 Proton 节点（最多尝试 %d 组）",
		label, len(cands), len(relays), min(openvpnMaxAttempts, len(cands)*len(relays))))

	type pair struct {
		ce  cachedEndpoint
		idx int
	}
	var pairs []pair
	pinned := opts.protonNodePin != "" && len(relays) > 0 && relays[0].id() == opts.protonNodePin
	if pinned {
		for _, ce := range cands {
			pairs = append(pairs, pair{ce: ce, idx: 0})
		}
		for i := 1; i < len(relays); i++ {
			for _, ce := range cands {
				pairs = append(pairs, pair{ce: ce, idx: i})
			}
		}
	} else {
		for _, ce := range cands {
			for i := range relays {
				pairs = append(pairs, pair{ce: ce, idx: i})
			}
		}
	}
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
	for _, pr := range pairs {
		if tried >= maxAttempts {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadCE[pr.ce.Endpoint] || deadRelay[pr.idx] {
			continue
		}
		tried++
		node := relays[pr.idx]
		opts.protonNode = &node
		stageMsg(fmt.Sprintf("[%s] 基础端点 %s + 出口节点 %s（%s，组合 %d/%d）…",
			label, pr.ce.Endpoint, node.id(), node.CountryShort, tried, total))
		state, serr := startAndVerify(ctx, opts, pr.ce, run, bin, cDir, label, nil)
		if serr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if localCoreError(serr) {
				return fmt.Errorf("本地内核无法启动：%v（请关闭占用同一端口的其它代理客户端后重试）", serr)
			}
			var slow *slowRelayError
			if asSlow(serr, &slow) {
				lastErr = serr
				slowRejects++
				stageMsg(fmt.Sprintf("[%s] 出口速度过慢（≈%d KB/s），换下一个中继…", label, slow.bps/1024))
				if slowRejects >= openvpnSpeedRetries {
					opts.openvpnAcceptSlow = true
					stageMsg(fmt.Sprintf("[%s] 已连续 %d 个中继偏慢，后续优先保持连接、不再因速度换节点", label, slowRejects))
				}
				continue
			}
			if !opts.skipAvailabilityCheck && !baseChecked[pr.ce.Endpoint] {
				baseChecked[pr.ce.Endpoint] = true
				stageMsg(fmt.Sprintf("[%s] 自检基础端点 %s（确认它能转发数据）…", label, pr.ce.Endpoint))
				if berr := probeBaseEndpoint(ctx, opts, pr.ce, run); berr != nil {
					stageMsg(fmt.Sprintf("[%s] %v，换下一个基础端点…", label, berr))
					deadCE[pr.ce.Endpoint] = true
					markEndpointDead(opts, pr.ce)
					lastErr = berr
					continue
				}
				stageMsg(fmt.Sprintf("[%s] 基础端点正常，问题在中继 %s，换下一个中继…", label, node.id()))
			}
			lastErr = serr
			markProtonFailed(node.id())
			fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("组合 %s + %s: %v", pr.ce.Endpoint, node.id(), serr)))
			if strings.Contains(serr.Error(), "base endpoint") {
				deadCE[pr.ce.Endpoint] = true
			} else {
				deadRelay[pr.idx] = true
			}
			if pinned && node.id() == opts.protonNodePin && !pinGaveUp {
				pinGaveUp = true
				stageMsg(fmt.Sprintf("[%s] 固定节点 %s 本次未能连接，改用其他节点；你的固定选择仍保留", label, node.id()))
			}
			continue
		}
		clearProtonFailure(node.id())
		rememberLastGoodProton(node)
		if err := saveState(state); err != nil {
			fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
		}
		stageMsg(fmt.Sprintf("[%s] 连接成功（出口 = Proton %s）", label, node.CountryShort))
		if opts.protonNodePin != "" && node.id() != opts.protonNodePin {
			stageMsg(fmt.Sprintf("[%s] 注意：固定节点 %s 本次未能连接，实际出口 = %s（你的固定选择仍保留）",
				label, opts.protonNodePin, node.id()))
		}
		if opts.protonRegion != "" && !strings.EqualFold(node.CountryShort, opts.protonRegion) {
			stageMsg(fmt.Sprintf("[%s] 注意：所选地区 %s 的节点都没连上，本次已改用 %s",
				label, opts.protonRegion, node.CountryShort))
		}
		fmt.Fprintln(os.Stderr, errPal.ok(state.statusLine()))
		if !opts.noGuard {
			ensureSessionGuard(state, opts.followDataGuardSetting)
		}
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("all combinations failed")
	}
	return fmt.Errorf("Proton 出口全部失败: %w", lastErr)
}

func asSlow(err error, dest **slowRelayError) bool {
	if err == nil {
		return false
	}
	e, ok := err.(*slowRelayError)
	if !ok {
		return false
	}
	*dest = e
	return true
}

func subscriptionProtonRelays(ctx context.Context, opts options, acct protonAccount) ([]protonNode, error) {
	nodes, err := protonNodesFor(ctx, nil, protoRun{}, acct, opts.scanNow)
	if err != nil {
		return nil, err
	}
	relays := protonCandidates(ctx, nodes, opts.protonRegion, opts.protonNodePin, protonConnectNodes)
	relays = preferLastGoodProton(relays, opts.protonNodePin, opts.protonRegion)
	if len(relays) == 0 {
		if opts.protonRegion != "" {
			return nil, fmt.Errorf("Proton 当前没有 %s 地区的可用免费节点，请换一个出口地区", opts.protonRegion)
		}
		return nil, fmt.Errorf("Proton 节点列表为空：请稍后重试")
	}
	return relays, nil
}


