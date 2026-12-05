package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"vegsh/internal/core"
)

// runConnectProton wires the V3 Proton exit into the same two-axis shape as
// Psiphon and OpenVPN: the base protocol (WG/AWG/MASQUE, or a subscription
// front) comes up first and carries the exit's dials, then a Proton free
// WireGuard server — rendered as mihomo's wireguard outbound with
// dialer-proxy — becomes the client's final egress. The guest account,
// certificate and server pool are prepared through the same route the API
// needs (core proxy / throwaway WARP tunnel / direct), and a human-verification
// challenge pauses here for the in-program dialog before continuing.
func runConnectProton(ctx context.Context, opts options) error {
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// Same refusal as the other two exits: a chained base would need a third
	// outbound for no benefit, and the renderer has no shape for it.
	if protoChained(opts.proto) || opts.through != "" {
		return fmt.Errorf("Proton 出口暂不支持与嵌套协议（GOOL / MASQUE in MASQUE）组合：请用 wg / awg / masque 作为基础协议")
	}
	// Proton's free tier hands out an IPv4 tunnel address (10.2.0.2) and the
	// exit IPs are v4; clamp the session the way the OpenVPN exit does so the
	// scan keys and verifyTunnel never ask for a v6 half the exit cannot do.
	opts.family = famV4
	opts.ipv6 = false
	outer = nil

	label := protoLabel(opts.proto) + "+Proton"
	stageMsg(fmt.Sprintf("[%s] 开始连接：先起基础协议，再经 Proton VPN 出站…", label))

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
		// One cached endpoint is where a dead peer costs the most: every
		// combination rides it. Verify it before spending a warmup on it.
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
	if !protoSupportedBy(bin, cDir, probeProtonProto) {
		return fmt.Errorf("当前 Core 不支持 Proton 出站配置，请升级 Core（Mihomo 官方最新版）")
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

	// Guest account, WireGuard certificate and the free-server pool — the
	// step that may pause for the in-program human-verification dialog.
	// forceServers is on only on the retry pass, so a failed round cannot
	// re-pick the same stale list.
	ens, err := protonEnsure(ctx, results, run, false, opts.protonForceServers, func(s string) {
		stageMsg(fmt.Sprintf("[%s] %s", label, s))
	})
	if err != nil {
		return err
	}
	opts.protonAccount = ens.Account
	nodes := protonCandidates(&protonStore{Servers: ens.Servers}, opts.protonRegion, opts.protonNodePin)
	if len(nodes) == 0 {
		if opts.protonRegion != "" {
			return fmt.Errorf("Proton 当前没有 %s 地区的可用节点，请换一个出口地区", opts.protonRegion)
		}
		return fmt.Errorf("Proton 免费节点列表为空，请稍后重试")
	}
	stageMsg(fmt.Sprintf("[%s] 出口候选：%d 个基础端点 × %d 个 Proton 节点", label, len(cands), len(nodes)))

	// Attempt order: first base × every node, then the next base — the same
	// walk the OpenVPN exit uses, so a healthy node gets every underlay
	// before anything is declared dead.
	type protonPair struct {
		ce  cachedEndpoint
		idx int
	}
	var pairs []protonPair
	for _, ce := range cands {
		for i := range nodes {
			pairs = append(pairs, protonPair{ce: ce, idx: i})
		}
	}
	maxAttempts := openvpnMaxAttempts
	total := min(maxAttempts, len(pairs))

	var lastErr error
	tried := 0
	deadCE := map[string]bool{}
	deadNode := map[int]bool{}
	baseChecked := map[string]bool{}
	for _, pr := range pairs {
		if tried >= maxAttempts {
			break
		}
		// A cancelled attempt must stop the retry loop: without this it kept
		// starting core after core for a session the user had abandoned.
		if err := ctx.Err(); err != nil {
			return err
		}
		if deadCE[pr.ce.Endpoint] || deadNode[pr.idx] {
			continue
		}
		ce := pr.ce
		i := pr.idx
		tried++
		node := nodes[i]
		opts.protonNode = &node
		stageMsg(fmt.Sprintf("[%s] 基础端点 %s + 出口节点 %s（组合 %d/%d）…",
			label, ce.Endpoint, node.label(), tried, total))
		state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, label, nil)
		if serr == nil {
			rememberProtonLastGood(node)
			if err := saveState(state); err != nil {
				fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
			}
			stageMsg(fmt.Sprintf("[%s] 连接成功（出口 = Proton %s）", label, node.label()))
			if opts.protonRegion != "" && node.ExitCountry != opts.protonRegion {
				stageMsg(fmt.Sprintf("[%s] 注意：所选地区 %s 的节点都没连上，本次已改用 %s",
					label, opts.protonRegion, node.ExitCountry))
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
		if ctx.Err() != nil {
			return ctx.Err()
		}
		lastErr = serr
		fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("组合 %s + %s: %v", ce.Endpoint, node.label(), serr)))
		// A failure naming the base endpoint indicts the underlay, not the
		// Proton node: skip that base for the rest of the round.
		if strings.Contains(serr.Error(), "base endpoint") {
			deadCE[ce.Endpoint] = true
			continue
		}
		// Anything else indicts this Proton node (unreachable entry, handshake
		// never completing inside the warmup window). Prove the base once
		// before spending the rest of the budget on it.
		deadNode[i] = true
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
			stageMsg(fmt.Sprintf("[%s] 基础端点正常，问题在 Proton 节点 %s", label, node.label()))
		}
	}
	// Every combination failed: the snapshot may be stale on both axes. One
	// fresh scan and a forced Proton pool refetch, then report honestly.
	if opts.pick == "" && !opts.scanNow && !opts.protonForceServers {
		stageMsg(fmt.Sprintf("[%s] 全部组合失败，重新扫描基础端点并刷新 Proton 节点…", label))
		opts.scanNow = true
		opts.protonForceServers = true
		return runConnectProton(ctx, opts)
	}
	return fmt.Errorf("connect failed: Proton 出口在 %d 个组合上均未通过验证: %w", tried, lastErr)
}
