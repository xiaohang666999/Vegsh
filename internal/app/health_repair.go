package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vegsh/internal/core"
)

// repairOnce stops the current core and brings the tunnel up on another cached
// endpoint, keeping the host pointing at the mixed port it already uses. The
// dead endpoint is marked as such in the scan cache first, so the next connect
// never has to time out on it again - without that, a repair is only ever a
// reprieve: the cache keeps handing the dead endpoint back.
//
// It returns the new state and true when a candidate carried traffic.
//
// For a Psiphon session (opts.psiphonMode) this rotates the UNDERLAY and brings
// Psiphon back up on the new base endpoint: the base protocol is a WARP layer, so
// rotating it is the right remedy when it dies. The EXIT stays Psiphon — the
// sidecar is restarted on a fresh socks port that the same render names — and a
// bare WARP tunnel is never what comes back.
func repairOnce(ctx context.Context, opts options, dead string, tried map[string]bool, logf func(string)) (clientState, bool) {
	// A subscription session has no endpoint pool to rotate: the front node is
	// the user's choice and the whole repair is "bring the same chain back".
	if opts.connMode == "subscription" {
		return repairSubscriptionOnce(ctx, opts, logf)
	}
	if dead != "" {
		tried[dead] = true
	}
	// A repair can be the first thing this process does (auto-repair after a
	// restart), and a warm scan cache would otherwise skip the account load
	// that doScan performs. Without it the config renders with no device
	// identity at all — there is no built-in fallback any more.
	if err := ensureAccount(ctx, opts); err != nil {
		logf(fmt.Sprintf("修复失败：%v", err))
		return clientState{}, false
	}
	cDir, err := coreDir()
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法定位核心目录：%v", err))
		return clientState{}, false
	}
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		logf(fmt.Sprintf("修复失败：核心不可用：%v", err))
		return clientState{}, false
	}
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法获取端点列表：%v", err))
		return clientState{}, false
	}
	label := protoLabel(opts.proto)
	if opts.psiphonMode {
		label += "+Psiphon"
	}

	if dead != "" {
		// Exactly what a failed verifyTunnel does - but only when the core was
		// still running and therefore cannot be the explanation. A core that
		// has died takes the data plane with it no matter how good the
		// endpoint was, and evicting a healthy endpoint for that is how a
		// crash turns into a round of pointless rotation (and eventually into
		// "no candidates left" on a network that still had plenty). Leave it
		// unmarked and let the same endpoint be retried first.
		prev, perr := loadState()
		coreWasAlive := perr == nil && prev.CorePID > 0 && processAlive(prev.CorePID)
		if coreWasAlive {
			for _, ce := range results {
				if ce.Endpoint == dead {
					markEndpointDead(opts, ce)
					break
				}
			}
		} else {
			tried[dead] = false
			logf("核心进程已消失（非端点问题），不淘汰 " + dead)
		}
	}

	cands := nextCandidates(results, tried, connectMaxAttempts)
	if len(cands) == 0 {
		logf("无可用备用端点")
		return clientState{}, false
	}
	for i, ce := range cands {
		// A disconnect has to win a repair it started losing. Each candidate
		// costs tens of seconds to verify, which is plenty of time for the
		// user to click away; without this check the repair would bring a core
		// back up afterwards and point the host at a proxy the user just
		// switched off.
		if prev, serr := loadState(); serr == nil && !prev.Connected {
			logf("会话已断开，中止修复")
			return clientState{}, false
		}
		logf(fmt.Sprintf("切换端点 %s（第 %d/%d 个）…", ce.Endpoint, i+1, len(cands)))
		if prev, serr := loadState(); serr == nil {
			if kerr := stopRecordedCore(prev); kerr != nil {
				logf(fmt.Sprintf("停止旧核心失败: %v", kerr))
			}
			// The old Psiphon sidecar was dialing through the old core; it dies
			// with the underlay it rode on.
			if perr := stopRecordedPsiphon(prev); perr != nil {
				logf(fmt.Sprintf("停止旧 Psiphon 失败: %v", perr))
			}
		}
		// Psiphon-aware repair: bring the sidecar up on the new base endpoint as
		// part of the same verify, so the state we return describes a session
		// that exits through Psiphon — never a bare WARP tunnel.
		var (
			ps         *Psiphon
			psPort     int
			afterReady func() error
		)
		if opts.psiphonMode {
			psPort, err = pickFreePort()
			if err != nil {
				logf(fmt.Sprintf("修复失败：无法选 Psiphon 端口：%v", err))
				return clientState{}, false
			}
			exe, xerr := resolvePsiphonExe(opts, cDir)
			if xerr != nil {
				logf(fmt.Sprintf("修复失败：%v", xerr))
				return clientState{}, false
			}
			baseConfig, cerr := resolvePsiphonClientConfig(cDir)
			if cerr != nil {
				logf(fmt.Sprintf("修复失败：%v", cerr))
				return clientState{}, false
			}
			opts.psiphonSocksPort = psPort
			launch := psiphonLaunch{
				ExePath:        exe,
				DataDir:        filepath.Join(cDir, "psiphon-data"),
				BaseConfigPath: baseConfig,
				Upstream:       fmt.Sprintf("socks5://127.0.0.1:%d", underlaySocksPort(opts.mixedPort)),
				SocksPort:      psPort,
				EgressRegion:   opts.psiphonRegion,
			}
			ps = &Psiphon{}
			afterReady = func() error {
				under := underlaySocksPort(opts.mixedPort)
				if uerr := probeUnderlaySocks(ctx, under, underlayProbeTimeout); uerr != nil {
					return fmt.Errorf("underlay 数据面不可用: %w", uerr)
				}
				if serr := ps.Start(ctx, launch); serr != nil {
					return fmt.Errorf("psiphon start: %w", serr)
				}
				if werr := ps.WaitForSocks(ctx, psiphonSocksWait); werr != nil {
					return fmt.Errorf("psiphon socks 未就绪: %w", werr)
				}
				if werr := ps.WaitForTunnel(ctx, psiphonTunnelWait); werr != nil {
					return werr
				}
				return nil
			}
		}
		state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, label, afterReady)
		if serr != nil && ps != nil {
			_ = ps.Stop()
		}
		if serr == nil {
			if cur, cerr := loadState(); cerr == nil && !cur.Connected {
				// Too late: the disconnect landed while this candidate was
				// verifying. Undo what startAndVerify did with the host rather
				// than leaving it pointed at a session nobody asked for.
				logf("会话已断开，回滚刚启动的核心")
				if ps != nil {
					_ = ps.Stop()
				}
				rollbackRepair(state, logf)
				return clientState{}, false
			}
			if ps != nil {
				ps.MarkRealTrafficReady()
				state.PsiphonMode = true
				state.PsiphonPID = ps.PID()
				state.PsiphonSocksPort = psPort
			}
			if saveState(state) != nil {
				logf("状态保存失败")
			}
			logf("已切换到 " + ce.Endpoint)
			return state, true
		}
		tried[ce.Endpoint] = true
		markEndpointDead(opts, ce)
		logf(fmt.Sprintf("端点 %s 修复失败: %v", ce.Endpoint, serr))
	}
	return clientState{}, false
}

// repairOpenVPNOnce rebuilds a session whose final egress is a VPN Gate relay.
// The relay is the likely fault — public nodes churn within hours, while a
// scan-verified WARP endpoint usually stays up — so it is rotated first; the
// underlay endpoint is only rotated when every relay fails on it.
//
// Base endpoints are never marked dead here: a relay that cannot handshake says
// nothing about the tunnel underneath it, and evicting healthy WARP endpoints
// on a VPN Gate outage would poison the scan cache.
func repairOpenVPNOnce(ctx context.Context, st clientState, logf func(string)) (clientState, bool) {
	// A subscription front + VPN Gate exit has no WARP endpoint pool: the WARP
	// scan below would reject proto "订阅" and the repair would die instantly,
	// taking a recoverable session down with it (the "connected, then home shows
	// disconnected" report). Rebuild through the subscription pipeline instead —
	// it keeps the user's front node and rotates the relay, exactly as connect does.
	if st.SubMode {
		return repairSubscriptionOnce(ctx, optionsFromState(st), logf)
	}
	cDir, err := coreDir()
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法定位核心目录：%v", err))
		return clientState{}, false
	}
	opts := optionsFromState(st)
	opts.openvpnNode = nil
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		logf(fmt.Sprintf("修复失败：核心不可用：%v", err))
		return clientState{}, false
	}
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法获取端点列表：%v", err))
		return clientState{}, false
	}
	// Pool refresh is manual only. A health repair re-picks from the cached
	// list (rotating past the failed relay via the failure memory) rather than
	// triggering a network fetch and a fresh TCP measurement behind the user's
	// back.
	nodes, err := vpnGateNodesFor(ctx, results, run, false)
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法获取 VPN Gate 节点：%v", err))
		return clientState{}, false
	}
	// Respect the user's pin: a residential pick rotates through the other
	// residential relays first, exactly like the picker promised; the phone
	// client's class order is what fills the rest of the list.
	pin := loadSettings().OpenVPNNode
	relays := vpnGateCandidates(ctx, nodes, opts.openvpnRegion, pin, vpnGateConnectNodes)
	if len(relays) == 0 {
		logf("修复失败：VPN Gate 没有可用节点")
		return clientState{}, false
	}
	// Anything but the relay already in use comes first; the old one is kept as
	// the last resort so a transient failure does not lose a working session.
	if st.OpenVPNNode != nil {
		cur := st.OpenVPNNode.id()
		var ordered []vpnGateNode
		for _, n := range relays {
			if n.id() != cur {
				ordered = append(ordered, n)
			}
		}
		ordered = append(ordered, *st.OpenVPNNode)
		relays = ordered
	}

	// The current base endpoint gets the first turn (the relay is the suspect),
	// then the cached alternatives.
	var bases []cachedEndpoint
	for _, ce := range results {
		if ce.Endpoint == st.Endpoint && ce.Working {
			bases = append(bases, ce)
			break
		}
	}
	if len(bases) == 0 && st.Endpoint != "" {
		bases = append(bases, cachedEndpoint{Endpoint: st.Endpoint})
	}
	bases = append(bases, nextCandidates(results, map[string]bool{st.Endpoint: true}, connectMaxAttempts)...)
	if len(bases) == 0 {
		logf("修复失败：无可用基础端点")
		return clientState{}, false
	}

	const maxAttempts = 4
	attempts := 0
	for _, ce := range bases {
		for i := range relays {
			if attempts >= maxAttempts || ctx.Err() != nil {
				return clientState{}, false
			}
			if cur, cerr := loadState(); cerr == nil && !cur.Connected {
				logf("会话已断开，中止修复")
				return clientState{}, false
			}
			attempts++
			node := relays[i]
			opts.openvpnNode = &node
			logf(fmt.Sprintf("切换出口 %s（%s），基础端点 %s（第 %d/%d 次）…",
				node.id(), node.CountryShort, ce.Endpoint, attempts, maxAttempts))
			if prev, serr := loadState(); serr == nil {
				if kerr := stopRecordedCore(prev); kerr != nil {
					logf(fmt.Sprintf("停止旧核心失败: %v", kerr))
				}
			}
			state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, "OpenVPN", nil)
			if serr != nil {
				if !strings.Contains(serr.Error(), "base endpoint") {
					markVPNGateFailed(node.id())
				}
				logf(fmt.Sprintf("出口 %s 修复失败: %v", node.id(), serr))
				continue
			}
			clearVPNGateFailure(node.id())
			rememberLastGoodVPNGate(node)
			if cur, cerr := loadState(); cerr == nil && !cur.Connected {
				logf("会话已断开，回滚刚启动的核心")
				rollbackRepair(state, logf)
				return clientState{}, false
			}
			if saveState(state) != nil {
				logf("状态保存失败")
			}
			logf("已切换到 VPN Gate " + node.id())
			return state, true
		}
	}
	return clientState{}, false
}

// repairProtonOnce rebuilds a session whose final egress is a Proton free
// WireGuard server. The Proton entry is the likely fault (its pool churns
// like any public fleet), so it is rotated first; the underlay endpoint is
// only rotated when every Proton node fails on it. Mirrors
// repairOpenVPNOnce — same "exit first, base second" policy, same rule that
// base endpoints are never marked dead for an exit's failure.
func repairProtonOnce(ctx context.Context, st clientState, logf func(string)) (clientState, bool) {
	// Subscription front + Proton exit: rebuild through the subscription
	// pipeline, which keeps the user's front node and rotates the exit.
	if st.SubMode {
		return repairSubscriptionOnce(ctx, optionsFromState(st), logf)
	}
	cDir, err := coreDir()
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法定位核心目录：%v", err))
		return clientState{}, false
	}
	opts := optionsFromState(st)
	opts.protonNode = nil
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		logf(fmt.Sprintf("修复失败：核心不可用：%v", err))
		return clientState{}, false
	}
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		logf(fmt.Sprintf("修复失败：无法获取端点列表：%v", err))
		return clientState{}, false
	}
	// The pool refresh is conservative: a repair may prompt for human
	// verification only when the stored account can no longer carry a
	// session, and a fresh pool is preferred over a stale one only when the
	// stored one is gone entirely.
	ens, err := protonEnsure(ctx, results, run, false, false, logf)
	if err != nil {
		logf(fmt.Sprintf("修复失败：Proton 账号/节点不可用：%v", err))
		return clientState{}, false
	}
	opts.protonAccount = ens.Account
	nodes := protonCandidates(&protonStore{Servers: ens.Servers}, opts.protonRegion, opts.protonNodePin)
	if len(nodes) == 0 {
		logf("修复失败：Proton 没有可用节点")
		return clientState{}, false
	}
	// Anything but the Proton node already in use comes first; the old one is
	// kept as the last resort so a transient failure does not lose a working
	// session.
	if st.ProtonNode != nil {
		cur := st.ProtonNode.key()
		var ordered []ProtonServerNode
		for _, n := range nodes {
			if n.key() != cur {
				ordered = append(ordered, n)
			}
		}
		ordered = append(ordered, *st.ProtonNode)
		nodes = ordered
	}

	// The current base endpoint gets the first turn (the exit is the
	// suspect), then the cached alternatives.
	var bases []cachedEndpoint
	for _, ce := range results {
		if ce.Endpoint == st.Endpoint && ce.Working {
			bases = append(bases, ce)
			break
		}
	}
	if len(bases) == 0 && st.Endpoint != "" {
		bases = append(bases, cachedEndpoint{Endpoint: st.Endpoint})
	}
	bases = append(bases, nextCandidates(results, map[string]bool{st.Endpoint: true}, connectMaxAttempts)...)
	if len(bases) == 0 {
		logf("修复失败：无可用基础端点")
		return clientState{}, false
	}

	const maxAttempts = 4
	attempts := 0
	for _, ce := range bases {
		for i := range nodes {
			if attempts >= maxAttempts || ctx.Err() != nil {
				return clientState{}, false
			}
			if cur, cerr := loadState(); cerr == nil && !cur.Connected {
				logf("会话已断开，中止修复")
				return clientState{}, false
			}
			attempts++
			node := nodes[i]
			opts.protonNode = &node
			logf(fmt.Sprintf("切换出口 %s，基础端点 %s（第 %d/%d 次）…",
				node.label(), ce.Endpoint, attempts, maxAttempts))
			if prev, serr := loadState(); serr == nil {
				if kerr := stopRecordedCore(prev); kerr != nil {
					logf(fmt.Sprintf("停止旧核心失败: %v", kerr))
				}
			}
			state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, "Proton", nil)
			if serr != nil {
				if !strings.Contains(serr.Error(), "base endpoint") {
					// The Proton entry failed: try the next one. No global
					// failure memory — the pool is Proton's, not ours, and
					// the in-run rotation above already moves past it.
				}
				logf(fmt.Sprintf("出口 %s 修复失败: %v", node.label(), serr))
				continue
			}
			rememberProtonLastGood(node)
			if cur, cerr := loadState(); cerr == nil && !cur.Connected {
				logf("会话已断开，回滚刚启动的核心")
				rollbackRepair(state, logf)
				return clientState{}, false
			}
			if saveState(state) != nil {
				logf("状态保存失败")
			}
			logf("已切换到 Proton " + node.label())
			return state, true
		}
	}
	return clientState{}, false
}

// rollbackRepair undoes a repair that finished after the session it was
// repairing had been disconnected: stop the core it started and give the host
// its own proxy back. Everything else startAndVerify did (a written config, a
// dead endpoint's cache entry) is either local or desirable.
func rollbackRepair(state clientState, logf func(string)) {
	if state.CorePID > 0 {
		if kerr := stopRecordedCore(state); kerr != nil {
			logf(fmt.Sprintf("回滚：停止核心失败: %v", kerr))
		}
	}
	if state.PsiphonPID > 0 {
		if perr := stopRecordedPsiphon(state); perr != nil {
			logf(fmt.Sprintf("回滚：停止 Psiphon 失败: %v", perr))
		}
	}
	if !state.TUN && len(state.ProxySnap) > 0 {
		var snap core.ProxySnapshot
		if json.Unmarshal(state.ProxySnap, &snap) == nil {
			if err := core.UnsetSystemProxy(&snap); err != nil {
				logf(fmt.Sprintf("回滚：恢复系统代理失败: %v", err))
			}
		}
	}
}

// giveUp is the honest end of a session nothing can revive: restore the host's
// own proxy state, stop the core, and record that nothing is connected. Leaving
// a lit Connected over a dead port is worse than no connection at all - the
// machine has no internet either way, but one of them also lies about why.
func giveUp(logf func(string)) {
	logf("所有备用端点均无法恢复：正在恢复系统代理并停止核心")
	if prev, err := loadState(); err == nil {
		if prev.CorePID > 0 {
			_ = stopRecordedCore(prev)
		}
		// The Psiphon sidecar must die with the session, exactly as the core
		// does: a giveUp that stopped only the core would leave Psiphon holding
		// its SOCKS port and dialing a tunnel nobody uses.
		if prev.PsiphonPID > 0 {
			if perr := stopRecordedPsiphon(prev); perr != nil {
				logf(fmt.Sprintf("停止 Psiphon 失败: %v", perr))
			}
		}
		if !prev.TUN && len(prev.ProxySnap) > 0 {
			var snap core.ProxySnapshot
			if json.Unmarshal(prev.ProxySnap, &snap) == nil {
				if err := core.UnsetSystemProxy(&snap); err != nil {
					logf(fmt.Sprintf("恢复系统代理失败: %v", err))
				}
			}
		}
		prev.Connected = false
		prev.CorePID = 0
		prev.PsiphonMode = false
		prev.PsiphonPID = 0
		prev.PsiphonSocksPort = 0
		prev.OpenVPNMode = false
		prev.OpenVPNRegion = ""
		prev.OpenVPNNode = nil
		prev.ProtonMode = false
		prev.ProtonRegion = ""
		prev.ProtonNode = nil
		_ = saveState(prev)
	}
	logf("已断开：请重新点击连接（会重新扫描端点）")
}

// runHealthGuardCmd is the hidden "guard" subcommand connect spawns when it
// leaves a core behind for other processes to use (the CLI case): something has
// to keep asking whether the tunnel still carries traffic, because the session
// outlives every process that set it up.
//
// It exits on its own as soon as the session is gone - disconnected by another
// process, or the host's proxy pointed somewhere else by hand - so a guard is
// never a stray process with its own ideas about the machine.
// proxyLostPath is where the guard records "the host proxy no longer points at
// us". A separate file rather than a state.json field: the guard and the GUI
// both write state, and a read-modify-write race there would clobber a fresh
// connect's snapshot.
func proxyLostPath() string {
	home, err := appDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "proxy-lost.json")
}

// markProxyLost leaves a note the GUI turns into a visible warning. Silence is
// the dangerous outcome: a session that looks connected while every packet goes
// out directly is worse than a session that clearly failed.
func markProxyLost(st clientState) {
	p := proxyLostPath()
	if p == "" {
		return
	}
	rec := map[string]any{
		"at":   time.Now().Format(time.RFC3339),
		"port": st.MixedPort,
		"exit": st.ExitIP,
	}
	raw, _ := json.Marshal(rec)
	_ = os.WriteFile(p, raw, 0o644)
}

// clearProxyLost drops the marker; called when a session starts or ends, so the
// warning never outlives the session it described.
func clearProxyLost() {
	if p := proxyLostPath(); p != "" {
		_ = os.Remove(p)
	}
}
