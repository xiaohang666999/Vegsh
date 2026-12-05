//go:build windows

package app

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

func (u *natUI) reloadEndpoints(force bool) {
	proto := u.m.proto
	outer, inner := u.m.outerProto, u.m.innerProto
	if force {
		if u.subDelayBusy.Load() {
			return
		}
		// Claim the sweep first so a click during a running scan is ignored
		// without wiping the list. Only once the sweep is ours does the table
		// clear — it then fills in one live row per verified endpoint instead
		// of swapping a stale list for a fresh one at the end.
		if !u.rescanBusy.CompareAndSwap(false, true) {
			u.addLog(tr("已有扫描在进行中，忽略重复点击"), false)
			return
		}
		// The sweep gets its own context so 延迟测试 can stop it at any moment
		// (the button turns into 停止测试 while it runs). A child of u.ctx keeps
		// the window's own shutdown working.
		scanCtx, cancel := context.WithCancel(u.ctx)
		u.scanCancel = cancel
		u.m.scanStartedAt = time.Now()
		u.m.endpoints = nil
		u.m.scanFresh = false
		u.m.scanStopped = false
		u.invalidate()
		go func() {
			defer func() {
				u.sync(func() {
					u.rescanBusy.Store(false)
					u.scanCancel = nil
					u.invalidate()
				})
			}()
			opts := defaultConnectOptions(proto, false, true)
			// Stream verified endpoints into the model one by one. The scan
			// finishes by overwriting the list with the ranked cache read
			// (applyEndpoints), so ordering settles at the end. onFound is a
			// plain hook the headless paths never set.
			opts.onFound = func(r endpointResult) {
				if !r.ok || !r.durable {
					return
				}
				ce := cachedEndpointFromResult(r)
				u.sync(func() {
					u.m.endpoints = append(u.m.endpoints, ce)
					u.invalidate()
				})
			}
			if proto == protoWWarp {
				// Mirror runConnectCmd's chain normalisation: a wwarp scan is
				// the inner scan through an auto-picked outer endpoint, never
				// a scan of "wwarp" as a wire protocol.
				opts.outerProto = outer
				opts.innerProto = inner
				if err := ensureAccount(scanCtx, opts); err != nil {
					u.sync(func() {
						u.addLog("账号加载失败: "+err.Error(), true)
						u.invalidate()
					})
					return
				}
				u.sync(func() { u.addLog("[WARP-in-WARP] 选择外层端点…", false) })
				endpoint, err := pickOuterEndpoint(scanCtx, opts)
				if err != nil {
					u.sync(func() {
						u.addLog("外层端点获取失败: "+err.Error(), true)
						u.invalidate()
					})
					return
				}
				opts.through = endpoint
				opts.proto = opts.outerProto
				u.sync(func() {
					u.addLog(fmt.Sprintf("[WARP-in-WARP] 外层端点 %s，扫描内层端点…", endpoint), false)
				})
			}
			u.sync(func() { u.addLog(tr("重新扫描 WARP 节点（可能需要 1-2 分钟）…"), false) })
			_, _, err := runCachedScan(scanCtx, opts)
			stopped := scanCtx.Err() != nil
			u.sync(func() {
				switch {
				case stopped:
					// Everything verified before the stop is real and stays on
					// screen; the cache is told it holds a fragment so the next
					// connect does not mistake a handful of rows for a full scan.
					u.m.scanStopped = true
					u.persistStoppedEndpoints(proto)
					u.addLog(trf("延迟测试已停止：保留已检测到的 %d 个节点", len(u.m.endpoints)), false)
				case err != nil:
					u.addLog("扫描失败: "+err.Error(), true)
				default:
					u.addLog("扫描完成", false)
				}
				if !stopped {
					u.applyEndpoints(proto)
				}
				u.invalidate()
				if !stopped {
					// 端点全部加载完毕：已连接的 WARP 会话直接落到新扫出来的
					// 节点上。自动选择没有固定目标，重新连接一下即可（连接管
					// 线在新缓存里取最优端点）；手动选择则连过去对应的端点。
					// 用户在扫描期间自己选过节点，就以那次选择为准（见
					// warpAutoReconnectAfterScan）。
					u.warpAutoReconnectAfterScan(err)
				}
			})
		}()
		return
	}
	u.applyEndpoints(proto)
}

// scanPickLocked reports whether the node rows must ignore a click right now.
// A subscription latency test doesn't touch the WARP pool, so only a WARP
// sweep locks the rows: that is what lets the user pick a node while the test
// they just started is still running (the pick is honoured afterwards, see
// warpAutoReconnectAfterScan).
func (u *natUI) scanPickLocked() bool { return u.rescanBusy.Load() }

// noteScanPick stamps the moment the user last chose a node, so the reconnect
// that follows a sweep can tell "chosen by me just now" from "chosen before
// the test started".
func (u *natUI) noteScanPick() { u.m.scanPickAt = time.Now() }

// stopEndpointScan cancels the running WARP sweep. The verified rows found so
// far are kept on screen (and persisted as a fragment) so a stop does not throw
// away the work already done.
func (u *natUI) stopEndpointScan() {
	if cancel := u.scanCancel; cancel != nil {
		cancel()
	}
	u.m.scanStopped = true
	u.invalidate()
}

// persistStoppedEndpoints writes the rows a stopped sweep verified. They are
// stored under a fragment marker, so readers keep showing them while the next
// connect still re-opens the full sweep instead of trusting the fragment.
func (u *natUI) persistStoppedEndpoints(proto string) {
	if len(u.m.endpoints) == 0 {
		return
	}
	// The key and the recorded Proto both come from the same helper the scan
	// path uses, so a stopped sweep is stored exactly where a finished one is.
	opts := defaultConnectOptions(proto, false, true)
	cs := cachedScan{
		Proto:   scanKeyFor(opts),
		IPv6:    scanFamilyV6(),
		At:      time.Now(),
		Results: append([]cachedEndpoint(nil), u.m.endpoints...),
	}
	_ = storeCancelledScanCache(scanCacheKey(cs.Proto, cs.IPv6), cs)
}

// refreshVPNGatePool reloads the VPN Gate country list for the OpenVPN region
// dropdown. A fresh cache is shown as-is; a real refresh clears the old rows and
// streams each decoded node into the picker while the remaining classification
// and sorting work continues off-thread. A live WARP session is tried first,
// otherwise a throwaway WARP tunnel precedes direct HTTPS. force (optional)
// skips the cache age check, for the popup's retry action.
func (u *natUI) refreshVPNGatePool(force ...bool) {
	if u.m.vpnPoolBusy {
		if len(force) > 0 && force[0] {
			u.addLog(tr("VPN Gate 节点正在刷新中…"), false)
			u.invalidate()
		}
		return
	}
	forced := len(force) > 0 && force[0]
	nodes, at := loadVPNGateCache()
	stale := forced || len(nodes) == 0 || time.Since(at) >= vpnGateCacheTTL
	if !stale {
		u.m.vpnNodes = nodes
		u.m.vpnCountries = vpnGateCountries(nodes)
		u.invalidate()
		return
	}
	// Match the WARP endpoint sweep: the picker represents the in-progress
	// refresh, not the stale cache. Each parsed node is appended below.
	u.m.vpnNodes = nil
	u.m.vpnCountries = nil
	u.m.vpnScroll = 0
	u.m.vpnPoolBusy = true
	u.m.vpnPoolNote = tr("正在获取 VPN Gate 节点…")
	u.invalidate()
	publishNode := func(node vpnGateNode) {
		u.sync(func() {
			for _, loaded := range u.m.vpnNodes {
				if loaded.id() == node.id() {
					return
				}
			}
			u.m.vpnNodes = append(u.m.vpnNodes, node)
			u.m.vpnCountries = vpnGateCountries(u.m.vpnNodes)
			u.invalidate()
		})
	}
	go func() {
		fresh, route, err := u.fetchVPNGatePool(publishNode)
		if len(fresh) > 0 {
			saveVPNGateCache(fresh)
		}
		u.sync(func() {
			u.m.vpnPoolBusy = false
			switch {
			case len(fresh) > 0:
				u.m.vpnNodes = fresh
				u.m.vpnCountries = vpnGateCountries(fresh)
				// A refresh is a pure list fetch: no ping, no probe, no tunnel.
				// Every row stays 未检测 until the user presses 延迟测试, which
				// is the only action that sends traffic through a relay.
				u.m.vpnMeasured = false
				// A new list invalidates nothing it does not already own:
				// the rows come back as 未检测 and the previous run's results
				// are dropped so a stale 延迟 cannot survive the refresh.
				u.m.probeResults = nil
				u.addLog(trf("VPN Gate 节点获取成功：%d 个节点，%d 个国家（%s）",
					len(fresh), len(u.m.vpnCountries), tr(route)), false)
				// 手动刷新成功后自动重新连接：OpenVPN 出口开着时，新的节点
				// 池落在了最优的位置，让会话直接吃下新列表。
				if forced && u.openvpnExitActive() && !u.m.working && !u.m.connecting {
					u.doReconnect(tr("VPN Gate 节点列表已刷新：断开当前连接并重连…"))
				}
			case len(u.m.vpnNodes) == 0:
				if err != nil {
					u.m.vpnPoolNote = trf("节点列表获取失败：%s（点击重试）", vpnShortErr(err))
					u.addLog(trf("VPN Gate 节点获取失败：%s", vpnShortErr(err)), true)
				} else {
					u.m.vpnPoolNote = tr("节点列表获取失败：请点击重试")
					u.addLog(tr("VPN Gate 节点获取失败：节点列表为空"), true)
				}
			default:
				// If a route failed after yielding rows, keep those new partial
				// results visible rather than restoring the cache we deliberately
				// cleared at the start of the refresh.
				u.m.vpnPoolNote = ""
				if err != nil {
					u.addLog(trf("VPN Gate 节点刷新未完成：已保留 %d 个已加载节点；%s",
						len(u.m.vpnNodes), vpnShortErr(err)), true)
				}
			}
			u.invalidate()
		})
	}()
}

// loadVPNGateCacheOnly fills the picker from the on-disk cache. No network
// request, no classification lookup and no TCP probe: startup, switch toggle
// and opening the region picker must never fetch or measure anything. Only the
// 刷新 button may fetch live data, and only 延迟测试 may measure a node.
func (u *natUI) loadVPNGateCacheOnly() {
	nodes, _ := loadVPNGateCache()
	if len(nodes) == 0 {
		return
	}
	u.m.vpnNodes = nodes
	u.m.vpnCountries = vpnGateCountries(nodes)
	// A fresh read carries no measurements: rows show 未检测 until the user
	// runs the manual ping test.
	u.m.vpnMeasured = false
}

// fetchVPNGatePool pulls the node list and classifies it off the GUI thread.
// It deliberately does NOT measure latency: a refresh is a pure list fetch and
// nothing is pinged behind the user's back. The only latency shown is the real
// Google round trip produced by the manual 延迟测试 button, and that pass writes
// nothing to the run log.
func (u *natUI) fetchVPNGatePool(onNode func(vpnGateNode)) ([]vpnGateNode, string, error) {
	mode := u.m.set.ConnMode
	st, stateErr := loadState()
	connected := stateErr == nil && st.Connected && st.MixedPort > 0
	parseAndClassify := func(raw []byte, proxyClient *http.Client) []vpnGateNode {
		nodes := parseVPNGateCSVEach(raw, onNode)
		if len(nodes) == 0 {
			return nil
		}
		u.classifyVPNGatePool(nodes, proxyClient)
		sortVPNGateNodesByLatency(nodes)
		return nodes
	}

	// When disconnected, VPN Gate is normally blocked on the networks this
	// client targets. Keep the throwaway WARP tunnel first, then fall back to
	// direct HTTPS.
	if mode != "subscription" && !connected {
		u.sync(func() {
			u.m.vpnPoolNote = tr("正在经 WARP 获取节点…")
			u.invalidate()
		})
		nodes, werr := u.fetchVPNGatePoolViaWARP(onNode)
		if werr == nil && len(nodes) > 0 {
			return nodes, "WARP 隧道", nil
		}
		if werr == nil {
			werr = fmt.Errorf("WARP 隧道返回的节点列表为空")
		}
		raw, derr := fetchVPNGateDirect(u.ctx)
		if derr == nil {
			nodes = parseAndClassify(raw, nil)
			if len(nodes) > 0 {
				return nodes, "直连", nil
			}
			derr = fmt.Errorf("VPN Gate 返回的列表为空")
		}
		return nil, "", fmt.Errorf("%s；直连: %s", vpnShortErr(werr), vpnShortErr(derr))
	}

	var proxyErr error
	// A connected WARP session is already the known-good route. Try its mixed
	// port before touching the host's direct route; direct is only a fallback.
	if mode != "subscription" && connected {
		u.sync(func() {
			u.m.vpnPoolNote = tr("正在经当前 WARP 连接获取节点…")
			u.invalidate()
		})
		raw, perr := fetchVPNGateViaProxy(u.ctx, st.MixedPort)
		if perr == nil {
			nodes := parseAndClassify(raw, vpnGateProxyClient(st.MixedPort, 15*time.Second))
			if len(nodes) > 0 {
				return nodes, "当前 WARP 连接", nil
			}
			perr = fmt.Errorf("VPN Gate 返回的列表为空")
		}
		proxyErr = perr
	}

	directErr := error(nil)
	if raw, err := fetchVPNGateDirect(u.ctx); err == nil {
		if nodes := parseAndClassify(raw, nil); len(nodes) > 0 {
			return nodes, "直连", nil
		}
		directErr = fmt.Errorf("VPN Gate 返回的列表为空")
	} else {
		directErr = err
	}

	// Subscription mode has no WARP tunnel to fall back on, and building one
	// here would contradict the mode. The honest fallback is the mode's own
	// first hop: fetch through the imported node the session would use.
	if mode == "subscription" && connected {
		if raw, perr := fetchVPNGateViaProxy(u.ctx, st.MixedPort); perr == nil {
			if nodes := parseAndClassify(raw, vpnGateProxyClient(st.MixedPort, 15*time.Second)); len(nodes) > 0 {
				return nodes, "本机代理", nil
			}
			proxyErr = fmt.Errorf("VPN Gate 返回的列表为空")
		} else {
			proxyErr = perr
		}
	}

	if mode == "subscription" {
		u.sync(func() {
			u.m.vpnPoolNote = tr("直连不可用，正在经订阅节点获取节点…")
			u.invalidate()
		})
		var lastErr error
		fronts := subscriptionFronts(u.m.set)
		for _, front := range fronts {
			nodes, serr := fetchVPNGateViaSubscription(u.ctx, u.m.set.CustomProxies, front, onNode)
			if serr == nil && len(nodes) > 0 {
				return nodes, "订阅节点", nil
			}
			if serr == nil {
				serr = fmt.Errorf("VPN Gate 返回的列表为空")
			}
			lastErr = serr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("没有可用于抓取的订阅节点")
		}
		if proxyErr != nil {
			return nil, "", fmt.Errorf("直连: %s；本机代理: %s；订阅节点: %s",
				vpnShortErr(directErr), vpnShortErr(proxyErr), vpnShortErr(lastErr))
		}
		return nil, "", fmt.Errorf("%s；订阅节点: %s", vpnShortErr(directErr), vpnShortErr(lastErr))
	}

	u.sync(func() {
		u.m.vpnPoolNote = tr("直连不可用，正在经 WARP 获取节点…")
		u.invalidate()
	})
	nodes, werr := u.fetchVPNGatePoolViaWARP(onNode)
	if werr != nil {
		priorErr := directErr
		if proxyErr != nil {
			priorErr = fmt.Errorf("当前 WARP: %s；直连: %s", vpnShortErr(proxyErr), vpnShortErr(directErr))
		}
		return nil, "", fmt.Errorf("%s；WARP: %s", vpnShortErr(priorErr), vpnShortErr(werr))
	}
	return nodes, "WARP 隧道", nil
}

// classifyVPNGatePool runs the two-source IP classification. proxyClient is
// non-nil when the pool itself was fetched through the local proxy.
func (u *natUI) classifyVPNGatePool(nodes []vpnGateNode, proxyClient *http.Client) {
	u.sync(func() { u.m.vpnPoolNote = tr("正在识别家宽/机房节点…") })
	client := proxyClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	enrichCtx, cancel := context.WithTimeout(u.ctx, 25*time.Second)
	defer cancel()
	_, _ = enrichVPNGateClasses(enrichCtx, client, nodes)
}

// fetchVPNGatePoolViaWARP builds a throwaway tunnel on the protocol the user
// actually connects with and fetches through it. The endpoint preference is the
// user's selected endpoint first, then the last endpoint that ever worked, then
// the cached scan — a half-dead selection costs one handshake, not the fetch.
func (u *natUI) fetchVPNGatePoolViaWARP(onNode func(vpnGateNode)) ([]vpnGateNode, error) {
	underlay := u.m.proto
	if protoChained(underlay) {
		underlay = protoAWG
	}
	switch underlay {
	case protoWG, protoAWG, protoMASQUE, protoMASQUEH2:
	default:
		underlay = protoAWG
	}
	opts := defaultConnectOptions(underlay, false, false)
	if err := ensureAccount(u.ctx, opts); err != nil {
		return nil, err
	}
	var results []cachedEndpoint
	if cs, ok := cachedScanFor(underlay, scanFamilyV6()); ok {
		results = cs.Results
	}
	prefer := u.m.pin
	if st, err := loadState(); err == nil && st.Endpoint != "" && prefer == "" && st.Proto == underlay {
		prefer = st.Endpoint
	}
	run := mustParseProto(underlay)
	if len(results) == 0 {
		// No scan cache to fall back on. Try the remembered endpoint first —
		// it is usually still alive and a scan costs one to two minutes — but a
		// dead selection must not end the fetch: scan and try again instead.
		quickErr := error(nil)
		if prefer != "" || loadVPNGateUnderlay() != "" {
			if nodes, err := fetchVPNGateNodesViaWARP(u.ctx, nil, run, prefer, onNode); err == nil {
				return nodes, nil
			} else {
				quickErr = err
				// Both remembered endpoints were just proved dead; spending a
				// slot on them again after the scan would waste a third of the
				// retry budget.
				prefer = ""
			}
		}
		u.sync(func() {
			u.m.vpnPoolNote = tr("正在扫描 WARP 节点（约 1-2 分钟）…")
			u.addLog(tr("正在扫描 WARP 节点（约 1-2 分钟）…"), false)
			u.invalidate()
		})
		fresh, _, err := runCachedScan(u.ctx, opts)
		if err != nil {
			if quickErr != nil {
				return nil, fmt.Errorf("%s；扫描: %s", vpnShortErr(quickErr), vpnShortErr(err))
			}
			return nil, err
		}
		results = fresh
	}
	// Bound the whole attempt: a dead peer makes every round-trip wait for its
	// timeout, and two endpoints can hold the "正在获取" note for minutes.
	fctx, fcancel := context.WithTimeout(u.ctx, 50*time.Second)
	nodes, ferr := fetchVPNGateNodesViaWARP(fctx, results, run, prefer, onNode)
	fcancel()
	if ferr == nil {
		return nodes, nil
	}
	// The cached endpoints carried nothing. That is the normal state after the
	// network moved (or after a bad scan): a WireGuard tunnel to a dead peer
	// still "starts", so the cache keeps claiming the endpoint is working.
	// One forced rescan and one retry — this is what makes WARP mode able to
	// fetch the list again instead of reporting failure forever.
	if len(results) > 0 {
		u.sync(func() {
			u.m.vpnPoolNote = tr("缓存节点无法转发，重新扫描 WARP 节点（约 1-2 分钟）…")
			u.addLog(tr("缓存节点无法转发，重新扫描 WARP 节点（约 1-2 分钟）…"), false)
			u.invalidate()
		})
		scanOpts := opts
		scanOpts.scanNow = true
		fresh, _, serr := runCachedScan(u.ctx, scanOpts)
		if serr == nil && len(fresh) > 0 {
			rctx, rcancel := context.WithTimeout(u.ctx, 50*time.Second)
			nodes, rerr := fetchVPNGateNodesViaWARP(rctx, fresh, run, "", onNode)
			rcancel()
			if rerr == nil {
				return nodes, nil
			}
			return nil, fmt.Errorf("%s；重扫后仍失败: %s", vpnShortErr(ferr), vpnShortErr(rerr))
		}
		if serr != nil {
			return nil, fmt.Errorf("%s；重扫: %s", vpnShortErr(ferr), vpnShortErr(serr))
		}
	}
	return nil, ferr
}

// protoOK reports whether the installed core parses this protocol's config.
// Before the probe finishes (or with no core installed) it optimistically
// returns true: the connect pipeline runs the authoritative gate anyway.
func (u *natUI) protoOK(p string) bool {
	if !u.m.coreInstalled || u.m.capab == nil {
		return true
	}
	return u.m.capab[p]
}

// exitOK reports whether the stacked exits (Psiphon / VPN Gate) are available.
// Subscription mode has no WARP tunnel — the imported node is the underlay —
// so the leftover WARP protocol choice must not veto the exits there. WARP
// mode still excludes chained protocols, whose nested tunnel cannot carry a
// third hop.
func (u *natUI) exitOK() bool {
	return u.m.set.ConnMode == "subscription" || !protoChained(u.m.proto)
}

// exitV6OK reports whether an exit can work on an IPv6-only tunnel. Neither
// exit can: VPN Gate relays are IPv4-only (and mihomo's openvpn outbound cannot
// carry a v6 tunnel at all), and Psiphon's own servers are reached over IPv4.
// A v6-only tunnel has no route to either target, so the switches are disabled
// instead of being left to fail after a 30-second connect attempt.
func (u *natUI) exitV6OK() bool {
	return u.m.set.IPFamily != famV6
}

// exitAvailable reports whether this configuration could stack an exit at all:
// the base protocol / mode allows one, and the tunnel is not v6-only. It gates
// both the exit switch and that exit's region picker — and DELIBERATELY not the
// switch's current state: the saved region is read by whichever session turns
// the exit on, so choosing the country first and enabling the exit afterwards
// is a legitimate order, and the choice changes nothing until a connect reads
// it. Only an unavailable exit (chained protocol, IPv6-only tunnel) makes the
// picker inert, because there the choice could never take effect.
func (u *natUI) exitAvailable() bool {
	return u.exitOK() && u.exitV6OK()
}

// vpnExitAvailable is exitAvailable plus the core capability the VPN Gate exit
// needs: the relay list, the latency probe and the connect all render through
// mihomo's openvpn outbound, so a core that cannot parse it makes both the
// switch and the picker meaningless.
func (u *natUI) vpnExitAvailable() bool {
	return u.exitAvailable() && u.protoOK(probeOpenVPNProto)
}

// protonExitAvailable is vpnExitAvailable for the Proton exit: the chained
// wireguard shape (dialer-proxy under a wireguard outbound) is what has to
// parse, probe, and carry the handshake.
func (u *natUI) protonExitAvailable() bool {
	return u.exitAvailable() && u.protoOK(probeProtonProto)
}

// psiphonExitActive reports that the running session actually exits through
// Psiphon: connected, the exit switch on, and a configuration able to stack it.
// A region change re-applies by reconnecting only in this case; with the switch
// off the saved region is simply picked up by the next session that uses it.
func (u *natUI) psiphonExitActive() bool {
	return u.m.connected && u.m.psiphon && u.exitAvailable()
}

// openvpnExitActive is psiphonExitActive for the VPN Gate exit.
func (u *natUI) openvpnExitActive() bool {
	return u.m.connected && u.m.openvpn && u.vpnExitAvailable()
}

// protonExitActive is psiphonExitActive for the Proton exit.
func (u *natUI) protonExitActive() bool {
	return u.m.connected && u.m.proton && u.protonExitAvailable()
}
