//go:build windows

package app

import (
	"context"
	"fmt"
	"strings"

	"github.com/lxn/walk"
)

// vpnProbeCancelFn 保存当前在飞的测速取消函数。它只在 GUI 线程被读写
// （runVPNProbe 入口、经 u.sync 回投的完成回调、重复点击入口），无需加锁。
// 窗口退出时 u.cancel() 取消 u.ctx，由此派生的 ctx 会随之结束。
var vpnProbeCancelFn context.CancelFunc

// vpnProbeCandidates 决定这一轮测速测哪些节点：
//   - 指定节点 → 只测那一个；
//   - 选了国家（或弹窗里展开了某国）→ 该国全部节点；
//   - 都没选 → 整个池子的全部节点，不再截断。
//
// 数据源是 picker 现有的 u.m.vpnNodes（model 里并无名为 vpnPool 的字段）。
func (u *natUI) vpnProbeCandidates() ([]vpnGateNode, string) {
	// 1) A pinned node wins: test exactly that one.
	if id := u.m.set.OpenVPNNode; id != "" {
		for i := range u.m.vpnNodes {
			if u.m.vpnNodes[i].id() == id {
				return []vpnGateNode{u.m.vpnNodes[i]}, tr("指定节点")
			}
		}
	}
	// 2) A chosen country (or the country row currently expanded in the
	//    picker) restricts the test to that country only.
	cc := u.m.set.OpenVPNRegion
	if cc == "" {
		cc = u.m.vpnExpanded
	}
	var nodes []vpnGateNode
	if cc != "" {
		nodes = u.vpnNodesIn(cc) // 已按延迟/测速排序
	}
	if len(nodes) == 0 {
		nodes = append([]vpnGateNode(nil), u.m.vpnNodes...)
		sortVPNGateNodesByLatency(nodes)
	}
	// 3) Nothing selected = every node in the pool. Truncating here is what made
	//    「全部」 look broken: only the first N were probed, every other row kept
	//    未检测, and the user read that as "整批测试失败".
	if cc != "" {
		return nodes, trf("指定国家 %s · 共 %d 个", strings.ToUpper(cc), len(nodes))
	}
	return nodes, trf("全部节点 · 共 %d 个", len(nodes))
}

// probeCarrier is the WARP base an OpenVPN probe dials through: the same
// outbound a real session uses, resolved once per run.
type probeCarrier struct {
	opts options
	ce   cachedEndpoint
	run  protoRun
}

// prepareProbeCarrier resolves a WARP endpoint + account for the probe. It runs
// off the GUI thread (account registration / a scan can take seconds).
func (u *natUI) prepareProbeCarrier() (*probeCarrier, error) {
	proto := u.m.proto
	if protoChained(proto) {
		proto = protoAWG
	}
	switch proto {
	case protoWG, protoAWG, protoMASQUE, protoMASQUEH2:
	default:
		proto = protoAWG
	}
	o := defaultConnectOptions(proto, false, false)
	u.m.set.apply(&o)
	if err := ensureAccount(u.ctx, o); err != nil {
		return nil, err
	}
	var results []cachedEndpoint
	// The cache key is the *scan* family, not the tunnel's ip_family. Reading it
	// with o.ipv6 while every writer uses scanFamilyV6() meant a user who had
	// once selected "IPv6 only" never found the cached endpoints: the probe then
	// fell back to direct dials, where VPN Gate relays are unreachable, and a
	// 46-node run reported 1/46 or 0/46.
	if cs, ok := cachedScanFor(proto, scanFamilyV6()); ok {
		results = cs.Results
	}
	prefer := u.m.pin
	if st, err := loadState(); err == nil && st.Endpoint != "" && prefer == "" && st.Proto == proto {
		prefer = st.Endpoint
	}
	if prefer != "" {
		if ce, ok := pickForced(results, prefer); ok {
			return &probeCarrier{opts: o, ce: ce, run: mustParseProto(proto)}, nil
		}
	}
	best, ok := pickBest(results)
	if !ok {
		return nil, fmt.Errorf("缓存里没有可用的 WARP 节点")
	}
	return &probeCarrier{opts: o, ce: best, run: mustParseProto(proto)}, nil
}

// probeRenderConfig 是测速 Render 回调的占位实现：生成一个含 openvpn 出站与
// MATCH 规则的最小 mihomo YAML。端口取 DefaultProbeConfig 的独立端口，
// rewriteProbePorts 会在每个节点/并发槽上再覆盖成真正隔离的端口。
//
// 注意：这里只搭出配置骨架，openvpn 出站真正需要的证书、加密参数来自
// vpnGateNode.Profile，尚未接入——握手不会成功。需主代理后续接真实渲染：
// 用 nodeID 找回节点并展开 mihomo 的 openvpn 字段，替换本方法即可。
// probeRenderConfig renders a REAL OpenVPN outbound for one relay. The probe
// must prove an actual OpenVPN handshake and carry real download bytes, so a
// stub proxy with only an IP and port is not enough: the certificate/cipher
// material comes from the cached VPN Gate profile, exactly as a connect does.
// The probe runner overwrites mixed-port / external-controller with isolated
// ports, so the values written here only have to be syntactically valid.
// No GEOIP/GEOSITE rules: the isolated WorkDir has no geodata.
func (u *natUI) probeRenderConfig(nodeID string) ([]byte, error) {
	cfg := DefaultProbeConfig()
	var node *vpnGateNode
	for i := range u.m.vpnNodes {
		if u.m.vpnNodes[i].id() == nodeID {
			node = &u.m.vpnNodes[i]
			break
		}
	}
	if node == nil {
		return nil, fmt.Errorf("测速找不到节点 %s，请先刷新节点列表", nodeID)
	}
	// Subscription mode: the relay has to be dialled through the front node,
	// exactly like the real session does. Probing it directly measured a route
	// the session never takes — and on a network where vpngate.net is blocked,
	// every row failed while the session itself was fine.
	if u.m.set.ConnMode == "subscription" {
		o := options{}
		u.m.set.apply(&o)
		prof, perr := parseOVPNProfile(node.Profile)
		if perr != nil {
			return nil, fmt.Errorf("节点 %s 的 OpenVPN 配置无效: %w", nodeID, perr)
		}
		return probeSubscriptionExitConfig(o, prof, cfg.MixedPort, cfg.APIPort)
	}
	// WARP mode: probe through the same WARP base the session uses. A direct
	// dial says nothing about a relay that is only reachable through the tunnel.
	// probeBase (not probeCarrier) is the snapshot a worker publishes: the field
	// is written by the probe goroutine and only read here.
	if c := u.probeBase; c != nil {
		prof, perr := parseOVPNProfile(node.Profile)
		if perr != nil {
			return nil, fmt.Errorf("节点 %s 的 OpenVPN 配置无效: %w", nodeID, perr)
		}
		return probeCarrierExitConfig(c.opts, c.ce, c.run, prof, cfg.MixedPort, cfg.APIPort)
	}
	profile, err := parseOVPNProfile(node.Profile)
	if err != nil {
		return nil, fmt.Errorf("节点 %s 的 OpenVPN 配置无效: %w", nodeID, err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "mixed-port: %d\n", cfg.MixedPort)
	fmt.Fprintf(&b, "external-controller: 127.0.0.1:%d\n", cfg.APIPort)
	b.WriteString("mode: rule\nlog-level: info\nproxies:\n")
	writeYAML(&b, mihomoOpenVPNProxy(profile, 0), "  ", "- ")
	fmt.Fprintf(&b, "rules:\n  - MATCH,%s\n", mihomoOpenVPNName)
	return []byte(b.String()), nil
}

// runVPNProbe 对弹窗里的节点做一次「经该节点访问 Google」的延迟测试。
//
// 只测连通性与延迟，不下载任何数据（吞吐量那一步已移除）。结果只写进节点行
// 与弹窗顶部那行进度，**不写运行日志**：日志只保留刷新列表时「拿到多少个节点、
// 几个国家」那一条。
//
// 异步范式与 refreshVPNGatePool 一致：置 busy → goroutine → u.sync 回投 →
// invalidate。ctx 由 u.ctx 派生，窗口退出自动取消；busy 时再次触发则取消上一次。
func (u *natUI) runVPNProbe() {
	if u.m.vpnProbeBusy {
		// 重复点击（或重绘前命中的旧热区）：取消上一次，不启动新的测速。
		if vpnProbeCancelFn != nil {
			vpnProbeCancelFn()
		}
		u.invalidate()
		return
	}
	nodes, scope := u.vpnProbeCandidates()
	if len(nodes) == 0 {
		// No list to test: the popup's progress line already says so, and the
		// log stays reserved for the refresh summary.
		u.invalidate()
		return
	}
	u.m.vpnProbeBusy = true
	u.m.vpnProbeDone = 0
	u.m.vpnProbeOK = 0
	u.m.vpnProbeFail = 0
	u.m.vpnProbeTotal = len(nodes)
	u.m.vpnProbeCurrent = tr("准备中")
	u.m.vpnProbeNote = scope
	u.invalidate()

	ctx, cancel := context.WithCancel(u.ctx)
	vpnProbeCancelFn = cancel

	cfg := DefaultProbeConfig() // 全部节点 / 单节点 30s / 独立端口
	cfg.Render = u.probeRenderConfig
	// Deliberately no cfg.Log sink: this pass must not write to the run log.
	// Live progress for the row under the button; marshalled back to the GUI
	// thread because the probe workers run concurrently.
	cfg.Progress = func(done, total int, current string) {
		u.sync(func() {
			u.m.vpnProbeDone = done
			u.m.vpnProbeTotal = total
			u.m.vpnProbeCurrent = current
			u.invalidate()
		})
	}
	// 在 GUI 线程把候选快照成 []ProbeNode，goroutine 只读，避免并发触碰 model。
	pnodes := make([]ProbeNode, 0, len(nodes))
	for _, n := range nodes {
		pnodes = append(pnodes, ProbeNode{
			ID:     n.id(),
			Region: strings.ToUpper(n.CountryShort),
			// The relay's own endpoint, so the probe can drop a silent port in
			// six seconds instead of spending the whole node budget on it.
			Server: n.IP,
			Port:   n.Port,
			Proto:  n.Proto,
		})
	}
	// Snapshot the mode before leaving the GUI thread: settings can be edited
	// while the probe runs, and reading u.m.set from a worker is a data race.
	subMode := u.m.set.ConnMode == "subscription"
	go func() {
		// Probe through the same carrier the session will use. Dialling the
		// relay directly is what made a 94-node list look 90% dead: most of
		// these relays are only reachable through the tunnel.
		if subMode {
			cfg.SkipReachCheck = true
		} else if c, cerr := u.prepareProbeCarrier(); cerr == nil {
			u.probeBase = c
			cfg.SkipReachCheck = true
		}
		outcomes := RunOpenVPNProbe(ctx, cfg, pnodes)
		u.probeBase = nil
		u.sync(func() {
			cancel()
			vpnProbeCancelFn = nil
			u.m.vpnProbeBusy = false
			u.m.vpnProbeDone = len(outcomes)
			u.m.vpnProbeCurrent = ""
			okN, failN := 0, 0
			for _, o := range outcomes {
				// Publish 类型 · 延迟 (or 超时) straight into the pool so the
				// picker rows update immediately, not on the next reload.
				for i := range u.m.vpnNodes {
					if u.m.vpnNodes[i].id() != o.NodeID {
						continue
					}
					if u.m.probeResults == nil {
						u.m.probeResults = map[string]probeResult{}
					}
					if o.Err == nil {
						okN++
						u.m.probeResults[o.NodeID] = probeResult{State: "ok", MS: o.HandshakeMS}
						u.m.vpnNodes[i].ProbeState = "ok"
						u.m.vpnNodes[i].ProbeMS = o.HandshakeMS
						u.m.vpnNodes[i].LatencyMS = o.HandshakeMS
						u.m.vpnNodes[i].MeasuredBps = 0
						u.m.vpnNodes[i].ProbeErr = ""
					} else {
						failN++
						u.m.probeResults[o.NodeID] = probeResult{State: "fail", Err: probeFailReason(o)}
						u.m.vpnNodes[i].ProbeState = "fail"
						u.m.vpnNodes[i].ProbeMS = 0
						u.m.vpnNodes[i].MeasuredBps = 0
						u.m.vpnNodes[i].ProbeErr = probeFailReason(o)
					}
					break
				}
			}
			u.m.vpnProbeOK = okN
			u.m.vpnProbeFail = failN
			u.m.vpnMeasured = true
			u.invalidate()
		})
	}()
}

func (u *natUI) vpnCountryPopupRow(c *walk.Canvas, x, y, w, h float64, co vpnGateCountry, cur, expanded bool) {
	id := "vpncountry:" + co.CC
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	u.flagChip(c, x+16, y+(h-18)/2, 26, 18, co.CC)
	if expanded {
		u.icon(c, "chevron", x+48, y+h/2-6, 12, th.accent)
	} else {
		u.icon(c, "chevron", x+48, y+h/2-6, 12, th.faint)
	}
	col := th.text
	if cur {
		col = th.accent
	}
	u.txt(c, x+68, y+(h-20)/2, w-68-134, 20, vpnCountryName(co), u.f.f10, col)
	u.textR(c, u.vpnCountrySub(co), u.f.f8, th.faint, u.r(x+w-128, y+(h-18)/2, 112, 18))
	u.addSpot(id, r, true)
}

// vpnClassColor is the phone client's slot colour: residential green, the
// datacenter fleet gold. Dark mode lightens the two accents; the light values
// are the phone's own #1B7F3B / #8A6D3B.
func (u *natUI) vpnClassColor(class string) walk.Color {
	dark := darkNow(u.m.set)
	switch class {
	case "residential":
		if dark {
			return rx(110, 205, 150)
		}
		return rx(27, 127, 59)
	case "datacenter":
		if dark {
			return rx(205, 170, 105)
		}
		return rx(138, 109, 59)
	}
	return th.text
}

func (u *natUI) vpnNodePopupRow(c *walk.Canvas, x, y, w, h float64, n vpnGateNode, cur bool) {
	id := "pickvpnnode:" + n.id()
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	u.circleFill(c, th.faint, x+20, y+h/2, 3)
	// Slot only, coloured by class; the class word is inside the slot name.
	u.txt(c, x+34, y+(h-20)/2, w-34-124, 20, u.vpnNodeSlot(n), u.f.f10, u.vpnClassColor(n.classKey()))
	latCol := th.faint
	label := vpnNodeLatencyLabel(n)
	switch n.ProbeState {
	case "ok":
		latCol = th.ok
	case "fail":
		latCol = rx(214, 69, 69)
	}
	u.textR(c, label, u.f.f8, latCol, u.r(x+w-150, y+(h-18)/2, 96, 18))
	if cur {
		u.textC(c, "✓", u.f.f10, th.accent, u.r(x+w-46, y, 28, h))
	}
	u.addSpot(id, r, true)
}

func (u *natUI) vpnRegionPopupRow(c *walk.Canvas, x, y, w, h float64, cc, name, sub string, cur bool) {
	id := "pickvpnregion:" + cc
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	if cc == "" {
		u.icon(c, "globe", x+16, y+h/2-8, 16, th.dim)
	} else {
		u.icon(c, "globe", x+30, y+h/2-7, 14, th.dim)
	}
	col := th.text
	if cur {
		col = th.accent
	}
	if sub == "" {
		// Phone parity: the top auto row is one full-width label with only a
		// tick on the right, so it never gets truncated by a side note.
		u.txt(c, x+54, y+(h-20)/2, w-54-54, 20, name, u.f.f10, col)
		if cur {
			u.textC(c, "✓", u.f.f10, th.accent, u.r(x+w-46, y, 28, h))
		}
	} else {
		u.txt(c, x+54, y+(h-20)/2, w-54-134, 20, name, u.f.f10, col)
		u.textR(c, sub, u.f.f8, th.faint, u.r(x+w-128, y+(h-18)/2, 112, 18))
	}
	u.addSpot(id, r, true)
}
