//go:build windows

package app

import (
	"fmt"
	"strings"

	"github.com/lxn/walk"
)

// vpnRegionPopupRows is how many rows the country popup shows at once; the
// wheel, or a drag on the list, scrolls the rest (VPN Gate can expose 30+
// countries).
const vpnRegionPopupRows = 9

// paintOpenVPNRegionDropdownSmall is the VPN Gate region control. As with the
// Psiphon one, enabled gates the control (protocol/mode/core), not the exit
// switch: the country or pinned relay can be picked before the exit is on.
func (u *natUI) paintOpenVPNRegionDropdownSmall(c *walk.Canvas, x, y, w, h float64, enabled bool) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:vpnregion" && enabled {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	cc := u.m.set.OpenVPNRegion
	col := th.text
	if !enabled {
		col = th.faint
	}
	if cc == "" {
		u.icon(c, "globe", x+10, y+h/2-8, 16, col)
	} else {
		u.flagChip(c, x+10, y+(h-18)/2, 24, 18, cc)
	}
	label := tr("自动选择（延迟最低）")
	if cc != "" {
		label = u.vpnCountryLabel(cc)
		if pin := u.m.set.OpenVPNNode; pin != "" {
			if n, ok := u.vpnNodeByID(pin); ok {
				label = u.vpnCountryLabel(n.CountryShort) + " · " + u.vpnNodeSlot(n)
			}
		}
	}
	u.textL(c, label, u.f.f10, col, u.r(x+42, y, w-60, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:vpnregion", box, enabled)
}

type vpnPopupRow struct {
	kind    int
	cc      string
	country vpnGateCountry
	node    vpnGateNode
}

func (u *natUI) vpnPopupRows() []vpnPopupRow {
	rows := make([]vpnPopupRow, 0, 1+len(u.m.vpnCountries))
	rows = append(rows, vpnPopupRow{kind: vpnRowAuto})
	for _, co := range u.m.vpnCountries {
		rows = append(rows, vpnPopupRow{kind: vpnRowCountry, cc: co.CC, country: co})
		if !strings.EqualFold(u.m.vpnExpanded, co.CC) {
			continue
		}
		rows = append(rows, vpnPopupRow{kind: vpnRowCountryAuto, cc: co.CC, country: co})
		for _, n := range u.vpnNodesIn(co.CC) {
			rows = append(rows, vpnPopupRow{kind: vpnRowNode, cc: co.CC, node: n})
		}
	}
	return rows
}

// vpnNodesIn is the per-country node list in the phone client's order: class
// (residential before datacenter), then measured latency, then the API's
// self-reported ping. The slice is a copy — the popup must not reorder the pool.
func (u *natUI) vpnNodesIn(cc string) []vpnGateNode {
	var out []vpnGateNode
	for _, n := range u.m.vpnNodes {
		if strings.EqualFold(n.CountryShort, cc) {
			out = append(out, u.withProbeResult(n))
		}
	}
	sortVPNGateNodesByLatency(out)
	return out
}

// withProbeResult overlays this session's measured state onto a pool node.
// A pool refresh rebuilds every vpnGateNode with empty probe fields, so the
// list would fall back to 未检测 while the results still existed — reading them
// from the id-keyed table keeps the rows truthful across rebuilds.
func (u *natUI) withProbeResult(n vpnGateNode) vpnGateNode {
	r, ok := u.m.probeResults[n.id()]
	if !ok {
		return n
	}
	n.ProbeState = r.State
	n.ProbeMS = r.MS
	n.MeasuredBps = r.Bps
	n.ProbeErr = r.Err
	if r.State == "ok" {
		n.LatencyMS = r.MS
	}
	return n
}

func (u *natUI) vpnNodeByID(id string) (vpnGateNode, bool) {
	for _, n := range u.m.vpnNodes {
		if n.id() == id {
			return n, true
		}
	}
	return vpnGateNode{}, false
}

// vpnEnsureRowVisible scrolls the popup just enough to keep idx on screen.
func (u *natUI) vpnEnsureRowVisible(idx int) {
	if idx < 0 {
		return
	}
	if idx < u.m.vpnScroll {
		u.m.vpnScroll = idx
	}
	if idx >= u.m.vpnScroll+vpnRegionPopupRows {
		u.m.vpnScroll = idx - vpnRegionPopupRows + 1
	}
	if u.m.vpnScroll < 0 {
		u.m.vpnScroll = 0
	}
}

// vpnNodeSlot numbers a relay inside its country and class, in the order the
// expanded list shows it: JP家宽01, JP家宽02, JP机房01… The phone client's
// reasoning applies verbatim: the class tag is part of the name because that is
// what the user picks between, and numbering each block separately keeps the
// number stable when a different class sorts above it.
func (u *natUI) vpnNodeSlot(n vpnGateNode) string {
	key := n.classKey()
	var same []vpnGateNode
	for _, x := range u.vpnNodesIn(n.CountryShort) {
		if x.classKey() == key {
			same = append(same, x)
		}
	}
	idx := -1
	for i := range same {
		if same[i].id() == n.id() {
			idx = i
			break
		}
	}
	label := strings.ToUpper(n.CountryShort) + n.classTag()
	if idx >= 0 {
		return fmt.Sprintf("%s%02d", label, idx+1)
	}
	return label
}

// vpnNodeLatencyLabel is the node row's right-hand label. A refresh only
// fetches the list, so rows start at 未检测. The MANUAL ping test (one real
// generate_204 through the relay) is the only thing that produces 类型 · 延迟,
// or 超时 when the relay did not answer. Throughput is deliberately neither
// measured nor shown: this column answers "can it connect, and how fast does it
// answer". Self-reported Ping/Score are never shown — they are not measurements.
func vpnNodeLatencyLabel(n vpnGateNode) string {
	switch n.ProbeState {
	case "fail":
		// The user asked for one word here: 超时, in red.
		return tr("超时")
	case "ok":
		return trf("%s·%dms", n.classTag(), n.ProbeMS)
	default:
		return tr("未检测")
	}
}

// vpnCountrySub is the country row's right-hand line, matching the phone
// client: the pool size and how many of its relays answered the probe.
func (u *natUI) vpnCountrySub(c vpnGateCountry) string {
	if c.Responded > 0 {
		return trf("%d 个 · %d 有响应", c.Count, c.Responded)
	}
	return trf("%d 个", c.Count)
}

func (u *natUI) paintVPNRegionPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH      = pickerRowH
		pad       = 6.0
		pw        = 440.0 // 两枚头部按钮并排，较原来的 348 加宽，避免与标题文字重叠
		headerH   = 36.0
		progressH = 28.0 // 延迟测试按钮下方的进度行
	)
	empty := len(u.m.vpnCountries) == 0
	rows := u.vpnPopupRows()
	visible := len(rows)
	if visible > vpnRegionPopupRows {
		visible = vpnRegionPopupRows
	}
	bodyRows := visible
	if empty {
		// The empty state keeps a note row under the header: the refresh button
		// is the one control that must stay reachable when there is no list.
		bodyRows = 1
	}
	ph := pad*2 + headerH + progressH + float64(bodyRows)*rowH
	px := ax + aw - pw
	if px < 8 {
		px = 8
	}
	py := ay + ah + pad
	if py+ph > 686 {
		py = ay - pad - ph // open upward when below would clip
	}
	if py < 4 {
		py = 4
	}
	box := u.r(px, py, pw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	u.vpnPickerHeader(c, px, py+pad, pw, headerH)
	u.vpnProbeProgressRow(c, px, py+pad+headerH, pw, progressH)
	if empty {
		note := u.m.vpnPoolNote
		if note == "" {
			note = tr("暂无 VPN Gate 节点，点右上角刷新获取")
		}
		col := th.faint
		if !u.m.vpnPoolBusy {
			col = th.accent
		}
		u.txt(c, px+16, py+pad+headerH+progressH+(rowH-20)/2, pw-32, 20, note, u.f.f9, col)
		return
	}

	maxScroll := len(rows) - visible
	if u.m.vpnScroll > maxScroll {
		u.m.vpnScroll = maxScroll
	}
	if u.m.vpnScroll < 0 {
		u.m.vpnScroll = 0
	}
	cur := u.m.set.OpenVPNRegion
	pin := u.m.set.OpenVPNNode
	top := py + pad + headerH + progressH
	for i := u.m.vpnScroll; i < u.m.vpnScroll+visible && i < len(rows); i++ {
		ry := top + float64(i-u.m.vpnScroll)*rowH
		row := rows[i]
		switch row.kind {
		case vpnRowAuto:
			u.vpnRegionPopupRow(c, px, ry, pw, rowH, "", tr("自动选择（按延迟/可用性）"), "", cur == "" && pin == "")
		case vpnRowCountry:
			u.vpnCountryPopupRow(c, px, ry, pw, rowH, row.country, cur == row.cc, strings.EqualFold(u.m.vpnExpanded, row.cc))
		case vpnRowCountryAuto:
			u.vpnRegionPopupRow(c, px, ry, pw, rowH, row.cc,
				// "自动选 X 里的节点" read as "automatic, all nodes" and made a
				// 46-of-99 run look like the scope was broken. Say what it filters.
				trf("只在 %s 国内自动选节点", vpnCountryName(row.country)),
				u.vpnCountrySub(row.country), cur == row.cc && pin == "")
		case vpnRowNode:
			u.vpnNodePopupRow(c, px, ry, pw, rowH, row.node, pin != "" && pin == row.node.id())
		}
	}
}

// vpnProbeProgressRow sits directly under the 延迟测试 button. It shows the
// scope (全部 / 指定国家 / 指定节点), the done/total counter, the node currently
// being tested and a thin progress bar. Nothing here runs automatically: the
// counters are only set by a manual button press.
func (u *natUI) vpnProbeProgressRow(c *walk.Canvas, x, y, w, h float64) {
	bar := u.r(x+16, y+2, w-32, h-6)
	u.fillRound(c, th.chip, bar, 6)
	text := ""
	switch {
	case u.m.vpnProbeBusy:
		text = trf("延迟测试 %d/%d · %s · %s", u.m.vpnProbeDone, u.m.vpnProbeTotal,
			u.m.vpnProbeNote, u.m.vpnProbeCurrent)
	case u.m.vpnProbeTotal > 0:
		text = trf("延迟测试完成 %d/%d · %s · 成功 %d / 失败 %d",
			u.m.vpnProbeDone, u.m.vpnProbeTotal, u.m.vpnProbeNote, u.m.vpnProbeOK, u.m.vpnProbeFail)
	default:
		text = tr("节点未检测 · 点「延迟测试」经节点访问 Google 测延迟")
	}
	u.txt(c, x+24, y+2, w-48, h-10, text, u.f.f9, th.text)
	total := u.m.vpnProbeTotal
	done := u.m.vpnProbeDone
	if total > 0 {
		ratio := float64(done) / float64(total)
		if ratio > 1 {
			ratio = 1
		}
		if ratio < 0 {
			ratio = 0
		}
		u.fillRound(c, th.accent, u.r(x+16, y+h-7, (w-32)*ratio, 3), 2)
	}
}

// vpnPickerHeader 是出口地区弹窗的标题行：固定的「出口地区」标签，加两枚
// 常驻按钮——「延迟测试」(vpnprobe) 与「刷新」(vpnrefresh)。弹窗宽度已放大
// 到 440，两枚按钮并排各 76px、间隔 8px，与标题文字互不相交。
func (u *natUI) vpnPickerHeader(c *walk.Canvas, x, y, w, h float64) {
	const (
		bw  = 76.0
		bh  = 26.0
		gap = 8.0
	)
	// 标题给右侧两枚按钮让出空间：2*bw + gap + 左右各 16 padding。
	u.txt(c, x+16, y+(h-20)/2, w-32-2*bw-gap-8, 20, tr("出口地区"), u.f.f10b, th.text)
	by := y + (h-bh)/2
	probeR := u.r(x+w-16-2*bw-gap, by, bw, bh)
	refreshR := u.r(x+w-16-bw, by, bw, bh)

	// 延迟测试：busy 时置灰并显示「测试中…」，同时不再注册热区（禁用），
	// 与刷新按钮 busy 时的处理保持一致。
	plabel := tr("延迟测试")
	pcol := th.accent
	pbg := th.accentSoft
	if u.m.vpnProbeBusy {
		plabel = tr("测试中…")
		pcol = th.faint
		pbg = th.chip
	}
	u.fillRound(c, pbg, probeR, ctrlRadius)
	u.textC(c, plabel, u.f.f9, pcol, probeR)
	if !u.m.vpnProbeBusy {
		u.addSpot("vpnprobe", probeR, true)
	}

	// 刷新：保持原有样式与 busy 处理。
	label := tr("刷新")
	col := th.accent
	bg := th.accentSoft
	if u.m.vpnPoolBusy {
		label = tr("刷新中…")
		col = th.faint
		bg = th.chip
	}
	u.fillRound(c, bg, refreshR, ctrlRadius)
	u.textC(c, label, u.f.f9, col, refreshR)
	if !u.m.vpnPoolBusy {
		u.addSpot("vpnrefresh", refreshR, true)
	}
}
