//go:build windows

package app

import (
	"context"
	"sort"
	"strings"

	"github.com/lxn/walk"
)

// protonRegionPopupRows is the visible row count of the Proton region popup —
// the same height as the Psiphon one so the two exit pickers feel identical.
const protonRegionPopupRows = 9

// Row kinds of the Proton region popup: the automatic row, a country row
// (tap to expand its servers), the country's automatic row, and one row per
// server carrying its live load.
const (
	protonRowAuto = iota
	protonRowCountry
	protonRowCountryAuto
	protonRowNode
)

type protonPopupRow struct {
	kind int
	cc   string
	node ProtonServerNode
}

// protonRegionCountries lists the countries present in the stored Proton pool,
// named and sorted, for the region dropdown. Empty until the account and its
// server list have been fetched: the popup then offers only the automatic
// row, and the first registration fills the list.
func protonRegionCountries() []struct{ CC, Name string } {
	seen := map[string]bool{}
	var out []struct{ CC, Name string }
	for _, n := range loadProtonStore().Servers {
		cc := strings.ToUpper(strings.TrimSpace(n.ExitCountry))
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		out = append(out, struct{ CC, Name string }{CC: cc, Name: vpnRegionName(cc)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// protonNodesIn is one country's server list, least-loaded first — the same
// ordering the connect candidates use, so the picker shows exactly what
// auto-select would pick. The slice is a copy built from the store.
func protonNodesIn(cc string) []ProtonServerNode {
	var out []ProtonServerNode
	for _, n := range loadProtonStore().Servers {
		if strings.EqualFold(n.ExitCountry, cc) {
			out = append(out, n)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Load != out[j].Load {
			return out[i].Load < out[j].Load
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// protonNodeByKey resolves a stored pin (name + entry IP) back to its node.
func protonNodeByKey(key string) (ProtonServerNode, bool) {
	key = strings.TrimSpace(key)
	if key == "" {
		return ProtonServerNode{}, false
	}
	for _, n := range loadProtonStore().Servers {
		if n.key() == key {
			return n, true
		}
	}
	return ProtonServerNode{}, false
}

// protonPopupRows builds the popup's row list: automatic, then every country
// with its expandable server list.
func (u *natUI) protonPopupRows() []protonPopupRow {
	rows := []protonPopupRow{{kind: protonRowAuto}}
	for _, co := range protonRegionCountries() {
		rows = append(rows, protonPopupRow{kind: protonRowCountry, cc: co.CC})
		if !strings.EqualFold(u.m.protonExpanded, co.CC) {
			continue
		}
		rows = append(rows, protonPopupRow{kind: protonRowCountryAuto, cc: co.CC})
		for _, n := range protonNodesIn(co.CC) {
			rows = append(rows, protonPopupRow{kind: protonRowNode, cc: co.CC, node: n})
		}
	}
	return rows
}

// protonEnsureRowVisible scrolls the popup just enough to keep idx on screen.
func (u *natUI) protonEnsureRowVisible(idx int) {
	if idx < 0 {
		return
	}
	if idx < u.m.protonScroll {
		u.m.protonScroll = idx
	}
	if idx >= u.m.protonScroll+protonRegionPopupRows {
		u.m.protonScroll = idx - protonRegionPopupRows + 1
	}
	if u.m.protonScroll < 0 {
		u.m.protonScroll = 0
	}
}

// protonLoadColor maps a 0-100 load to the row's right-hand tint: the emptier
// the greener, the fuller the warning red — the same two accents the VPN Gate
// latency column uses.
func protonLoadColor(load int) walk.Color {
	switch {
	case load <= 40:
		return th.ok
	case load >= 70:
		return rx(214, 69, 69)
	default:
		return th.faint
	}
}

// paintProtonRegionDropdownSmall is the settings-page Proton region control.
// As with the other two exit pickers, enabled gates the control (protocol /
// mode / core capability), never the exit switch itself: the saved country
// belongs to the next session that turns the exit on. A pinned server shows
// as "country · node" the same way the VPN Gate field does.
func (u *natUI) paintProtonRegionDropdownSmall(c *walk.Canvas, x, y, w, h float64, enabled bool) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:protonregion" && enabled {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	cc := u.m.set.ProtonRegion
	col := th.text
	if !enabled {
		col = th.faint
	}
	if cc == "" {
		u.icon(c, "globe", x+10, y+h/2-8, 16, col)
	} else {
		u.flagChip(c, x+10, y+(h-18)/2, 24, 18, cc)
	}
	label := tr("自动选择（负载最低）")
	if cc != "" {
		label = vpnRegionName(cc)
		if n, ok := protonNodeByKey(u.m.set.ProtonNode); ok && strings.EqualFold(n.ExitCountry, cc) {
			label = vpnRegionName(cc) + " · " + n.Name
		}
	}
	u.textL(c, label, u.f.f10, col, u.r(x+42, y, w-60, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:protonregion", box, enabled)
}

// paintProtonRegionPopup is the Proton picker: the automatic row plus one row
// per country; an expanded country adds its "automatic within this country"
// row and one row per server, each showing that server's load. Nodes are
// listed least-loaded first, exactly as the connect candidates are ordered.
func (u *natUI) paintProtonRegionPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = pickerRowH
		pad  = 6.0
		pw   = 300.0
	)
	rows := u.protonPopupRows()
	items := len(rows)
	visible := items
	if visible > protonRegionPopupRows {
		visible = protonRegionPopupRows
	}
	ph := pad*2 + float64(visible)*rowH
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

	maxScroll := items - visible
	if u.m.protonScroll > maxScroll {
		u.m.protonScroll = maxScroll
	}
	if u.m.protonScroll < 0 {
		u.m.protonScroll = 0
	}
	cur := u.m.set.ProtonRegion
	pin := u.m.set.ProtonNode
	ry := py + pad
	for i := u.m.protonScroll; i < u.m.protonScroll+visible && i < items; i++ {
		row := rows[i]
		switch row.kind {
		case protonRowAuto:
			u.protonRegionPopupRow(c, px, ry, pw, rowH, "", tr("自动选择（负载最低）"), "", cur == "" && pin == "")
		case protonRowCountry:
			u.protonCountryPopupRow(c, px, ry, pw, rowH, row.cc, cur == row.cc,
				strings.EqualFold(u.m.protonExpanded, row.cc))
		case protonRowCountryAuto:
			u.protonRegionPopupRow(c, px, ry, pw, rowH, row.cc,
				trf("只在 %s 国内自动选节点", vpnRegionName(row.cc)), "", cur == row.cc && pin == "")
		case protonRowNode:
			u.protonNodePopupRow(c, px, ry, pw, rowH, row.node, pin != "" && pin == row.node.key())
		}
		ry += rowH
	}
}

// protonRegionPopupRow is vpnRegionPopupRow with Proton's pick id.
func (u *natUI) protonRegionPopupRow(c *walk.Canvas, x, y, w, h float64, cc, name, sub string, cur bool) {
	id := "pickprotonregion:" + cc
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

// protonCountryPopupRow is vpnCountryPopupRow for the Proton pool: flag,
// expand chevron, name and the server count that hints at what the chevron
// reveals.
func (u *natUI) protonCountryPopupRow(c *walk.Canvas, x, y, w, h float64, cc string, cur, expanded bool) {
	id := "protoncountry:" + cc
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	u.flagChip(c, x+16, y+(h-18)/2, 26, 18, cc)
	if expanded {
		u.icon(c, "chevron", x+48, y+h/2-6, 12, th.accent)
	} else {
		u.icon(c, "chevron", x+48, y+h/2-6, 12, th.faint)
	}
	col := th.text
	if cur {
		col = th.accent
	}
	u.txt(c, x+68, y+(h-20)/2, w-68-110, 20, vpnRegionName(cc), u.f.f10, col)
	u.textR(c, trf("%d 个节点", len(protonNodesIn(cc))), u.f.f8, th.faint,
		u.r(x+w-104, y+(h-18)/2, 88, 18))
	u.addSpot(id, r, true)
}

// protonNodePopupRow is vpnNodePopupRow for a Proton server: the logical name
// on the left, its live load on the right, tinted by how full it is.
func (u *natUI) protonNodePopupRow(c *walk.Canvas, x, y, w, h float64, n ProtonServerNode, cur bool) {
	id := "pickprotonnode:" + n.key()
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	u.circleFill(c, th.faint, x+20, y+h/2, 3)
	u.txt(c, x+34, y+(h-20)/2, w-34-124, 20, n.Name, u.f.f10, th.text)
	u.textR(c, trf("负载 %d%%", n.Load), u.f.f8, protonLoadColor(n.Load),
		u.r(x+w-150, y+(h-18)/2, 96, 18))
	if cur {
		u.textC(c, "✓", u.f.f10, th.accent, u.r(x+w-46, y, 28, h))
	}
	u.addSpot(id, r, true)
}

// protonRegisterAsync runs a full account ensure (register, certificate,
// server list) off the GUI thread from the settings page's action button. A
// human-verification challenge routes through the same in-app WebView2 dialog
// a connect uses; forceNew makes the button a real re-registration, which is
// what "刷新账号" promises.
func (u *natUI) protonRegisterAsync() {
	if u.m.working || u.m.connecting {
		return
	}
	u.m.working = true
	u.invalidate()
	ctx, cancel := context.WithCancel(u.ctx)
	go func() {
		defer cancel()
		protonHVPrompt = u.showProtonVerifyDialog
		defer func() { protonHVPrompt = nil }()
		logf := func(s string) {
			u.sync(func() { u.addLog(s, false) })
		}
		// A short scan gives the registration a WARP route to reach
		// verify.proton.me on the networks this client targets; without a
		// core (or with the scan failing) registration still proceeds —
		// direct, which works where the network allows it.
		results, run, scanErr := runCachedScan(ctx, defaultConnectOptions(protoAWG, false, false))
		if scanErr != nil {
			results, run = nil, protoRun{}
			logf(tr("Proton：注册将直连访问 API（端点扫描不可用）"))
		}
		_, err := protonEnsure(ctx, results, run, true, false, logf)
		u.sync(func() {
			u.m.working = false
			if err != nil {
				u.addLog(tr("Proton 账号注册失败: ")+err.Error(), true)
			} else {
				u.addLog(tr("Proton 账号注册完成"), false)
			}
			u.invalidate()
		})
	}()
}
