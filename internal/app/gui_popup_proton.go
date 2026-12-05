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

// protonRegionCountries lists the countries present in the stored Proton pool,
// named and sorted, for the region dropdown. Empty until the account and its
// server list have been fetched: the popup then offers only the automatic row,
// and the first registration fills the list.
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

// paintProtonRegionDropdownSmall is the settings-page Proton region control.
// As with the other two exit pickers, enabled gates the control (protocol /
// mode / core capability), never the exit switch itself: the saved country
// belongs to the next session that turns the exit on.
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
	label := tr("自动选择")
	if cc != "" {
		label = vpnRegionName(cc)
	}
	u.textL(c, label, u.f.f10, col, u.r(x+42, y, w-60, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:protonregion", box, enabled)
}

// paintProtonRegionPopup is the Proton country list: the automatic row plus
// one row per country in the stored pool, flag + name, the saved choice in the
// accent colour. The wheel and the drag both scroll it through
// pickerScroll/protonScroll.
func (u *natUI) paintProtonRegionPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = pickerRowH
		pad  = 6.0
		pw   = 300.0
	)
	countries := protonRegionCountries()
	items := 1 + len(countries) // automatic + countries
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
	ry := py + pad
	for i := u.m.protonScroll; i < u.m.protonScroll+visible; i++ {
		cc := ""
		if i > 0 {
			cc = countries[i-1].CC
		}
		u.protonPopupRow(c, px, ry, pw, rowH, cc, cur == cc)
		ry += rowH
	}
}

func (u *natUI) protonPopupRow(c *walk.Canvas, x, y, w, h float64, cc string, cur bool) {
	id := "pickprotonregion:" + cc
	r := u.r(x+6, y, w-12, h)
	if u.m.hover == id {
		u.fillRound(c, th.cardHover, r, ctrlRadius)
	}
	if cc == "" {
		u.icon(c, "globe", x+16, y+h/2-8, 16, th.dim)
	} else {
		u.flagChip(c, x+16, y+(h-18)/2, 26, 18, cc)
	}
	col := th.text
	if cur {
		col = th.accent
	}
	name := tr("自动选择")
	if cc != "" {
		name = vpnRegionName(cc)
	}
	u.txt(c, x+54, y+(h-20)/2, w-70, 20, name, u.f.f10, col)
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
