//go:build windows

package main

// GUI side of the Proton exit: the model plumbing (cached country list,
// manual refresh) and the region popup. The settings page draws the switch
// row and the dropdown (gui_page_settings_windows.go); the popup itself is
// painted by paintDropdownPopups like the other two exit pickers.

import (
	"context"
	"sort"
	"strings"

	"github.com/lxn/walk"
)

// loadProtonCacheOnly fills the picker from the on-disk cache. No network
// request: startup, the switch toggle and opening the region picker never
// ask Proton anything. Only the 刷新 button inside the popup may fetch.
func (u *natUI) loadProtonCacheOnly() {
	c := loadProtonCache()
	u.m.protonServers = c.Servers
	u.m.protonCountries = protonCountriesOf(c)
}

// protonCountriesOf derives the sorted exit-country list from a cache entry,
// preferring the stored list and falling back to the servers themselves.
func protonCountriesOf(c protonServerCache) []string {
	if len(c.Countries) > 0 {
		return c.Countries
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range c.Servers {
		cc := strings.ToUpper(s.ExitCountry)
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		out = append(out, cc)
	}
	sort.Strings(out)
	return out
}

// protonRegionRows is the popup's list: automatic + one row per exit country
// the cached pool exposes. The names come from the same table the Psiphon
// picker uses, so a country reads the same everywhere in the window.
func (u *natUI) protonRegionRows() []regionOption {
	out := make([]regionOption, 0, len(u.m.protonCountries)+1)
	for _, cc := range u.m.protonCountries {
		out = append(out, psiphonRegionOption(cc))
	}
	return out
}

// protonRegionEnsureSelectedVisible scrolls the popup just enough to show the
// saved region when it opens (row 0 is automatic).
func (u *natUI) protonRegionEnsureSelectedVisible() {
	cur := u.m.set.ProtonRegion
	if cur == "" {
		return
	}
	for i, cc := range u.m.protonCountries {
		if cc != cur {
			continue
		}
		idx := i + 1
		if idx < u.m.protonScroll {
			u.m.protonScroll = idx
		}
		if idx >= u.m.protonScroll+regionPopupRows {
			u.m.protonScroll = idx - regionPopupRows + 1
		}
		return
	}
}

// protonRegionLabel is the dropdown caption for a saved region: 自动选择 or
// the country's name, with the number of free servers behind it when known.
func (u *natUI) protonRegionLabel(cc string) string {
	if cc == "" {
		return tr("自动选择（评分最高）")
	}
	n := 0
	for _, s := range u.m.protonServers {
		if strings.EqualFold(s.ExitCountry, cc) {
			n++
		}
	}
	if n > 0 {
		return trf("%s · %d 个免费服务器", regionName(cc), n)
	}
	return regionName(cc)
}

// refreshProtonPool asks Proton for its free-server list off the GUI thread
// and republishes the picker. Pure list fetch: nothing is dialled or
// measured, and the connect's own server choice happens at connect time.
func (u *natUI) refreshProtonPool() {
	if u.m.protonBusy {
		u.addLog(tr("Proton 服务器列表正在刷新中…"), false)
		return
	}
	if _, ok := loadProtonAccount(); !ok {
		u.m.protonNote = tr("尚未注册 Proton 账号：打开 Proton 出口并连接一次即可自动注册")
		u.invalidate()
		return
	}
	// Through the live core when a session is up (the API is blocked on the
	// networks this program targets); direct otherwise.
	mixed := 0
	if st, err := loadState(); err == nil && st.Connected && st.MixedPort > 0 {
		mixed = st.MixedPort
	}
	u.m.protonBusy = true
	u.m.protonNote = tr("正在获取 Proton 服务器列表…")
	u.invalidate()
	ctx := u.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		servers, err := protonRefreshServers(ctx, mixed)
		u.sync(func() {
			u.m.protonBusy = false
			switch {
			case err != nil && len(servers) == 0:
				u.m.protonNote = trf("服务器列表获取失败：%s（点击重试）", vpnShortErr(err))
				u.addLog(trf("Proton 服务器列表获取失败：%s", vpnShortErr(err)), true)
			default:
				u.m.protonNote = ""
				u.m.protonServers = servers
				c := loadProtonCache()
				u.m.protonCountries = protonCountriesOf(c)
				u.addLog(trf("Proton 服务器列表已刷新：%d 个免费服务器，%d 个国家",
					len(servers), len(u.m.protonCountries)), false)
			}
			u.invalidate()
		})
	}()
}

// paintProtonRegionDropdownSmall is the settings-page Proton region control.
// enabled gates the control (protocol/mode/core), not the exit switch: the
// country can be picked before the exit is on.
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
	u.textL(c, u.protonRegionLabel(cc), u.f.f10, col, u.r(x+42, y, w-60, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:protonregion", box, enabled)
}

// paintProtonRegionPopup is the Proton region popup: the same shape as the
// Psiphon one (automatic + countries), plus a header line with the refresh
// button and the pool note. Proton exposes fewer countries than VPN Gate, so
// the list rarely scrolls, but the wheel and drag behave identically.
func (u *natUI) paintProtonRegionPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = pickerRowH
		pad  = 6.0
		pw   = 300.0
	)
	rows := u.protonRegionRows()
	items := 1 + len(rows)
	visible := items
	if visible > regionPopupRows {
		visible = regionPopupRows
	}
	header := 40.0
	ph := pad*2 + header + float64(visible)*rowH
	px := ax + aw - pw
	if px < 8 {
		px = 8
	}
	py := ay + ah + pad
	if py+ph > 686 {
		py = ay - pad - ph
	}
	if py < 4 {
		py = 4
	}
	box := u.r(px, py, pw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	// Header: note (or hint) on the left, refresh button on the right.
	hy := py + pad
	u.txt(c, px+14, hy+10, pw-110, 20, u.protonPopupHeader(), u.f.f9, th.faint)
	btn := u.r(px+pw-92, hy+6, 80, 26)
	u.paintSmallButton(c, btn, "protonrefresh", tr("刷新"), u.m.protonBusy)

	maxScroll := items - visible
	if u.m.protonScroll > maxScroll {
		u.m.protonScroll = maxScroll
	}
	if u.m.protonScroll < 0 {
		u.m.protonScroll = 0
	}
	cur := u.m.set.ProtonRegion
	ry := hy + header
	for i := u.m.protonScroll; i < u.m.protonScroll+visible; i++ {
		cc := ""
		if i > 0 {
			cc = rows[i-1].cc
		}
		u.protonRegionPopupRow(c, px, ry, pw, rowH, cc, cur == cc)
		ry += rowH
	}
}

// protonRegionPopupRow is regionPopupRow with the pickprotonregion: id, so the
// click routes to the Proton setting rather than the Psiphon one. The visual
// is identical: automatic gets the globe, a country its flag chip, the saved
// one the accent colour.
func (u *natUI) protonRegionPopupRow(c *walk.Canvas, x, y, w, h float64, cc string, cur bool) {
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
	u.txt(c, x+54, y+(h-20)/2, w-190, 20, regionName(cc), u.f.f10, col)
	u.textR(c, regionSubName(cc), u.f.f8, th.faint, u.r(x+w-140, y+(h-18)/2, 124, 18))
	u.addSpot(id, r, true)
}

// protonPopupHeader is the one-line status above the list: the busy/note
// text when there is one, else a hint about the account.
func (u *natUI) protonPopupHeader() string {
	if u.m.protonBusy {
		return tr("正在获取…")
	}
	if u.m.protonNote != "" {
		return u.m.protonNote
	}
	if a, ok := loadProtonAccount(); ok {
		return trf("账号 %s", a.Username)
	}
	return tr("首次连接时自动注册免费账号")
}

// paintSmallButton is the picker header's compact action button (刷新).
func (u *natUI) paintSmallButton(c *walk.Canvas, box walk.Rectangle, id, label string, busy bool) {
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == id {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	col := th.text
	if busy {
		col = th.faint
	}
	u.textL(c, label, u.f.f9, col, box)
	u.addSpot(id, box, !busy)
}
