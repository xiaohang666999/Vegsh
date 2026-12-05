//go:build windows

package app

import (
	"github.com/lxn/walk"
)

// regionPopupRows is how many rows the Psiphon region popup shows at once; the
// wheel, or a drag on the list, scrolls the rest (the live egress set can
// exceed 30 countries).
const regionPopupRows = 13

// pickerRowH is one row of either exit-region picker, in design units. Both
// popups lay their lists out with it and a drag on the list steps by it, so a
// row's worth of pointer travel is always exactly one row of scrolling.
const pickerRowH = 34.0

func (u *natUI) paintRegionPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = pickerRowH
		pad  = 6.0
		pw   = 300.0
	)
	regions := currentPsiphonRegions()
	items := 1 + len(regions) // automatic + countries
	visible := items
	if visible > regionPopupRows {
		visible = regionPopupRows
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
	if u.m.regionScroll > maxScroll {
		u.m.regionScroll = maxScroll
	}
	if u.m.regionScroll < 0 {
		u.m.regionScroll = 0
	}
	cur := u.m.set.PsiphonRegion
	ry := py + pad
	for i := u.m.regionScroll; i < u.m.regionScroll+visible; i++ {
		cc := ""
		if i > 0 {
			cc = regions[i-1].cc
		}
		u.regionPopupRow(c, px, ry, pw, rowH, cc, cur == cc)
		ry += rowH
	}
}

// regionEnsureSelectedVisible scrolls the popup just enough to show the saved
// region when it opens (row 0 is automatic).
func (u *natUI) regionEnsureSelectedVisible() {
	cur := u.m.set.PsiphonRegion
	if cur == "" {
		return
	}
	for i, r := range currentPsiphonRegions() {
		if r.cc != cur {
			continue
		}
		idx := i + 1
		if idx < u.m.regionScroll {
			u.m.regionScroll = idx
		}
		if idx >= u.m.regionScroll+regionPopupRows {
			u.m.regionScroll = idx - regionPopupRows + 1
		}
		return
	}
}

func (u *natUI) regionPopupRow(c *walk.Canvas, x, y, w, h float64, cc string, cur bool) {
	id := "pickregion:" + cc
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

// paintRegionDropdownSmall is the settings-page region control: a compact
// edit-box-sized dropdown on one line. enabled gates the control itself (a
// session that cannot stack an exit at all), never "the exit switch is on":
// the saved region belongs to the next session that turns the exit on, so it
// stays editable while the exit is off.
func (u *natUI) paintRegionDropdownSmall(c *walk.Canvas, x, y, w, h float64, enabled bool) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:region" && enabled {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	cc := u.m.set.PsiphonRegion
	col := th.text
	if !enabled {
		col = th.faint
	}
	if cc == "" {
		u.icon(c, "globe", x+10, y+h/2-8, 16, col)
	} else {
		u.flagChip(c, x+10, y+(h-18)/2, 24, 18, cc)
	}
	u.textL(c, regionName(cc), u.f.f10, col, u.r(x+42, y, w-60, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:region", box, enabled)
}
