//go:build windows

package app

import (
	"github.com/lxn/walk"
)

func (u *natUI) paintDropdownPopups(c *walk.Canvas) {
	switch u.m.dropOpen {
	case "region":
		ax, ay, aw, ah := u.regionAnchor()
		u.paintRegionPopup(c, ax, ay, aw, ah)
	case "vpnregion":
		ax, ay, aw, ah := u.openvpnRegionAnchor()
		u.paintVPNRegionPopup(c, ax, ay, aw, ah)
	case "protonregion":
		ax, ay, aw, ah := u.protonRegionAnchor()
		u.paintProtonRegionPopup(c, ax, ay, aw, ah)
	case "family":
		ax, ay, aw, ah := u.familyAnchor()
		u.paintFamilyPopup(c, ax, ay, aw, ah)
	case "preset":
		ax, ay, aw, ah := u.presetAnchor()
		u.paintPresetPopup(c, ax, ay, aw, ah)
	case "capture":
		ax, ay, aw, ah := u.captureAnchor()
		u.paintCapturePopup(c, ax, ay, aw, ah)
	case "proto":
		g := u.homeLayout()
		u.paintProtoPopup(c, g.ddX, g.ddY, g.ddW, g.ddH)
	case "homenode":
		g := u.homeLayout()
		u.paintHomeNodePopup(c, g.ddX, g.ddY, g.ddW, g.ddH)
	case "connmode":
		ax, ay, aw, ah := u.modeConnAnchor()
		u.paintConnModePopup(c, ax, ay, aw, ah)
	case "addmenu":
		ax, ay, aw, ah := u.modeAddAnchor()
		u.paintAddMenuPopup(c, ax, ay, aw, ah)
	case "submgr":
		ax, ay, aw, ah := u.modeSubAnchor(u.contentX(), u.contentW())
		u.paintSubMgrPopup(c, ax, ay, aw, ah)
	}
}

// paintHomeNodePopup is the subscription front-node picker opened from the home
// pill: a header, an auto-select row (lowest measured latency), the latency-sorted
// node list with flag + name + delay + tick, and a footer link to the mode page.
// It flips above the pill when below would clip, and the wheel scrolls the list.
func (u *natUI) paintHomeNodePopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	rows := u.homeNodeRows()
	visible := u.homeNodeVisible()
	const (
		headH = 30.0
		autoH = 44.0
		rowH  = 36.0
		footH = 32.0
		pad   = 8.0
	)
	listH := float64(visible) * rowH
	ph := pad*2 + headH + autoH + listH + footH
	pw := aw
	if pw < 320 {
		pw = 320
	}
	px := ax
	if px+pw > u.dw-8 {
		px = u.dw - 8 - pw
	}
	if px < 8 {
		px = 8
	}
	py := ay + ah + 8
	if py+ph > u.dh-8 {
		py = ay - 8 - ph
	}
	if py < 8 {
		py = 8
	}
	box := u.r(px, py, pw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.overlay, box, panelRadius)
	u.strokeRound(c, th.line, box, panelRadius)

	// Header.
	u.txt(c, px+16, py+pad, pw-140, headH, tr("选择节点 · 按延迟排序"), u.f.f9, th.faint)
	u.textR(c, trf("%d 个节点", len(rows)), u.f.f8, th.faint, u.r(px+pw-118, py+pad, 102, headH))

	// Auto-select row.
	autoY := py + pad + headH
	u.hline(c, px+12, autoY, pw-24, th.line2)
	autoR := u.r(px+8, autoY+4, pw-16, autoH-8)
	if u.m.hover == "subauto" {
		u.fillRound(c, th.cardHover, autoR, ctrlRadius)
	}
	bs := 30.0
	bx := px + 16
	by := autoY + (autoH-bs)/2
	u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(bx, by, bs, bs), 9)
	u.icon(c, "bolt", bx+bs*0.24, by+bs*0.24, bs*0.52, th.accent2)
	tx := bx + bs + 12
	u.txt(c, tx, autoY+6, pw-(tx-px)-50, 18, tr("自动选择"), u.f.f10b, th.text)
	sub := tr("当前最低延迟") + " · " + tr("未测")
	if best := bestMeasuredProxy(rows); best != "" {
		sub = tr("当前最低延迟") + " · " + clipName(best)
	}
	u.txt(c, tx, autoY+24, pw-(tx-px)-50, 14, sub, u.f.f8, th.dim)
	if u.m.set.SubAutoSelect {
		u.textC(c, "✓", u.f.f12b, th.accent2, u.r(px+pw-44, autoY, 32, autoH))
	}
	u.addSpot("subauto", autoR, true)

	// Node list (scrollable).
	listY := autoY + autoH
	maxScroll := len(rows) - visible
	if maxScroll < 0 {
		maxScroll = 0
	}
	if u.m.homeNodeScroll > maxScroll {
		u.m.homeNodeScroll = maxScroll
	}
	if u.m.homeNodeScroll < 0 {
		u.m.homeNodeScroll = 0
	}
	activeName, _, _, _ := u.homeActiveProxy()
	for i := 0; i < visible; i++ {
		idx := u.m.homeNodeScroll + i
		if idx >= len(rows) {
			break
		}
		p := rows[idx]
		ry := listY + float64(i)*rowH
		id := "subpick:" + p.Name
		rr := u.r(px+8, ry+2, pw-16, rowH-4)
		if p.Name == activeName {
			u.fillRound(c, mix(th.accent2, th.card, 0.90), rr, ctrlRadius)
		} else if u.m.hover == id {
			u.fillRound(c, th.cardHover, rr, ctrlRadius)
		}
		fx := px + 16
		if p.CC != "" {
			u.flagChip(c, fx, ry+(rowH-16)/2, 24, 16, p.CC)
		} else {
			u.icon(c, "globe", fx+2, ry+(rowH-16)/2, 16, th.faint)
		}
		nx := fx + 34
		msW := 64.0
		u.textL(c, clipName(p.Name), u.f.f10, th.text, u.r(nx, ry, pw-(nx-px)-msW-40, rowH))
		latTxt, latCol := tr("未测"), th.faint
		if p.DelayMS > 0 {
			latTxt = itoa(int64(p.DelayMS)) + "ms"
			latCol = homeLatColor(p.DelayMS)
		} else if p.DelayErr {
			latTxt, latCol = tr("超时"), th.bad
		}
		u.textR(c, latTxt, u.f.f9, latCol, u.r(px+pw-msW-30, ry, msW, rowH))
		if p.Name == activeName {
			u.textC(c, "✓", u.f.f10, th.accent2, u.r(px+pw-30, ry, 24, rowH))
		}
		u.addSpot(id, rr, true)
	}
	if maxScroll > 0 {
		thumbH := listH * float64(visible) / float64(len(rows))
		if thumbH < 20 {
			thumbH = 20
		}
		thumbY := listY + (listH-thumbH)*float64(u.m.homeNodeScroll)/float64(maxScroll)
		u.fillRound(c, th.line, u.r(px+pw-7, listY, 3, listH), 2)
		u.fillRound(c, th.faint, u.r(px+pw-7, thumbY, 3, thumbH), 2)
	}

	// Footer link to the mode page.
	footY := listY + listH
	u.hline(c, px+12, footY, pw-24, th.line2)
	u.txt(c, px+16, footY, pw-32, footH, tr("管理节点与分组 → 模式页"), u.f.f9, th.accent2)
	u.addSpot("subnodes", u.r(px+8, footY, pw-16, footH), true)
}

func (u *natUI) paintProtoPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = 40.0
		pad  = 6.0
	)
	protos := []string{protoWG, protoAWG, protoWWarp, protoMASQUE, protoMASQUEH2, protoMASQUEMASQUE}
	ph := pad*2 + float64(len(protos))*rowH
	px, py := ax, ay+ah+6
	box := u.r(px, py, aw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	for i, p := range protos {
		ry := py + pad + float64(i)*rowH
		id := "proto:" + p
		r := u.r(px+6, ry, aw-12, rowH)
		if u.m.hover == id {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		col := th.text
		if u.m.proto == p {
			col = th.accent
		}
		u.txt(c, px+16, ry+10, aw-120, 20, protoDisplayName(p), u.f.f10, col)
		// Core capability, so a protocol the installed mihomo cannot parse is
		// visibly marked before it is picked.
		state, stCol := tr("不可用"), th.bad
		if u.m.capab == nil {
			state, stCol = tr("未探测"), th.faint
		} else if u.protoOK(p) {
			state, stCol = tr("可用"), th.ok
		}
		u.statusDot(c, px+aw-74, ry+rowH/2, 3, stCol)
		u.txt(c, px+aw-64, ry+10, 50, 20, state, u.f.f8, th.dim)
		u.addSpot(id, r, !u.m.working && !u.m.connecting)
	}
}
