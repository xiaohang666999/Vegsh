//go:build windows

package app

import (
	"strings"

	"github.com/lxn/walk"
)

// setConnHeight follows the sharing switch. The credential rows do not exist
// while sharing is off — a username/password field for a listener that is not
// open is noise, and showing them made the page look like it had leaked them.
func (u *natUI) setConnHeight() float64 {
	if u.m.set.AllowLan {
		return setConnLan
	}
	return setConnBase
}

func (u *natUI) settingsContentH() float64 {
	return u.setConnHeight() + setCardGap + setRoutingH + setCardGap + setExitH
}

// settingsTops returns the top of each card in design coordinates for the
// current scroll offset: connection, routing, exit/startup.
func (u *natUI) settingsTops() (conn, routing, exit float64) {
	conn = shellBodyY - float64(u.m.setScroll)
	routing = conn + u.setConnHeight() + setCardGap
	exit = routing + setRoutingH + setCardGap
	return conn, routing, exit
}

// clampSetScroll keeps the scroll offset inside the content and records the
// maximum so the wheel and the scrollbar agree on the same range.
func (u *natUI) clampSetScroll() {
	max := int(u.settingsContentH() - u.bodyH() + 0.5)
	if max < 0 {
		max = 0
	}
	u.m.setScrollMax = max
	if u.m.setScroll > max {
		u.m.setScroll = max
	}
	if u.m.setScroll < 0 {
		u.m.setScroll = 0
	}
}

func (u *natUI) paintSettings(c *walk.Canvas) {
	u.clampSetScroll()
	x, w := u.contentX(), u.contentW()
	clip := u.r(u.contentX(), shellBodyY, u.contentW(), u.bodyH())
	start := len(u.sp)
	u.clipCanvas(c, clip, func() {
		conn, routing, exit := u.settingsTops()
		u.paintSetConnection(c, x, conn, w)
		u.paintSetRouting(c, x, routing, w)
		u.paintSetExit(c, x, exit, w)
	})
	u.clipSpots(start, clip)
	u.paintSetScrollbar(c)
}

// scrollbarGeom returns the settings scrollbar in design units: the track's
// top and height, the thumb's top and height. Paint and hit-testing both read
// it, so the handle can never drift away from where it is drawn.
func (u *natUI) scrollbarGeom() (trackTop, trackH, thumbTop, thumbH float64) {
	trackTop = shellBodyY + 2
	trackH = u.bodyH() - 4
	if u.m.setScrollMax <= 0 {
		return trackTop, trackH, 0, 0
	}
	total := u.bodyH() + float64(u.m.setScrollMax)
	thumbH = trackH * u.bodyH() / total
	if thumbH < 42 {
		thumbH = 42
	}
	off := float64(u.m.setScroll) / float64(u.m.setScrollMax)
	thumbTop = trackTop + off*(trackH-thumbH)
	return
}

// beginScrollDrag starts a drag on the settings scrollbar. Pressing the handle
// keeps the pointer's offset inside it; pressing the track jumps the handle
// there first, so a click means "go to this position" and a drag carries on
// from that point.
func (u *natUI) beginScrollDrag(py int) {
	if u.m.setScrollMax <= 0 {
		return
	}
	_, _, thumbTop, thumbH := u.scrollbarGeom()
	y := u.uy(py) - capH
	if y >= thumbTop && y <= thumbTop+thumbH {
		u.scrollGrabDY = y - thumbTop
	} else {
		u.scrollGrabDY = thumbH / 2
	}
	u.scrollDrag = true
	u.dragScrollTo(py)
}

// dragScrollTo maps the pointer's position on the track onto the scroll offset.
func (u *natUI) dragScrollTo(py int) {
	if u.m.setScrollMax <= 0 {
		return
	}
	trackTop, trackH, _, thumbH := u.scrollbarGeom()
	y := u.uy(py) - capH
	top := y - u.scrollGrabDY
	if top < trackTop {
		top = trackTop
	}
	if maxTop := trackTop + trackH - thumbH; top > maxTop {
		top = maxTop
	}
	span := trackH - thumbH
	if span <= 0 {
		u.m.setScroll = 0
	} else {
		u.m.setScroll = int((top - trackTop) / span * float64(u.m.setScrollMax))
	}
	u.clampSetScroll()
	u.invalidate()
}

// paintSetScrollbar is the slim indicator on the outer margin. It only appears
// when the column actually overflows, so the page does not look scrollable on a
// tall window.
func (u *natUI) paintSetScrollbar(c *walk.Canvas) {
	if u.m.setScrollMax <= 0 {
		return
	}
	trackX := u.dw - 12
	top, h, thumbY, thumbH := u.scrollbarGeom()
	u.fillRound(c, mix(th.line, th.card, 0.45), u.r(trackX, top, 4, h), 2)
	u.fillRound(c, mix(th.accent, th.card, 0.28), u.r(trackX, thumbY, 4, thumbH), 2)
	// A 4px bar is impossible to grab, so the clickable area is 18px wide and
	// spans the whole track: click to jump, drag the handle to follow.
	u.addSpot("set:scrollbar", u.r(trackX-7, top, 18, h), true)
}

// maskPassword renders a stored password as dots in the settings list. The edit
// dialog still shows the real value, so the user can change it; only the row
// label is masked.
func maskPassword(p string) string {
	if p == "" {
		return ""
	}
	n := len([]rune(p))
	if n > 24 {
		n = 24
	}
	return strings.Repeat("•", n)
}

// lanAuthHint says what the credential pair will do right now, including the
// half-filled case that would otherwise look configured but authenticate
// nothing.
func lanAuthHint(s clientSettings) string {
	if !s.AllowLan {
		return tr("开启局域网共享后可设置")
	}
	switch {
	case s.LanUser == "" && s.LanPass == "":
		return tr("留空表示不验证，局域网内任何人都能用")
	case s.LanUser == "" || s.LanPass == "":
		return tr("用户名和密码需同时填写才生效")
	default:
		return trf("已启用：其它设备需输入用户名 %s 与密码", s.LanUser)
	}
}
