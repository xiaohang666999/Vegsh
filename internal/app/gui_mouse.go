//go:build windows

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lxn/walk"
)

func (u *natUI) hit(x, y int) (spot, bool) {
	for i := len(u.sp) - 1; i >= 0; i-- {
		s := u.sp[i]
		if x >= s.r.X && x < s.r.X+s.r.Width && y >= s.r.Y && y < s.r.Y+s.r.Height {
			return s, true
		}
	}
	return spot{}, false
}

func (u *natUI) onDown(x, y int, b walk.MouseButton) {
	u.clickDebug(x, y)
	if b != walk.LeftButton {
		return
	}
	// The caption band belongs to the window, not to a page: the three buttons
	// act immediately, and empty space there moves the window.
	if u.inCaption(x, y) {
		if s, ok := u.hit(x, y); ok && s.enabled && strings.HasPrefix(s.id, "cap:") {
			if u.windowAction(s.id) {
				return
			}
		}
		u.startWindowDrag()
		return
	}
	// An open dropdown swallows the click: selecting one of its items lands on
	// the item's own spot, the header spot toggles it closed, and anywhere
	// else just dismisses the popup without activating what is underneath.
	if u.m.dropOpen != "" {
		if s, ok := u.hit(x, y); ok && s.enabled && u.dropSpotOpen(s.id) {
			// A row of a picker list that overflows is held the way the
			// settings page holds a press: released in place it is still a
			// click on that row, but moved it drags the list instead of
			// picking whichever row the drag happened to start on.
			if u.pickerRowSpot(s.id) && u.canPickerDrag() {
				u.armPageDrag(x, y, s, true)
				return
			}
			u.action(s.id)
			return
		}
		u.m.dropOpen = ""
		u.invalidate()
		return
	}
	s, ok := u.hit(x, y)
	if ok && s.enabled {
		if s.id == "set:scrollbar" {
			u.beginScrollDrag(y)
			return
		}
		if s.id == "log:scrollbar" {
			u.beginLogDrag(y)
			return
		}
	}
	if y >= u.sy(shellBodyY) && u.canPageDrag() {
		u.armPageDrag(x, y, s, ok)
		return
	}
	if ok && s.enabled {
		u.action(s.id)
	}
}

// armPageDrag holds a press instead of acting on it: onMove turns it into a
// drag once the pointer travels past the threshold, and onUp turns it into a
// click on the spot it landed on (if any) when it never does. The surface is
// whatever is in front right now — the page, or the open picker's list.
func (u *natUI) armPageDrag(x, y int, s spot, hasSpot bool) {
	u.pageDragPending = true
	u.pageDragActive = false
	u.pageDragStartX = x
	u.pageDragStartY = y
	u.pageDragLastY = y
	u.pageDragAccum = 0
	u.pageDragSpot = s
	u.pageDragHasSpot = hasSpot
	u.pageDragDrop = u.m.dropOpen
}

func (u *natUI) onUp(x, y int, b walk.MouseButton) {
	if b != walk.LeftButton {
		return
	}
	if u.logDrag {
		u.logDrag = false
		return
	}
	if u.scrollDrag {
		u.scrollDrag = false
		return
	}
	if u.pageDragActive {
		u.pageDragActive = false
		u.pageDragPending = false
		return
	}
	if u.pageDragPending {
		u.pageDragPending = false
		// The click belongs to the surface the press landed on. If the picker
		// closed while the button was down, its row is gone and must not fire.
		if u.pageDragDrop != u.m.dropOpen {
			return
		}
		if u.pageDragHasSpot && u.pageDragSpot.enabled {
			u.action(u.pageDragSpot.id)
		}
	}
}

// clickDebug appends every press and its hit to %TEMP%\xh-click-debug.log when
// WARP_UI_DEBUG is set — a temporary aid for the visual harness.
func (u *natUI) clickDebug(x, y int) {
	if os.Getenv("WARP_UI_DEBUG") == "" {
		return
	}
	s, ok := u.hit(x, y)
	id := "<none>"
	if ok {
		id = s.id
	}
	u.debugLogf(fmt.Sprintf("down %d,%d -> %s (k=%.3f dw=%.1f dh=%.1f spots=%d)", x, y, id, u.k, u.dw, u.dh, len(u.sp)))
	// Dump the toolbar/manager regions so a harness click that lands on
	// "<none>" can be matched against the rect the painter actually published.
	for _, sp := range u.sp {
		if strings.HasPrefix(sp.id, "drop:") || strings.HasPrefix(sp.id, "sub") ||
			strings.HasPrefix(sp.id, "rescan") || strings.HasPrefix(sp.id, "nodesearch") {
			u.debugLogf(fmt.Sprintf("  %s rect=(%d,%d %dx%d)", sp.id, sp.r.X, sp.r.Y, sp.r.Width, sp.r.Height))
		}
	}
}

// debugLogf appends one line to the harness debug log (env-gated).
func (u *natUI) debugLogf(line string) {
	if os.Getenv("WARP_UI_DEBUG") == "" {
		return
	}
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "xh-click-debug.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err == nil {
		_, _ = f.WriteString(time.Now().Format("15:04:05.000") + " " + line + "\r\n")
		_ = f.Close()
	}
}

// dropSpotOpen says whether a spot belongs to the currently open dropdown (its
// header or one of its items), so a click on it is handled rather than
// dismissing the popup.
func (u *natUI) dropSpotOpen(id string) bool {
	switch u.m.dropOpen {
	case "region":
		return id == "drop:region" || strings.HasPrefix(id, "pickregion:")
	case "vpnregion":
		return id == "drop:vpnregion" || strings.HasPrefix(id, "pickvpnregion:") ||
			strings.HasPrefix(id, "vpncountry:") || strings.HasPrefix(id, "pickvpnnode:") ||
			id == "vpnrefresh" || id == "vpnprobe"
	case "protonregion":
		return id == "drop:protonregion" || id == "protonrefresh" ||
			strings.HasPrefix(id, "pickprotonregion:") ||
			strings.HasPrefix(id, "protoncountry:") || strings.HasPrefix(id, "pickprotonnode:")
	case "proto":
		return id == "drop:proto" || strings.HasPrefix(id, "proto:")
	case "homenode":
		return id == "drop:homenode" || strings.HasPrefix(id, "subpick:") ||
			id == "subauto" || id == "subnodes"
	case "family":
		return id == "drop:family" || strings.HasPrefix(id, "pickfamily:")
	case "preset":
		return id == "drop:preset" || strings.HasPrefix(id, "pickpreset:")
	case "capture":
		return id == "drop:capture" || strings.HasPrefix(id, "pickcapture:")
	case "connmode":
		return id == "drop:connmode" || strings.HasPrefix(id, "connmode:")
	case "addmenu":
		return id == "drop:addmenu" || id == "suburl" || id == "subsingle" ||
			id == "subclip" || id == "subfile" || id == "subqr" || id == "subrefresh"
	case "submgr":
		return id == "drop:submgr" || id == "submgr:import" ||
			strings.HasPrefix(id, "subswitch:") ||
			strings.HasPrefix(id, "subedit:") ||
			strings.HasPrefix(id, "subdel:")
	}
	return false
}

func (u *natUI) onMove(x, y int, b walk.MouseButton) {
	// Dragging a scrollbar owns the pointer until the button is released: walk
	// reports the held button on every move, so no MouseUp hook is needed.
	if u.logDrag {
		if b == 0 {
			u.logDrag = false
		} else {
			u.dragLogTo(y)
			return
		}
	}
	if u.scrollDrag {
		if b == 0 {
			u.scrollDrag = false
		} else {
			u.dragScrollTo(y)
			return
		}
	}
	if u.pageDragPending || u.pageDragActive {
		// The gesture ends when the button is no longer held, and also when the
		// surface it started on is gone (its picker closed under the pointer):
		// what is left in front must not be scrolled or clicked by it.
		if b == 0 || u.pageDragDrop != u.m.dropOpen {
			u.pageDragPending = false
			u.pageDragActive = false
		} else {
			if u.pageDragPending {
				dx := x - u.pageDragStartX
				dy := y - u.pageDragStartY
				thresh := u.s(6)
				if thresh < 4 {
					thresh = 4
				}
				if dx*dx+dy*dy >= thresh*thresh {
					u.pageDragPending = false
					u.pageDragActive = true
					// A page starts moving from where the pointer is now. A
					// picker list moves a whole row at a time, so it keeps
					// counting from the press itself: the travel that got the
					// drag recognised is part of the way to its first row.
					if u.pageDragDrop == "" {
						u.pageDragLastY = y
					}
					u.m.hover = ""
				}
			}
			if u.pageDragActive {
				dy := y - u.pageDragLastY
				u.pageDragLastY = y
				if dy != 0 {
					u.dragPageBy(dy)
					u.invalidate()
				}
				return
			}
		}
	}
	if s, ok := u.hit(x, y); ok {
		if u.m.hover != s.id {
			u.m.hover = s.id
			u.invalidate()
		}
		return
	}
	if u.m.hover != "" {
		u.m.hover = ""
		u.invalidate()
	}
}

func (u *natUI) canPageDrag() bool {
	if u.m.page == pageSettings {
		return u.m.setScrollMax > 0
	}
	if u.m.page == pageLogs && u.m.logTab == "run" {
		rows := u.m.logVisibleRows
		if rows < 1 {
			rows = 1
		}
		return len(u.m.logs) > rows
	}
	if u.m.page == pageNodes {
		return u.m.subVisibleRows > 0 && u.m.subMaxScroll > 0
	}
	return false
}

// pickerRowSpot reports whether id is a row of the open picker's scrolling
// list, as opposed to its header field or the buttons above the list. Only the
// two exit-region pickers on the settings page are draggable. Every other
// dropdown still acts on the press, including the two that also scroll with
// the wheel (the home node list and the subscription manager).
func (u *natUI) pickerRowSpot(id string) bool {
	switch u.m.dropOpen {
	case "region":
		return strings.HasPrefix(id, "pickregion:")
	case "vpnregion":
		return strings.HasPrefix(id, "pickvpnregion:") ||
			strings.HasPrefix(id, "vpncountry:") || strings.HasPrefix(id, "pickvpnnode:")
	case "protonregion":
		return strings.HasPrefix(id, "pickprotonregion:") ||
			strings.HasPrefix(id, "pickprotonnode:")
	}
	return false
}

// pickerScroll hands back the open picker's scroll offset (in rows) and the
// furthest it may go — the same range the wheel and the painter use. scroll is
// nil when the open dropdown is not one of the exit-region pickers.
func (u *natUI) pickerScroll() (scroll *int, max int) {
	switch u.m.dropOpen {
	case "region":
		scroll, max = &u.m.regionScroll, 1+len(currentPsiphonRegions())-regionPopupRows
	case "vpnregion":
		scroll, max = &u.m.vpnScroll, len(u.vpnPopupRows())-vpnRegionPopupRows
	case "protonregion":
		scroll, max = &u.m.protonScroll, len(u.protonPopupRows())-protonRegionPopupRows
	}
	if max < 0 {
		max = 0
	}
	return scroll, max
}

// canPickerDrag is canPageDrag for the open picker: its list has to overflow.
// A list that fits has nothing to drag, so a press on it stays the immediate
// click it has always been.
func (u *natUI) canPickerDrag() bool {
	scroll, max := u.pickerScroll()
	return scroll != nil && max > 0
}

// dragPickerBy scrolls the open picker's list by dy device pixels of pointer
// travel, the way dragPageBy moves the settings page: pulling down brings the
// earlier rows into view. The list is drawn in whole rows, so the travel is
// turned into rows, one row of list per row of travel. It steps as soon as the
// pointer is more than half a row away from where the last step left it, so
// the row that was grabbed stays under the pointer instead of trailing a full
// row behind; the few pixels on top of that half row are hysteresis, so a hand
// resting on the boundary cannot flick the list back and forth. Travel pushed
// against either end of the list is dropped, not owed: turning back there does
// not first have to undo it.
func (u *natUI) dragPickerBy(dy int) {
	scroll, max := u.pickerScroll()
	if scroll == nil {
		return
	}
	row := pickerRowH * u.k
	if row < 1 {
		row = 1
	}
	slack := 3 * u.k
	if slack < 1 {
		slack = 1
	}
	trip := row/2 + slack
	u.pageDragAccum += float64(dy)
	moved := 0
	for u.pageDragAccum >= trip {
		u.pageDragAccum -= row
		moved++
	}
	for u.pageDragAccum <= -trip {
		u.pageDragAccum += row
		moved--
	}
	next := *scroll - moved
	if next <= 0 {
		next = 0
		if u.pageDragAccum > 0 {
			u.pageDragAccum = 0
		}
	}
	if next >= max {
		next = max
		if u.pageDragAccum < 0 {
			u.pageDragAccum = 0
		}
	}
	*scroll = next
}

func (u *natUI) dragPageBy(dy int) {
	// A press that landed on an open picker drags that picker's list; the page
	// underneath stays where it is.
	if u.pageDragDrop != "" {
		u.dragPickerBy(dy)
		return
	}
	if u.m.page == pageSettings {
		k := u.k
		if k <= 0 {
			k = 1
		}
		delta := float64(dy) / k
		var step int
		if delta >= 0 {
			step = int(delta + 0.5)
		} else {
			step = int(delta - 0.5)
		}
		u.m.setScroll -= step
		u.clampSetScroll()
		return
	}
	if u.m.page == pageLogs && u.m.logTab == "run" {
		rows := u.m.logVisibleRows
		if rows < 1 {
			rows = 1
		}
		max := len(u.m.logs) - rows
		if max < 0 {
			max = 0
		}
		step := float64(u.s(18))
		if step < 1 {
			step = 1
		}
		u.pageDragAccum += float64(dy)
		moved := int(u.pageDragAccum / step)
		if moved != 0 {
			u.pageDragAccum -= float64(moved) * step
			u.m.logScroll += moved
			if u.m.logScroll < 0 {
				u.m.logScroll = 0
			}
			if u.m.logScroll > max {
				u.m.logScroll = max
			}
		}
		return
	}
	if u.m.page == pageNodes {
		if u.m.subVisibleRows == 0 {
			return
		}
		step := float64(u.s(36))
		if step < 1 {
			step = 1
		}
		u.pageDragAccum += float64(dy)
		moved := int(u.pageDragAccum / step)
		if moved != 0 {
			u.pageDragAccum -= float64(moved) * step
			u.m.scroll -= moved
			if u.m.scroll < 0 {
				u.m.scroll = 0
			}
			if u.m.scroll > u.m.subMaxScroll {
				u.m.scroll = u.m.subMaxScroll
			}
		}
	}
}

// onWheel scrolls the active page: the settings column, or the node list. The
// row count is whatever the last paint managed to fit, so the wheel can never
// scroll past the end; it only acts below the header band.
func (u *natUI) onWheel(x, y int, b walk.MouseButton) {
	delta := walk.MouseWheelEventDelta(b)
	if delta == 0 || y < u.sy(shellBodyY) {
		return
	}
	// An open VPN Gate country popup scrolls its own list: the pool can expose
	// dozens of countries, more than fit between the field and the frame.
	if u.m.dropOpen == "vpnregion" {
		max := len(u.vpnPopupRows()) - vpnRegionPopupRows
		if max < 0 {
			max = 0
		}
		u.m.vpnScroll -= delta / 40
		if u.m.vpnScroll < 0 {
			u.m.vpnScroll = 0
		}
		if u.m.vpnScroll > max {
			u.m.vpnScroll = max
		}
		u.invalidate()
		return
	}
	// The Psiphon region popup scrolls its own list: the live egress set can
	// expose far more countries than fit between the field and the frame.
	if u.m.dropOpen == "region" {
		max := 1 + len(currentPsiphonRegions()) - regionPopupRows
		if max < 0 {
			max = 0
		}
		u.m.regionScroll -= delta / 40
		if u.m.regionScroll < 0 {
			u.m.regionScroll = 0
		}
		if u.m.regionScroll > max {
			u.m.regionScroll = max
		}
		u.invalidate()
		return
	}
	// The Proton region popup scrolls the same way: expanding a country's
	// server list can make it far taller than the field-and-frame gap.
	if u.m.dropOpen == "protonregion" {
		max := len(u.protonPopupRows()) - protonRegionPopupRows
		if max < 0 {
			max = 0
		}
		u.m.protonScroll -= delta / 40
		if u.m.protonScroll < 0 {
			u.m.protonScroll = 0
		}
		if u.m.protonScroll > max {
			u.m.protonScroll = max
		}
		u.invalidate()
		return
	}
	// The home node dropdown scrolls its own latency-sorted list when it is
	// taller than the rows that fit between the pill and the frame.
	if u.m.dropOpen == "homenode" {
		max := len(u.homeNodeRows()) - u.homeNodeVisible()
		if max < 0 {
			max = 0
		}
		u.m.homeNodeScroll -= delta / 40
		if u.m.homeNodeScroll < 0 {
			u.m.homeNodeScroll = 0
		}
		if u.m.homeNodeScroll > max {
			u.m.homeNodeScroll = max
		}
		u.invalidate()
		return
	}
	// The subscription manager scrolls its own source list when there are more
	// sources than the fixed-height popup can show.
	if u.m.dropOpen == "submgr" {
		max := len(u.m.set.SubSources) - subMgrMaxRows
		if max < 0 {
			max = 0
		}
		u.m.subMgrScroll -= delta / 40
		if u.m.subMgrScroll < 0 {
			u.m.subMgrScroll = 0
		}
		if u.m.subMgrScroll > max {
			u.m.subMgrScroll = max
		}
		u.invalidate()
		return
	}
	if u.m.page == pageLogs && u.m.logTab == "run" {
		rows := u.m.logVisibleRows
		if rows < 1 {
			rows = 1
		}
		max := len(u.m.logs) - rows
		if max < 0 {
			max = 0
		}
		// logScroll counts UP from the newest line (0 = follow the live bottom),
		// the opposite of the top-down offsets the other pages use, so the wheel
		// sign is flipped here: wheel down heads toward the newest, wheel up
		// toward older history.
		u.m.logScroll += delta / 40
		if u.m.logScroll < 0 {
			u.m.logScroll = 0
		}
		if u.m.logScroll > max {
			u.m.logScroll = max
		}
		u.invalidate()
		return
	}
	if u.m.page == pageSettings {
		u.m.setScroll -= delta / 2
		u.clampSetScroll()
		u.invalidate()
		return
	}
	if u.m.page != pageNodes || y < u.sy(shellBodyY) {
		return
	}
	// Both modes now render one row table; paintModeTable publishes the visible
	// row count and the largest scroll offset for whichever mode is active.
	if u.m.subVisibleRows == 0 {
		return
	}
	u.m.scroll -= delta / 40
	if u.m.scroll < 0 {
		u.m.scroll = 0
	}
	if u.m.scroll > u.m.subMaxScroll {
		u.m.scroll = u.m.subMaxScroll
	}
	u.invalidate()
}
