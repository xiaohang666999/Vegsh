//go:build windows

package main

import (
	"math"
	"testing"

	"github.com/lxn/walk"
)

// The two exit-region pickers on the settings page scroll with the wheel. A
// press held on their list and moved has to scroll it too, the way the page
// itself is dragged — and that only works if the press is no longer the pick:
// a row picked on mouse-down would close the picker before the hand could
// move. These tests pin both halves: moved, the press scrolls and picks
// nothing; released in place, it is still the click it was.

// pickerCodes is n distinct two-letter codes ("AA", "AB", …). Nothing here
// needs them to be real countries, only different ones.
func pickerCodes(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, string([]byte{'A' + byte(i/26), 'A' + byte(i%26)}))
	}
	return out
}

// openVPNPicker is a settings page with the VPN Gate picker open over a pool
// of n countries. Rows are clicked here, and a click may save settings, so the
// app dir is a scratch one.
func openVPNPicker(t *testing.T, n int) *natUI {
	t.Helper()
	t.Setenv("WARP_CLIENT_HOME", t.TempDir())
	u := &natUI{m: newNatModel(), k: 1, dw: 1080, dh: 700}
	u.m.page = pageSettings
	for _, cc := range pickerCodes(n) {
		u.m.vpnCountries = append(u.m.vpnCountries, vpnGateCountry{CC: cc, Name: cc, Count: 1})
	}
	u.m.dropOpen = "vpnregion"
	return u
}

// openPsiphonPicker is the same for the Psiphon picker, over a live egress
// list of n countries. That list is read from the app dir, so it is written to
// the scratch one, and the mtime-keyed memo is dropped on the way in and out so
// no other test's list leaks through.
func openPsiphonPicker(t *testing.T, n int) *natUI {
	t.Helper()
	t.Setenv("WARP_CLIENT_HOME", t.TempDir())
	regionCacheInit = false
	t.Cleanup(func() { regionCacheInit = false })
	savePsiphonRegions(pickerCodes(n))
	if got := len(currentPsiphonRegions()); got != n {
		t.Fatalf("live region list = %d entries, want %d", got, n)
	}
	u := &natUI{m: newNatModel(), k: 1, dw: 1080, dh: 700}
	u.m.page = pageSettings
	u.m.dropOpen = "region"
	return u
}

// pickerSpot publishes one hit area of the open picker — a pickerRowH strip in
// the given slot, like the ones the painter registers — and returns the device
// point at its centre.
func pickerSpot(u *natUI, id string, slot int) (x, y int) {
	r := u.r(620, 180+float64(slot)*pickerRowH, 400, pickerRowH)
	u.addSpot(id, r, true)
	return r.X + r.Width/2, r.Y + r.Height/2
}

// dragBy moves the pointer dy device pixels with the left button held, a few
// pixels per event the way a real drag arrives, and returns where it ended.
func dragBy(u *natUI, x, y, dy int) int {
	for dy != 0 {
		d := dy
		if d > 3 {
			d = 3
		}
		if d < -3 {
			d = -3
		}
		y += d
		dy -= d
		u.onMove(x, y, walk.LeftButton)
	}
	return y
}

// TestExitRegionPickerDragScrolls drags each picker's list by hand: one row of
// travel is one row of list, pulling down brings the earlier rows back, both
// ends stop, and letting go picks nothing.
func TestExitRegionPickerDragScrolls(t *testing.T) {
	row := int(pickerRowH) // k is 1: a design unit is a device pixel

	vpn := openVPNPicker(t, 30) // 1 auto row + 30 countries
	psi := openPsiphonPicker(t, 30)
	cases := []struct {
		name   string
		u      *natUI
		rowID  string
		scroll *int
		max    int
		picked func() bool
	}{
		{"vpn gate", vpn, "vpncountry:AC", &vpn.m.vpnScroll, 31 - vpnRegionPopupRows,
			func() bool { return vpn.m.vpnExpanded != "" || vpn.m.set.OpenVPNRegion != "" }},
		{"psiphon", psi, "pickregion:AC", &psi.m.regionScroll, 31 - regionPopupRows,
			func() bool { return psi.m.set.PsiphonRegion != "" }},
	}
	for _, c := range cases {
		u := c.u
		open := u.m.dropOpen
		if !u.canPickerDrag() {
			t.Fatalf("%s: a list longer than the popup must be draggable", c.name)
		}
		x, y := pickerSpot(u, c.rowID, 3)

		u.onDown(x, y, walk.LeftButton)
		if c.picked() || u.m.dropOpen != open {
			t.Fatalf("%s: the press alone must not pick the row", c.name)
		}

		// Pushing the list up three rows shows three rows further down.
		y = dragBy(u, x, y, -3*row)
		if !u.pageDragActive || *c.scroll != 3 {
			t.Fatalf("%s: dragged up 3 rows: scroll = %d (dragging %v), want 3", c.name, *c.scroll, u.pageDragActive)
		}
		// And pulling it back down returns exactly where it started.
		y = dragBy(u, x, y, 3*row)
		if *c.scroll != 0 {
			t.Fatalf("%s: dragged back down 3 rows: scroll = %d, want 0", c.name, *c.scroll)
		}

		// A fast flick arrives as one big jump, not a trail of small moves. Far
		// past the bottom the list stops on its last screenful — the range the
		// wheel and the painter use — and pushing on changes nothing.
		y -= 100 * row
		u.onMove(x, y, walk.LeftButton)
		if *c.scroll != c.max {
			t.Fatalf("%s: flicked past the bottom: scroll = %d, want %d", c.name, *c.scroll, c.max)
		}
		y = dragBy(u, x, y, -row/2)
		if *c.scroll != c.max {
			t.Fatalf("%s: pushed against the bottom: scroll = %d, want %d", c.name, *c.scroll, c.max)
		}
		// The overshoot is not owed back: one row of travel the other way is
		// one row of list straight away.
		y = dragBy(u, x, y, row)
		if *c.scroll != c.max-1 {
			t.Fatalf("%s: one row back from the bottom: scroll = %d, want %d", c.name, *c.scroll, c.max-1)
		}
		// Same at the top.
		y += 100 * row
		u.onMove(x, y, walk.LeftButton)
		if *c.scroll != 0 {
			t.Fatalf("%s: flicked past the top: scroll = %d, want 0", c.name, *c.scroll)
		}
		y = dragBy(u, x, y, row/2)
		if *c.scroll != 0 {
			t.Fatalf("%s: pushed against the top: scroll = %d, want 0", c.name, *c.scroll)
		}
		y = dragBy(u, x, y, -row)
		if *c.scroll != 1 {
			t.Fatalf("%s: one row down from the top: scroll = %d, want 1", c.name, *c.scroll)
		}

		// Letting go ends the drag and is not a click on the row it began on.
		u.onUp(x, y, walk.LeftButton)
		if u.pageDragActive || u.pageDragPending {
			t.Fatalf("%s: the drag must end with the button", c.name)
		}
		if c.picked() || u.m.dropOpen != open {
			t.Fatalf("%s: a drag must not pick a row or close the picker", c.name)
		}
		// With no button held the pointer only hovers.
		u.onMove(x, y-5*row, 0)
		if *c.scroll != 1 {
			t.Fatalf("%s: moving without the button scrolled the list to %d", c.name, *c.scroll)
		}
	}
}

// TestExitRegionPickerDragFollowsPointer pins the feel of the drag: the list
// sits on the row nearest the pointer, measured from where the press landed —
// so the travel that got the drag recognised already counts — and it does so
// at any window scale, where a row is a different number of pixels.
func TestExitRegionPickerDragFollowsPointer(t *testing.T) {
	for _, k := range []float64{0.75, 1, 1.5, 2} {
		u := openVPNPicker(t, 30)
		u.k = k
		u.m.vpnScroll = 5
		x, y0 := pickerSpot(u, "vpncountry:AC", 3)
		u.onDown(x, y0, walk.LeftButton)

		// Pointer positions in rows of travel from the press (up is negative),
		// and the offset the list must then be at.
		y := y0
		for _, s := range []struct {
			rows float64
			want int
		}{
			{-1.0 / 3, 5}, // not yet half a row: the list has not moved
			{-2.0 / 3, 6}, // past half a row: the next row down is in
			{-1.0 / 3, 5}, // and back
			{1.0 / 3, 5},
			{2.0 / 3, 4}, // the same the other way
			{0, 5},       // back on the press: back where it started
			{-4, 9},
			{0, 5},
		} {
			to := y0 + int(math.Round(s.rows*pickerRowH*k))
			y = dragBy(u, x, y, to-y)
			if u.m.vpnScroll != s.want {
				t.Fatalf("scale %v: pointer %+.2f rows from the press: scroll = %d, want %d", k, s.rows, u.m.vpnScroll, s.want)
			}
		}
		u.onUp(x, y, walk.LeftButton)
		if u.m.vpnExpanded != "" || u.m.dropOpen != "vpnregion" {
			t.Fatalf("scale %v: a drag that ends on its starting point is still not a click", k)
		}
	}
}

// TestSettingsPagePressClicksOrDrags pins the gesture the pickers borrow, on
// the page that owns it: with no picker open the settings page holds a press,
// clicks on release, and follows the pointer pixel for pixel when dragged.
func TestSettingsPagePressClicksOrDrags(t *testing.T) {
	t.Setenv("WARP_CLIENT_HOME", t.TempDir())
	u := &natUI{m: newNatModel(), k: 1, dw: 1080, dh: 700}
	u.m.page = pageSettings
	u.clampSetScroll()
	if u.m.setScrollMax < 60 {
		t.Fatalf("the settings page must overflow the body for this test, max scroll = %d", u.m.setScrollMax)
	}
	r := u.r(620, 180, 400, 34)
	u.addSpot("drop:family", r, true)
	x, y := r.X+r.Width/2, r.Y+r.Height/2

	// Held in place it is a click, on release.
	u.onDown(x, y, walk.LeftButton)
	if u.m.dropOpen != "" || !u.pageDragPending {
		t.Fatalf("the page holds a press until the release: open = %q, held = %v", u.m.dropOpen, u.pageDragPending)
	}
	u.onUp(x, y, walk.LeftButton)
	if u.m.dropOpen != "family" {
		t.Fatalf("a click on the page must reach its spot, open = %q", u.m.dropOpen)
	}
	// What it opened is an ordinary dropdown, not a draggable list: its field
	// closes it on the press.
	u.onDown(x, y, walk.LeftButton)
	if u.m.dropOpen != "" || u.pageDragPending {
		t.Fatalf("an ordinary dropdown acts on the press: open = %q, held = %v", u.m.dropOpen, u.pageDragPending)
	}
	u.onUp(x, y, walk.LeftButton)

	// Moved, it scrolls the page. The page starts from where the drag was
	// recognised — that first stretch moves nothing — and from there follows
	// the pointer pixel for pixel. The release clicks nothing.
	u.onDown(x, y, walk.LeftButton)
	u.onMove(x, y-10, walk.LeftButton)
	if !u.pageDragActive || u.m.setScroll != 0 {
		t.Fatalf("drag recognised 10px up: page scroll = %d (dragging %v), want 0", u.m.setScroll, u.pageDragActive)
	}
	u.onMove(x, y-40, walk.LeftButton)
	if u.m.setScroll != 30 {
		t.Fatalf("30px further up: page scroll = %d, want 30", u.m.setScroll)
	}
	u.onMove(x, y-10, walk.LeftButton)
	if u.m.setScroll != 0 {
		t.Fatalf("30px back down: page scroll = %d, want 0", u.m.setScroll)
	}
	u.onUp(x, y-10, walk.LeftButton)
	if u.m.dropOpen != "" || u.pageDragActive || u.pageDragPending {
		t.Fatalf("a page drag must not click: open = %q", u.m.dropOpen)
	}
}

// TestExitRegionPickerClickStillPicks pins the other half: a press that stays
// put is the same click as before, it just lands on release.
func TestExitRegionPickerClickStillPicks(t *testing.T) {
	// A country row of the VPN Gate picker folds open.
	u := openVPNPicker(t, 30)
	x, y := pickerSpot(u, "vpncountry:AC", 3)
	u.onDown(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "" {
		t.Fatal("a row of a draggable list must wait for the release")
	}
	u.onUp(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "AC" || u.m.dropOpen != "vpnregion" {
		t.Fatalf("click on a country row: expanded = %q, open = %q", u.m.vpnExpanded, u.m.dropOpen)
	}

	// A hand is never perfectly still: a couple of pixels is still a click, and
	// the list has not moved under it.
	u.onDown(x, y, walk.LeftButton)
	u.onMove(x+1, y+2, walk.LeftButton)
	u.onUp(x+1, y+2, walk.LeftButton)
	if u.m.vpnExpanded != "" || u.m.vpnScroll != 0 {
		t.Fatalf("a jittery click must still fold the row: expanded = %q, scroll = %d", u.m.vpnExpanded, u.m.vpnScroll)
	}

	// Past the drag threshold it is a drag, whatever the direction: sideways
	// scrolls nothing and clicks nothing.
	u.onDown(x, y, walk.LeftButton)
	u.onMove(x+20, y, walk.LeftButton)
	u.onUp(x+20, y, walk.LeftButton)
	if u.m.vpnExpanded != "" || u.m.vpnScroll != 0 || u.m.dropOpen != "vpnregion" {
		t.Fatalf("a sideways drag: expanded = %q, scroll = %d, open = %q", u.m.vpnExpanded, u.m.vpnScroll, u.m.dropOpen)
	}

	// A Psiphon row saves the region and closes the picker.
	p := openPsiphonPicker(t, 30)
	x, y = pickerSpot(p, "pickregion:AC", 3)
	p.onDown(x, y, walk.LeftButton)
	if p.m.set.PsiphonRegion != "" || p.m.dropOpen != "region" {
		t.Fatal("a row of a draggable list must wait for the release")
	}
	p.onUp(x, y, walk.LeftButton)
	if p.m.set.PsiphonRegion != "AC" || p.m.dropOpen != "" {
		t.Fatalf("click on a region row: region = %q, open = %q", p.m.set.PsiphonRegion, p.m.dropOpen)
	}
	if got := loadSettings().PsiphonRegion; got != "AC" {
		t.Fatalf("the picked region must be saved, file has %q", got)
	}
}

// TestExitRegionPickerPressStaysImmediate covers what must not change: a list
// that fits has nothing to drag, and the picker's own field and header buttons
// are not rows, so those presses act at once as they always did.
func TestExitRegionPickerPressStaysImmediate(t *testing.T) {
	// 1 auto row + 5 countries fit the popup.
	u := openVPNPicker(t, 5)
	if u.canPickerDrag() {
		t.Fatal("a list that fits must not be draggable")
	}
	x, y := pickerSpot(u, "vpncountry:AC", 3)
	u.onDown(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "AC" || u.pageDragPending {
		t.Fatalf("a short list picks on the press: expanded = %q, held = %v", u.m.vpnExpanded, u.pageDragPending)
	}
	// Nothing is left for the move or the release to act on.
	y = dragBy(u, x, y, -3*int(pickerRowH))
	u.onUp(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "AC" || u.m.vpnScroll != 0 {
		t.Fatalf("after the release: expanded = %q, scroll = %d", u.m.vpnExpanded, u.m.vpnScroll)
	}

	// Same for the Psiphon picker: exactly one screenful is still not a list
	// to drag, one row more is.
	p := openPsiphonPicker(t, regionPopupRows-1) // + the automatic row
	if p.canPickerDrag() {
		t.Fatal("a list that fits must not be draggable")
	}
	x, y = pickerSpot(p, "pickregion:AC", 3)
	p.onDown(x, y, walk.LeftButton)
	if p.m.set.PsiphonRegion != "AC" || p.m.dropOpen != "" {
		t.Fatalf("a short list picks on the press: region = %q, open = %q", p.m.set.PsiphonRegion, p.m.dropOpen)
	}
	if p = openPsiphonPicker(t, regionPopupRows); !p.canPickerDrag() {
		t.Fatal("one row more than the popup shows must be draggable")
	}

	// On a long list only the rows are held. The field that opened the picker
	// closes it on the press, and the header buttons are not rows either.
	u = openVPNPicker(t, 30)
	for _, id := range []string{"drop:vpnregion", "vpnrefresh", "vpnprobe"} {
		if u.pickerRowSpot(id) {
			t.Fatalf("%s is not a list row", id)
		}
	}
	for _, id := range []string{"pickvpnregion:", "pickvpnregion:AC", "vpncountry:AC", "pickvpnnode:198.51.100.1:443"} {
		if !u.pickerRowSpot(id) {
			t.Fatalf("%s is a list row", id)
		}
	}
	x, y = pickerSpot(u, "drop:vpnregion", 0)
	u.onDown(x, y, walk.LeftButton)
	if u.m.dropOpen != "" || u.pageDragPending {
		t.Fatalf("the field closes its picker on the press: open = %q, held = %v", u.m.dropOpen, u.pageDragPending)
	}

	// The other dropdowns have no draggable list at all.
	u.m.dropOpen = "family"
	if u.canPickerDrag() || u.pickerRowSpot("pickfamily:v4") {
		t.Fatal("only the exit-region pickers drag")
	}
}

// TestExitRegionPickerPressOutlivesPicker is the stale-press guard. A press on
// a row is now held until the hand moves or lets go, so the picker it landed on
// can be gone by then — anything that switches the page closes it. The row is
// no longer there: neither the release nor a later move may act on it, or on
// the page that is now in front.
func TestExitRegionPickerPressOutlivesPicker(t *testing.T) {
	u := openVPNPicker(t, 30)
	x, y := pickerSpot(u, "vpncountry:AC", 3)

	u.onDown(x, y, walk.LeftButton)
	u.gotoPage(pageSettings) // closes any open dropdown
	u.onUp(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "" {
		t.Fatalf("a release after the picker closed still clicked its row: expanded = %q", u.m.vpnExpanded)
	}

	// Same when the hand keeps moving instead: the gesture ends, and it must
	// not turn into a drag of the settings page behind the picker.
	u.m.dropOpen = "vpnregion"
	u.clampSetScroll()
	if u.m.setScrollMax <= 0 {
		t.Fatal("the settings page must overflow the body for this test")
	}
	u.onDown(x, y, walk.LeftButton)
	u.m.dropOpen = ""
	y = dragBy(u, x, y, -3*int(pickerRowH))
	if u.pageDragPending || u.pageDragActive {
		t.Fatal("the gesture must end when its picker closes")
	}
	if u.m.vpnScroll != 0 || u.m.setScroll != 0 {
		t.Fatalf("a closed picker's drag scrolled something: list = %d, page = %d", u.m.vpnScroll, u.m.setScroll)
	}
	u.onUp(x, y, walk.LeftButton)
	if u.m.vpnExpanded != "" {
		t.Fatalf("a release after the picker closed still clicked its row: expanded = %q", u.m.vpnExpanded)
	}
}
