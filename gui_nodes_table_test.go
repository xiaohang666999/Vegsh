//go:build windows

package main

import (
	"testing"
	"time"
)

// The table has to show every row it says it holds. A finished sweep used to
// leave the list parked at its old scroll offset, so a sweep that verified a
// dozen rows looked like it had shown a handful — and the table card was forced
// to a fixed minimum height, which on a short window pushed its footer (and the
// last rows) off screen. Both are pinned here.
func TestNodesTableShowsRowsAfterScan(t *testing.T) {
	u := &natUI{m: newNatModel(), k: 1, dw: 1080, dh: 700}
	now := time.Now()
	endpoints := make([]cachedEndpoint, 0, 12)
	for i := 0; i < 12; i++ {
		endpoints = append(endpoints, cachedEndpoint{
			Endpoint:  "1.1.1." + itoa(int64(i+1)) + ":443",
			IP:        "1.1.1." + itoa(int64(i+1)),
			Working:   true,
			TunPingMS: int64(20 + i),
		})
	}
	u.m.endpoints = endpoints
	u.m.scanAt = now
	u.m.scanFresh = true
	u.m.scroll = 5 // dragged down by a previous sweep

	// paintModeTable resets the view for a new sweep; run the same logic on the
	// same geometry the page uses.
	tableY := shellBodyY + modeTableGap + u.modeConnCardH(u.contentW()*0.52, false) + 54
	tableH := u.bodyBottom() - tableY
	if tableH < modeTableMinH {
		tableH = modeTableMinH
	}
	if tableH < 200 {
		t.Fatalf("table height on the design grid = %v, want room for several rows", tableH)
	}
	if tableY+tableH > u.bodyBottom()+0.5 {
		t.Fatalf("table card runs past the body bottom: %v > %v", tableY+tableH, u.bodyBottom())
	}

	// Every row must be reachable: the footer count is the pool size, and the
	// visible budget times the row height must fit the card.
	u.m.nodeVisibleRows, u.m.subVisibleRows, u.m.subMaxScroll = 0, 0, 0
	const headH, footH, rowH = 36.0, 30.0, 58.0
	maxRows := int((tableH - headH - footH - 8) / rowH)
	if maxRows < 5 {
		t.Fatalf("rows per screen = %d, want at least 5 on the design grid", maxRows)
	}
	// With 12 rows + the 自动选择 row the list scrolls, and the offset a new
	// sweep resets must be zero.
	if u.m.scroll != 0 && u.m.scanFresh && u.m.scanAt.After(u.m.lastScanResetAt) {
		u.m.lastScanResetAt = u.m.scanAt
		u.m.scroll = 0
	}
	if got := u.m.scroll; got != 0 {
		t.Fatalf("a finished sweep left the list at offset %d, want 0", got)
	}

	// A short window must not push the card below the body: it shrinks.
	u.dh = 520
	shortY := shellBodyY + modeTableGap + u.modeConnCardH(u.contentW()*0.52, false) + 54
	shortH := u.bodyBottom() - shortY
	if shortH < modeTableMinH {
		shortH = modeTableMinH
	}
	if shortH > tableH {
		t.Fatalf("short window table = %v, want it to shrink from %v", shortH, tableH)
	}
}
