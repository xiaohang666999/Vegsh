//go:build windows

package app

import (
	"sort"
	"strings"

	"github.com/lxn/walk"
)

// endpointTestBusy locks endpoint-changing controls while either the WARP sweep
// or subscription delay pass is measuring the choices shown on this page.
func (u *natUI) endpointTestBusy() bool {
	return u.rescanBusy.Load() || u.subDelayBusy.Load()
}

// modeCounts returns total / working / timeout / starred for the active mode.
func (u *natUI) modeCounts(sub bool) (total, working, timeout, starred int) {
	if sub {
		for _, p := range u.m.set.CustomProxies {
			// The footer counts what the table shows: with a subscription
			// selected the view is that source's nodes, not the whole pool.
			if u.m.set.ActiveSub != "" && p.SubID != u.m.set.ActiveSub {
				continue
			}
			total++
			if p.DelayMS > 0 {
				working++
			}
			if p.DelayErr {
				timeout++
			}
			if u.m.set.starred(p.Name) {
				starred++
			}
		}
		return
	}
	for _, ce := range u.m.endpoints {
		total++
		if ce.Working {
			working++
		} else {
			timeout++
		}
		if u.m.set.starred(ce.Endpoint) {
			starred++
		}
	}
	return
}

func (u *natUI) paintModeFilterRow(c *walk.Canvas, x, y, w float64, sub bool) {
	total, working, _, starred := u.modeCounts(sub)
	allLabel := trf("全部 %d", total)
	if !sub {
		allLabel = trf("WARP 节点 %d", total)
	}
	chips := []struct{ id, label string }{
		{"all", allLabel},
		{"working", trf("可用 %d", working)},
		{"starred", trf("★ 收藏 %d", starred)},
	}
	cx := x
	for _, ch := range chips {
		cw := chipWidth(ch.label)
		u.chipAt(c, "nodefilter:"+ch.id, ch.label, cx, y, u.m.nodeFilter == ch.id, true)
		cx += cw + 6
	}

	sortW := chipWidth(tr("延迟")) + chipWidth(tr("名称")) + 8
	sx := x + w - sortW
	u.segmentedSort(c, sx, y, sortW)
	if sub {
		lw := float64(u.measure(c, tr("自动选点"), u.f.f9))/u.k + 8
		tx := sx - 14 - lw - 44
		// A WARP sweep doesn't measure these nodes, so only a subscription
		// test locks the switch.
		canChange := !u.subDelayBusy.Load()
		u.switchAt(c, "subauto", tx, y+1, u.m.set.SubAutoSelect, canChange)
		labelColor := th.dim
		if !canChange {
			labelColor = th.faint
		}
		u.txt(c, tx+44+8, y+5, lw, 20, tr("自动选点"), u.f.f9, labelColor)
		if canChange {
			u.addSpot("subauto", u.r(tx, y, 44+8+lw, 28), true)
		}
	}
}

type nodeFilterDef struct{ id, label string }

var nodeSorts = []nodeFilterDef{
	{"latency", "延迟"},
	{"name", "名称"},
}

// visibleNodeRows applies the search box, the filter and the sort to the scan
// cache. Starred endpoints come first for their sort key, because a favourite
// that still needs scrolling for is not a favourite.
func (u *natUI) visibleNodeRows() []cachedEndpoint {
	out := make([]cachedEndpoint, 0, len(u.m.endpoints))
	needle := strings.ToLower(strings.TrimSpace(u.m.nodeSearch))
	for _, ce := range u.m.endpoints {
		switch u.m.nodeFilter {
		case "working":
			if !ce.Working {
				continue
			}
		case "starred":
			if !u.m.set.starred(ce.Endpoint) {
				continue
			}
		}
		if needle != "" {
			hay := strings.ToLower(strings.Join([]string{
				ce.Endpoint, ce.IP, ce.Country, ce.Colo, ce.NodeCity, ce.NodeISO,
			}, " "))
			if !strings.Contains(hay, needle) {
				continue
			}
		}
		out = append(out, ce)
	}
	less := func(i, j int) bool {
		a, b := out[i], out[j]
		sa, sb := u.m.set.starred(a.Endpoint), u.m.set.starred(b.Endpoint)
		if sa != sb {
			return sa
		}
		if u.m.nodeSort == "name" {
			return a.Endpoint < b.Endpoint
		}
		la, lb := a.TunPingMS, b.TunPingMS
		if la == 0 {
			la = a.EpPingMS
		}
		if lb == 0 {
			lb = b.EpPingMS
		}
		if la == 0 {
			la = 1 << 30
		}
		if lb == 0 {
			lb = 1 << 30
		}
		return la < lb
	}
	sort.SliceStable(out, less)
	return out
}
