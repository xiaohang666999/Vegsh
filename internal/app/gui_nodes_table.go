//go:build windows

package app

import (
	"strings"

	"github.com/lxn/walk"
)

// segmentedSort is the recessed two-segment 延迟 /名称 control.
func (u *natUI) segmentedSort(c *walk.Canvas, x, y, w float64) {
	r := u.r(x, y, w, 28)
	u.fillRound(c, th.chip, r, ctrlRadius)
	u.strokeRound(c, th.line, r, ctrlRadius)
	half := (w - 8) / 2
	for i, s := range nodeSorts {
		sr := u.r(x+4+float64(i)*half, y+3, half, 22)
		active := u.m.nodeSort == s.id
		switch {
		case active:
			u.fillRound(c, th.accentSoft, sr, ctrlRadius-2)
		case u.m.hover == "nodesort:"+s.id:
			u.fillRound(c, th.cardHover, sr, ctrlRadius-2)
		}
		col := th.chipText
		if active {
			col = th.accent
		}
		u.textC(c, tr(s.label), u.f.f9, col, sr)
		u.addSpot("nodesort:"+s.id, sr, true)
	}
}

// modeRow unifies the two tables: an auto selector row plus WARP endpoints, or
// the imported subscription proxies.
type modeRow struct {
	auto bool
	ce   cachedEndpoint
	p    ProxySpec
}

func (u *natUI) modeRows(sub bool) []modeRow {
	if sub {
		proxies := u.subscriptionRows()
		out := make([]modeRow, 0, len(proxies))
		for _, p := range proxies {
			out = append(out, modeRow{p: p})
		}
		return out
	}
	endpoints := u.visibleNodeRows()
	out := make([]modeRow, 0, len(endpoints)+1)
	if u.m.nodeFilter == "all" && strings.TrimSpace(u.m.nodeSearch) == "" {
		out = append(out, modeRow{auto: true})
	}
	for _, ce := range endpoints {
		out = append(out, modeRow{ce: ce})
	}
	return out
}

func (u *natUI) paintModeTable(c *walk.Canvas, x, y, w, h float64, sub bool) {
	const headH, footH, rowH = 36.0, 30.0, 58.0
	u.txt(c, x+58, y+10, 200, 18, tr("节点"), u.f.f8, th.faint)
	u.txt(c, x+w*0.42, y+10, 120, 18, tr("国家 / 地区"), u.f.f8, th.faint)
	u.txt(c, x+w*0.56, y+10, 140, 18, tr("IP 地址"), u.f.f8, th.faint)
	latCol := th.faint
	if u.m.nodeSort == "latency" {
		latCol = th.accent
	}
	u.txt(c, x+w*0.74, y+10, 40, 18, tr("延迟"), u.f.f8, latCol)
	if u.m.nodeSort == "latency" {
		u.icon(c, "up", x+w*0.74+30, y+11, 12, latCol)
	}
	u.textR(c, tr("选中"), u.f.f8, th.faint, u.r(x+w-90, y+10, 74, 18))
	u.hline(c, x+16, y+headH, w-32, th.line)

	rows := u.modeRows(sub)
	gridY := y + headH + 4
	if len(rows) == 0 {
		msg := tr("无匹配节点")
		if sub && len(u.m.set.CustomProxies) == 0 {
			msg = tr("订阅模式下还没有节点，请用「+ 添加」导入")
		} else if !sub && len(u.m.endpoints) == 0 {
			// A live sweep emptied the list on purpose; say it is being
			// refilled instead of claiming the cache is empty.
			if u.rescanBusy.Load() {
				msg = tr("正在扫描 WARP 节点…")
			} else {
				msg = tr("缓存中暂无节点，点击「延迟测试」重新扫描")
			}
		}
		u.textC(c, msg, u.f.f10, th.faint, u.r(x+16, y+h/2-12, w-32, 24))
		u.m.nodeVisibleRows, u.m.subVisibleRows, u.m.subMaxScroll = 0, 0, 0
		u.paintModeFooter(c, x, y, w, h, sub)
		return
	}
	maxRows := int((h - headH - footH - 8) / rowH)
	if maxRows < 1 {
		maxRows = 1
	}
	maxScroll := len(rows) - maxRows
	if maxScroll < 0 {
		maxScroll = 0
	}
	// A finished sweep rewrites the list (cache order, best first). If the user
	// had scrolled down, keeping the offset left the view parked on whatever
	// happened to land there — a fresh scan that only verified a dozen nodes
	// then looked like it had shown a handful of rows. A new sweep therefore
	// starts the list at the top; wheel scrolling inside one keeps working.
	if u.m.scanFresh && u.m.scanAt.After(u.m.lastScanResetAt) {
		u.m.lastScanResetAt = u.m.scanAt
		u.m.scroll = 0
	}
	if u.m.scroll > maxScroll {
		u.m.scroll = maxScroll
	}
	if u.m.scroll < 0 {
		u.m.scroll = 0
	}
	u.m.nodeVisibleRows = maxRows
	u.m.subVisibleRows = maxRows
	u.m.subMaxScroll = maxScroll
	// The rows are clipped to the band between the header and the footer, so
	// a row can never paint over the footer (the 共 N 个节点 line) or spill out
	// of the card: a partial row at the bottom is cut instead of covering text.
	listTop := gridY
	listBottom := y + h - footH - 2
	end := u.m.scroll + maxRows
	if end > len(rows) {
		end = len(rows)
	}
	band := u.r(x, listTop, w, listBottom-listTop)
	spotStart := len(u.sp)
	u.clipCanvas(c, band, func() {
		for i, r := range rows[u.m.scroll:end] {
			ry := gridY + float64(i)*rowH
			switch {
			case sub:
				u.subTableRow(c, x, ry, w, rowH, r.p)
			case r.auto:
				u.warpAutoRow(c, x, ry, w, rowH)
			default:
				u.warpTableRow(c, x, ry, w, rowH, r.ce)
			}
		}
	})
	// The hit areas follow the paint: a row clipped at the footer must not keep
	// its full rect, or a click below the list would land on a hidden row.
	u.clipSpots(spotStart, band)
	if maxScroll > 0 {
		// The scrollbar is drawn over the table, so it uses the same picture.
		listH := float64(maxRows) * rowH
		thumbH := listH * float64(maxRows) / float64(len(rows))
		if thumbH < 20 {
			thumbH = 20
		}
		thumbY := gridY + (listH-thumbH)*float64(u.m.scroll)/float64(maxScroll)
		u.fillRound(c, th.line, u.r(x+w-7, gridY, 3, listH), 2)
		u.fillRound(c, th.faint, u.r(x+w-7, thumbY, 3, thumbH), 2)
	}
	u.paintModeFooter(c, x, y, w, h, sub)
}

// modeRowTally counts the rows the current list holds and how many of them the
// active filter/search keeps, for the footer note above.
func (u *natUI) modeRowTally(sub bool) (total, shown int) {
	if sub {
		return len(u.m.set.CustomProxies), len(u.subscriptionRows())
	}
	return len(u.m.endpoints), len(u.visibleNodeRows())
}

// modeRowBg paints the active / hover backing and the active left bar.
func (u *natUI) modeRowBg(c *walk.Canvas, x, y, w, h float64, id string, active bool) {
	row := u.r(x+8, y+2, w-16, h-4)
	switch {
	case active:
		u.fillRound(c, th.accentSoft, row, 9)
		u.fillRound(c, th.accent2, u.r(x+8, y+2, 3, h-4), 1.5)
	case u.m.hover == id && !u.modeRowLocked(id):
		u.fillRound(c, th.cardHover, row, 9)
	}
}

// modeRowLocked reports whether a row's hover/pick affordance is inert: a WARP
// sweep locks the endpoint rows, a subscription test locks the proxy rows. They
// are separate lists, so neither test freezes the other one.
func (u *natUI) modeRowLocked(id string) bool {
	if strings.HasPrefix(id, "subpick:") {
		return u.subDelayBusy.Load()
	}
	return u.scanPickLocked()
}

// modeSelectCell is the right-hand 使用中 pill or 选择 radio.
func (u *natUI) modeSelectCell(c *walk.Canvas, x, y, w, h float64, active bool, locked bool) {
	selX := x + w - 90
	if locked && !(active && u.m.connected) {
		u.textC(c, tr("测试中…"), u.f.f8, th.faint, u.r(selX, y, 74, h))
		return
	}
	if active && u.m.connected {
		pill := u.r(selX, y+(h-24)/2, 74, 24)
		u.fillRound(c, mix(th.accent2, th.card, 0.85), pill, 12)
		u.strokeRound(c, th.accent2, pill, 12)
		u.textC(c, tr("使用中"), u.f.f8, th.accent2, pill)
		return
	}
	u.circleStrokeW(c, th.faint, selX+10, y+h/2, 7, 1.5)
	u.txt(c, selX+24, y+(h-18)/2, 50, 18, tr("选择"), u.f.f9, th.dim)
}

// modeStar is the favourite glyph at the right edge of the node column.
func (u *natUI) modeStar(c *walk.Canvas, x, y, w, h float64, key string) {
	star, col := "☆", th.faint
	if u.m.set.starred(key) {
		star, col = "★", th.warn
	}
	sx := x + w*0.42 - 30
	u.textC(c, star, u.f.f10, col, u.r(sx, y+(h-24)/2, 24, 24))
	u.addSpot("star:"+key, u.r(sx, y+(h-24)/2, 24, 24), true)
}

// modeLatency draws the signal bars plus the coloured millisecond value.
func (u *natUI) modeLatency(c *walk.Canvas, x, y, w, h float64, ms int, timeout bool) {
	col := homeLatColor(ms)
	txt := latencyText(int64(ms))
	if timeout {
		txt, col = tr("超时"), th.bad
	}
	u.bars(c, x+w*0.74, y+(h-16)/2, int64(ms), col)
	u.txt(c, x+w*0.74+30, y+(h-18)/2, 76, 18, txt, u.f.f10b, col)
}

// subLatency is the subscription node's delay cell with three live states:
// 未检测 (never measured) → 测试中 (a turning spinner while the test runs) →
// the measured ms, or 超时 when the node was tested and did not answer.
func (u *natUI) subLatency(c *walk.Canvas, x, y, w, h float64, p ProxySpec) {
	bx := x + w*0.74
	// A cancelled test must not leave a spinner turning on the rows it never
	// measured: they fall back to 未检测 (or keep the number already measured),
	// and the 已停止 hint in the footer says why.
	if u.subDelayBusy.Load() && u.m.subTesting[p.Name] && !u.m.subStopped {
		u.spinner(c, bx+8, y+h/2, 7, th.accent2)
		u.txt(c, bx+30, y+(h-18)/2, 76, 18, tr("测试中"), u.f.f9, th.accent2)
		return
	}
	if p.DelayMS <= 0 && !p.DelayErr {
		u.bars(c, bx, y+(h-16)/2, 0, th.faint)
		u.txt(c, bx+30, y+(h-18)/2, 76, 18, tr("未检测"), u.f.f9, th.faint)
		return
	}
	u.modeLatency(c, x, y, w, h, p.DelayMS, p.DelayErr)
}

func (u *natUI) warpAutoRow(c *walk.Canvas, x, y, w, h float64) {
	active := u.m.pin == ""
	u.modeRowBg(c, x, y, w, h, "pin:clear", active)
	u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(x+20, y+(h-30)/2, 30, 30), 15)
	u.icon(c, "globe", x+20+7, y+(h-30)/2+7, 16, th.accent2)
	u.txt(c, x+58, y+9, w*0.42-100, 20, tr("自动选择（推荐）"), u.f.f10b, th.text)
	u.txt(c, x+58, y+31, w*0.42-100, 16, "Cloudflare WARP", u.f.f8, th.faint)
	u.txt(c, x+w*0.42, y+(h-18)/2, w*0.14-10, 18, "Anycast", u.f.f9, th.dim)
	ip := "—"
	if u.m.connected {
		ip = u.displayIP()
	}
	u.txt(c, x+w*0.56, y+(h-18)/2, w*0.18-10, 18, ip, u.f.fmono, th.dim)
	ms := 0
	if u.m.connected {
		ms = int(u.m.latency)
	}
	u.modeLatency(c, x, y, w, h, ms, false)
	u.modeSelectCell(c, x, y, w, h, active, u.scanPickLocked())
	u.addSpot("pin:clear", u.r(x+8, y+2, w-100, h-4), !u.scanPickLocked())
}

func (u *natUI) warpTableRow(c *walk.Canvas, x, y, w, h float64, ce cachedEndpoint) {
	active := u.m.pin == ce.Endpoint
	u.modeRowBg(c, x, y, w, h, "row:"+ce.Endpoint, active)
	cc := ce.NodeISO
	if cc == "" {
		cc = ce.Country
	}
	u.flagChip(c, x+20, y+(h-20)/2, 28, 20, cc)
	name := ce.Endpoint
	if ce.NodeCity != "" {
		name = ce.NodeCity + " · " + ce.Endpoint
	}
	u.txt(c, x+58, y+9, w*0.42-100, 20, name, u.f.f10b, th.text)
	u.txt(c, x+58, y+31, w*0.42-100, 16, "Cloudflare WARP", u.f.f8, th.faint)
	u.modeStar(c, x, y, w, h, ce.Endpoint)
	region := "—"
	if cc != "" {
		region = regionName(cc)
	}
	u.txt(c, x+w*0.42, y+(h-18)/2, w*0.14-10, 18, region, u.f.f9, th.dim)
	u.txt(c, x+w*0.56, y+(h-18)/2, w*0.18-10, 18, orDash(ce.IP), u.f.fmono, th.dim)
	ms := ce.TunPingMS
	if ms == 0 {
		ms = ce.EpPingMS
	}
	u.modeLatency(c, x, y, w, h, int(ms), !ce.Working && ms == 0)
	u.modeSelectCell(c, x, y, w, h, active, u.scanPickLocked())
	u.addSpot("row:"+ce.Endpoint, u.r(x+8, y+2, w-100, h-4), !u.scanPickLocked())
}

func (u *natUI) subTableRow(c *walk.Canvas, x, y, w, h float64, p ProxySpec) {
	activeName := u.m.set.ActiveProxy
	if u.m.set.SubAutoSelect {
		if best := bestMeasuredProxy(u.subscriptionRows()); best != "" {
			activeName = best
		}
	}
	active := p.Name == activeName
	u.modeRowBg(c, x, y, w, h, "subpick:"+p.Name, active)
	if p.CC != "" {
		u.flagChip(c, x+20, y+(h-20)/2, 28, 20, p.CC)
	} else {
		u.icon(c, "globe", x+24, y+(h-16)/2, 16, th.faint)
	}
	u.txt(c, x+58, y+8, w*0.42-100, 20, clipName(p.Name), u.f.f10b, th.text)
	// Source tag: the proxy protocol, which is real per-node data.
	tag := p.Type
	if tag == "" {
		tag = tr("订阅")
	}
	tw := chipWidth(tag)
	tr_ := u.r(x+58, y+30, tw, 18)
	u.fillRound(c, mix(th.accent2, th.card, 0.85), tr_, 9)
	u.textC(c, tag, u.f.f8, th.accent2, tr_)
	u.modeStar(c, x, y, w, h, p.Name)
	region := "—"
	if p.CC != "" {
		region = regionName(p.CC)
	}
	u.txt(c, x+w*0.42, y+(h-18)/2, w*0.14-10, 18, region, u.f.f9, th.dim)
	ip := "—"
	if s, ok := p.Fields["server"].(string); ok && s != "" {
		ip = s
	}
	u.txt(c, x+w*0.56, y+(h-18)/2, w*0.18-10, 18, ip, u.f.fmono, th.dim)
	u.subLatency(c, x, y, w, h, p)
	u.modeSelectCell(c, x, y, w, h, active, u.subDelayBusy.Load())
	u.addSpot("subpick:"+p.Name, u.r(x+8, y+2, w-100, h-4), !u.subDelayBusy.Load())
}
