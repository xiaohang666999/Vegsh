//go:build windows

package app

import (
	"fmt"

	"github.com/lxn/walk"
)

// paintInfoCard is the reference's row of three separate tiles — exit IP,
// country, latency — each with a round tinted badge (or the flag) on the left and
// the label over the value to its right. The badge is centred on the text block,
// not pinned to the card's top edge, and the value sits on the label's left edge,
// which is what makes the row read as aligned rather than hand-placed. Badge size
// and tile height come from the breakpoint table (g), so the row stays
// proportionate to the connect disc above it instead of competing with it.
func (u *natUI) paintInfoCard(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	const gap = 16.0
	badge := g.badge
	padX := 18.0
	labelH, valueH := 16.0, 26.0
	valueFont := u.f.f17b
	if g.compactH {
		padX, labelH, valueH, valueFont = 14, 14, 22, u.f.f15b
	}
	blockH := labelH + 4 + valueH
	textX := padX + badge + 14

	type tile struct{ x, y, w, h float64 }
	tiles := make([]tile, 3)
	if g.stackInfos {
		for i := range tiles {
			tiles[i] = tile{x, y + float64(i)*(h+10), w, h}
		}
	} else {
		cw := (w - gap*2) / 3
		for i := range tiles {
			tiles[i] = tile{x + float64(i)*(cw+gap), y, cw, h}
		}
	}
	geom := func(t tile) (labelY, valueY, badgeY float64) {
		labelY = t.y + (t.h-blockH)/2
		valueY = labelY + labelH + 4
		badgeY = labelY + (blockH-badge)/2
		return
	}

	// Exit IP (本机IP while idle): a blue pin badge, the address, and a copy
	// affordance that follows the measured value width.
	t := tiles[0]
	u.cardPlain(c, t.x, t.y, t.w, t.h)
	labelY, valueY, badgeY := geom(t)
	u.homeBadge(c, t.x+padX, badgeY, badge, "pin", th.up)
	ipLabel := tr("本机IP")
	if u.m.connected {
		ipLabel = tr("出口IP")
	}
	u.txt(c, t.x+textX, labelY, t.w-textX-padX, labelH, ipLabel, u.f.f8, th.dim)
	ip := u.displayIP()
	if ip == "" {
		u.txt(c, t.x+textX, valueY, t.w-textX-padX, valueH, "—", valueFont, th.faint)
	} else {
		u.txt(c, t.x+textX, valueY, t.w-textX-padX-30, valueH, ip, valueFont, th.text)
		ipW := float64(u.measure(c, ip, valueFont)) / u.k
		cx := t.x + textX + ipW + 8
		if cx > t.x+t.w-30 {
			cx = t.x + t.w - 30
		}
		u.iconButton(c, cx, valueY+(valueH-22)/2, 22, "copyip", "copy", true)
	}

	// Country / region: the flag when known, a cyan globe before the first geo
	// answer. No osRegionCC() fallback — the Windows UI locale is not the
	// machine's location, and using it painted a foreign flag on every launch.
	t = tiles[1]
	u.cardPlain(c, t.x, t.y, t.w, t.h)
	labelY, valueY, badgeY = geom(t)
	cc, _ := u.displayGeo()
	if cc == "" {
		u.homeBadge(c, t.x+padX, badgeY, badge, "globe", th.accent2)
	} else {
		fh := badge * 0.675
		u.flagChip(c, t.x+padX, badgeY+(badge-fh)/2, badge, fh, cc)
	}
	u.txt(c, t.x+textX, labelY, t.w-textX-padX, labelH, tr("国家/地区"), u.f.f8, th.dim)
	if cc == "" {
		label := tr("—")
		if !u.m.connected {
			label = tr("本机")
		}
		u.txt(c, t.x+textX, valueY, t.w-textX-padX, valueH, label, valueFont, th.faint)
	} else {
		u.txt(c, t.x+textX, valueY, t.w-textX-padX, valueH, regionLabel(cc), valueFont, th.text)
	}

	// Latency: an amber clock badge, the number and its unit once connected, a
	// placeholder until the first sample, an honest dash while idle.
	t = tiles[2]
	u.cardPlain(c, t.x, t.y, t.w, t.h)
	labelY, valueY, badgeY = geom(t)
	u.homeBadge(c, t.x+padX, badgeY, badge, "clock", th.warn)
	u.txt(c, t.x+textX, labelY, t.w-textX-padX, labelH, tr("延迟"), u.f.f8, th.dim)
	ms := u.m.latency
	switch {
	case u.m.connected && ms > 0:
		num := itoa(ms)
		u.txt(c, t.x+textX, valueY, 110, valueH, num, valueFont, th.text)
		u.txt(c, t.x+textX+u.textW(num, 15)+6, valueY+valueH-19, 40, 18, "ms", u.f.f8, th.dim)
	case u.m.connected:
		u.txt(c, t.x+textX, valueY+2, t.w-textX-padX, valueH, tr("检测中…"), u.f.f13, th.faint)
	default:
		u.txt(c, t.x+textX, valueY, t.w-textX-padX, valueH, "—", valueFont, th.faint)
	}
}

// homeBadge is the round tinted icon at the head of an info tile: a soft disc of
// the tile's accent, a faint rim, and the glyph centred inside. size is the
// diameter, so the three tiles share one metric whatever the leading element is.
func (u *natUI) homeBadge(c *walk.Canvas, x, y, size float64, kind string, col walk.Color) {
	u.circleFill(c, mix(col, th.card, 0.86), x+size/2, y+size/2, size/2)
	u.circleStrokeW(c, mix(col, th.card, 0.60), x+size/2, y+size/2, size/2-0.5, 1)
	u.icon(c, kind, x+size*0.27, y+size*0.27, size*0.46, col)
}

// paintTrafficCard fills the remainder below the info row. Its height is whatever
// the fixed hero/info budget leaves, so it can never push the connect disc or the
// exit-IP row upward. Inside, the head and the chart/stats body come first; the
// application-share band only appears when a live session has classified bytes
// AND the remainder is tall enough — otherwise the chart keeps the whole space.
func (u *natUI) paintTrafficCard(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	u.cardPlain(c, x, y, w, h)
	pad := g.pad
	u.paintTrafficHead(c, x+pad, y+pad, w-2*pad, g.headH, g)

	bodyX := x + pad
	bodyW := w - 2*pad
	if g.statsRow {
		// Short layout: chart on top, the three stat tiles in a row beneath it.
		statsH := 78.0
		chartH := g.bodyH - statsH - 10
		if chartH < 50 {
			chartH = 50
			statsH = g.bodyH - chartH - 10
			if statsH < 40 {
				statsH = 40
			}
		}
		u.paintTrafficChart(c, bodyX, g.bodyY, bodyW, chartH, g)
		u.paintTrafficStatsRow(c, bodyX, g.bodyY+chartH+10, bodyW, statsH, g)
	} else {
		chartW := bodyW - g.statsW - 18
		u.paintTrafficChart(c, bodyX, g.bodyY, chartW, g.bodyH, g)
		u.paintTrafficStatsColumn(c, bodyX+chartW+18, g.bodyY, g.statsW, g.bodyH, g)
	}
	if g.showShare {
		u.paintTrafficShare(c, bodyX, g.shareY, bodyW, g.shareH, g)
	}
}

// paintTrafficHead is the panel's title row: title, a pulsing "live" badge while
// connected, the down/up legend, and the time-window chip pinned to the right.
func (u *natUI) paintTrafficHead(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	title := tr("实时流量")
	u.txt(c, x, y, 150, h, title, u.f.f13b, th.text)
	tx := x + float64(u.measure(c, title, u.f.f13b))/u.k + 14

	wlabel := tr("最近 60 秒")
	ww := float64(u.measure(c, wlabel, u.f.f8))/u.k + 22
	wr := u.r(x+w-ww, y+(h-22)/2, ww, 22)

	if u.m.connected {
		lw := 54.0
		lr := u.r(tx, y+(h-22)/2, lw, 22)
		u.fillRound(c, mix(th.ok, th.card, 0.88), lr, pillRad(22))
		u.strokeRound(c, mix(th.ok, th.card, 0.62), lr, pillRad(22))
		u.statusDot(c, tx+13, y+h/2, 3, th.ok2)
		u.txt(c, tx+21, y+(h-18)/2, lw-26, 18, tr("实时"), u.f.f8, th.ok2)
		tx += lw + 16
	}
	// Legend, only while it fits clear of the window chip.
	for _, lg := range []struct {
		label string
		col   walk.Color
	}{{tr("下载"), th.ok2}, {tr("上传"), th.up}} {
		lw := 14 + float64(u.measure(c, lg.label, u.f.f8))/u.k + 16
		if tx+lw > x+w-ww-12 {
			break
		}
		u.fillRound(c, lg.col, u.r(tx, y+h/2-4.5, 9, 9), 3)
		u.txt(c, tx+14, y+(h-18)/2, lw, 18, lg.label, u.f.f8, th.dim)
		tx += lw
	}
	u.fillRound(c, th.inset, wr, pillRad(22))
	u.strokeRound(c, th.line2, wr, pillRad(22))
	u.textC(c, wlabel, u.f.f8, th.faint, wr)
}

// paintTrafficChart is the smoothed down/up area chart with a labelled gridline
// axis, mirroring the reference: green download beneath blue upload, a bright
// endpoint dot on each, and round-number MB/s / KB/s gridlines. The window is the
// last 30 samples (≈60s at the 2s poll cadence), so the "最近 60 秒" chip is honest.
func (u *natUI) paintTrafficChart(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	dS := lastN(u.m.downRates, 30)
	uS := lastN(u.m.upRates, 30)
	peak := nicePeak(maxSeries(dS, uS))
	padL, padR, padT, padB := 48.0, 8.0, 6.0, 4.0
	if g.compactH {
		padL = 40
	}
	// A fixed gutter clips wide axis labels; size it to the widest one.
	for _, f := range []float64{0, 0.5, 1} {
		if lw := float64(u.measure(c, axisRate(peak, f), u.f.fmono))/u.k + 12; lw > padL {
			padL = lw
		}
	}
	plotX := x + padL
	plotW := w - padL - padR
	plotY := y + padT
	plotH := h - padT - padB
	if plotW < 24 || plotH < 24 {
		return
	}

	// Gridlines at 0 / ½ / 1 of the peak, dashed, with a right-aligned axis label.
	for _, f := range []float64{0, 0.5, 1} {
		gy := plotY + plotH*(1-f)
		u.dashedHLine(c, plotX, gy, plotW, th.line2)
		u.textR(c, axisRate(peak, f), u.f.fmono, th.faint, u.r(x, gy-8, padL-8, 16))
	}

	base := plotY + plotH
	if len(dS) < 2 && len(uS) < 2 {
		u.textC(c, tr("等待数据"), u.f.f9, th.faint, u.r(plotX, plotY, plotW, plotH))
		return
	}
	// Download area + line (green), then upload (blue) on top.
	if len(dS) > 1 {
		pts := u.curveSamples(plotX, plotY, plotW, plotH, dS, peak, 4)
		u.curveFill(c, pts, base, mix(th.card, th.ok2, 0.20), plotW/float64(len(dS)*4)+0.8)
		u.polylineW(c, th.ok2, pts, 2.2)
		last := pts[len(pts)-1]
		ex, ey := u.ux(last.X), u.uy(last.Y)
		u.circleFill(c, mix(th.ok2, th.card, 0.70), ex, ey, 7)
		u.circleFill(c, th.ok2, ex, ey, 3.6)
	}
	if len(uS) > 1 {
		pts := u.curveSamples(plotX, plotY, plotW, plotH, uS, peak, 4)
		u.curveFill(c, pts, base, mix(th.card, th.up, 0.18), plotW/float64(len(uS)*4)+0.8)
		u.polylineW(c, th.up, pts, 2.0)
		last := pts[len(pts)-1]
		ex, ey := u.ux(last.X), u.uy(last.Y)
		u.circleFill(c, mix(th.up, th.card, 0.70), ex, ey, 6)
		u.circleFill(c, th.up, ex, ey, 3.2)
	}
}

// paintTrafficStatsColumn is the right-hand stack: a download tile, an upload
// tile, and the session-total card. Tile heights adapt to the body; the
// cumulative/peak second row only appears when a tile is tall enough for it.
func (u *natUI) paintTrafficStatsColumn(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	const gap = 8.0
	totalH := 48.0
	tileH := (h - totalH - gap*2) / 2
	if tileH < 46 {
		tileH = 46
	}
	u.paintRateTile(c, x, y, w, tileH, "down", tr("下载"), th.ok2, lastOf(u.m.downRates), u.m.sessionDown, u.m.peakDown)
	u.paintRateTile(c, x, y+tileH+gap, w, tileH, "up", tr("上传"), th.up, lastOf(u.m.upRates), u.m.sessionUp, u.m.peakUp)
	u.paintSessionTotal(c, x, y+2*(tileH+gap), w, totalH)
}

// paintTrafficStatsRow is the short-layout variant: the same three tiles side by
// side beneath the chart.
func (u *natUI) paintTrafficStatsRow(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	const gap = 8.0
	cw := (w - gap*2) / 3
	u.paintRateTile(c, x, y, cw, h, "down", tr("下载"), th.ok2, lastOf(u.m.downRates), u.m.sessionDown, u.m.peakDown)
	u.paintRateTile(c, x+cw+gap, y, cw, h, "up", tr("上传"), th.up, lastOf(u.m.upRates), u.m.sessionUp, u.m.peakUp)
	u.paintSessionTotal(c, x+2*(cw+gap), y, cw, h)
}

// paintRateTile is one direction's stat: an arrow badge, the label, the live rate
// in the direction's colour, and (when tall enough) the cumulative total and the
// session peak beneath it.
func (u *natUI) paintRateTile(c *walk.Canvas, x, y, w, h float64, kind, label string, col walk.Color, rate, total, peak int64) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.inset, box, 13)
	u.strokeRound(c, th.line2, box, 13)
	const pad = 13.0
	bs := 30.0
	showSecond := h >= 74
	blockH := 44.0
	if showSecond {
		blockH += 20
	}
	by := y + (h-blockH)/2
	badgeY := by + (44-bs)/2
	u.fillRound(c, mix(col, th.card, 0.84), u.r(x+pad, badgeY, bs, bs), 9)
	u.icon(c, kind, x+pad+bs*0.24, badgeY+bs*0.24, bs*0.52, col)
	lx := x + pad + bs + 10
	u.txt(c, lx, by, w-(lx-x)-pad, 16, label, u.f.f9, th.dim)
	num, unit := splitRate(speedText(rate))
	u.txt(c, lx, by+17, 130, 26, num, u.f.f16b, col)
	if unit != "" {
		u.txt(c, lx+float64(u.measure(c, num, u.f.f16b))/u.k+5, by+25, 72, 16, unit, u.f.f8, th.dim)
	}
	if showSecond {
		r2y := by + 48
		u.txt(c, x+pad, r2y, (w-2*pad)/2, 14, tr("累计")+" "+byteText(total), u.f.f8, th.faint)
		u.textR(c, tr("峰值")+" "+speedText(peak), u.f.f8, th.faint, u.r(x+w/2, r2y, w/2-pad, 14))
	}
}

// paintSessionTotal is the blue→cyan total card: the run's cumulative bytes from
// the core's /connections counters, labelled distinctly from the live share so
// the two real numbers are never confused.
func (u *natUI) paintSessionTotal(c *walk.Canvas, x, y, w, h float64) {
	box := u.r(x, y, w, h)
	u.fillRound(c, mix(th.accent, th.card, 0.88), box, 13)
	// Horizontal blend toward cyan, inset so the rounded rim stays clean.
	const steps = 20
	ix, iw := x+13, w-26
	if iw > 0 {
		bw := iw / steps
		for i := 0; i < steps; i++ {
			t := float64(i) / (steps - 1)
			u.fillRect(c, mix(mix(th.accent, th.card, 0.88), mix(th.accent2, th.card, 0.90), t),
				u.r(ix+float64(i)*bw, y+2, bw+0.6, h-4))
		}
	}
	u.strokeRound(c, mix(th.accent2, th.card, 0.62), box, 13)
	const pad = 14.0
	u.txt(c, x+pad, y+(h-18)/2, w*0.55, 18, tr("本次会话总流量"), u.f.f9, th.dim)
	num, unit := splitRate(byteText(u.m.sessionUp + u.m.sessionDown))
	numW := float64(u.measure(c, num, u.f.f15b)) / u.k
	unitW := float64(u.measure(c, unit, u.f.f8)) / u.k
	rx0 := x + w - pad - numW - unitW - 6
	u.txt(c, rx0, y+(h-22)/2, numW+4, 22, num, u.f.f15b, th.accent2)
	u.txt(c, rx0+numW+6, y+(h-16)/2, unitW+4, 16, unit, u.f.f8, th.faint)
}

// paintTrafficShare is the application-category band: a dashed separator, a
// section title, then the donut (when there is room) beside the per-category
// bars. Every byte here is classified from the core's live connection table —
// nothing is invented, and a zero total hides the whole band upstream.
func (u *natUI) paintTrafficShare(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	u.dashedHLine(c, x, y, w, th.line)
	titleY := y + 8
	u.txt(c, x, titleY, w, 16, tr("流量占比 · 按应用类别"), u.f.f9, th.dim)
	rowY := titleY + 22
	rowH := h - (rowY - y)
	if rowH < 40 {
		rowH = 40
	}
	if g.showDonut {
		donutW := 120.0
		u.paintDonut(c, x+donutW/2, rowY+rowH/2, 44)
		rx := x + donutW + 20
		u.paintShareRows(c, rx, rowY, w-donutW-20, rowH, g)
	} else {
		u.paintShareRows(c, x, rowY, w, rowH, g)
	}
}

// paintShareRows draws the five category bars: swatch, name, proportional bar,
// percent, and byte size. The size column drops out on the narrowest layouts.
func (u *natUI) paintShareRows(c *walk.Canvas, x, y, w, h float64, g homeGeo) {
	total := u.m.shareTotal
	if total <= 0 {
		return
	}
	cats := u.shareCats()
	rh := h / float64(len(cats))
	nw := 78.0
	if g.compactW {
		nw = 64
	}
	for i, cat := range cats {
		ry := y + float64(i)*rh
		cy := ry + rh/2
		pct := float64(cat.bytes) / float64(total) * 100
		u.fillRound(c, cat.col, u.r(x, cy-4.5, 9, 9), 3)
		u.txt(c, x+16, ry, nw, rh, cat.label, u.f.f8, th.dim)
		barX := x + 16 + nw + 8
		pcW, szW := 40.0, 70.0
		barW := w - (barX - x) - pcW - szW - 16
		if barW < 24 {
			barW = 24
			szW = 0
		}
		u.fillRound(c, th.inset, u.r(barX, cy-3, barW, 6), 3)
		if pct > 0 {
			fw := barW * pct / 100
			if fw < 3 {
				fw = 3
			}
			u.fillRound(c, cat.col, u.r(barX, cy-3, fw, 6), 3)
		}
		u.textR(c, fmt.Sprintf("%.0f%%", pct), u.f.f8, th.text, u.r(barX+barW+8, ry, pcW, rh))
		if szW > 0 {
			u.textR(c, byteText(cat.bytes), u.f.f8, th.faint, u.r(x+w-szW, ry, szW, rh))
		}
	}
}

// paintDonut is the category ring: a recessed track with one coloured arc per
// category (small gaps between segments) and the session's classified total in
// the centre. Segments start at 12 o'clock and sweep clockwise.
func (u *natUI) paintDonut(c *walk.Canvas, cx, cy, r float64) {
	total := u.m.shareTotal
	if total <= 0 {
		return
	}
	width := r * 0.30
	u.ring(c, th.inset, th.card, cx, cy, r, width)
	start := -90.0
	for _, cat := range u.shareCats() {
		if cat.bytes <= 0 {
			continue
		}
		sweep := float64(cat.bytes) / float64(total) * 360
		a1, a2 := start+1.5, start+sweep-1.5
		if a2 > a1 {
			u.arcW(c, cat.col, cx, cy, r-width/2, width, a1, a2)
		}
		start += sweep
	}
	u.textC(c, fmt.Sprintf("%.2f", float64(total)/(1<<30)), u.f.f13b, th.text, u.r(cx-r, cy-13, 2*r, 16))
	u.textC(c, tr("GB 总量"), u.f.f8, th.faint, u.r(cx-r, cy+3, 2*r, 12))
}

// shareCat is one application category's label, colour and classified bytes.
type shareCat struct {
	label string
	col   walk.Color
	bytes int64
}

// shareCats pairs the five category slots with their display label and colour.
// The order and hues match the reference legend so the donut, bars and chart
// read as one system.
func (u *natUI) shareCats() []shareCat {
	return []shareCat{
		{tr("流媒体视频"), th.ok2, u.m.shareBytes[shareStream]},
		{tr("网页浏览"), th.up, u.m.shareBytes[shareWeb]},
		{tr("文件传输"), th.accent2, u.m.shareBytes[shareFile]},
		{tr("游戏加速"), th.warn, u.m.shareBytes[shareGame]},
		{tr("其他"), th.mag, u.m.shareBytes[shareOther]},
	}
}

// dashedHLine is the reference's dashed separator (4 on, 5 off), drawn as short
// fills because GDI+ has no dash style on a cosmetic pen here.
func (u *natUI) dashedHLine(c *walk.Canvas, x, y, w float64, col walk.Color) {
	for dx := 0.0; dx < w; dx += 9 {
		seg := 4.0
		if dx+seg > w {
			seg = w - dx
		}
		u.fillRect(c, col, u.r(x+dx, y, seg, 1))
	}
}
