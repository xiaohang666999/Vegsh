//go:build windows

package app

import (
	"fmt"
	"math"
	"time"

	"github.com/lxn/walk"
)

// homeGeo is one frame's resolved home layout, in design units.
type homeGeo struct {
	cx, x, w float64 // content centre, card-box left and width

	discR   float64
	discCY  float64
	uptimeY float64
	uptimeH float64

	ddX, ddY, ddW, ddH float64

	hintY    float64
	hintH    float64
	showHint bool
	wwarp    bool

	infoY, infoH float64
	badge        float64
	stackInfos   bool

	trafficY, trafficH float64

	// Traffic internals.
	pad, headH     float64
	bodyY, bodyH   float64
	statsW         float64
	statsRow       bool
	showShare      bool
	showDonut      bool
	shareY, shareH float64
	compactH       bool
	compactW       bool
}

// homeLayout resolves the breakpoint table against the live design grid. Home
// shares the 700-tall fit factor with the other pages, so widths read u.dw
// (the grid the content actually lays out on); heights read dh + caption.
func (u *natUI) homeLayout() homeGeo {
	g := homeGeo{}
	fullH := u.dh + capH
	g.compactW = u.dw <= 1280
	g.compactH = fullH <= 680
	shortH := fullH <= 820
	g.wwarp = u.m.proto == protoWWarp

	g.x = u.contentX()
	g.w = u.contentW()
	g.cx = g.x + g.w/2
	// The labelled sidebar keeps the content column wide enough for three info
	// tiles at the supported minimum width; stacking is only a safety net.
	g.stackInfos = g.w < 620

	switch {
	case g.compactH:
		g.discR = 48
	case shortH:
		g.discR = 70
	case g.compactW:
		g.discR = 75
	default:
		g.discR = 86
	}
	switch {
	case g.compactH:
		g.badge, g.infoH = 34, 54
	case shortH:
		g.badge, g.infoH = 40, 66
	default:
		g.badge, g.infoH = 46, 80
	}
	if g.stackInfos {
		g.badge, g.infoH = 40, 64
	}

	heroTop := 50.0
	switch {
	case g.compactH:
		heroTop = 44
	case shortH:
		heroTop = 48
	}
	g.discCY = heroTop + g.discR
	discBottom := g.discCY + g.discR

	g.uptimeH = 26
	g.uptimeY = discBottom + 8
	if g.compactH {
		g.uptimeY = discBottom + 6
	}
	upBottom := g.uptimeY + g.uptimeH

	g.ddH = 44
	switch {
	case g.compactH:
		g.ddH = 38
	case shortH:
		g.ddH = 42
	}
	g.ddW = 400
	if g.stackInfos {
		g.ddW = g.w
	}
	if g.ddW > g.w-24 {
		g.ddW = g.w - 24
	}
	g.ddX = g.cx - g.ddW/2
	g.ddY = upBottom + 16
	if g.compactH {
		g.ddY = upBottom + 10
	}
	ddBottom := g.ddY + g.ddH

	// The hint band is passive on most layouts, but WARP-in-WARP keeps its
	// interactive outer/inner chips here, so that band must survive even the
	// compact heights — those chips are the only place the chain is chosen.
	g.hintH = 26
	g.showHint = g.wwarp || (!shortH && !g.compactH && !g.stackInfos)
	g.hintY = ddBottom + 14
	hintBottom := ddBottom
	if g.showHint {
		hintBottom = g.hintY + g.hintH
	}

	g.infoY = hintBottom + 18
	if g.compactH {
		g.infoY = hintBottom + 12
	}
	infoBottom := g.infoY + g.infoH
	if g.stackInfos {
		infoBottom = g.infoY + g.infoH*3 + 20
	}

	g.trafficY = infoBottom + 18
	if g.compactH {
		g.trafficY = infoBottom + 14
	}
	g.trafficH = u.bodyBottom() - g.trafficY
	if g.trafficH < 120 {
		g.trafficH = 120
	}

	// Traffic internals: head, then the chart/stats body, then the share band.
	g.pad = 16
	if g.compactH {
		g.pad = 12
	}
	g.headH = 30
	const gapHB = 10.0
	g.statsW = 264
	if g.compactW {
		g.statsW = 230
	}
	g.statsRow = g.compactH || g.stackInfos

	availH := g.trafficH - 2*g.pad - g.headH - gapHB
	bodyMin, shareNoDonut, shareDonut := 150.0, 124.0, 150.0
	if g.compactH {
		bodyMin, shareNoDonut = 132, 96
	}
	const shareGap = 10.0
	// Real data only: the share band exists solely when a live session has
	// classified bytes. Otherwise the chart body keeps the whole remainder.
	g.showShare = u.m.connected && u.m.shareTotal > 0 &&
		availH >= bodyMin+shareGap+shareNoDonut && g.trafficH >= 210
	g.showDonut = g.showShare && !g.statsRow && availH >= bodyMin+shareGap+shareDonut
	g.shareH = 0
	if g.showShare {
		g.shareH = shareNoDonut
		if g.showDonut {
			g.shareH = shareDonut
		}
		g.bodyH = availH - shareGap - g.shareH
	} else {
		g.bodyH = availH
	}
	if g.bodyH < 70 {
		g.bodyH = 70
	}
	g.bodyY = g.trafficY + g.pad + g.headH + gapHB
	g.shareY = g.bodyY + g.bodyH + shareGap
	return g
}

func (u *natUI) paintHome(c *walk.Canvas) {
	g := u.homeLayout()
	u.paintConnectButton(c, g.cx, g.discCY, g.discR)
	u.paintHomeUptime(c, g)
	u.paintHomeDropdown(c, g.ddX, g.ddY, g.ddW, g.ddH)
	if g.showHint {
		u.paintHomeHints(c, g)
	}
	u.paintInfoCard(c, g.x, g.infoY, g.w, g.infoH, g)
	u.paintTrafficCard(c, g.x, g.trafficY, g.w, g.trafficH, g)
	// Home has no page head, so the appearance pills live in its top-right.
	u.paintAppearancePills(c, 18)
}

// paintHomeUptime is the large mono session clock on its own line below the
// key. Connected reads the session uptime; connecting reads the attempt's
// elapsed time (mm:ss under an hour) so the wait is measurable; idle keeps the
// slot empty so the vertical rhythm does not jump between states.
func (u *natUI) paintHomeUptime(c *walk.Canvas, g homeGeo) {
	var d time.Duration
	switch {
	case u.m.connected:
		d = sessionUptime(u.m.status)
	case (u.m.connecting || u.m.working) && !u.m.connectAt.IsZero():
		d = time.Since(u.m.connectAt)
	default:
		return
	}
	txt := clockText(d)
	if !u.m.connected && d < time.Hour {
		s := int64(d.Seconds())
		txt = fmt.Sprintf("%02d:%02d", s/60, s%60)
	}
	u.textC(c, txt, u.f.fmonoL, th.dim,
		u.r(g.cx-120, g.uptimeY, 240, g.uptimeH))
}

// paintConnectButton is the focal control: a rounded pointy-top hexagon with a
// vertical state gradient, an outer trace ring with vertex nodes, side bracket
// handles, an inner trace and a top gloss. The state word sits inside under the
// white mark. Motion never rotates: connecting expands two hexagon pulse rings
// and sweeps a scan band top-to-bottom while the brackets breathe; connected
// pulses once per 3.4s and drifts the gloss sideways; idle only breathes halo.
func (u *natUI) paintConnectButton(c *walk.Canvas, cx, cy, r float64) {
	connecting := u.m.connecting || u.m.working
	connected := u.m.connected && !connecting
	winding := connecting && (!u.m.connecting || u.m.cancelling)
	light := th.window.R() >= 128
	t := float64(time.Now().UnixNano()) / 1e9
	// Halo and trace colours blend from the wallpaper actually painted under
	// the key, so no dark disc rims the glow on the aurora/band backgrounds.
	base := u.wallpaperAt(cx, cy+capH)

	from, to, ring := th.hexFrom, th.hexTo, th.accent
	switch {
	case connected:
		from, to, ring = th.connectFrom, th.connectTo, th.ok
	case winding:
		from, to, ring = mix(th.warn, rx(255, 255, 255), 0.28), th.warn, th.warn
	}
	clickable := (!u.m.working || u.m.connecting) && !u.m.cancelling
	R := r
	if u.m.hover == "connect" && clickable {
		R = r * 1.02
	}

	// Halo behind the key, breathing on a state-dependent period.
	glowStr, period, amp := 0.10, 3.6, 0.02
	switch {
	case connected:
		glowStr, amp = 0.16, 0.03
	case winding:
		glowStr, period, amp = 0.12, 2.2, 0.04
	case connecting:
		glowStr, period, amp = 0.14, 2.2, 0.05
	}
	if !light {
		glowStr += 0.06
	}
	glowStr += amp * (0.5 + 0.5*math.Sin(2*math.Pi*t/period))
	u.glowAlpha(c, cx, cy, R+30, R+30, ring, glowStr, 0)

	// Expanding hexagon pulses: two staggered while connecting, one slow once
	// the tunnel is up. Scale + fade only, no rotation anywhere.
	if connecting {
		for _, off := range []float64{0, 1.2} {
			ph := math.Mod(t+off, 2.4) / 2.4
			u.hexStroke(c, mix(base, ring, 0.42*(1-ph)),
				u.hexPoints(cx, cy, R*1.045*(1+0.17*ph), R*0.2), 2)
		}
	} else if connected {
		ph := math.Mod(t, 3.4) / 3.4
		u.hexStroke(c, mix(base, ring, 0.30*(1-ph)),
			u.hexPoints(cx, cy, R*1.045*(1+0.12*ph), R*0.2), 2)
	}

	// Soft hexagon glow hugging the body, then the outer trace ring + nodes.
	u.glowAlpha(c, cx, cy+3, R+12, R+12, to, 0.16, R/(R+12))
	u.hexStroke(c, mix(base, ring, 0.35), u.hexPoints(cx, cy, R*1.15, R*0.22), 1.6)
	nodeA := 0.45
	if connecting {
		nodeA = 0.3 + 0.55*(0.5+0.5*math.Sin(2*math.Pi*t/1.6))
	} else if connected {
		nodeA = 0.6
	}
	for _, v := range hexVerts(cx, cy, R*1.15) {
		u.circleFill(c, mix(base, ring, nodeA), v[0], v[1], 2.4)
	}
	// Side brackets breathe while connecting, steady otherwise.
	brkA := 0.35
	if connecting {
		brkA = 0.35 + 0.6*(0.5+0.5*math.Sin(2*math.Pi*t/1.6))
	} else if connected {
		brkA = 0.6
	}
	brkCol := mix(base, ring, brkA)
	u.hexBracket(c, brkCol, cx, cy, R, -1, 4.5)
	u.hexBracket(c, brkCol, cx, cy, R, 1, 4.5)

	// Body: exact-width gradient rows inside the rounded hexagon.
	main := hexDesign(cx, cy, R, R*0.2)
	u.hexFillGrad(c, main, from, to, cy, R)
	// Top gloss; drifts sideways once connected.
	gx := cx
	if connected {
		gx = cx + 5*math.Sin(2*math.Pi*t/4.5)
	}
	u.softEllipse(c, mix(from, to, 0.28), rx(255, 255, 255), gx, cy-R*0.435, R*0.565, R*0.24, 0.32)
	// Scan band sweeping down while connecting (translation, not rotation).
	if connecting {
		ph := math.Mod(t, 2.2) / 2.2
		e := ph * ph * (3 - 2*ph)
		u.hexScan(c, main, from, to, cy, R, cy-R-30+e*(2*R+60), 30)
	}
	// Rim light + inner trace.
	mid := mix(from, to, 0.5)
	rimA := 0.16
	if light {
		rimA = 0.30
	}
	u.hexStroke(c, mix(mid, rx(255, 255, 255), rimA), u.hexPoints(cx, cy, R, R*0.2), 1.2)
	u.hexStroke(c, mix(mid, rx(255, 255, 255), 0.16), u.hexPoints(cx, cy, R*0.826, R*0.16), 1.2)

	// Mark: white power glyph, white check once the tunnel is up.
	gy := cy - R*0.16
	g := R * 0.56
	if connected {
		u.polylineW(c, rx(255, 255, 255), []walk.Point{
			u.p(cx-0.34*g, gy+0.02*g),
			u.p(cx-0.08*g, gy+0.28*g),
			u.p(cx+0.38*g, gy-0.24*g),
		}, 0.14*g)
	} else {
		u.powerGlyph(c, cx, gy, g, rx(255, 255, 255))
	}

	// State word inside the hexagon, beneath the mark.
	labelY := cy + R*0.30
	labelH := math.Min(20, math.Max(13, R*0.28))
	lf := u.f.f12b
	if r < 60 {
		lf = u.f.f9
	}
	label := tr("连接")
	switch {
	case connected && u.m.proxyLost:
		// The tunnel is up but the host proxy was taken over by another client,
		// so traffic is leaving directly. "已连接" here would be a lie about
		// where the user's packets go.
		label = tr("直连中")
	case connected:
		label = tr("已连接")
	case winding:
		label = tr("断开中")
		if u.m.cancelling {
			label = tr("正在取消")
		}
	case connecting:
		label = tr("连接中")
	}
	u.textC(c, label, lf, rx(255, 255, 255), u.r(cx-R*0.86, labelY, R*1.72, labelH))
	// Hit area is the key's bounding circle plus a small margin. It stays
	// clickable while connecting: that click cancels the attempt.
	u.addSpot("connect", u.r(cx-r-8, cy-r-8, (r+8)*2, (r+8)*2), clickable)
}

// paintHomeDropdown is the wide selector under the disc. In subscription mode it
// is the front-node picker — flag (or the auto bolt) + name + measured latency,
// opening the latency-sorted node list; in WARP mode it is the protocol picker —
// shield + protocol name, opening the six-protocol list. One pill, two meanings,
// both wired to the same business actions the node page already uses.
func (u *natUI) paintHomeDropdown(c *walk.Canvas, x, y, w, h float64) {
	box := u.r(x, y, w, h)
	u.shadowRound(c, box, pillRad(h), shadowTint(), th.window)
	u.fillRound(c, th.card, box, pillRad(h))
	u.strokeRound(c, th.line, box, pillRad(h))
	enabled := !u.m.working && !u.m.connecting
	sub := u.m.set.ConnMode == "subscription"
	hoverID := "drop:proto"
	if sub {
		hoverID = "drop:homenode"
	}
	if u.m.hover == hoverID && enabled {
		u.strokeRound(c, th.accentLine, box, pillRad(h))
	}

	const padX = 16.0
	if sub {
		name, cc, ms, hasMS := u.homeActiveProxy()
		lx := x + padX
		switch {
		case u.m.set.SubAutoSelect:
			bs := h - 16
			u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(lx, y+8, bs, bs), 8)
			u.icon(c, "bolt", lx+bs*0.24, y+8+bs*0.24, bs*0.52, th.accent2)
			lx += bs + 10
		case cc != "":
			u.flagChip(c, lx, y+(h-16)/2, 24, 16, cc)
			lx += 24 + 10
		default:
			u.icon(c, "globe", lx, y+h/2-9, 18, th.accent)
			lx += 18 + 10
		}
		label := tr("自动选择")
		switch {
		case name != "" && u.m.set.SubAutoSelect:
			label = tr("自动 · ") + clipName(name)
		case name != "":
			label = clipName(name)
		case len(u.m.set.CustomProxies) == 0:
			label = tr("订阅节点 · 未导入")
		}
		latW := 0.0
		if hasMS {
			latW = u.textW(itoa(int64(ms))+"ms", 11) + 14
		}
		labelW := w - (lx - x) - latW - 34
		u.textL(c, label, u.f.f13b, th.text, u.r(lx, y, labelW, h))
		if hasMS {
			u.textR(c, itoa(int64(ms))+"ms", u.f.f10b, homeLatColor(ms), u.r(x+w-latW-30, y, latW, h))
		}
		u.icon(c, "chevron", x+w-28, y+h/2-6.5, 13, th.faint)
		u.addSpot("drop:homenode", box, enabled)
		return
	}
	u.icon(c, "shield", x+padX, y+h/2-11, 22, th.accent)
	u.textL(c, protoDisplayName(u.m.proto), u.f.f13b, th.text, u.r(x+padX+32, y, w-padX-66, h))
	u.icon(c, "chevron", x+w-28, y+h/2-6.5, 13, th.faint)
	u.addSpot("drop:proto", box, enabled)
}

// paintHomeHints is the band under the selector. WARP-in-WARP keeps its
// interactive outer/inner chain chips here — the only place the chain is chosen,
// so homeLayout forces this band to survive even the compact heights. Every other
// layout shows read-only state chips summarising the session at a glance.
func (u *natUI) paintHomeHints(c *walk.Canvas, g homeGeo) {
	if g.wwarp {
		u.paintWWarpChips(c, g.cx, g.hintY)
		return
	}
	mode := tr("WARP 模式")
	if u.m.set.ConnMode == "subscription" {
		mode = tr("订阅模式")
	}
	exit := tr("直连")
	if u.m.proton {
		exit = "Proton"
	} else if u.m.openvpn {
		exit = "VPN Gate"
	} else if u.m.psiphon {
		exit = "Psiphon"
	}
	route := tr("已启用")
	switch u.m.set.ProxyMode {
	case modeGlobal:
		route = tr("全局")
	case modeDirect:
		route = tr("直连")
	}
	capture := tr("系统代理")
	if u.m.set.CaptureMode == captureTun {
		capture = "TUN"
	}
	labels := []string{
		mode,
		tr("出口方式") + " " + exit,
		tr("规则分流") + " " + route,
		tr("接管") + " " + capture,
	}
	const gap = 8.0
	total := -gap
	for _, l := range labels {
		total += chipWidth(l) + gap
	}
	x := g.cx - total/2
	if x < g.x {
		x = g.x
	}
	for _, l := range labels {
		x += u.hintChip(c, l, x, g.hintY+1) + gap
	}
}

// hintChip is a passive (non-clickable) state pill: recessed surface, faint
// label, no hit spot. It reads as a caption, not a control.
func (u *natUI) hintChip(c *walk.Canvas, label string, x, y float64) float64 {
	w := chipWidth(label)
	r := u.r(x, y, w, 24)
	u.fillRound(c, th.inset, r, pillRad(24))
	u.strokeRound(c, th.line2, r, pillRad(24))
	u.textC(c, label, u.f.f8, th.dim, r)
	return w
}
