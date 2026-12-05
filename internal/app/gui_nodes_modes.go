//go:build windows

package app

import (
	"strings"

	"github.com/lxn/walk"
)

// Mode page, matching the approved two-card + table design. The top row carries
// search / latency-test / add; below it a "connection mode" card (dropdown +
// protocol chips) sits beside a "current node" card; then a filter + sort row;
// then one scrolling table of real measured nodes for whichever mode is active.
// Every number shown is observed on this machine, never a catalogue entry.
func (u *natUI) paintNodes(c *walk.Canvas) {
	x, y := u.contentX(), shellBodyY
	w := u.contentW()
	sub := u.m.set.ConnMode == "subscription"

	u.paintModeTopBar(c, x, w, sub)

	gap := 16.0
	lw := (w - gap) * 0.52
	rw := w - gap - lw
	cardH := u.modeConnCardH(lw, sub)
	u.paintModeConnCard(c, x, y, lw, cardH, sub)
	u.paintModeNodeCard(c, x+lw+gap, y, rw, cardH, sub)

	rowY := y + cardH + 14
	u.paintModeFilterRow(c, x, rowY, w, sub)

	tableY := rowY + modeTableGap
	// The table ends at the body bottom. It used to be forced to a 160px
	// minimum, which on a short window pushed the card (and the footer inside
	// it) past the viewport: the last rows and the 共 N 个节点 line were simply
	// not on screen, which read as "the list did not load completely". The
	// card now shrinks with the window instead, and the table keeps exactly
	// the rows that fit inside it.
	tableH := u.bodyBottom() - tableY
	if tableH < modeTableMinH {
		tableH = modeTableMinH
	}
	u.cardPlain(c, x, tableY, w, tableH)
	u.paintModeTable(c, x, tableY, w, tableH, sub)
}

// paintModeTopBar shares the page-head row: search on the left of the group,
// then the latency test, then (subscription only) the blue add button.
func (u *natUI) paintModeTopBar(c *walk.Canvas, x, w float64, sub bool) {
	const h = 34.0
	yy := 20.0
	right := x + w
	const addW, delayW, searchW = 76.0, 92.0, 250.0
	ax := right
	if sub {
		ax = right - addW
		u.button(c, ax, yy, addW, h, "drop:addmenu", tr("+ 添加"), true, true)
	}
	dx := ax - 8 - delayW
	delayID := "rescannow"
	if sub {
		delayID = "subdelay"
	}
	// While a test runs the same button stops it: a sweep can take a minute or
	// two and used to have no way out except waiting. It stays enabled (the
	// busy flag is exactly what makes it a stop button) but is locked out
	// while a connect/disconnect is in flight, which owns the session.
	delayLabel := tr("延迟测试")
	delayEnabled := !u.m.working && !u.m.connecting
	if u.endpointTestBusy() {
		delayLabel = tr("停止测试")
	}
	u.button(c, dx, yy, delayW, h, delayID, delayLabel, false, delayEnabled)
	sx := dx - 8 - searchW
	u.inputBox(c, sx, yy, searchW, h, "nodesearch", u.m.nodeSearch, tr("搜索节点 / 国家 / IP"))
	if u.m.nodeSearch != "" {
		u.icon(c, "close", sx+searchW-26, yy+10, 14, th.dim)
		u.addSpot("nodesearch:clear", u.r(sx+searchW-32, yy+4, 26, 26), true)
	} else {
		u.icon(c, "search", sx+searchW-26, yy+9, 16, th.faint)
	}
	// Subscription mode adds the source selector left of the search box; it
	// opens the manager (import / edit / delete / switch).
	if sub {
		u.paintSubPill(c, x, w)
	}
}

// modeProtos is the chip order in the connection-mode card.
var modeProtos = []string{protoWG, protoAWG, protoWWarp, protoMASQUE, protoMASQUEH2, protoMASQUEMASQUE}

func modeProtoChip(p string) string {
	switch p {
	case protoWG:
		return "WireGuard"
	case protoAWG:
		return "AWG"
	case protoWWarp:
		return "GOOL"
	case protoMASQUE:
		return "MASQUE"
	case protoMASQUEH2:
		return "MASQUE-H2"
	case protoMASQUEMASQUE:
		return "MASQUE-MM"
	}
	return strings.ToUpper(p)
}

// modeConnCardH grows with the number of protocol-chip rows so narrow windows
// wrap the chips instead of clipping them.
func (u *natUI) modeConnCardH(w float64, sub bool) float64 {
	if sub {
		return 124
	}
	inner := w - 32
	rows, cx := 1, 0.0
	for _, p := range modeProtos {
		cw := chipWidth(modeProtoChip(p)) + 6
		if cx+cw > inner && cx > 0 {
			rows++
			cx = 0
		}
		cx += cw
	}
	return 124 + float64(rows)*34
}

func (u *natUI) paintModeConnCard(c *walk.Canvas, x, y, w, h float64, sub bool) {
	u.cardPlain(c, x, y, w, h)
	u.txt(c, x+16, y+12, w-32, 16, tr("连接模式"), u.f.f8, th.dim)

	bx, by, bw, bh := x+16, y+34, w-32, 56.0
	box := u.r(bx, by, bw, bh)
	// A protocol change re-renders the WARP tunnel, so a running sweep locks
	// it. A subscription test doesn't touch it.
	locked := u.rescanBusy.Load()
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:connmode" && !locked {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	} else {
		u.strokeRound(c, th.line, box, ctrlRadius)
	}
	is := 34.0
	ix, iy := bx+12, by+(bh-is)/2
	u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(ix, iy, is, is), 9)
	if sub {
		u.icon(c, "list", ix+is*0.24, iy+is*0.24, is*0.52, th.accent2)
	} else {
		u.icon(c, "globe", ix+is*0.24, iy+is*0.24, is*0.52, th.accent2)
	}
	tx := ix + is + 12
	title, subtitle := tr("WARP 模式"), tr("Cloudflare · WARP / MASQUE 隧道")
	if sub {
		title, subtitle = tr("订阅模式"), tr("Subscription · 前置节点 + 可选出口")
	}
	u.txt(c, tx, by+9, bw-(tx-bx)-40, 20, title, u.f.f10b, th.text)
	u.txt(c, tx, by+30, bw-(tx-bx)-40, 16, subtitle, u.f.f8, th.dim)
	u.icon(c, "chevron", bx+bw-28, by+bh/2-6, 13, th.faint)
	if !locked {
		u.addSpot("drop:connmode", box, true)
	}

	desc := tr("直连 Cloudflare WARP 隧道，支持多种隧道协议与节点选择。")
	if sub {
		desc = tr("前置节点来自导入的订阅，可叠加 OpenVPN / Psiphon 出口链。")
	}
	u.txt(c, x+16, by+bh+10, w-32, 16, desc, u.f.f8, th.faint)

	if !sub {
		cx, cy := x+16, y+122
		for _, p := range modeProtos {
			cw := chipWidth(modeProtoChip(p))
			if cx+cw > x+w-16 && cx > x+16 {
				cx = x + 16
				cy += 34
			}
			u.chipAt(c, "proto:"+p, modeProtoChip(p), cx, cy, u.m.proto == p,
				!locked && !u.m.working && !u.m.connecting)
			cx += cw + 6
		}
	}
}

// modeNodeInfo is the identity shown in the current-node card.
type modeNodeInfo struct {
	name, cc, ip, region, host string
	ms                         int
	hasMS                      bool
}

func (u *natUI) modeCurrentNode(sub bool) modeNodeInfo {
	if sub {
		name, cc, ms, has := u.homeActiveProxy()
		info := modeNodeInfo{name: name, cc: cc, ms: ms, hasMS: has}
		if name == "" {
			info.name = tr("未导入节点")
		}
		for _, p := range u.m.set.CustomProxies {
			if p.Name == name {
				if s, ok := p.Fields["server"].(string); ok {
					info.ip = s
				}
				break
			}
		}
		if cc != "" {
			info.region = regionName(cc)
		}
		return info
	}
	if u.m.pin == "" {
		info := modeNodeInfo{name: tr("自动选择（推荐）"), region: "Anycast", host: "engage.cloudflareclient.com"}
		if u.m.connected {
			info.ip = u.displayIP()
			info.ms = int(u.m.latency)
			info.hasMS = u.m.latency > 0
		}
		return info
	}
	for _, ce := range u.m.endpoints {
		if ce.Endpoint == u.m.pin {
			cc := ce.NodeISO
			if cc == "" {
				cc = ce.Country
			}
			name := ce.Endpoint
			if ce.NodeCity != "" {
				name = ce.NodeCity + " · " + ce.Endpoint
			}
			ms := ce.TunPingMS
			if ms == 0 {
				ms = ce.EpPingMS
			}
			return modeNodeInfo{name: name, cc: cc, ip: ce.IP, region: regionName(cc), ms: int(ms), hasMS: ms > 0}
		}
	}
	return modeNodeInfo{name: u.m.pin}
}

func (u *natUI) paintModeNodeCard(c *walk.Canvas, x, y, w, h float64, sub bool) {
	u.cardPlain(c, x, y, w, h)
	u.txt(c, x+16, y+12, w-110, 16, tr("当前节点"), u.f.f8, th.dim)
	badge, bcol := tr("WARP"), th.ok
	if sub {
		badge, bcol = tr("订阅"), th.accent2
	}
	bw := chipWidth(badge)
	br := u.r(x+w-16-bw, y+10, bw, 20)
	u.fillRound(c, mix(bcol, th.card, 0.85), br, 10)
	u.textC(c, badge, u.f.f8, bcol, br)

	info := u.modeCurrentNode(sub)
	iy := y + 44
	if info.cc != "" {
		u.flagChip(c, x+16, iy, 34, 23, info.cc)
	} else {
		u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(x+16, iy-3, 30, 30), 15)
		u.icon(c, "globe", x+16+7, iy+4, 16, th.accent2)
	}
	nx := x + 16 + 44
	numX := x + w - 16 - 72 - 12 - 64
	u.txt(c, nx, iy-4, w-(nx-x)-110, 22, clipName(info.name), u.f.f13b, th.text)
	subline := strings.TrimSpace(strings.Join([]string{info.ip, info.region, info.host}, "   "))
	u.txt(c, nx, iy+20, numX-10-nx, 16, orDash(subline), u.f.f8, th.dim)

	// Right: big latency, its unit, and the in-use pill.
	pill := u.r(x+w-16-72, iy, 72, 24)
	if u.m.connected {
		u.fillRound(c, th.okSoft, pill, 12)
		u.statusDot(c, x+w-16-72+11, iy+12, 3, th.ok)
		u.textC(c, tr("使用中"), u.f.f8, th.ok, u.r(x+w-16-72+10, iy, 62, 24))
	} else {
		u.fillRound(c, th.inset, pill, 12)
		u.textC(c, tr("未连接"), u.f.f8, th.faint, pill)
	}
	numW := 64.0
	num, ncol := "—", th.faint
	if info.hasMS {
		num, ncol = itoa(int64(info.ms)), homeLatColor(info.ms)
	}
	u.textR(c, num, u.f.f17b, ncol, u.r(numX, iy-6, numW, 26))
	u.textR(c, tr("ms 延迟"), u.f.f8, th.dim, u.r(numX, iy+20, numW, 16))
}
