//go:build windows

package app

import (
	"github.com/lxn/walk"

	"vegsh/internal/core"
)

// paintSetConnection holds the way the host is captured (a dropdown now, not
// chips), the mixed port, LAN sharing, the tunnel family and the connect-time
// availability switch. Everything else the old card carried (API port, MTU,
// timeout, DNS leak protection) is internalized in normalize and no longer
// drawn at all.
func (u *natUI) paintSetConnection(c *walk.Canvas, x, y, w float64) {
	cy := u.card(c, x, y, w, u.setConnHeight(), tr("连接与接管"))
	s := u.m.set
	u.captureRow(c, x, cy, w)
	u.rowEdit(c, x, cy+52, w, "set:mixedport", tr("本地代理端口"),
		itoa(int64(s.MixedPort)), itoa(int64(core.DefaultMixedPort)))
	// One real capability, one switch: allow-lan widens the listener to "*" so
	// other devices can use this machine's IP:port. "LAN sharing" is the same
	// thing, so the label names both rather than faking a second toggle.
	// Spell out the exact address other devices must use. "127.0.0.1:7890" is
	// the single most common way this feature looks broken: on a phone that
	// loopback is the phone itself, and 7890 is another client's default port.
	lanAddr := "本机IP"
	if ip := u.m.localLan; ip != "" {
		lanAddr = ip
	}
	u.rowToggle(c, x, cy+104, w, "set:allowlan", tr("允许局域网访问（局域网共享）"),
		trf("其它设备填 %s:%d（HTTP 与 SOCKS5 同端口）", lanAddr, s.MixedPort), s.AllowLan, true)
	// Optional HTTP/SOCKS credentials, drawn only while sharing is on. Both
	// empty is the default and means the listener stays open to the LAN;
	// filling both makes mihomo demand them. Hiding the rows when sharing is
	// off keeps a password field from sitting on a page where it does nothing.
	//
	// familyY is the family row's top: it follows the credential block when
	// sharing is on, and the availability switch below it follows the family.
	familyY := cy + 158
	if s.AllowLan {
		u.rowEdit(c, x, cy+156, w, "set:lanuser", tr("共享认证用户名"),
			s.LanUser, tr("留空表示不验证"))
		u.rowEdit(c, x, cy+208, w, "set:lanpass", tr("共享认证密码"),
			maskPassword(s.LanPass), tr("留空表示不验证"))
		// One line that states the effective state, so "filled in one box" is
		// not silently indistinguishable from "protected".
		hintCol := th.dim
		if (s.LanUser == "") != (s.LanPass == "") {
			hintCol = th.warn
		}
		u.txt(c, x+16, cy+246, w-32, 16, lanAuthHint(s), u.f.f8, hintCol)
		familyY = cy + 276
	}
	u.familyRow(c, x, familyY, w)
	// The availability gate: the connect-time round-trip + throughput probe and
	// the speed floors that retire a node for measuring slowly. Off makes the
	// connect go straight at the chosen node, which is the only way onto a node
	// the gate would otherwise reject.
	availSub := tr("连接前实测吞吐，过慢的节点会被跳过")
	if !s.AvailabilityCheck {
		availSub = tr("已关闭：直接连接，不检测速度与可用性")
	}
	u.rowToggle(c, x, familyY+54, w, "set:availability", tr("连接时验证节点可用性"),
		availSub, s.AvailabilityCheck, true)
	// The data-plane guardian: the background health guard may repair a live
	// session when the data plane stops carrying traffic. Connectivity probes
	// continue once a second even when repair is off. Grouped with the
	// availability gate because both concern whether the tunnel carries traffic.
	guardSub := tr("连接后每秒探测数据面，失效时自动修复")
	if !s.AutoRepair {
		guardSub = tr("已关闭：仍每秒检测 Google 连通性，不自动修复，失效需手动重连")
	}
	u.rowToggle(c, x, familyY+106, w, "set:dataguard", tr("数据面守护"),
		guardSub, s.AutoRepair, true)
}

// captureRow is the capture-mode dropdown: system proxy or TUN device.
func (u *natUI) captureRow(c *walk.Canvas, x, y, w float64) {
	u.txt(c, x+16, y+8, w-270, 20, tr("连接方式"), u.f.f10, th.text)
	box := u.r(x+w-16-228, y+4, 228, 30)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:capture" {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	u.textL(c, captureLabel(u.m.set.CaptureMode), u.f.f10, th.text, u.r(x+w-16-228+10, y+4, 192, 30))
	u.icon(c, "chevron", x+w-16-22, y+4+9, 12, th.faint)
	u.addSpot("drop:capture", box, true)
}

func captureLabel(m string) string {
	if m == captureTun {
		return tr("TUN 虚拟网卡")
	}
	return tr("系统代理")
}

// paintCapturePopup lists the two capture modes with what each one actually
// covers, because "which programs does this catch" is the question the choice
// really answers.
func (u *natUI) paintCapturePopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = 48.0
		pad  = 6.0
	)
	items := []struct{ mode, label, hint string }{
		{captureProxy, tr("系统代理"), tr("仅接管使用系统代理的程序")},
		{captureTun, tr("TUN 虚拟网卡"), tr("全机接管 · 需管理员权限")},
	}
	ph := pad*2 + float64(len(items))*rowH
	py := popupBelow(ay, ah, ph)
	box := u.r(ax, py, aw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	cur := u.m.set.CaptureMode
	for i, it := range items {
		ry := py + pad + float64(i)*rowH
		id := "pickcapture:" + it.mode
		r := u.r(ax+6, ry, aw-12, rowH)
		if u.m.hover == id {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		col := th.text
		if cur == it.mode {
			col = th.accent
		}
		u.txt(c, ax+16, ry+6, aw-44, 20, it.label, u.f.f10, col)
		u.txt(c, ax+16, ry+26, aw-44, 16, it.hint, u.f.f8, th.faint)
		if cur == it.mode {
			u.statusDot(c, ax+aw-24, ry+rowH/2, 3.5, th.accent)
		}
		u.addSpot(id, r, true)
	}
}

// familyV6OK is the live capability gate for the family selector. Stacked
// exits are v4-only; subscription mode has no WARP tunnel so the imported node
// decides (the selector stays open); otherwise the base protocol's inner MTU
// decides.
func (u *natUI) familyV6OK() bool {
	if u.m.psiphon || u.m.openvpn {
		return false
	}
	if u.m.set.ConnMode == "subscription" {
		return true
	}
	return protoV6Capable(u.m.proto)
}

// familyRow is the address-family dropdown. A configuration that cannot carry
// v6 disables it outright (the renderer would clamp the value anyway), with the
// reason written where the choice would be.
func (u *natUI) familyRow(c *walk.Canvas, x, y, w float64) {
	ok := u.familyV6OK()
	u.txt(c, x+16, y+2, w-270, 18, tr("IPv6 协议"), u.f.f10, th.text)
	sub := ""
	switch {
	case u.m.psiphon || u.m.openvpn:
		sub = tr("叠加出口仅支持 IPv4")
	case !ok:
		sub = tr("当前协议仅支持 IPv4")
	case u.m.set.ConnMode == "subscription":
		sub = tr("订阅节点需自身支持 IPv6")
	}
	if sub != "" {
		u.txt(c, x+16, y+20, w-270, 14, sub, u.f.f8, th.faint)
	}
	u.paintFamilyDropdown(c, x+w-16-228, y+4, 228, 30, ok)
}

func (u *natUI) paintFamilyDropdown(c *walk.Canvas, x, y, w, h float64, enabled bool) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:family" && enabled {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	col := th.text
	if !enabled {
		col = th.faint
	}
	u.textL(c, familyLabel(u.m.set.IPFamily), u.f.f10, col, u.r(x+10, y, w-36, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:family", box, enabled)
}

// familyLabel is the user-facing name of a tunnel family.
func familyLabel(f string) string {
	switch f {
	case famV6:
		return tr("仅 IPv6")
	case famBoth:
		return tr("IPv4 + IPv6（双栈）")
	default:
		return tr("仅 IPv4")
	}
}

// paintFamilyPopup lists the three families. The v6 rows are inert for a
// protocol whose inner MTU cannot carry v6.
func (u *natUI) paintFamilyPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = 36.0
		pad  = 6.0
	)
	items := []string{famV4, famV6, famBoth}
	ph := pad*2 + float64(len(items))*rowH
	py := popupBelow(ay, ah, ph)
	box := u.r(ax, py, aw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	cur := u.m.set.IPFamily
	v6ok := u.familyV6OK()
	noV6 := tr("协议不支持")
	if u.m.psiphon || u.m.openvpn {
		noV6 = tr("出口仅 IPv4")
	}
	for i, f := range items {
		ry := py + pad + float64(i)*rowH
		id := "pickfamily:" + f
		r := u.r(ax+6, ry, aw-12, rowH)
		enabled := f == famV4 || v6ok
		if u.m.hover == id && enabled {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		col := th.text
		if cur == f {
			col = th.accent
		} else if !enabled {
			col = th.faint
		}
		tw := aw - 40
		if !enabled {
			tw = aw - 130
		}
		u.txt(c, ax+16, ry+8, tw, 20, familyLabel(f), u.f.f10, col)
		if !enabled {
			u.txt(c, ax+aw-110, ry+10, 94, 18, noV6, u.f.f8, th.faint)
		} else if cur == f {
			u.statusDot(c, ax+aw-24, ry+rowH/2, 3.5, th.accent)
		}
		u.addSpot(id, r, enabled)
	}
}
