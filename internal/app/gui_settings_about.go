//go:build windows

package app

import (
	"strings"

	"github.com/lxn/walk"

	"vegsh/internal/core"
)

// paintSetExit is the exit and startup card: the two stacked exits with their
// region pickers, then the two startup behaviours. DNS fields are internalized
// in normalize and not drawn anywhere on the page.
func (u *natUI) paintSetExit(c *walk.Canvas, x, y, w float64) {
	cy := u.card(c, x, y, w, setExitH, tr("出口与启动"))
	s := u.m.set

	// Switch and region row share one availability gate (the protocol/mode can
	// stack an exit at all, and the tunnel is not v6-only), but the picker
	// ignores the switch itself: choosing the country for an exit that is
	// currently off is how the page is normally filled in (pick the region,
	// then turn the exit on), and the saved choice is only read when a session
	// stacks that exit. Disabling it with the switch made a prefilled page look
	// broken — the region could not be changed until the exit was enabled.
	v6OK := u.exitV6OK()
	psiOK := u.exitAvailable()
	psiSub := tr("先连基础协议，再叠加 Psiphon 出口")
	if !v6OK {
		psiSub = tr("仅 IPv6 下不可用：Psiphon 服务器经 IPv4 出网")
	} else if !u.exitOK() {
		psiSub = tr("链式协议（双层隧道）下不可叠加 Psiphon")
	}
	u.rowToggle(c, x, cy, w, "psiphon", tr("Psiphon 出口"), psiSub, u.m.psiphon, psiOK)
	u.txt(c, x+16, cy+56, 120, 20, tr("出口地区"), u.f.f10, th.text)
	ax, ay, aw, ah := u.regionAnchor()
	u.paintRegionDropdownSmall(c, ax, ay, aw, ah, psiOK)

	// V2: the same two-axis shape, but the exit is a VPN Gate relay rendered as
	// mihomo's own openvpn outbound. It is IPv4 end to end, so an IPv6-only
	// tunnel disables it outright.
	ovpnOK := u.vpnExitAvailable()
	ovpnSub := tr("经 VPN Gate 公共节点出站（仅 IPv4）")
	if !ovpnOK {
		switch {
		case !v6OK:
			ovpnSub = tr("仅 IPv6 下不可用：VPN Gate 中继只有 IPv4")
		case !u.exitOK():
			ovpnSub = tr("链式协议（双层隧道）下不可叠加 OpenVPN")
		default:
			ovpnSub = tr("当前核心不支持 OpenVPN 出站")
		}
	}
	u.rowToggle(c, x, cy+104, w, "openvpn", tr("OpenVPN 出口"), ovpnSub, u.m.openvpn, ovpnOK)
	u.txt(c, x+16, cy+160, 120, 20, tr("出口地区"), u.f.f10, th.text)
	vx, vy, vw, vh := u.openvpnRegionAnchor()
	// Same rule for the VPN Gate picker: it also needs a core that can parse
	// the openvpn outbound the list, probe and connect all go through, but it
	// does not need the OpenVPN switch to be on.
	u.paintOpenVPNRegionDropdownSmall(c, vx, vy, vw, vh, ovpnOK)

	// V3: a Proton free WireGuard entry chained behind the base protocol. The
	// account row registers (or refreshes) the guest account in place — the
	// registration's human-verification challenge opens the in-app dialog.
	protonOK := u.protonExitAvailable()
	protonSub := tr("经 Proton 免费节点出站（仅 IPv4）")
	if !protonOK {
		switch {
		case !v6OK:
			protonSub = tr("仅 IPv6 下不可用：Proton 免费节点只有 IPv4")
		case !u.exitOK():
			protonSub = tr("链式协议（双层隧道）下不可叠加 Proton")
		default:
			protonSub = tr("当前核心不支持 Proton 链式出口")
		}
	}
	u.rowToggle(c, x, cy+208, w, "proton", tr("Proton VPN 出口"), protonSub, u.m.proton, protonOK)
	u.txt(c, x+16, cy+264, 120, 20, tr("出口地区"), u.f.f10, th.text)
	px, py, pw, ph := u.protonRegionAnchor()
	u.paintProtonRegionDropdownSmall(c, px, py, pw, ph, protonOK)

	// The account row: status on the left, one action on the right. The
	// register/refresh work runs off-thread; a human-verification challenge
	// raises the WebView2 dialog and the pipeline resumes when the user
	// finishes it.
	u.txt(c, x+16, cy+313, 180, 18, tr("Proton 账号"), u.f.f10, th.text)
	u.txt(c, x+16, cy+333, w-140, 14, protonStoreStatus(), u.f.f8, th.dim)
	acctLabel := tr("注册")
	if protonAccountFresh(loadProtonStore().Account) {
		acctLabel = tr("刷新账号")
	}
	u.button(c, x+w-16-96, cy+316, 96, 26, "protonreg", acctLabel, false, !u.m.working)

	u.rowToggle(c, x, cy+366, w, "set:autostart", tr("开机自动启动"),
		tr("写入当前用户的启动项"), s.AutoStart, true)
	u.rowToggle(c, x, cy+420, w, "set:autoconnect", tr("启动后自动连接"),
		tr("程序启动即连接上次的协议"), s.AutoConnect, true)

	switch {
	case s.CaptureMode == captureTun && !core.IsElevated():
		u.txt(c, x+16, cy+474, w-32, 18, tr("TUN 需要管理员权限：请以管理员身份重新运行"), u.f.f9, th.warn)
	case u.m.setDirty:
		u.txt(c, x+16, cy+474, w-32, 18, tr("有改动：重新连接后生效"), u.f.f9, th.warn)
	default:
		u.txt(c, x+16, cy+474, w-32, 18, tr("端口、地址族与接管方式在下次连接时生效"), u.f.f8, th.faint)
	}
}

// aboutLink is one clickable row of the link card: the label the user reads and
// the address the row opens. Every row is an upstream open-source project the
// client is built on — the card never names this project's own home, and never
// points at a folder on this disk: a path is useless to anyone reading the page
// on another machine (or on a screenshot).
type aboutLink struct {
	id, label, url string
}

// aboutLinkURL resolves a link-card row id to its address.
func aboutLinkURL(id string) (string, bool) {
	for _, ln := range aboutLinks() {
		if ln.id == id {
			return ln.url, true
		}
	}
	return "", false
}

func aboutLinks() []aboutLink {
	return []aboutLink{
		{"about:core", tr("mihomo 内核"), coreRepoURL},
		{"about:awg", tr("AmneziaWG"), "https://github.com/amnezia-vpn/amneziawg-go"},
		{"about:walk", tr("lxn/walk"), "https://github.com/lxn/walk"},
		{"about:warpscout", tr("warpscout 扫描引擎"), "https://github.com/vernette/warpscout"},
		{"about:psiphon", tr("Psiphon"), "https://github.com/Psiphon-Labs/psiphon-tunnel-core"},
	}
}

// shortURL is the address without the scheme: the whole string then fits the
// card's value column, and "github.com/…" still reads as a link.
func shortURL(u string) string { return strings.TrimPrefix(u, "https://") }

// aboutLayout returns the top of each card, of the link card and of the footer,
// in design units, for the body's own top edge.
func aboutLayout(bodyY float64) (card1, card2, card3, links, footer float64) {
	card1 = bodyY
	card2 = card1 + aboutCardH + aboutGap
	card3 = card2 + aboutCardH + aboutGap
	links = card3 + aboutCardH + aboutGap
	footer = links + aboutLinkH + aboutFootG
	return
}

// aboutAct is one card action. Both treatments are quiet surfaces — a filled
// accent button here read as the only saturated thing on an otherwise pale page.
type aboutAct struct {
	id      string
	label   string
	primary bool
	enabled bool
}

// aboutAction draws one About action as a pale chip with a hairline rim. The
// card's verb keeps the heavier weight and the brighter text colour; its
// companion stays one step quieter. Nothing on this page is filled with the
// accent any more.
func (u *natUI) aboutAction(c *walk.Canvas, x, y, w, h float64, a aboutAct) {
	r := u.r(x, y, w, h)
	bg, fg := th.chip, th.chipText
	font := u.f.f10
	if a.primary {
		fg, font = th.text, u.f.f10b
	}
	if u.m.hover == a.id && a.enabled {
		bg = th.cardHover
	}
	if !a.enabled {
		bg, fg = mix(bg, th.card, 0.55), th.faint
	}
	u.fillRound(c, bg, r, ctrlRadius)
	u.strokeRound(c, th.line, r, ctrlRadius)
	u.textC(c, a.label, font, fg, r)
	if a.enabled {
		u.addSpot(a.id, r, true)
	}
}

// aboutActions pins the card's actions to the right of its title line. The slice
// is ordered [companion, verb] so the heavier verb ends up rightmost.
func (u *natUI) aboutActions(c *walk.Canvas, cardX, cardY, cardW float64, acts ...aboutAct) {
	by := cardY + aboutBtnTop
	bx := cardX + cardW - aboutBtnPadR
	for i := len(acts) - 1; i >= 0; i-- {
		a := acts[i]
		bw := float64(u.measure(c, a.label, u.f.f10b))/u.k + 24
		if bw < 80 {
			bw = 80
		}
		bx -= bw
		u.aboutAction(c, bx, by, bw, aboutBtnH, a)
		bx -= aboutBtnGap
	}
}

// aboutStrip is one full-width card: title on the left, its actions on the same
// line to the right, and the fields in two columns beneath.
func (u *natUI) aboutStrip(c *walk.Canvas, x, y, w float64, title string, fields [][2]string, acts ...aboutAct) {
	u.cardPlain(c, x, y, w, aboutCardH)
	u.txt(c, x+16, y+8, 200, 22, title, u.f.f11b, th.text)
	u.aboutActions(c, x, y, w, acts...)
	colW := (w - 32 - aboutFieldGap) / 2
	for i, f := range fields {
		col, row := i%2, i/2
		fx := x + 16 + float64(col)*(colW+aboutFieldGap)
		fy := y + 34 + float64(row)*aboutKVStep
		u.txt(c, fx, fy, aboutFieldCol, 20, f[0], u.f.f9, th.dim)
		u.txt(c, fx+aboutFieldCol, fy, colW-aboutFieldCol, 20, f[1], u.f.f9, th.text)
	}
}

func (u *natUI) paintAbout(c *walk.Canvas, x, y, w float64) {
	card1, card2, _, links, footer := aboutLayout(y)

	u.aboutStrip(c, x, card1, w, tr("本程序"), [][2]string{
		{tr("名称"), productName},
		{tr("版本"), shortVersion()},
		{tr("构建"), guiBuildKind()},
		{tr("核心版本"), orEmpty(u.m.coreVersion, tr("未探测"))},
	},
		aboutAct{"about:copydiag", tr("复制诊断信息"), false, true},
	)

	u.aboutStrip(c, x, card2, w, tr("开源与许可"), [][2]string{
		{tr("内核"), "mihomo " + orEmpty(u.m.coreVersion, tr("未探测")) + " · " + coreSizeText(u.m.coreSize)},
		{tr("内核许可"), "GPL-3.0"},
		{tr("协议引擎"), "WireGuard / AmneziaWG / MASQUE"},
		{tr("内核来源"), shortURL(coreRepoURL + "/releases")},
	},
		aboutAct{"core:refresh", tr("重新探测内核"), false, !u.m.coreBusy},
		aboutAct{"core:download", tr("检查/下载内核"), true, !u.m.coreBusy},
	)

	// The link card: one address per row, full width, the whole row clickable.
	u.cardPlain(c, x, links, w, aboutLinkH)
	u.txt(c, x+16, links+8, 200, 22, tr("开源项目"), u.f.f11b, th.text)
	for i, ln := range aboutLinks() {
		ly := links + 34 + float64(i)*aboutLinkStep
		r := u.r(x+10, ly-1, w-20, aboutLinkStep-2)
		if u.m.hover == ln.id {
			// Neutral highlight: the address text is already off-accent, and a
			// blue wash under it would put the colour back.
			u.fillRound(c, th.cardHover, r, 7)
			u.strokeRound(c, th.line2, r, 7)
		}
		u.txt(c, x+20, ly+2, 96, 20, ln.label, u.f.f10, th.text)
		u.txt(c, x+120, ly+3, w-140, 18, shortURL(ln.url), u.f.f8, th.dim)
		u.addSpot(ln.id, r, true)
	}

	// Footer: the licence sentence and the disclaimer live on the page itself —
	// this is now the only place a launch shows them.
	yf := footer
	u.hline(c, x, yf-7, w, th.line2)
	u.txt(c, x+2, yf, w-4, 18, tr("本软件开源免费，仅供学习交流使用，禁止售卖！"), u.f.f10, th.text)
	u.txt(c, x+2, yf+20, w-4, 18,
		tr("本程序只在你自己的设备上配置一条加密隧道，不提供、不代理任何服务器资源；程序按「现状」提供，不对可用性、速度或适用性作任何承诺。"),
		u.f.f8, th.dim)
}
