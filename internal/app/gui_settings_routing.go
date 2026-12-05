//go:build windows

package app

import (
	"github.com/lxn/walk"
)

// paintSetRouting gathers the routing preset, the default node and the domain
// lists. Presets replace the old global/rule/direct chips; the lists stay
// editable so a preset can still be tuned by hand.
func (u *natUI) paintSetRouting(c *walk.Canvas, x, y, w float64) {
	cy := u.card(c, x, y, w, setRoutingH, tr("分流规则"))
	s := u.m.set
	u.presetRow(c, x, cy, w)

	// The WARP endpoint pin means nothing in subscription mode — the front node
	// is picked on the mode page — so the field is inert there instead of
	// letting a dialog edit a value the session will never read.
	subMode := s.ConnMode == "subscription"
	nodeVal, nodePh := orEmpty(u.m.pin, u.m.status.Endpoint), tr("自动（延迟最低）")
	if subMode {
		nodeVal, nodePh = "", tr("订阅模式：前置节点在模式页选择")
	}
	u.rowEditState(c, x, cy+52, w, "set:picknode", tr("默认节点"), nodeVal, nodePh, !subMode)

	listsOn := s.ProxyMode != modeGlobal && s.ProxyMode != modeDirect
	u.rowEditState(c, x, cy+104, w, "set:domdirect", tr("直连域名"),
		s.DomainDirect, tr("域名后缀，如 example.com"), listsOn && s.ProxyMode != modeBlacklist)
	u.rowEditState(c, x, cy+156, w, "set:domproxy", tr("代理域名"),
		s.DomainProxy, tr("域名后缀，如 example.com"), listsOn)

	u.txt(c, x+16, cy+204, w-32, 36, presetHint(s.ProxyMode), u.f.f8, th.faint)
}

// presetRow is the routing-preset dropdown, laid out like the other rows.
func (u *natUI) presetRow(c *walk.Canvas, x, y, w float64) {
	u.txt(c, x+16, y+8, w-270, 20, tr("规则预设"), u.f.f10, th.text)
	u.paintPresetDropdown(c, x+w-16-228, y+4, 228, 30)
}

func (u *natUI) paintPresetDropdown(c *walk.Canvas, x, y, w, h float64) {
	box := u.r(x, y, w, h)
	u.fillRound(c, th.input, box, ctrlRadius)
	if u.m.hover == "drop:preset" {
		u.strokeRound(c, th.accentLine, box, ctrlRadius)
	}
	u.textL(c, presetLabel(u.m.set.ProxyMode), u.f.f10, th.text, u.r(x+10, y, w-36, h))
	u.icon(c, "chevron", x+w-22, y+h/2-6, 12, th.faint)
	u.addSpot("drop:preset", box, true)
}

// presetLabel / presetHint are the names and one-line explanations of the five
// routing presets.
func presetLabel(p string) string {
	switch p {
	case modeBypass:
		return tr("绕过大陆")
	case modeBlacklist:
		return tr("黑名单")
	case modeGlobal:
		return tr("全局")
	case modeDirect:
		return tr("直连")
	default:
		return tr("自定义")
	}
}

func presetHint(p string) string {
	switch p {
	case modeBypass:
		if !geoDataReady() {
			return tr("缺少 Geo 数据：点开「规则预设」选「绕过大陆」会自动下载")
		}
		return tr("国内站点与 IP 直连，其余流量走代理")
	case modeBlacklist:
		return tr("仅「代理域名」走代理，其余直连")
	case modeGlobal:
		return tr("所有流量走代理，域名列表不生效")
	case modeDirect:
		return tr("所有流量直连，不使用代理")
	default:
		return tr("代理域名走代理、直连域名绕过，其余走代理")
	}
}

// paintPresetPopup lists the presets. Bypass mainland needs the geo databases;
// when they are missing the row stays clickable and downloads them, because a
// greyed-out row that only says "missing" leaves the user with nothing to do.
func (u *natUI) paintPresetPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const (
		rowH = 38.0
		pad  = 6.0
	)
	items := []string{modeBypass, modeBlacklist, modeGlobal, modeDirect, modeCustom}
	ph := pad*2 + float64(len(items))*rowH
	py := popupBelow(ay, ah, ph)
	box := u.r(ax, py, aw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.card, box, panelRadius)
	u.strokeRound(c, mix(th.card, rx(255, 255, 255), 0.55), box, panelRadius)

	cur := u.m.set.ProxyMode
	geo := geoDataReady()
	for i, p := range items {
		ry := py + pad + float64(i)*rowH
		id := "pickpreset:" + p
		r := u.r(ax+6, ry, aw-12, rowH)
		needsGeo := p == modeBypass && !geo
		if u.m.hover == id {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		col := th.text
		if cur == p {
			col = th.accent
		}
		tw := aw - 40
		if needsGeo {
			tw = aw - 160
		}
		u.txt(c, ax+16, ry+9, tw, 20, presetLabel(p), u.f.f10, col)
		if needsGeo {
			u.txt(c, ax+aw-150, ry+11, 134, 18, tr("缺少 Geo · 点击下载"), u.f.f8, th.accent)
		} else if cur == p {
			u.statusDot(c, ax+aw-24, ry+rowH/2, 3.5, th.accent)
		}
		u.addSpot(id, r, true)
	}
}
