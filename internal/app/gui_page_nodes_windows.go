//go:build windows

package app

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/lxn/walk"
)

const (
	// modeTableGap is the space between the filter/sort row and the table card.
	modeTableGap = 36.0
)

const (
	// modeTableMinH keeps the table usable on a very short window: below this
	// the header + one row + the footer no longer fit, so the card stops
	// shrinking rather than turning into a sliver that shows nothing.
	modeTableMinH = 150.0
)

func (u *natUI) paintModeFooter(c *walk.Canvas, x, y, w, h float64, sub bool) {
	const footH = 30.0
	u.hline(c, x+16, y+h-footH, w-32, th.line)
	total, working, timeout, _ := u.modeCounts(sub)
	u.txt(c, x+16, y+h-footH+7, 420, 18,
		trf("共 %d 个节点 · 可用 %d · 超时 %d", total, working, timeout), u.f.f8, th.dim)
	last := u.m.scanAt
	stopped := u.m.scanStopped
	if sub {
		last = u.m.subTestAt
		stopped = u.m.subStopped
	}
	// A stopped pass says so: the counts come from what was measured before
	// the stop, and calling that "上次测试" without the qualifier reads as a
	// complete sweep over the whole list.
	label := tr("上次测试 ")
	if stopped {
		label = tr("已停止 · 上次测试 ")
	}
	if !last.IsZero() {
		u.textR(c, label+last.Format("15:04:05"), u.f.f8, th.faint, u.r(x+w-240, y+h-footH+7, 224, 18))
	} else if stopped {
		u.textR(c, tr("已停止"), u.f.f8, th.faint, u.r(x+w-240, y+h-footH+7, 224, 18))
	}
	u.paintModeScanNote(c, x, y, w, h, sub)
}

// paintModeScanNote sits on the footer line, right of the 共 N 个节点 count: it
// names the filter that is hiding rows. A search box or the 可用 only chip left
// the table short of the list it had just measured, which read as "the test did
// not load all the nodes" — the count is the pool, this line says how much of
// it is on screen right now.
func (u *natUI) paintModeScanNote(c *walk.Canvas, x, y, w, h float64, sub bool) {
	const footH = 30.0
	total, shown := u.modeRowTally(sub)
	if total == 0 || shown == total {
		return
	}
	reason := ""
	switch {
	case u.m.nodeSearch != "":
		reason = trf("已按「%s」搜索", u.m.nodeSearch)
	case !sub && u.m.nodeFilter == "working":
		reason = tr("仅显示可用节点")
	case !sub && u.m.nodeFilter == "starred":
		reason = tr("仅显示已收藏节点")
	}
	if reason == "" {
		return
	}
	u.textR(c, trf("%d / %d 个 · %s", shown, total, reason), u.f.f8, th.accent,
		u.r(x+w-470, y+h-footH+7, 220, 18))
}

func (u *natUI) modeConnAnchor() (x, y, w, h float64) {
	cx, cw := u.contentX(), u.contentW()
	lw := (cw - 16) * 0.52
	return cx + 16, shellBodyY + 34, lw - 32, 56
}

func (u *natUI) modeAddAnchor() (x, y, w, h float64) {
	return u.contentX() + u.contentW() - 76, 20, 76, 34
}

func (u *natUI) paintConnModePopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const rowH, pad = 52.0, 6.0
	ph := pad*2 + 2*rowH
	px, py := ax, popupBelow(ay, ah, ph)
	box := u.r(px, py, aw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.overlay, box, panelRadius)
	u.strokeRound(c, th.line, box, panelRadius)
	items := []struct{ mode, icon, title, sub string }{
		{"subscription", "list", tr("订阅模式"), tr("导入 Clash 订阅 / 节点作为前置")},
		{"warp", "globe", tr("WARP 模式"), tr("Cloudflare WARP / MASQUE 隧道")},
	}
	for i, it := range items {
		ry := py + pad + float64(i)*rowH
		id := "connmode:" + it.mode
		r := u.r(px+6, ry, aw-12, rowH)
		if u.m.hover == id && !u.endpointTestBusy() {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		is := 30.0
		ix, iy := px+14, ry+(rowH-is)/2
		u.fillRound(c, mix(th.accent2, th.card, 0.82), u.r(ix, iy, is, is), 8)
		u.icon(c, it.icon, ix+is*0.24, iy+is*0.24, is*0.52, th.accent2)
		tx := ix + is + 12
		u.txt(c, tx, ry+8, aw-(tx-px)-40, 18, it.title, u.f.f10b, th.text)
		u.txt(c, tx, ry+28, aw-(tx-px)-40, 14, it.sub, u.f.f8, th.dim)
		if u.m.set.ConnMode == it.mode {
			u.textC(c, "✓", u.f.f10, th.accent2, u.r(px+aw-36, ry, 28, rowH))
		}
		if !u.endpointTestBusy() {
			u.addSpot(id, r, true)
		}
	}
}

func (u *natUI) paintAddMenuPopup(c *walk.Canvas, ax, ay, aw, ah float64) {
	const rowH, pad = 50.0, 6.0
	items := []struct {
		id, icon, title, sub string
		col                  walk.Color
	}{
		{"suburl", "link", tr("订阅地址"), tr("粘贴 URL，导入整份订阅"), th.accent2},
		{"subsingle", "nodes", tr("单个节点"), tr("粘贴 ss:// vmess:// trojan:// 分享链接"), th.up},
		{"subclip", "copy", tr("剪贴板导入"), tr("自动识别剪贴板中的链接或订阅"), th.ok},
		{"subfile", "folder", tr("配置文件"), tr("导入 Clash YAML / JSON 配置"), th.vio},
		{"subqr", "grid", tr("二维码"), tr("选择二维码图片导入节点"), th.warn},
		{"subrefresh", "refresh", tr("刷新订阅"), tr("重新下载已记住的订阅源"), th.mag},
	}
	pw := 300.0
	ph := pad*2 + float64(len(items))*rowH
	px := ax + aw - pw
	if px < 8 {
		px = 8
	}
	py := popupBelow(ay, ah, ph)
	box := u.r(px, py, pw, ph)
	u.shadowRound(c, box, panelRadius, shadowTint(), th.window)
	u.fillRound(c, th.overlay, box, panelRadius)
	u.strokeRound(c, th.line, box, panelRadius)
	for i, it := range items {
		ry := py + pad + float64(i)*rowH
		r := u.r(px+6, ry, pw-12, rowH)
		if u.m.hover == it.id {
			u.fillRound(c, th.cardHover, r, ctrlRadius)
		}
		is := 30.0
		ix, iy := px+14, ry+(rowH-is)/2
		u.fillRound(c, mix(it.col, th.card, 0.82), u.r(ix, iy, is, is), 8)
		u.icon(c, it.icon, ix+is*0.24, iy+is*0.24, is*0.52, it.col)
		tx := ix + is + 12
		u.txt(c, tx, ry+7, pw-(tx-px)-20, 18, it.title, u.f.f10b, th.text)
		u.txt(c, tx, ry+27, pw-(tx-px)-20, 14, it.sub, u.f.f8, th.dim)
		u.addSpot(it.id, r, true)
	}
}

// subscriptionRows filters and orders the imported proxies. Default is
// measured latency ascending with untested nodes last — the same ordering a
// Clash client shows after a delay test. The top chip switches to name order.
func (u *natUI) subscriptionRows() []ProxySpec {
	out := make([]ProxySpec, 0, len(u.m.set.CustomProxies))
	needle := strings.ToLower(strings.TrimSpace(u.m.nodeSearch))
	for _, p := range u.m.set.CustomProxies {
		// ActiveSub is a view filter: "" shows every subscription, otherwise
		// only the nodes imported from the selected source.
		if u.m.set.ActiveSub != "" && p.SubID != u.m.set.ActiveSub {
			continue
		}
		switch u.m.nodeFilter {
		case "working":
			if p.DelayMS <= 0 {
				continue
			}
		case "starred":
			if !u.m.set.starred(p.Name) {
				continue
			}
		}
		if needle != "" && !strings.Contains(strings.ToLower(p.Name+" "+p.Type), needle) {
			continue
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if u.m.nodeSort == "name" {
			return a.Name < b.Name
		}
		// Delay order mirrors a Clash client: measured nodes ascending, then
		// the ones never tested, then the dead ones — 超时 always sinks to the
		// bottom instead of interleaving with real numbers.
		rank := func(p ProxySpec) int {
			switch {
			case p.DelayMS > 0:
				return 0
			case p.DelayErr:
				return 2
			default:
				return 1
			}
		}
		ra, rb := rank(a), rank(b)
		if ra != rb {
			return ra < rb
		}
		if ra == 0 && a.DelayMS != b.DelayMS {
			return a.DelayMS < b.DelayMS
		}
		return a.Name < b.Name
	})
	return out
}

// clipName keeps a long subscription name inside its card.
func clipName(s string) string {
	r := []rune(s)
	if len(r) <= 24 {
		return s
	}
	return string(r[:23]) + "…"
}

// autoDelayTest runs the latency pass by itself a beat after the node list was
// published. The short delay matters: the rows (and their 未检测 state) must be
// on screen first, then the spinners take over — the same sequence the user
// gets when clicking 延迟测试, minus the click. A running test wins; the import
// that just finished is measured by the next pass instead of fighting it.
func (u *natUI) autoDelayTest() {
	go func() {
		select {
		case <-u.ctx.Done():
			return
		case <-time.After(450 * time.Millisecond):
		}
		u.sync(func() {
			if u.m.connecting || u.m.working {
				return
			}
			u.testSubscriptionDelays()
		})
	}()
}

// testSubscriptionDelays measures every imported proxy with mihomo's own
// /proxies/{name}/delay API. A live subscription session is reused; otherwise
// a throwaway core on private ports is started and stopped around the test.
func (u *natUI) testSubscriptionDelays() {
	if u.rescanBusy.Load() {
		return
	}
	if !u.subDelayBusy.CompareAndSwap(false, true) {
		u.addLog(tr("延迟测试正在进行中"), false)
		return
	}
	// Test the subscription in view (ActiveSub), or every node when showing all.
	proxies := make([]ProxySpec, 0, len(u.m.set.CustomProxies))
	for _, p := range u.m.set.CustomProxies {
		if u.m.set.ActiveSub == "" || p.SubID == u.m.set.ActiveSub {
			proxies = append(proxies, p)
		}
	}
	if len(proxies) == 0 {
		u.subDelayBusy.Store(false)
		u.addLog(tr("订阅模式下还没有节点，请用上方按钮导入"), true)
		u.invalidate()
		return
	}
	// Mark every target as "测试中" so the list animates from 未检测 through a
	// spinner to the measured value. Cleared when the results land.
	u.m.subTesting = make(map[string]bool, len(proxies))
	for _, p := range proxies {
		u.m.subTesting[p.Name] = true
	}
	u.m.subStopped = false
	apiPort := 0
	if u.m.connected && u.m.set.ConnMode == "subscription" && u.m.status.APIPort > 0 {
		apiPort = u.m.status.APIPort
	}
	u.addLog(tr("开始延迟测试")+": "+itoa(int64(len(proxies)))+tr(" 个节点"), false)
	u.invalidate()
	// Own context so 延迟测试 can stop this pass the same way it stops a WARP
	// sweep: the rows already measured keep their numbers, the rest go back to
	// 未检测 instead of spinning forever.
	testCtx, cancel := context.WithCancel(u.ctx)
	u.subDelayCancel = cancel
	go func() {
		defer func() {
			u.sync(func() {
				u.subDelayBusy.Store(false)
				u.subDelayCancel = nil
				u.invalidate()
			})
		}()
		logf := func(s string) { u.sync(func() { u.addLog(s, false) }) }
		var results map[string]int
		var failed map[string]bool
		var countries map[string]string
		var err error
		if apiPort > 0 {
			results, failed = measureProxyDelays(testCtx, apiPort, proxies, logf)
			// The live core cannot take new per-node listeners, so the country
			// pass gets its own throwaway core — best effort, never fatal.
			countries = geoPass(testCtx, proxies, results, logf)
		} else {
			rep, rerr := runSubscriptionDelayTest(testCtx, proxies, logf)
			results, failed, countries, err = rep.MS, rep.Failed, rep.CC, rerr
		}
		stopped := testCtx.Err() != nil
		u.sync(func() {
			u.m.subTesting = nil
			if stopped {
				u.m.subStopped = true
			}
			if err != nil && !stopped {
				u.addLog(tr("延迟测试失败")+": "+err.Error(), true)
				u.invalidate()
				return
			}
			if stopped && len(results) == 0 {
				u.addLog(tr("延迟测试已停止"), false)
				u.invalidate()
				return
			}
			for i := range u.m.set.CustomProxies {
				p := &u.m.set.CustomProxies[i]
				if d, ok := results[p.Name]; ok {
					p.DelayMS, p.DelayErr = d, false
				} else if failed[p.Name] {
					// Tested and did not answer: the card says 超时 in red,
					// which is different from "not measured yet" (未检测).
					p.DelayMS, p.DelayErr = 0, true
				}
				if cc, ok := countries[p.Name]; ok && cc != "" {
					p.CC = cc
				}
			}
			ok := len(results)
			if u.m.set.SubAutoSelect {
				if best := bestMeasuredProxy(u.m.set.CustomProxies); best != "" {
					u.m.set.ActiveProxy = best
				}
			}
			if serr := saveSettings(u.m.set); serr != nil {
				u.addLog(tr("设置保存失败: ")+serr.Error(), true)
			}
			u.m.subTestAt = time.Now()
			u.m.scroll = 0
			if stopped {
				u.addLog(trf("延迟测试已停止：已测得 %d 个节点", ok), false)
			} else {
				u.addLog(tr("延迟测试完成")+": "+itoa(int64(ok))+"/"+itoa(int64(len(proxies)))+tr(" 个有响应"), false)
			}
			u.invalidate()
		})
	}()
}

// stopSubscriptionDelayTest cancels the running subscription latency pass. The
// numbers already measured stay on their rows; the rest return to 未检测.
func (u *natUI) stopSubscriptionDelayTest() {
	if cancel := u.subDelayCancel; cancel != nil {
		cancel()
	}
	u.m.subStopped = true
	u.invalidate()
}

// toggleSubAuto switches between manual node picking and always using the
// lowest measured delay. The connect path reads the same flag in settings.go.
func (u *natUI) toggleSubAuto() {
	if u.subDelayBusy.Load() {
		return
	}
	u.m.set.SubAutoSelect = !u.m.set.SubAutoSelect
	if u.m.set.SubAutoSelect {
		if best := bestMeasuredProxy(u.m.set.CustomProxies); best != "" {
			u.m.set.ActiveProxy = best
			u.addLog(tr("已开启自动选点")+": "+best, false)
		} else {
			u.addLog(tr("已开启自动选点")+" · "+tr("请先做一次延迟测试"), false)
		}
	} else {
		u.addLog(tr("已切换为手动选点"), false)
	}
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	}
	u.invalidate()
}

// importContentAsSource 为非 URL 导入（文件/剪贴板/二维码/单节点）登记订阅源：
// 内容已取到，弹「名字 + 分组」框确认后生成 SubSource 并解析写回。若内容本身是
// 一个订阅 URL，则升级为可刷新的 url 源。
func (u *natUI) importContentAsSource(content, kind, defaultName string) {
	content = strings.TrimSpace(content)
	if content == "" {
		return
	}
	seed := SubSource{Name: defaultName, Kind: kind}
	showURL := false
	if isSubscriptionURL(content) {
		seed.Kind, seed.URL, showURL = "url", content, true
		if seed.Name == "" || seed.Name == defaultName {
			seed.Name = subNameFromURL(content)
		}
	}
	src, ok := u.promptSubscription(tr("导入订阅"), seed, showURL)
	if !ok {
		return
	}
	u.parseAndApplyAsync(content, src)
}
