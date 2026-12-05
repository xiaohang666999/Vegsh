//go:build windows

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
)

// isQRImage 按扩展名判断导入文件是否为二维码图片。
func isQRImage(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".bmp":
		return true
	}
	return false
}

// isSubscriptionURL 判断一段文本是否是单个 http(s) 订阅地址（而非节点链接）。
func isSubscriptionURL(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return false
	}
	lo := strings.ToLower(s)
	return strings.HasPrefix(lo, "http://") || strings.HasPrefix(lo, "https://")
}

// parseSubscriptionContent 把一段订阅内容解析成节点：单个订阅 URL 先拉取再
// 解析，其余（base64 / Clash YAML / 一行行 URI）直接交给 ParseSubscription。
// 网络请求用 u.ctx，窗口退出即取消。
func (u *natUI) parseSubscriptionContent(content string) (*ParsedInput, error) {
	content = strings.TrimSpace(content)
	if isSubscriptionURL(content) {
		raw, err := FetchSubscription(u.ctx, content, defaultFetchTimeout)
		if err != nil {
			return nil, err
		}
		return ParseSubscription(raw)
	}
	return ParseSubscription([]byte(content))
}

// parseAndApplyAsync 在后台解析订阅内容，并回到 GUI 线程写回设置。src 是这次
// 导入对应的订阅源（已生成 ID）；只有解析出节点才登记进 SubSources，避免失败的
// 导入留下空订阅。新导入的节点全部打上 src.ID，并把视图切到该订阅以便立即可见。
func (u *natUI) parseAndApplyAsync(content string, src SubSource) {
	go func() {
		parsed, err := u.parseSubscriptionContent(content)
		u.sync(func() {
			if err != nil {
				u.addLog(tr("导入失败")+": "+err.Error(), true)
				u.invalidate()
				return
			}
			if len(parsed.Proxies) == 0 {
				u.addLog(tr("导入失败")+": "+tr("未解析到有效节点"), true)
				u.invalidate()
				return
			}
			isNew := u.m.set.subSourceByID(src.ID) == nil
			if isNew {
				u.m.set.SubSources = append(u.m.set.SubSources, src)
			}
			u.applyImportedProxies(parsed.Proxies, src.ID, src.Kind)
			if isNew {
				u.m.set.ActiveSub = src.ID
				u.m.scroll = 0
				if serr := saveSettings(u.m.set); serr != nil {
					u.addLog(tr("设置保存失败: ")+serr.Error(), true)
				}
				u.invalidate()
			}
			// Show the rows first, then measure them without being asked.
			u.autoDelayTest()
		})
	}()
}

// refreshSubscriptions re-downloads every URL-kind subscription and rebuilds
// its nodes. Nodes from file/clipboard/QR/single sources and orphans are kept
// verbatim, and a source that fails to fetch keeps its old nodes rather than
// vanishing on a transient network error. The fetch runs through the live
// subscription tunnel when there is one (FetchSubscription reads state.json).
func (u *natUI) refreshSubscriptions() {
	if !u.subRefreshBusy.CompareAndSwap(false, true) {
		u.addLog(tr("订阅刷新正在进行中"), false)
		return
	}
	var urlSrcs []SubSource
	urlIDs := map[string]bool{}
	for _, src := range u.m.set.SubSources {
		if src.Kind == "url" && src.URL != "" {
			urlSrcs = append(urlSrcs, src)
			urlIDs[src.ID] = true
		}
	}
	if len(urlSrcs) == 0 {
		u.subRefreshBusy.Store(false)
		u.addLog(tr("没有可刷新的订阅链接：请先用「订阅链接」导入一次"), true)
		return
	}
	u.addLog(trf("刷新订阅节点：%d 个订阅源…", len(urlSrcs)), false)
	u.invalidate()
	// Snapshot the old nodes by source so a failed fetch can fall back to them,
	// and old measurements so a refresh never throws away latency already paid for.
	oldBySub := map[string][]ProxySpec{}
	oldMS := map[string]ProxySpec{}
	for _, p := range u.m.set.CustomProxies {
		oldBySub[p.SubID] = append(oldBySub[p.SubID], p)
		oldMS[p.Name] = p
	}
	// Everything the worker reads from the model is copied here, on the GUI
	// thread: the user can import, delete or rename while the refresh runs.
	liveNodes := append([]ProxySpec(nil), u.m.set.CustomProxies...)
	subNames := proxySubNames(u.m.set)
	go func() {
		defer u.subRefreshBusy.Store(false)
		var all []ProxySpec
		owner := map[string]string{}
		// add keeps one row per (source, name) pair. A name another source
		// already owns is renamed rather than dropped, and a name that did not
		// change keeps the latency already measured for it.
		add := func(p ProxySpec, subID string) {
			if p.Name == "" {
				return
			}
			old, hadOld := oldMS[p.Name]
			if prev, exists := owner[p.Name]; exists {
				if prev == subID {
					return
				}
				p.Name = uniqueProxyNameIn(p.Name, subID, owner, subNames)
			}
			owner[p.Name] = subID
			p.SubID = subID
			if hadOld {
				p.DelayMS, p.DelayErr, p.CC = old.DelayMS, old.DelayErr, old.CC
			}
			all = append(all, p)
		}
		// Non-URL nodes (file/clipboard/QR/single/orphan) are never re-fetched.
		for _, p := range liveNodes {
			if !urlIDs[p.SubID] {
				add(p, p.SubID)
			}
		}
		var lastErr error
		for _, src := range urlSrcs {
			ctx, cancel := context.WithTimeout(u.ctx, subscriptionTotalTimeout)
			body, err := FetchSubscription(ctx, src.URL, defaultFetchTimeout)
			cancel()
			if err != nil {
				lastErr = err
				for _, p := range oldBySub[src.ID] {
					add(p, src.ID)
				}
				continue
			}
			parsed, perr := ParseSubscription(body)
			if perr != nil {
				lastErr = perr
				for _, p := range oldBySub[src.ID] {
					add(p, src.ID)
				}
				continue
			}
			for _, p := range parsed.Proxies {
				add(p, src.ID)
			}
		}
		u.sync(func() {
			if len(all) == 0 {
				msg := tr("订阅刷新失败：没有拿到任何节点")
				if lastErr != nil {
					msg += "（" + lastErr.Error() + "）"
				}
				u.addLog(msg, true)
				u.invalidate()
				return
			}
			// A subscription deleted while the fetch ran must not come back: its
			// nodes were rebuilt from a snapshot taken before the delete.
			alive := make(map[string]bool, len(u.m.set.SubSources))
			for _, src := range u.m.set.SubSources {
				alive[src.ID] = true
			}
			kept := all[:0]
			for _, p := range all {
				if p.SubID == "" || alive[p.SubID] {
					kept = append(kept, p)
				}
			}
			all = kept
			if len(all) == 0 {
				u.addLog(tr("订阅刷新完成：订阅已被删除，未写回任何节点"), false)
				u.invalidate()
				return
			}
			u.m.set.CustomProxies = all
			// A pinned node that disappeared falls back to the first row so the
			// render never names an outbound that is not in the config.
			found := false
			for _, p := range all {
				if p.Name == u.m.set.ActiveProxy {
					found = true
					break
				}
			}
			if !found {
				u.m.set.ActiveProxy = all[0].Name
			}
			if err := saveSettings(u.m.set); err != nil {
				u.addLog(tr("设置保存失败: ")+err.Error(), true)
			}
			u.m.scroll = 0
			u.addLog(trf("订阅刷新完成：%d 个节点", len(all)), false)
			u.invalidate()
			// Refreshed nodes are new endpoints: measure them without a click.
			u.autoDelayTest()
		})
	}()
}

// proxyNameOwner maps every live proxy name to the subscription that owns it.
func (u *natUI) proxyNameOwner() map[string]string {
	owner := make(map[string]string, len(u.m.set.CustomProxies))
	for _, p := range u.m.set.CustomProxies {
		owner[p.Name] = p.SubID
	}
	return owner
}

// proxySubNames snapshots the subscription id → display name table. Workers get
// this instead of reading u.m.set themselves.
func proxySubNames(s clientSettings) map[string]string {
	m := make(map[string]string, len(s.SubSources))
	for _, src := range s.SubSources {
		m[src.ID] = src.Name
	}
	return m
}

// uniqueProxyNameIn keeps mihomo's proxy-name uniqueness without dropping a
// node. Two subscriptions commonly ship the same "香港 01": the second one gets
// a "·<订阅名>" suffix (and a numeric tail if that is taken too) instead of being
// silently discarded, which is what the old global-name de-dupe did.
//
// Pure by design: it reads only the tables it is handed, so a worker goroutine
// can call it while the user edits settings on the GUI thread.
func uniqueProxyNameIn(name, subID string, owner, subNames map[string]string) string {
	if _, taken := owner[name]; !taken {
		return name
	}
	suffix := ""
	if n := subNames[subID]; n != "" {
		suffix = " · " + n
	}
	cand := name + suffix
	if _, taken := owner[cand]; !taken {
		return cand
	}
	for i := 2; i < 1000; i++ {
		c := cand + " (" + itoa(int64(i)) + ")"
		if _, taken := owner[c]; !taken {
			return c
		}
	}
	return cand
}

// applyImportedProxies 把解析出的节点追加进 CustomProxies，每个节点打上来源订阅
// subID，总数封顶 512，保存并汇报条数。同一订阅里重复导入的同名节点跳过；
// 来自其它订阅的同名节点改名保留，绝不静默丢弃。所有 model 写入都在 GUI 线程完成。
func (u *natUI) applyImportedProxies(proxies []ProxySpec, subID, kindLabel string) {
	if len(proxies) == 0 {
		u.addLog(tr("导入失败")+": "+tr("未解析到有效节点"), true)
		u.invalidate()
		return
	}
	owner := u.proxyNameOwner()
	subNames := proxySubNames(u.m.set)
	added, renamed := 0, 0
	for _, p := range proxies {
		if len(u.m.set.CustomProxies) >= 512 {
			break
		}
		if p.Name == "" {
			continue
		}
		if prev, exists := owner[p.Name]; exists {
			if prev == subID {
				continue // same source imported again: drop the duplicate
			}
			p.Name = uniqueProxyNameIn(p.Name, subID, owner, subNames)
			renamed++
		}
		owner[p.Name] = subID
		p.SubID = subID
		u.m.set.CustomProxies = append(u.m.set.CustomProxies, p)
		added++
	}
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	}
	msg := tr("导入成功") + ": " + itoa(int64(added)) + " " + kindLabel
	if renamed > 0 {
		msg += trf("（%d 个同名节点已自动改名）", renamed)
	}
	u.addLog(msg, false)
	u.invalidate()
}

// importSubscriptionURL 弹框取「名字 + 订阅地址 + 分组」→ 拉取 → 解析 → 写回。
func (u *natUI) importSubscriptionURL() {
	src, ok := u.promptSubscription(tr("导入订阅"), SubSource{Kind: "url"}, true)
	if !ok {
		return
	}
	u.parseAndApplyAsync(src.URL, src)
}

// importSingleProxy 弹框取一条分享链接（ss:// / vmess:// / trojan://）→ 解析，
// 再让用户为这一组节点命名/分组。
func (u *natUI) importSingleProxy() {
	raw, ok := u.promptText(tr("单个节点"), tr("粘贴 ss:// / vmess:// / trojan:// 分享链接"), "")
	if !ok {
		return
	}
	if raw = strings.TrimSpace(raw); raw == "" {
		return
	}
	u.importContentAsSource(raw, "single", tr("单个节点"))
}

// importSubscriptionFile 选文件 → 图片走二维码解码，文本/配置走订阅解析。
func (u *natUI) importSubscriptionFile() {
	path, ok, err := PickImportFile(u.mw)
	if err != nil {
		u.addLog(tr("导入失败")+": "+err.Error(), true)
		return
	}
	if !ok {
		return
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	if isQRImage(path) {
		content, derr := DecodeQRFile(path)
		if derr != nil {
			u.addLog(tr("导入失败")+": "+derr.Error(), true)
			return
		}
		u.importContentAsSource(content, "file", name)
		return
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		u.addLog(tr("导入失败")+": "+rerr.Error(), true)
		return
	}
	u.importContentAsSource(string(raw), "file", name)
}

// importSubscriptionClipboard 从剪贴板取文本或二维码 → 解析订阅。
func (u *natUI) importSubscriptionClipboard() {
	content, src, err := ImportFromClipboard()
	if err != nil {
		u.addLog(tr("导入失败")+": "+err.Error(), true)
		return
	}
	kind, name := "clipboard", tr("剪贴板订阅")
	if src == "qr" {
		kind, name = "qr", tr("二维码订阅")
	}
	u.importContentAsSource(content, kind, name)
}

// importSubscriptionQR 选二维码图片 → 解码 → 内容是 URL 则拉取，否则解析。
func (u *natUI) importSubscriptionQR() {
	path, ok, err := PickImportFile(u.mw)
	if err != nil {
		u.addLog(tr("导入失败")+": "+err.Error(), true)
		return
	}
	if !ok {
		return
	}
	content, derr := DecodeQRFile(path)
	if derr != nil {
		u.addLog(tr("导入失败")+": "+derr.Error(), true)
		return
	}
	u.importContentAsSource(content, "qr", tr("二维码订阅"))
}

// toggleConnMode 在 "warp" / "subscription" 间切换连接模式并保存。
func (u *natUI) toggleConnMode() {
	next := "subscription"
	label := tr("订阅模式")
	if u.m.set.ConnMode == "subscription" {
		next = "warp"
		label = tr("WARP 模式")
	}
	u.m.set.ConnMode = next
	// Re-clamp the live copy to the new mode's rules (the family gate differs
	// between WARP and subscription), matching what saveSettings normalizes.
	u.m.set.normalize()
	u.m.pin = u.m.set.Pin
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	}
	u.addLog(tr("模式切换")+": "+label, false)
	u.invalidate()
}

// pickSubscriptionProxy 把某个已导入的订阅节点设为当前前置节点并保存设置。
// name 必须存在于 CustomProxies，否则仅记录一条错误日志。
func (u *natUI) pickSubscriptionProxy(name string) {
	if u.subDelayBusy.Load() {
		return
	}
	found := false
	for _, p := range u.m.set.CustomProxies {
		if p.Name == name {
			found = true
			break
		}
	}
	if !found {
		u.addLog(tr("前置节点设置失败")+": "+name, true)
		u.invalidate()
		return
	}
	u.m.set.ActiveProxy = name
	// Picking a node by hand is an explicit override of automatic selection.
	u.m.set.SubAutoSelect = false
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	}
	u.addLog(tr("当前前置节点")+": "+name, false)
	u.invalidate()
}
