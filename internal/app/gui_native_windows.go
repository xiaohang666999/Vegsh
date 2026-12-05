//go:build windows

package app

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"

	"vegsh/internal/core"
)

// guiNativeAvailable reports that this platform builds a native window.
const guiNativeAvailable = true

func runNativeGUI(ctx context.Context, _ options) error {
	redirectLogs()
	logStartupDiagnostics()
	enableDPIAwareness()

	// Closing the window only hides it, so a second double-click would start a
	// second client that fights this one for the mixed port and adds a second
	// tray icon. One instance per desktop; a repeat launch just raises the
	// existing window.
	if !claimSingleInstance() {
		return nil
	}

	mw, err := walk.NewMainWindow()
	if err != nil {
		return fmt.Errorf("create window: %w", err)
	}
	if tb := mw.ToolBar(); tb != nil {
		tb.SetVisible(false)
	}
	// walk creates a status bar that nobody asked for. It is part of the client
	// area, and once the caption is stripped it turns into a grey strip under the
	// page that also pushes the window past the work area. The client is the
	// 1080x734 design grid and nothing else.
	if sb := mw.StatusBar(); sb != nil {
		sb.SetVisible(false)
	}
	mw.SetTitle("VEGSH VPN Client")
	// Design units are 96-DPI logical pixels, so the initial client is scaled by
	// the display DPI: on a 200% screen the same window would otherwise open at
	// half its intended apparent size with tiny text. fitDesignWindow caps and
	// centres it once the window knows its monitor.
	dpi := windowDPI(uintptr(mw.Handle()))
	if err := mw.SetClientSizePixels(walk.Size{
		Width:  int(math.Round(defaultW * dpi / 96)),
		Height: int(math.Round(defaultH * dpi / 96)),
	}); err != nil {
		mw.Dispose()
		return fmt.Errorf("set client size: %w", err)
	}
	// The pages are adaptive, so the floor is the smallest layout they support
	// rather than a scaled copy of one fixed grid. WM_GETMINMAXINFO enforces the
	// same floor in physical pixels during a drag.
	mw.SetMinMaxSizePixels(walk.Size{
		Width:  int(math.Round(minW * dpi / 96)),
		Height: int(math.Round(minH * dpi / 96)),
	}, walk.Size{})

	u := &natUI{
		mw:  mw,
		m:   newNatModel(),
		sp:  make([]spot, 0, 128),
		ctx: ctx,
	}

	// Preferences first, so the window opens with the theme and language the
	// user chose last time. Autostart is read back from the registry rather
	// than trusted from the file: the registry is what actually launches the
	// program, and a value removed by hand must not keep showing as "on".
	u.m.set = loadSettings()
	// A previous session that was killed from Task Manager (or crashed) never
	// got to put WinINET back, and the browser then stays pointed at a port
	// nobody listens on — the reported "no internet after quitting". Heal it
	// before anything else can rely on the proxy state.
	u.healStaleProxy()
	u.m.set.AutoStart = autoStartEnabled()
	u.syncSessionFromSettings()

	u.applyTheme()
	u.applyLang()

	// Hierarchy comes from size and colour; bold is reserved for values and
	// titles. Nav and body text stay regular so small windows never look chunky.
	u.fonts = []fontSpec{
		{&u.f.f8, uiFont, 9, 0},                // caption / hint
		{&u.f.f9, uiFont, 10, 0},               // label, list text
		{&u.f.f10, uiFont, 11, 0},              // body
		{&u.f.f10b, uiFont, 11, walk.FontBold}, // body, emphasised
		{&u.f.f11b, uiFont, 11, walk.FontBold}, // card title
		{&u.f.f12b, uiFont, 12, walk.FontBold}, // stat value, tab
		{&u.f.f12, uiFont, 10, 0},              // small
		{&u.f.f13, uiFont, 11, 0},              // sidebar status
		{&u.f.f13b, uiFont, 12, walk.FontBold}, // brand, button word
		{&u.f.f15, uiFont, 15, 0},              // nav labels, regular weight
		{&u.f.f15b, uiFont, 15, walk.FontBold}, // page title
		{&u.f.f16b, uiFont, 13, walk.FontBold}, // sidebar item
		{&u.f.f17b, uiFont, 15, walk.FontBold}, // big value (IP, rate, ms)
		{&u.f.f18b, uiFont, 17, walk.FontBold}, // display
		{&u.f.f22b, uiFont, 18, walk.FontBold}, // display, large
		{&u.f.f25b, uiFont, 20, walk.FontBold}, // hero
		{&u.f.f30b, uiFont, 24, walk.FontBold}, // hero, large
		{&u.f.fmono, "Consolas", 10, 0},
		{&u.f.fmonoL, "Consolas", 16, 0},
	}
	if err := u.rebuildFonts(1); err != nil {
		mw.Dispose()
		return err
	}

	cw, err := walk.NewCustomWidgetPixels(mw, 0, u.paint)
	if err != nil {
		mw.Dispose()
		return err
	}
	cw.SetPaintMode(walk.PaintBuffered)
	cw.SetBoundsPixels(mw.ClientBoundsPixels())
	u.cw = cw

	// The custom widget is the form's only child and must fill it. Without a
	// layout, FormBase.startLayout() (run when the window becomes visible)
	// dereferences a nil layout; a zero-margin VBox stretches the greedy
	// custom widget across the whole client area.
	layout := walk.NewVBoxLayout()
	_ = layout.SetMargins(walk.Margins{})
	_ = layout.SetSpacing(0)
	if err := mw.SetLayout(layout); err != nil {
		mw.Dispose()
		return fmt.Errorf("set layout: %w", err)
	}

	u.ctx, u.cancel = context.WithCancel(ctx)

	mw.SizeChanged().Attach(func() {
		b := mw.ClientBoundsPixels()
		cw.SetBoundsPixels(walk.Rectangle{X: 0, Y: 0, Width: b.Width, Height: b.Height})
		cw.Invalidate()
	})

	cw.MouseDown().Attach(func(x, y int, b walk.MouseButton) { u.onDown(x, y, b) })
	cw.MouseUp().Attach(func(x, y int, b walk.MouseButton) { u.onUp(x, y, b) })
	cw.MouseMove().Attach(func(x, y int, b walk.MouseButton) { u.onMove(x, y, b) })
	cw.MouseWheel().Attach(func(x, y int, b walk.MouseButton) { u.onWheel(x, y, b) })

	go u.statusLoop()
	go u.shareLoop()
	go u.spinLoop()
	go u.guardLogLoop()
	// 跟随系统 is a live preference, not a launch-time snapshot.
	go u.themeWatchLoop()
	go u.probeCore()         // stats the core, asks it which protocols it can parse
	u.reloadEndpoints(false) // fast cache read on the (main) GUI goroutine
	// Pool refresh and latency tests are MANUAL ONLY now. Startup only reads an
	// already cached list: no network fetch, no TCP probe, no classification.
	u.loadVPNGateCacheOnly()

	// Closing the window parks it in the tray instead of quitting: the session
	// keeps running, which is what a VPN client has to do. Only the tray menu's
	// "exit" sets u.quitting and lets the close through.
	mw.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		if u.quitting {
			return
		}
		if u.ni == nil || u.trayFailed {
			// Without a tray icon there is no way back to a hidden window, so
			// closing has to mean closing.
			u.quitting = true
			return
		}
		*canceled = true
		mw.Hide()
		if !u.trayHinted {
			u.trayHinted = true
			u.trayHint()
		}
	})

	mw.Show()
	u.initTray()
	// The window owns its top edge: no OS caption, no title text, only the three
	// buttons the page paints. Done after Show, because creating/showing the form
	// applies walk's own window styles.
	u.stripCaptionBar()
	u.fitDesignWindow()
	u.constrainWindowToWorkArea()
	u.setWindowIcon()
	u.invalidate()

	// Auto-connect starts here, after the window exists: the connect pipeline
	// posts its progress through Synchronize, which is a PostMessage and simply
	// waits in the queue until Run drains it below.
	if u.m.set.AutoConnect {
		u.addLog(tr("设置：启动后自动连接"), false)
		u.doConnect()
	}

	_ = mw.Run()

	// Stop the workers before tearing anything down, so no goroutine posts into
	// a disposed window.
	if u.cancel != nil {
		u.cancel()
	}
	// The session choices (protocol, TUN, Psiphon, autostart) are part of the
	// preference file too, so closing the window is the last chance to record
	// them for the next run.
	u.persistSession()
	// State on disk is the source of truth (the UI flag can lag a connect
	// that just finished), so always run the disconnect cleanup: the system
	// proxy must never outlive the window, and the elevated daemon (when in
	// use) makes the restore silent. Safe on an already-disconnected machine.
	// Bounded: a wedged core kill, or a proxy restore that falls back to the
	// elevated helper and waits on a UAC prompt, must not keep a windowless
	// process alive in Task Manager.
	done := make(chan struct{})
	go func() {
		_ = runDisconnectCmd(context.Background(), options{mixedPort: core.DefaultMixedPort})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
	}
	// Last line of defence, and it runs on both paths. runDisconnectCmd restores
	// the snapshot, but that call can wedge (elevation prompt nobody answered,
	// security software swallowing the write) and the state file can be missing
	// entirely. A host proxy pointing at a port whose core just died is the
	// single worst outcome of this program: the user closes it and every page
	// times out until they find Windows' proxy settings. Clearing is idempotent
	// and only touches the proxy when it names our port.
	clearProxyIfOurs(u.m.set.MixedPort, core.DefaultMixedPort)
	// Hand health ownership back: this window's claim must not outlive it, or
	// every other process would keep standing aside for an owner that left.
	releaseHealthOwner(os.Getpid())
	u.disposeFonts()
	u.freeGlowSprites()
	disposeLogo()
	cw.Dispose()
	mw.Dispose()
	return nil
}

// healStaleProxy clears a WinINET proxy that still points at our mixed port
// while nothing is listening on it. It is the startup half of the cleanup: the
// exit path restores the proxy, and this catches the sessions that never reached
// it (killed, crashed, or a restore that was blocked).
// healProxyIfStale clears a host proxy that points at our port while nothing is
// listening on it. Safe to call off the GUI thread; returns true when it
// actually cleared something, so the caller can log it once.
func healProxyIfStale(port int) bool {
	if port <= 0 {
		port = core.DefaultMixedPort
	}
	if !core.SystemProxyEnabledAt(port) {
		return false
	}
	if conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
		_ = conn.Close()
		return false
	}
	return core.ClearSystemProxy() == nil
}

func (u *natUI) healStaleProxy() {
	port := u.m.set.MixedPort
	if port <= 0 {
		port = core.DefaultMixedPort
	}
	if !core.SystemProxyEnabledAt(port) {
		return
	}
	// A core left behind by a killed session still holds the port, so the
	// liveness probe below would see a listener and keep a proxy that is about
	// to die with the orphan. Sweep the orphans first — that is exactly the
	// sequence behind "I closed it, reopened it, still no internet": the stale
	// core answered the probe, the heal was skipped, then the watchdog killed
	// the core and the proxy was left pointing at nothing.
	if cDir, err := coreDir(); err == nil {
		_ = core.KillStaleCores(core.CoreInDir(cDir))
	}
	// Only stale when nothing answers: a second instance or a live core would
	// own this port, and clearing then would break a working session.
	if !healProxyIfStale(port) {
		return
	}
	u.addLog(trf("已清理上次退出残留的系统代理（127.0.0.1:%d）", port), false)
}

func (u *natUI) disposeFonts() {
	for _, spec := range u.fonts {
		if f := *spec.dst; f != nil {
			f.Dispose()
			*spec.dst = nil
		}
	}
}

// rebuildFonts recreates the whole type ramp at the given zoom: every face is
// its design size times zoom, so at 1.5x the text is 1.5x too and the layout
// keeps the proportions it was designed with. Painted text is the only part of
// this window that is not scaled by the geometry helpers, and without this the
// cards grow while the words inside them stay 9pt.
//
// zoom is not u.k: k also contains the display's DPI (a 200% screen gives
// k = 2 for the default window), and GDI already renders a point size at that
// DPI. Dividing it out leaves the pure "the user made the window bigger"
// factor — the one thing the fonts have to follow.
//
// It is called from paint (the GUI thread) and only when the scale actually
// moved, so a drag-resize rebuilds at most a few dozen times.
func (u *natUI) rebuildFonts(zoom float64) error {
	if zoom <= 0 {
		zoom = 1
	}
	u.fontK = zoom
	for _, spec := range u.fonts {
		// The floor must stay low: at 200% DPI a 1:1 window needs zoom 0.5,
		// where a 6pt clamp would inflate every small face by a third.
		pt := int(math.Round(float64(spec.pt) * zoom))
		if pt < 3 {
			pt = 3
		}
		f, err := walk.NewFont(spec.name, pt, spec.style)
		if err != nil && spec.name != uiFontFallback {
			// The UI variant is missing on very old installs: fall back once.
			f, err = walk.NewFont(uiFontFallback, pt, spec.style)
		}
		if err != nil {
			return fmt.Errorf("font: %w", err)
		}
		if old := *spec.dst; old != nil {
			old.Dispose()
		}
		*spec.dst = f
	}
	return nil
}

// scaleFonts keeps the ramp in step with the window: a one-percent change is
// invisible, so it is not worth recreating eighteen faces for it.
func (u *natUI) scaleFonts(zoom float64) {
	if u.fontK > 0 && math.Abs(zoom-u.fontK) < 0.02 {
		return
	}
	if err := u.rebuildFonts(zoom); err != nil {
		u.fontK = zoom // do not retry every frame
	}
}

const (
	maxCoreLogLines = 3000
)

const (
	maxLogLines = 20000
)

const (
	trimLogTarget = 12000
)

func (u *natUI) action(id string) {
	m := u.m
	switch {
	case id == "connect":
		if m.connecting {
			// Cancelling is the only sensible meaning of the click while the
			// pipeline runs; swallowing it made the button look dead.
			u.cancelConnect()
			return
		}
		if m.connected {
			u.doDisconnect()
		} else {
			u.doConnect()
		}
	case strings.HasPrefix(id, "proto:"):
		if u.endpointTestBusy() {
			return
		}
		p := strings.TrimPrefix(id, "proto:")
		m.dropOpen = ""
		if p != m.proto {
			// Capability gate: never switch to (let alone render) a protocol
			// the installed core cannot parse — say so instead.
			if !u.protoOK(p) {
				u.addLog(trf("当前 Core 不支持 %s 协议，请升级 Core（Mihomo 官方最新版）", protoLabel(p)), true)
				return
			}
			m.proto = p
			m.pin = ""
			// Nested protocols cannot carry IPv6 (inner MTU is below the v6
			// minimum), so the family follows the capability down to v4 rather
			// than letting the page offer a choice the renderer would ignore.
			// Subscription mode has no WARP tunnel, so the gate skips it.
			if m.set.ConnMode != "subscription" && !protoV6Capable(p) && m.set.IPFamily != famV4 {
				u.mutateSettings(func(s *clientSettings) {
					s.IPFamily = famV4
					s.Pin = ""
				})
			}
			m.scroll = 0
			u.reloadEndpoints(false)
			u.invalidate()
			// Hot switch: a live connection swaps protocols without making
			// the user disconnect by hand first.
			if m.connected {
				u.doSwitch()
			}
		}
	case id == "psiphon":
		if !u.exitV6OK() {
			u.addLog(tr("仅 IPv6 模式下不能启用出口：Psiphon 服务器经 IPv4 出网"), true)
			return
		}
		m.psiphon = !m.psiphon
		// The exits replace the same thing; enabling one turns the others
		// off instead of letting a file/UI carry two.
		if m.psiphon {
			m.openvpn = false
			m.proton = false
			// The stacked exit is v4-only. Clamp the live family now:
			// saveSettings normalizes a copy, so without this the in-memory
			// selector would keep offering a v6 the session cannot carry.
			if m.set.IPFamily != famV4 {
				m.pin = ""
				u.mutateSettings(func(s *clientSettings) {
					s.IPFamily = famV4
					s.Pin = ""
				})
			}
		}
		u.invalidate()
		// Hot switch, like the protocol chips: a live connection swaps its exit
		// without making the user disconnect by hand first.
		if m.connected && u.exitOK() && !m.working && !m.connecting {
			u.doSwitch()
		}
	case id == "openvpn":
		if !u.exitOK() || !u.exitV6OK() {
			return
		}
		m.openvpn = !m.openvpn
		if m.openvpn {
			m.psiphon = false
			m.proton = false
			// VPN Gate is v4 end to end; clamp the family like Psiphon does.
			if m.set.IPFamily != famV4 {
				m.pin = ""
				u.mutateSettings(func(s *clientSettings) {
					s.IPFamily = famV4
					s.Pin = ""
				})
			}
		}
		u.invalidate()
		if m.openvpn {
			// Manual refresh only. Turning the switch on must not fetch the
			// pool from the network behind the user's back.
			u.loadVPNGateCacheOnly()
		}
		if m.connected && !m.working && !m.connecting {
			u.doSwitch()
		}
	case id == "proton":
		if !u.exitOK() || !u.exitV6OK() {
			return
		}
		m.proton = !m.proton
		if m.proton {
			// The exits replace the same thing: one on turns the rest off.
			m.psiphon = false
			m.openvpn = false
			// Proton's free tier hands out an IPv4 tunnel address; clamp the
			// family like the other two stacked exits do.
			if m.set.IPFamily != famV4 {
				m.pin = ""
				u.mutateSettings(func(s *clientSettings) {
					s.IPFamily = famV4
					s.Pin = ""
				})
			}
		}
		u.invalidate()
		if m.connected && !m.working && !m.connecting {
			u.doSwitch()
		}
	case id == "protonreg":
		u.protonRegisterAsync()
	case id == "drop:region", id == "drop:vpnregion", id == "drop:protonregion", id == "drop:proto", id == "drop:family", id == "drop:preset", id == "drop:capture", id == "drop:homenode", id == "drop:connmode", id == "drop:addmenu", id == "drop:submgr":
		which := strings.TrimPrefix(id, "drop:")
		if which == "connmode" && u.endpointTestBusy() {
			return
		}
		if m.dropOpen == which {
			m.dropOpen = ""
		} else {
			m.dropOpen = which
			if which == "vpnregion" {
				m.vpnScroll = 0
				// Opening the picker never refreshes the pool and never runs a
				// TCP probe. Both actions are triggered only by their buttons.
				u.loadVPNGateCacheOnly()
			}
			if which == "protonregion" {
				m.protonScroll = 0
			}
			if which == "region" {
				m.regionScroll = 0
				u.regionEnsureSelectedVisible()
			}
			if which == "homenode" {
				m.homeNodeScroll = 0
			}
			if which == "submgr" {
				m.subMgrScroll = 0
			}
		}
		u.debugLogf(fmt.Sprintf("action %s -> dropOpen=%q page=%q", id, m.dropOpen, m.page))
		u.invalidate()
	case id == "vpnrefresh":
		u.refreshVPNGatePool(true)
	case id == "protonrefresh":
		// The popup stays open while the pool re-fetches: the header button
		// flips to 刷新中… and the rows repaint when the list lands.
		u.refreshProtonServers()
	case id == "vpnprobe":
		u.runVPNProbe()
	case id == "suburl":
		m.dropOpen = ""
		u.importSubscriptionURL()
	case id == "subfile":
		m.dropOpen = ""
		u.importSubscriptionFile()
	case id == "subclip":
		m.dropOpen = ""
		u.importSubscriptionClipboard()
	case id == "subqr":
		m.dropOpen = ""
		u.importSubscriptionQR()
	case id == "subsingle":
		m.dropOpen = ""
		u.importSingleProxy()
	case id == "subrefresh":
		m.dropOpen = ""
		u.refreshSubscriptions()
	case strings.HasPrefix(id, "connmode:"):
		if u.endpointTestBusy() {
			return
		}
		mode := strings.TrimPrefix(id, "connmode:")
		m.dropOpen = ""
		if mode != m.set.ConnMode && (mode == "warp" || mode == "subscription") {
			m.set.ConnMode = mode
			// The family gate depends on the mode (a subscription node carries
			// its own v6 capability): re-clamp the live copy so it matches the
			// normalized file saveSettings writes.
			m.set.normalize()
			m.pin = m.set.Pin
			if err := saveSettings(m.set); err != nil {
				u.addLog(tr("设置保存失败: ")+err.Error(), true)
			}
			label := tr("WARP 模式")
			if mode == "subscription" {
				label = tr("订阅模式")
			}
			u.addLog(tr("模式切换")+": "+label, false)
			m.scroll = 0
		}
		u.invalidate()
	case id == "submode":
		if u.endpointTestBusy() {
			return
		}
		u.toggleConnMode()
	case id == "subnodes":
		// The home-page pill in subscription mode is the front-node selector:
		// the actual picking happens on the node page, which owns the grid.
		u.gotoPage(pageNodes)
	case id == "subdelay":
		// Same start/stop contract as the WARP sweep: the button that starts
		// the latency pass is the one that ends it.
		if u.subDelayBusy.Load() {
			u.addLog(tr("正在停止延迟测试…"), false)
			u.stopSubscriptionDelayTest()
		} else {
			u.testSubscriptionDelays()
		}
	case id == "subauto":
		if u.endpointTestBusy() {
			return
		}
		m.dropOpen = ""
		u.toggleSubAuto()
	case strings.HasPrefix(id, "subpick:"):
		if u.endpointTestBusy() {
			return
		}
		m.dropOpen = ""
		u.pickSubscriptionProxy(strings.TrimPrefix(id, "subpick:"))
	case id == "subrefreshcur":
		u.refreshCurrentSub()
	case id == "submgr:import":
		u.subMgrImport()
	case strings.HasPrefix(id, "subswitch:"):
		// "" is the "全部订阅" row, so an empty suffix is a real target.
		u.switchSubscription(strings.TrimPrefix(id, "subswitch:"))
	case strings.HasPrefix(id, "subedit:"):
		u.editSubscription(strings.TrimPrefix(id, "subedit:"))
	case strings.HasPrefix(id, "subdel:"):
		u.deleteSubscription(strings.TrimPrefix(id, "subdel:"))
	case strings.HasPrefix(id, "vpncountry:"):
		cc := strings.TrimPrefix(id, "vpncountry:")
		if strings.EqualFold(m.vpnExpanded, cc) {
			m.vpnExpanded = ""
		} else {
			m.vpnExpanded = cc
			for i, row := range u.vpnPopupRows() {
				if row.kind == vpnRowCountry && row.cc == cc {
					u.vpnEnsureRowVisible(i)
					break
				}
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickvpnnode:"):
		nid := strings.TrimPrefix(id, "pickvpnnode:")
		node, ok := u.vpnNodeByID(nid)
		if !ok {
			return
		}
		m.dropOpen = ""
		if m.set.OpenVPNNode != nid || m.set.OpenVPNRegion != node.CountryShort {
			u.mutateSettings(func(s *clientSettings) {
				s.OpenVPNNode = nid
				s.OpenVPNRegion = node.CountryShort
			})
			if m.connected && m.openvpn && !m.working && !m.connecting {
				u.doSwitch()
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickvpnregion:"):
		cc := strings.TrimPrefix(id, "pickvpnregion:")
		m.dropOpen = ""
		if m.set.OpenVPNRegion != cc || m.set.OpenVPNNode != "" {
			u.mutateSettings(func(s *clientSettings) {
				s.OpenVPNRegion = cc
				s.OpenVPNNode = ""
			})
			// The region shapes only the relay: a live OpenVPN session
			// re-applies it by reconnecting. With the exit off (which is also
			// when this picker is most used) there is no relay to move, so
			// saving is the whole job and the running session is left alone.
			if u.openvpnExitActive() && !m.working && !m.connecting {
				u.doSwitch()
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickprotonregion:"):
		cc := strings.TrimPrefix(id, "pickprotonregion:")
		m.dropOpen = ""
		if m.set.ProtonRegion != cc || m.set.ProtonNode != "" {
			u.mutateSettings(func(s *clientSettings) {
				s.ProtonRegion = cc
				// Picking a region (or the automatic row) drops the server
				// pin: the pin belongs to a country, and "automatic" means
				// least-loaded within the new scope.
				s.ProtonNode = ""
			})
			// The region shapes only the Proton entry: a live Proton session
			// re-applies it by reconnecting; with the exit off there is no
			// entry to move, so saving is the whole job.
			if u.protonExitActive() && !m.working && !m.connecting {
				u.doSwitch()
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "protoncountry:"):
		cc := strings.TrimPrefix(id, "protoncountry:")
		if strings.EqualFold(m.protonExpanded, cc) {
			m.protonExpanded = ""
		} else {
			m.protonExpanded = cc
			for i, row := range u.protonPopupRows() {
				if row.kind == protonRowCountry && row.cc == cc {
					u.protonEnsureRowVisible(i)
					break
				}
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickprotonnode:"):
		key := strings.TrimPrefix(id, "pickprotonnode:")
		node, ok := protonNodeByKey(key)
		if !ok {
			return
		}
		m.dropOpen = ""
		if m.set.ProtonNode != key || m.set.ProtonRegion != node.ExitCountry {
			u.mutateSettings(func(s *clientSettings) {
				s.ProtonNode = key
				s.ProtonRegion = node.ExitCountry
			})
			if u.protonExitActive() && !m.working && !m.connecting {
				u.doSwitch()
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickregion:"):
		cc := strings.TrimPrefix(id, "pickregion:")
		m.dropOpen = ""
		if m.set.PsiphonRegion != cc {
			u.mutateSettings(func(s *clientSettings) { s.PsiphonRegion = cc })
			// The region shapes only a Psiphon exit: like the exit switch, a
			// live Psiphon session re-applies it by reconnecting. A session
			// without the exit keeps running untouched.
			if u.psiphonExitActive() && !m.working && !m.connecting {
				u.doSwitch()
			}
		}
		u.invalidate()
	case strings.HasPrefix(id, "pickfamily:"):
		f := strings.TrimPrefix(id, "pickfamily:")
		m.dropOpen = ""
		if f != famV4 && f != famV6 && f != famBoth {
			u.invalidate()
			return
		}
		if f != famV4 && !u.familyV6OK() {
			if m.psiphon || m.openvpn || m.proton {
				u.addLog(tr("叠加出口仅支持 IPv4：请先关闭出口"), true)
			} else {
				u.addLog(trf("%s 不支持 IPv6：请先切换协议", protoDisplayName(m.proto)), true)
			}
			u.invalidate()
			return
		}
		if m.set.IPFamily != f {
			u.mutateSettings(func(s *clientSettings) { s.IPFamily = f })
			// normalize drops a pinned node that belongs to the other family.
			m.pin = m.set.Pin
		}
		u.invalidate()
	case id == "copyip":
		if ip := u.displayIP(); ip != "" {
			if err := setClipboardText(ip); err != nil {
				u.addLog(tr("复制失败")+": "+err.Error(), true)
			} else {
				u.addLog(tr("已复制到剪贴板"), false)
			}
			u.invalidate()
		}
	case id == "outer:wg" || id == "outer:awg":
		p := strings.TrimPrefix(id, "outer:")
		if m.outerProto != p && !m.working && !m.connecting {
			m.outerProto = p
			u.invalidate()
			if m.connected && m.proto == protoWWarp {
				u.doSwitch()
			}
		}
	case id == "inner:wg" || id == "inner:awg":
		p := strings.TrimPrefix(id, "inner:")
		if m.innerProto != p && !m.working && !m.connecting {
			m.innerProto = p
			u.invalidate()
			if m.connected && m.proto == protoWWarp {
				u.doSwitch()
			}
		}
	case id == "pin:clear":
		if u.scanPickLocked() {
			return
		}
		changed := m.pin != ""
		m.pin = ""
		u.mutateSettings(func(s *clientSettings) { s.Pin = "" })
		u.noteScanPick()
		if changed {
			u.warpAutoReconnect(tr("已切换为自动选择：断开当前连接并重连…"))
		}
		u.invalidate()
	case strings.HasPrefix(id, "row:"):
		if u.scanPickLocked() {
			return
		}
		pin := strings.TrimPrefix(id, "row:")
		changed := m.pin != pin
		m.pin = pin
		u.mutateSettings(func(s *clientSettings) { s.Pin = m.pin })
		u.noteScanPick()
		if changed {
			u.warpAutoReconnect(trf("已切换节点 %s：断开当前连接并重连…", pin))
		}
		u.invalidate()
	case id == "core":
		u.doCore()
	case id == "rescannow":
		// In subscription mode the refresh button belongs to the node list on
		// screen: re-download the subscriptions. Sweeping WARP nodes there
		// refreshed a pool the mode never uses.
		if u.m.set.ConnMode == "subscription" {
			u.refreshSubscriptions()
			return
		}
		// The same button starts the test and, once it is running, stops it.
		if u.rescanBusy.Load() {
			u.addLog(tr("正在停止延迟测试…"), false)
			u.stopEndpointScan()
			return
		}
		u.reloadEndpoints(true)
	case id == "logclear":
		u.m.logs = nil
		u.m.logScroll = 0
		u.invalidate()
	case id == "proxyretry":
		go u.retryProxySet()
	case id == "logcopy":
		if len(u.m.logs) == 0 {
			return
		}
		if err := setClipboardText(u.logText()); err != nil {
			u.addLog(tr("复制失败")+": "+err.Error(), true)
		} else {
			u.addLog(trf("%d 行日志已复制到剪贴板", len(u.m.logs)), false)
		}
		u.invalidate()
	default:
		// Page switcher, settings, about and update: all defined in
		// gui_pages_windows.go, keyed by their id prefix.
		u.actionPages(id)
	}
}

// paintPanics counts recovered paint panics: a broken frame must not flood the
// log at sixteen repaints a second.
var paintPanics int

func (u *natUI) paint(c *walk.Canvas, _ walk.Rectangle) (err error) {
	// Hit regions are rebuilt every frame. Publishing a half-built map was
	// fatal: the old code cleared u.sp first, so any panic or early return left
	// a black window with ZERO clickable spots — "全黑后怎么点都没反应" was
	// permanent. Build into a scratch slice and publish only a complete frame.
	prevSpots := u.sp
	u.sp = make([]spot, 0, len(prevSpots))
	frameOK := false
	defer func() {
		if rec := recover(); rec != nil {
			paintPanics++
			if paintPanics <= 3 {
				u.appendLog(fmt.Sprintf("界面绘制异常（已跳过该帧）: %v", rec), 2, false, false)
			}
			err = nil
		}
		if !frameOK {
			u.sp = prevSpots
			// Ask for one more frame, but never spin forever on a permanent bug.
			if paintPanics <= 12 {
				u.sync(func() { u.invalidate() })
			}
		}
	}()
	b := u.mw.ClientBoundsPixels()
	pxW := b.Width
	if pxW < 10 {
		pxW = 1080
	}
	// The design grid is 1080 wide and (700 + caption) tall; the display scales
	// it, and every widget converts through u.r/u.s.
	pxH := b.Height
	if pxH < 10 {
		pxH = 700 + capH
	}
	// Adaptive engine: k is the display DPI alone, so a logical pixel is a
	// physical pixel at 100% and twice that at 200%. dw/dh are the logical
	// client size the breakpoints lay out against; nothing letterboxes.
	dpi := c.DPI()
	if dpi <= 0 {
		dpi = 96
	}
	u.k = float64(dpi) / 96.0
	u.ox = 0
	u.oy = 0
	// The page-transition offset is transient: clear it before the wallpaper and
	// sidebar paint so only paintShell's page body ever moves.
	u.ax, u.ay = 0, 0
	u.winW = float64(pxW) / u.k
	u.dw = u.winW
	u.dh = float64(pxH)/u.k - capH
	// Every page is authored on a fixed 700-tall grid. When the window is
	// shorter than that, shrink the whole page to fit instead of clipping.
	// The factor stays in u.k after paint, so hit-testing matches the frame the
	// user sees. Home shares the same factor: its sidebar, type and content
	// must stay the same size as the other pages at the same window size.
	if u.dh < 700 {
		u.k *= u.dh / 700
		u.dw = float64(pxW) / u.k
		u.dh = float64(pxH)/u.k - capH
	}
	// Type follows the window, not the display: k already carries the DPI, so
	// dividing it out leaves the pure zoom the font ramp must follow.
	u.scaleFonts(u.k * 96.0 / float64(dpi))

	// One background brush per frame, always disposed. The old code passed
	// u.brush() straight into FillRectanglePixels: that handle was never freed
	// (measured leak ≈ 3.3 GDI objects/second), and any failure returned early
	// BEFORE wallpaper/shell were drawn. On Windows 11 26H2 a transient GDI or
	// DPI condition therefore produced a permanently black, unclickable window.
	// Use the sanitised size too: a 0x0 client bounds rectangle can be valid
	// during a DPI/resize transition and must not abort the whole frame.
	if bg := u.brush(th.window); bg != nil {
		if ferr := c.FillRectanglePixels(bg, walk.Rectangle{X: 0, Y: 0, Width: pxW, Height: pxH}); ferr != nil && paintPanics == 0 {
			u.appendLog("背景绘制失败（已继续绘制界面）: "+ferr.Error(), 2, false, false)
		}
		bg.Dispose()
	}
	u.paintWallpaper(c, pxW, pxH)
	u.paintShell(c)
	frameOK = true
	return nil
}

func (u *natUI) measure(c *walk.Canvas, s string, f *walk.Font) int {
	// TextCalcRect (DT_CALCRECT) is required: walk's MeasureTextPixels draws into
	// a metafile without it, so DrawTextEx leaves the rect at the proposed width
	// (10000) instead of shrinking it to the text. Without the flag every
	// measured width came back 10000, throwing centred brand text off-screen.
	b, _, _ := c.MeasureTextPixels(s, f, walk.Rectangle{X: 0, Y: 0, Width: 10000, Height: 200}, walk.TextSingleLine|walk.TextNoPrefix|walk.TextCalcRect)
	return b.Width
}

var (
	probeClientMu sync.Mutex
)

var (
	probeClients = map[string]*http.Client{}
)

var (
	regionOnce sync.Once
)

var (
	regionCC string
)
