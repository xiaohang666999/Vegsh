//go:build windows

package app

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/lxn/walk"
)

// fonts is the whole type ramp plus a monospace face for the log console. The
// palettes live in gui_theme_windows.go.
//
// The numbers in the token names are the ramp's *steps*, not point sizes: the
// real size of every face is fontSpecs' pt value times the window scale, so a
// maximised window enlarges type with the cards instead of leaving 9pt text
// swimming in a 1.5x layout. Steps are spaced by role (caption 9 / label 10 /
// body 11 / value 17 / title 15), which is what keeps the cards looking
// related instead of hand-sized.
type fonts struct {
	f8, f9, f10, f10b, f11b, f12b, f12, f13, f13b, f15, f15b, f16b, f17b, f18b, f22b, f25b, f30b *walk.Font
	fmono, fmonoL                                                                                *walk.Font
}

// fontSpec is one face of the ramp: where to store it, its family and its size
// at window scale 1.0 (the 1080x700 design grid).
type fontSpec struct {
	dst   **walk.Font
	name  string
	pt    int
	style walk.FontStyle
}

// uiFont is the typeface: the Windows UI variant of YaHei is the closest thing
// to the macOS system look that ships with every Chinese Windows install — it
// is lighter and better hinted than plain "Microsoft YaHei".
const uiFont = "Microsoft YaHei UI"

const uiFontFallback = "Microsoft YaHei"

type natModel struct {
	proto      string
	outerProto string // WARP-in-WARP outer carrier (wg|awg)
	innerProto string // WARP-in-WARP inner tunnel (wg|awg)
	psiphon    bool   // Psiphon exit switch: base protocol + Psiphon (never for chained protocols)
	openvpn    bool   // OpenVPN (VPN Gate) exit switch; mutually exclusive with Psiphon
	proton     bool   // Proton exit switch; mutually exclusive with the other two exits
	// vpnCountries is the VPN Gate pool grouped by country, for the OpenVPN
	// region dropdown. It is derived from the cached node list, so the popup
	// never offers a country with no node behind it. vpnNodes keeps the full
	// pool so an expanded country can list its relays with measured latency.
	vpnNodes     []vpnGateNode
	vpnCountries []vpnGateCountry
	vpnExpanded  string // country whose node list is open in the popup
	vpnPoolBusy  bool
	vpnPoolNote  string
	vpnScroll    int // vpnregion popup scroll (rows)
	regionScroll int // Psiphon region popup scroll (rows)
	protonScroll int // Proton region popup scroll (rows)
	// protonRefreshBusy gates the Proton popup header's 刷新 button while the
	// pool re-fetch is in flight — the vpnPoolBusy counterpart for V3.
	protonRefreshBusy bool
	// protonExpanded is the country whose Proton node list is open in the
	// region popup — the VPN Gate picker's vpnExpanded for the V3 exit.
	protonExpanded string
	vpnProbeBusy   bool // latency probe for the cached pool is in flight
	vpnMeasured    bool // the current pool already carries measured latency
	// Progress for the manual test, drawn under the picker header.
	vpnProbeDone  int
	vpnProbeTotal int
	// vpnProbeOK / vpnProbeFail split the finished run so the result line says
	// how many relays actually answered instead of only "12/12 completed",
	// which read as success when every row had failed.
	vpnProbeOK   int
	vpnProbeFail int
	// probeResults keeps this session's measured state per node ID. The pool
	// slice is rebuilt on every refresh (which resets every row to 未检测), so
	// results stored only on the nodes vanished from the list while the header
	// still said "测试完成". Keyed by id, they survive a rebuild.
	probeResults    map[string]probeResult
	vpnProbeCurrent string
	vpnProbeNote    string // scope: 全部 / 指定国家 / 指定节点
	endpoints       []cachedEndpoint
	pin             string
	scanFresh       bool
	// scanStopped marks a sweep the user stopped with 延迟测试: the rows on
	// screen are the ones verified before the stop, not a complete scan.
	scanStopped bool
	scanAt      time.Time
	// scanPickAt is when the user last picked a node during a running sweep.
	// A pick that landed mid-scan is an explicit, fresh choice; the finished
	// sweep must not silently replace it with the node it ranked first.
	// warpAutoReconnectAfterScan only re-selects when the pick predates the
	// sweep it is finishing.
	scanPickAt time.Time
	// scanStartedAt is when the running sweep began, so "picked during this
	// scan" is decided against the sweep's own start and not wall-clock luck.
	scanStartedAt time.Time
	// lastScanResetAt is the scan timestamp the table last reset its scroll
	// for, so one finished sweep scrolls to the top exactly once.
	lastScanResetAt time.Time
	// subTestAt is when the last subscription latency test finished; the mode
	// page footer shows it as 上次测试 in subscription mode.
	subTestAt time.Time

	connecting bool
	// cancelling is true between the cancel click and the pipeline returning:
	// the button says "正在取消…" instead of pretending to still connect.
	cancelling bool
	// connectAt is when the current attempt started: the button shows the
	// elapsed seconds, which is what tells a user "it is still working" even
	// between animation frames.
	connectAt time.Time
	working   bool // true while a connect/disconnect goroutine is in flight
	connected bool
	status    clientState
	latency   int64 // live delay ms: through the tunnel, or direct when idle
	samples   []int64
	upRates   []int64 // live throughput samples, bytes/sec (upload)
	downRates []int64 // live throughput samples, bytes/sec (download)
	// Session byte totals and per-direction peaks for the home traffic card.
	// Totals come from the core's /connections counters (cumulative for the
	// run); peaks are the largest rate sample seen this session. Both clear
	// with the rate rings on disconnect.
	sessionUp   int64
	sessionDown int64
	peakUp      int64
	peakDown    int64
	// shareBytes is the live per-category byte split from /connections, indexed
	// by the shareCat* constants; shareTotal is their sum. A zero total hides
	// the share panel rather than drawing a fabricated split.
	shareBytes [5]int64
	shareTotal int64
	// homeNodeScroll is the home node dropdown's list offset, in rows.
	homeNodeScroll int

	// The machine's own coordinates, shown on the home tiles while no tunnel
	// is up: the LAN address, and the public IP's country/city.
	localLan  string
	localIP   string
	localCC   string
	localCity string

	logs []natLog // newest last; capped by addLog

	coreInstalled bool
	coreSize      int64
	coreBusy      bool
	coreVersion   string          // parsed from `mihomo -v` by the capability probe
	capab         map[string]bool // protocol → core can parse its config

	proxyBlocker   string // security suite detected while ProxyWarn is set (banner hint)
	blockerChecked bool   // DetectProxyBlocker ran once (touched only by statusLoop)

	// proxyLost means the session is up but the host proxy no longer points at
	// our port (another client rewrote WinINET). Every browser then goes out
	// directly, so the home page must stop saying 已连接.
	proxyLost bool

	hover  string
	spin   int
	scroll int // node list scroll (rows)
	// Settings scroll: design-pixel offset into the single settings column and
	// the furthest it may go, both recomputed by the page each paint.
	setScroll    int
	setScrollMax int
	// dropOpen names the currently open dropdown popup ("", "region" or
	// "proto"). One at a time; a click anywhere else closes it.
	dropOpen string

	// Shell state: which page, which tab inside it, and the node list's own
	// view (search text, filter, sort, how many rows fit).
	page            string
	nodeSearch      string
	nodeFilter      string
	nodeSort        string
	nodeVisibleRows int
	// Subscription grid: rows that fit, and the largest scroll offset. The
	// wheel uses these instead of the WARP endpoint count in mode B.
	subVisibleRows int
	subMaxScroll   int
	// subTesting marks nodes whose latency test is in flight, so the list can
	// animate 未检测 → 测试中(spinner) → 延迟. Nil when no test is running.
	subTesting map[string]bool
	// subStopped is true when the last subscription test was cut short by the
	// user: the nodes still marked 测试中 keep a 已停止 hint instead of looking
	// like a measurement that never came back.
	subStopped bool
	// subMgrScroll is the subscription-manager popup's list offset, in rows.
	subMgrScroll   int
	logTab         string
	logScroll      int // run-log lines scrolled up from the newest; 0 follows live
	logVisibleRows int // rows the last run-log paint could show

	// set is the persisted preference file, kept in the model so every page
	// renders straight from it.
	set      clientSettings
	setDirty bool // a setting changed while connected: reconnect applies it

	// geoBusy is true while the geo databases the bypass preset needs are
	// downloading, so a second click cannot start a second transfer.
	geoBusy bool

	// scrollDrag is the settings scrollbar's grab state. The wheel alone was
	// the only way to scroll that page, which is what users complained about.
	scrollDrag   bool
	scrollGrabDY float64 // pointer offset inside the thumb, design units

	// connectCancel stops the connect pipeline started by connectAsync. The
	// button stays clickable while connecting, and that click has to do
	// something rather than being swallowed.
	connectCancel context.CancelFunc
}

// natLog is one line of the log panel.
type natLog struct {
	at    time.Time
	text  string
	lv    int  // 0 = info, 1 = warning, 2 = error
	core  bool // came from the mihomo core, not the client itself
	stage bool // connection pipeline progress: the "sessions" view's material
}

func newNatModel() *natModel {
	return &natModel{
		proto:      protoWG,
		outerProto: protoWG,
		innerProto: protoWG,
		samples:    make([]int64, 0, 240),
		page:       pageHome,
		nodeFilter: "all",
		nodeSort:   "latency",
		logTab:     "run",
		set:        defaultSettings(),
	}
}

type spot struct {
	id      string
	r       walk.Rectangle
	enabled bool
}

type natUI struct {
	mw *walk.MainWindow
	cw *walk.CustomWidget

	m *natModel

	// lastHealAt paces the periodic stale-proxy sweep: the startup heal can be
	// skipped while an orphan core still holds the port, and the orphan dies
	// seconds later, so one check at launch is not enough.
	lastHealAt time.Time

	f  fonts
	sp []spot
	k  float64

	// The layout is adaptive: k is the display's DPI factor (times a shrink
	// factor on short non-home pages), ox/oy stay zero, and dw/dh are the
	// logical client width/height the breakpoints lay out against. dh excludes
	// the caption band. winW is the DPI-only logical width (no page shrink), so
	// the sidebar breakpoint does not drift when a short page is scaled down.
	ox, oy int
	dw, dh float64
	winW   float64
	// fonts is the ramp's construction table, and fontK the scale it was built
	// for: paint rebuilds the whole ramp when the window scale drifts.
	fonts []fontSpec
	fontK float64

	glowSpr map[string]*glowSprite

	ctx    context.Context
	cancel context.CancelFunc

	// repairing keeps only one repair inside this process. Ownership keeps
	// other processes out, but nothing stops this loop from meeting the fail
	// count again while the goroutine it already spawned is still verifying a
	// candidate - and two repairs at once means two sets of core kills,
	// state writes and proxy changes interleaved on one session.
	repairing atomic.Bool

	// rescanBusy keeps a burst of clicks on the refresh button (or a click
	// landing while the frame is redrawn) from starting several 1-2 minute
	// scans at once. Each one re-registers, rewrites the endpoint cache and
	// logs "重新扫描 WARP 节点" — four identical lines in one second were
	// four concurrent scans, not one.
	rescanBusy atomic.Bool

	// scanCancel stops the running WARP endpoint sweep. Set on the GUI thread
	// when a sweep starts and cleared when it returns, so the 延迟测试 button
	// can turn into 停止测试 for the whole run.
	scanCancel context.CancelFunc

	// subDelayBusy keeps only one subscription latency test in flight; each
	// one starts its own temporary mihomo core.
	subDelayBusy atomic.Bool
	// subDelayCancel stops the running subscription latency test the same way
	// scanCancel stops a sweep: the same button cancels whichever test is in
	// flight. Written on the GUI thread only.
	subDelayCancel context.CancelFunc
	// subRefreshBusy keeps only one subscription re-fetch in flight: the
	// refresh button re-downloads every remembered URL.
	subRefreshBusy atomic.Bool
	// probeBase is the WARP base an OpenVPN probe dials through, prepared once
	// per run and cleared when it ends. Written by the probe goroutine before it
	// starts its workers and read by its own render callback only; the painter
	// never touches it.
	probeBase *probeCarrier

	// ni is the tray icon. Closing the window hides it there instead of
	// quitting, so the tunnel keeps running; the close is only allowed once
	// u.quitting is set from the tray menu.
	ni            *walk.NotifyIcon
	quitting      bool
	quitScheduled bool
	trayHinted    bool
	trayAttempts  int
	trayFailed    bool

	// scrollDrag is the settings scrollbar's grab state: the wheel used to be
	// the only way to scroll that page, which is what users complained about.
	scrollDrag   bool
	scrollGrabDY float64 // pointer offset inside the thumb, design units

	// logDrag is the run-log scrollbar's grab state, same contract as the
	// settings one: the thumb must be draggable, not wheel-only.
	logDrag   bool
	logGrabDY float64

	// pageDrag tracks touch-style click-and-drag scrolling on scrollable pages.
	pageDragPending bool
	pageDragActive  bool
	pageDragStartX  int
	pageDragStartY  int
	pageDragLastY   int
	pageDragAccum   float64
	pageDragSpot    spot
	pageDragHasSpot bool
	// pageDragDrop is the dropdown that was open when the press landed: "" is
	// a drag of the page itself, anything else is a drag of that picker's list
	// (the two exit-region pickers on the settings page). The gesture is the
	// same either way — held in place it is a click, moved it scrolls — and it
	// ends without clicking if that dropdown is no longer the one in front.
	pageDragDrop string

	// pageAnimAt stamps a page switch so paintShell can slide/fade the new page
	// in; spinLoop keeps repainting until the transition window closes.
	pageAnimAt time.Time
	// ax/ay are the transient page-transition offset, in device pixels, added
	// into sx/sy (and removed in ux/uy). Zero except mid-transition.
	ax, ay int

	// connectCancel stops the connect pipeline started by connectAsync. The
	// button stays clickable while connecting, and that click has to do
	// something rather than being swallowed.
	connectCancel context.CancelFunc

	// stateEpoch invalidates a status-loop tick that loaded state before a
	// connect/disconnect/repair finished. Without it, an idle tick that was
	// already probing the local network when a connect completed applied the
	// stale connected:false snapshot last, and the freshly connected home page
	// flipped back to the LAN IP and local flag until the next tick.
	stateEpoch atomic.Int64
}

// s scales a length (width, height, radius) from the design grid to pixels.
func (u *natUI) s(v float64) int { return int(v*u.k + 0.5) }

// sx / sy scale a coordinate and add the centring offset; only these two may be
// used for an x or a y. Lengths go through s. sy also skips the caption band, so
// every page can keep using 0 as its own top edge while the window draws its
// buttons above it.
func (u *natUI) sx(v float64) int { return u.ox + u.ax + u.s(v) }

func (u *natUI) sy(v float64) int { return u.oy + u.ay + u.s(v+capH) }

// ux / uy are the inverse, for the few places that reason about a point the
// canvas already drew (the sparkline column fill).
func (u *natUI) ux(px int) float64 { return (float64(px) - float64(u.ox+u.ax)) / u.k }

func (u *natUI) uy(px int) float64 { return (float64(px) - float64(u.oy+u.ay)) / u.k }

func (u *natUI) r(x, y, w, h float64) walk.Rectangle {
	return walk.Rectangle{X: u.sx(x), Y: u.sy(y), Width: u.s(w), Height: u.s(h)}
}

func (u *natUI) p(x, y float64) walk.Point { return walk.Point{X: u.sx(x), Y: u.sy(y)} }

// pxRect is a rectangle given entirely in device pixels: full-bleed surfaces
// (the window, the sidebar strip) are not part of the design grid.
func pxRect(x, y, w, h int) walk.Rectangle {
	return walk.Rectangle{X: x, Y: y, Width: w, Height: h}
}

func (u *natUI) addSpot(id string, r walk.Rectangle, enabled bool) {
	u.sp = append(u.sp, spot{id: id, r: r, enabled: enabled})
}
