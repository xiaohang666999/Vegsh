//go:build windows

package main

// Proton human verification, in-app. Proton's signup answers 9001 when it
// wants a captcha; the official Windows client then opens
// <api>/core/v4/captcha?Token=<HVToken> in a WebView2 overlay and reads the
// token the page posts back (window.chrome.webview.postMessage with
// Type "pm_captcha"). This is the same flow, in this program's own window: a
// modal dialog hosting an embedded WebView2 (Microsoft Edge runtime) that
// the user solves the captcha in. The token it returns is sent to the API as
// x-pm-human-verification-token, and the signup resumes.
//
// The GUI opens the dialog on its UI thread (owner = the main window). The
// CLI has no window, so the same dialog is created on a fresh OS thread with
// no owner; either way the function blocks until the captcha is solved or
// the user closes the dialog.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/jchv/go-webview2/pkg/edge"
	"github.com/jchv/go-webview2/webviewloader"
	"github.com/lxn/walk"
	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

// protonHVWebView2Dialog is the width/height the official client gives its
// captcha overlay (370x536) plus a margin, so the hCaptcha widget is never
// clipped. pm_height messages from the page would resize it dynamically; the
// fixed size covers every layout the page currently uses.
const (
	protonHVDialogW = 420
	protonHVDialogH = 640
)

// protonWebView2Available reports whether the Edge WebView2 runtime is
// installed (the dialog cannot work without it).
func protonWebView2Available() bool {
	v, err := webviewloader.GetInstalledVersion()
	return err == nil && v != ""
}

// protonHVUserCancelled is returned when the dialog is closed without a
// token. The connect pipeline reports it as a cancellation, not a failure.
var protonHVUserCancelled = errors.New("人机验证已取消")

// protonHVOwner is the window the GUI hands to the dialog so it stays on top
// of the main window. The CLI leaves it nil. Set once at GUI startup.
var protonHVOwner walk.Form

func init() {
	protonHVHook = protonHVDialog
}

// protonHVDialog is the protonHVHook implementation: it opens the captcha
// page in an embedded WebView2 and returns the token.
func protonHVDialog(ctx context.Context, apiBase, hvToken string) (string, error) {
	if !protonWebView2Available() {
		return "", protonHVUnavailable
	}
	url := strings.TrimRight(apiBase, "/") + "/core/v4/captcha?Token=" + hvToken
	type result struct {
		token string
		err   error
	}
	resCh := make(chan result, 1)
	run := func() {
		tok, err := protonHVDialogOnThisThread(ctx, url)
		resCh <- result{tok, err}
	}
	// The GUI's windows live on the UI thread; a dialog created anywhere else
	// would be owned by a window of another thread, which Windows forbids for
	// the modal loop walk runs. The connect pipeline calls this from its own
	// goroutine, so the work is handed to the UI thread through the
	// dispatch hook the GUI installs (protonHVDispatch). dlg.Run pumps
	// messages, so the main window stays responsive while this blocks.
	// Without a hook (CLI) a dedicated OS thread hosts the dialog instead.
	if protonHVDispatch != nil {
		protonHVDispatch(run)
	} else {
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			run()
		}()
	}
	select {
	case r := <-resCh:
		return r.token, r.err
	case <-ctx.Done():
		// The dialog thread keeps running until the user closes it; the
		// result is dropped. Nothing leaks beyond that one window.
		return "", ctx.Err()
	}
}

// protonHVDispatch, when set by the GUI, runs f on the UI thread. The CLI
// leaves it nil.
var protonHVDispatch func(f func())

// protonHVDialogOnThisThread opens the dialog on the calling thread, which
// must be an STA with a message loop (the GUI's UI thread, or the dedicated
// thread protonHVDialog locked for the CLI). Blocks until solved or closed.
func protonHVDialogOnThisThread(ctx context.Context, url string) (string, error) {
	var token string
	var dlgErr error

	// WebView2 and walk's windows both need an OLE-initialized thread. The
	// GUI thread already is one (S_FALSE); the CLI's dedicated thread is not.
	if hr := win.OleInitialize(); hr != win.S_OK && hr != win.S_FALSE {
		return "", fmt.Errorf("OLE 初始化失败：0x%x", uint32(hr))
	}
	defer win.OleUninitialize()

	dlg, err := walk.NewDialogWithFixedSize(protonHVOwner)
	if err != nil {
		return "", fmt.Errorf("人机验证窗口创建失败: %w", err)
	}
	bg, _ := walk.NewSolidColorBrush(dialogSurface())
	if bg != nil {
		dlg.SetBackground(bg)
	}
	icon := styleDialog(dlg)
	defer func() {
		dlg.Dispose()
		if icon != nil {
			icon.Dispose()
		}
		if bg != nil {
			bg.Dispose()
		}
	}()
	_ = dlg.SetTitle(tr("Proton 人机验证"))
	_ = dlg.SetSize(walk.Size{Width: protonHVDialogW, Height: protonHVDialogH})

	host, err := walk.NewComposite(dlg)
	if err != nil {
		return "", fmt.Errorf("人机验证窗口创建失败: %w", err)
	}

	// The WebView2 environment is created before the dialog is shown; Embed
	// pumps messages until the browser process answers, so it must run on
	// this thread (the one the dialog lives on).
	chromium := edge.NewChromium()
	if d, derr := protonWebView2DataDir(); derr == nil {
		chromium.DataPath = d
	}
	done := make(chan struct{})
	var once sync.Once
	// userClosing is set while the dialog is being closed by the user (X /
	// Esc): the window is already going away, so no Accept() is posted.
	userClosing := false
	finish := func(tok string, err error) {
		once.Do(func() {
			token = tok
			dlgErr = err
			close(done)
			if !userClosing {
				dlg.Synchronize(func() { dlg.Accept() })
			}
		})
	}
	hwnd := uintptr(host.Handle())
	if !chromium.Embed(hwnd) {
		return "", fmt.Errorf("WebView2 初始化失败：%w", protonHVUnavailable)
	}
	defer protonWebView2Close(chromium)
	// The captcha page reports with window.chrome.webview.postMessage( OBJECT )
	// — {"Type":"pm_captcha","Token":…} or {"Type":"pm_height","Height":…}.
	// go-webview2's own MessageCallback only reads TryGetWebMessageAsString,
	// which fails for an object (the official clients read the JSON form), so
	// this adds a second WebMessageReceived handler that calls
	// GetWebMessageAsJSON and parses the payload (protonHVParseMessage).
	hvHandler := newProtonHVMessageHandler(func(msg string) {
		m, ok := protonHVParseMessage(msg)
		if !ok {
			return
		}
		switch m.Type {
		case "pm_captcha":
			if m.Token == "" {
				return
			}
			finish(m.Token, nil)
		case "pm_height":
			// Fixed-size host: acknowledged by doing nothing. The page
			// renders at its default height, which the dialog was sized for.
		}
	})
	if !protonWebView2AddMessageHandler(chromium, hvHandler) {
		return "", fmt.Errorf("WebView2 初始化失败：%w", protonHVUnavailable)
	}
	// Keep the callback object alive for as long as the dialog can deliver
	// events: the COM side only holds a raw pointer.
	defer protonHVKeepAlive(hvHandler)()
	defer protonHVFollower(hwnd, chromium)()

	// Position the host over the dialog's client area and size the browser
	// to it once the dialog has its final bounds.
	fit := func() {
		_ = host.SetBounds(dlg.ClientBounds())
		chromium.Resize()
	}
	dlg.Starting().Attach(func() {
		dlg.Synchronize(func() {
			fit()
			chromium.Focus()
		})
	})
	dlg.SizeChanged().Attach(func() { fit() })
	dlg.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		userClosing = true
		finish("", protonHVUserCancelled)
	})
	go func() {
		select {
		case <-ctx.Done():
			// A cancellation from the connect pipeline: close the dialog
			// from its own thread, exactly as a solved captcha would.
			dlg.Synchronize(func() { finish("", ctx.Err()) })
		case <-done:
		}
	}()

	chromium.Navigate(url)
	_ = dlg.Run()
	if dlgErr != nil {
		return "", dlgErr
	}
	if token == "" {
		return "", protonHVUserCancelled
	}
	return token, nil
}

// protonWebView2DataDir keeps the captcha browser profile inside the portable
// folder rather than %APPDATA%\<exe>, consistent with everything else this
// program writes.
func protonWebView2DataDir() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	p := filepath.Join(d, "webview2-hv")
	if err := os.MkdirAll(p, 0o755); err != nil {
		return "", err
	}
	return p, nil
}

// protonHVKeepAlive pins a handler so the garbage collector cannot move or
// drop it while WebView2 may still call it; the returned func unpins it.
func protonHVKeepAlive(h *protonHVMessageHandler) func() {
	protonHVLive.Store(h, struct{}{})
	return func() { protonHVLive.Delete(h) }
}

var protonHVLive sync.Map

// protonHVFollower subclasses the host window so WebView2 hears about every
// position change (NotifyParentWindowPositionChanged); without it the browser
// content lags behind the frame while the dialog is dragged. The returned
// func restores the previous window procedure.
func protonHVFollower(hwnd uintptr, chromium *edge.Chromium) func() {
	callOld := proc("CallWindowProcW")
	setLong := proc("SetWindowLongPtrW")
	var (
		old     uintptr
		newProc = windows.NewCallback(func(h, msg, wp, lp uintptr) uintptr {
			r, _, _ := callOld.Call(old, h, msg, wp, lp)
			const wmWindowPosChanged = 0x0047
			if msg == wmWindowPosChanged {
				_ = chromium.NotifyParentWindowPositionChanged()
			}
			return r
		})
	)
	if o, _, _ := setLong.Call(hwnd, ^uintptr(3), newProc); o != 0 { // GWLP_WNDPROC = -4
		old = o
	}
	return func() {
		if old != 0 {
			setLong.Call(hwnd, ^uintptr(3), old)
		}
	}
}

// WebView2 COM ABI slots used below by index. The binding package keeps the
// ICoreWebView2 pointer private and its own WebMessageReceived handler reads
// only TryGetWebMessageAsString, which yields nothing for the object messages
// the captcha page posts — so this file adds a second handler through the
// raw interface. Slots count IUnknown's three methods first.
const (
	protonWVSlotAddWebMessageReceived = 34 // ICoreWebView2: ...PostWebMessageAsString(33), AddWebMessageReceived
	protonWVSlotGetWebMessageAsJSON   = 4  // ICoreWebView2WebMessageReceivedEventArgs: GetSource(3), GetWebMessageAsJSON
	protonWVSlotControllerClose       = 23 // ICoreWebView2Controller: 20 methods after IUnknown, Close
	protonWVSlotGetCoreWebView2       = 24 // ICoreWebView2Controller: ...Close(23), GetCoreWebView2
)

// protonWVCall invokes vtable slot `slot` on the COM interface at `p` with
// the given arguments and returns its HRESULT.
func protonWVCall(p uintptr, slot int, args ...uintptr) uintptr {
	if p == 0 {
		return 0
	}
	vtbl := *(**uintptr)(unsafe.Pointer(p))
	fn := *(*uintptr)(unsafe.Add(unsafe.Pointer(vtbl), uintptr(slot)*unsafe.Sizeof(uintptr(0))))
	if fn == 0 {
		return 0
	}
	all := append([]uintptr{p}, args...)
	r, _, _ := syscall.SyscallN(fn, all...)
	return r
}

// protonWebView2Of returns the ICoreWebView2 behind the controller, or 0.
func protonWebView2Of(e *edge.Chromium) uintptr {
	ctrl := e.GetController()
	if ctrl == nil {
		return 0
	}
	var wv uintptr
	protonWVCall(uintptr(unsafe.Pointer(ctrl)), protonWVSlotGetCoreWebView2, uintptr(unsafe.Pointer(&wv)))
	return wv
}

// protonWebView2Close releases the controller (ICoreWebView2Controller.Close)
// so the browser process is shut down instead of outliving the dialog.
func protonWebView2Close(e *edge.Chromium) {
	defer func() { _ = recover() }()
	ctrl := e.GetController()
	if ctrl == nil {
		return
	}
	protonWVCall(uintptr(unsafe.Pointer(ctrl)), protonWVSlotControllerClose)
	runtime.KeepAlive(ctrl)
}

// protonWebView2AddMessageHandler subscribes h to the webview's
// WebMessageReceived event (the token is never removed: the webview dies with
// the dialog).
func protonWebView2AddMessageHandler(e *edge.Chromium, h *protonHVMessageHandler) bool {
	wv := protonWebView2Of(e)
	if wv == 0 {
		return false
	}
	var token int64
	hr := protonWVCall(wv, protonWVSlotAddWebMessageReceived,
		uintptr(unsafe.Pointer(h)), uintptr(unsafe.Pointer(&token)))
	return hr == 0 // S_OK
}

// protonHVMessageHandler is a hand-built COM callback object implementing
// ICoreWebView2WebMessageReceivedEventHandler { IUnknown, Invoke }. Its vtable
// is a package-level array of syscall callbacks; the object is a struct whose
// first field points at that vtable, which is what a COM interface pointer is.
type protonHVMessageHandler struct {
	vtbl *uintptr
	fn   func(string)
	refs int32
}

var protonHVMessageHandlerVtbl = func() (vt [4]uintptr) {
	// QueryInterface: answer S_OK without writing *object, the same contract
	// go-webview2's own handlers use — WebView2 QIs only for the IID it passed.
	vt[0] = syscall.NewCallback(func(this, refiid, object uintptr) uintptr { return 0 })
	vt[1] = syscall.NewCallback(func(this uintptr) uintptr {
		h := (*protonHVMessageHandler)(unsafe.Pointer(this))
		return uintptr(atomic.AddInt32(&h.refs, 1))
	})
	vt[2] = syscall.NewCallback(func(this uintptr) uintptr {
		h := (*protonHVMessageHandler)(unsafe.Pointer(this))
		return uintptr(atomic.AddInt32(&h.refs, -1))
	})
	// Invoke(this, sender *ICoreWebView2, args *WebMessageReceivedEventArgs)
	vt[3] = syscall.NewCallback(func(this, sender, args uintptr) uintptr {
		h := (*protonHVMessageHandler)(unsafe.Pointer(this))
		var jsonPtr *uint16
		protonWVCall(args, protonWVSlotGetWebMessageAsJSON, uintptr(unsafe.Pointer(&jsonPtr)))
		if jsonPtr == nil {
			return 0
		}
		msg := windows.UTF16PtrToString(jsonPtr)
		windows.CoTaskMemFree(unsafe.Pointer(jsonPtr))
		if h.fn != nil {
			h.fn(msg)
		}
		return 0 // S_OK
	})
	return vt
}()

func newProtonHVMessageHandler(fn func(string)) *protonHVMessageHandler {
	h := &protonHVMessageHandler{fn: fn, refs: 1}
	h.vtbl = &protonHVMessageHandlerVtbl[0]
	return h
}
