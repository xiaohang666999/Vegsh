//go:build windows

package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jchv/go-webview2"
)

// protonHVBridgeJS is the injected patch — and its centrepiece is NOT a
// listener but an impersonation, because the verify page never posts anything
// to a WebView2 window otherwise.
//
// The page re-evaluates its broadcast target on EVERY message
// (verify app, broadcast module):
//
//	rQ() = window.AndroidInterface ? "android"
//	     : window.chrome && window.chrome.webview ? "webview"
//	     : "web"
//	a1(msg) switch (rQ()):
//	  "android": window.AndroidInterface.dispatch(jsonString)  ← direct call
//	  "webview": break;                                       ← sends NOTHING
//	  "web":     window.parent.postMessage(jsonString, "*")
//
// WebView2 always exposes window.chrome.webview, so the target resolves to
// "webview" — a case whose body is an empty break. The completion message is
// never emitted, the window never closes, and a manual close is all that is
// left: exactly the reported bug. (The Android client works because a plain
// Android WebView has no chrome.webview and lands on "web".)
//
// Defining window.AndroidInterface — Proton's own official Android bridge
// contract, only ever READ by the page — flips detection to "android", where
// the payload arrives as a synchronous direct call to dispatch(json). The
// forwarder then hands it to the host over chrome.webview.postMessage,
// shaped as the RPC envelope the Go-side binding expects (with a pre-
// registered no-op resolver so the library's reply eval is harmless).
//
// Detection is live (rQ() runs per broadcast), so the patch only has to land
// before the human finishes the CAPTCHA — the periodic ExecuteScript ticker
// guarantees that. The script is idempotent: AndroidInterface is re-assigned
// harmlessly, the message listener is guarded.
//
// A secondary 'message' listener (platform "web" path) is kept as a fallback,
// with a STRICT Proton-only origin check: go-webview2 echoes every host-bound
// message back into the page with an empty origin, and a permissive check
// would forward that echo into an infinite loop.
const protonHVBridgeJS = `(function() {
  function vegshForward(raw) {
    try {
      if (raw && typeof raw !== "string") raw = JSON.stringify(raw);
      if (!raw) return;
      var RPC = window._rpc = (window._rpc || {nextSeq: 1});
      var seq = RPC.nextSeq++;
      RPC[seq] = {resolve: function(){}, reject: function(){}};
      var env = JSON.stringify({id: seq, method: "vegshVerifyBridge", params: [raw]});
      if (window.chrome && window.chrome.webview && window.chrome.webview.postMessage) {
        window.chrome.webview.postMessage(env);
        return;
      }
      if (window.external && window.external.invoke) {
        window.external.invoke(env);
        return;
      }
      if (typeof window.vegshVerifyBridge === "function") {
        window.vegshVerifyBridge(raw);
      }
    } catch (e) {}
  }
  try {
    window.AndroidInterface = {dispatch: function(raw){ vegshForward(raw); }};
  } catch (e) {}
  if (!window.__vegshHvListenerInstalled) {
    window.__vegshHvListenerInstalled = true;
    window.VegshVerifyBridge = {onMessage: function(raw){ if (raw) vegshForward(raw); }};
    window.addEventListener('message', function(event) {
      try {
        var origin = (event && event.origin) ? String(event.origin) : '';
        if (origin.indexOf('proton.me') === -1 &&
            origin.indexOf('protonvpn.') === -1 &&
            origin.indexOf('protonmail.') === -1) {
          return;
        }
        var data = event ? event.data : null;
        if (!data) return;
        var raw = (typeof data === 'string') ? data : JSON.stringify(data);
        if (!raw) return;
        if (raw.indexOf('"method":"vegshVerifyBridge"') !== -1) return;
        vegshForward(raw);
      } catch (e) {}
    }, false);
  }
})();`

// showProtonVerifyDialog runs Proton's human-verification page in an in-program
// WebView2 window. It blocks the calling goroutine — which must NOT be the GUI
// thread: WebView2 needs a thread with its own message pump, and this goroutine
// becomes that thread for the duration of the dialog (the constructor
// initialises COM on this same thread).
//
// The contract mirrors the Android client's ProtonVerifyDialogFragment: the
// page posts {type, payload} messages, the injected listener forwards them
// through the bridge, and HUMAN_VERIFICATION_SUCCESS with a token completes
// the challenge — the window then closes itself and the pipeline resumes on
// its own. The user only solves the CAPTCHA; nothing is solved automatically.
//
// proxyAddr ("host:port" of the WARP web proxy, or "") becomes Chromium's
// --proxy-server via WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS, because on the
// networks this client targets verify.proton.me is unreachable directly.
func (u *natUI) showProtonVerifyDialog(ctx context.Context, ch ProtonHumanVerificationChallenge, proxyAddr string) (protonVerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return protonVerifyResult{}, err
	}
	// The window, the COM apartment and the message loop must all live on one
	// OS thread for the WebView's lifetime: without pinning, the goroutine can
	// migrate between the constructor and Run, and events raised on the
	// original thread's queue (WebMessageReceived included) are never pumped —
	// the page renders fine but the completion message never arrives.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	// Chromium reads the additional browser arguments when the WebView2
	// environment is created (inside NewWithOptions), so the variable only has
	// to be set around the constructor. Restore whatever was there before.
	const argsEnv = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"
	prevEnv, hadPrev := os.LookupEnv(argsEnv)
	if proxyAddr != "" {
		proxy := "http://" + proxyAddr
		args := "--proxy-server=" + proxy
		if hadPrev && prevEnv != "" {
			args = prevEnv + " " + args
		}
		_ = os.Setenv(argsEnv, args)
	}
	dataPath := ""
	if d, err := appDir(); err == nil {
		dataPath = filepath.Join(d, "hv-webview")
	}
	w := webview2.NewWithOptions(webview2.WebViewOptions{
		DataPath: dataPath,
		WindowOptions: webview2.WindowOptions{
			Title:  tr("Proton 人机验证 — 完成验证后将自动继续"),
			Width:  560,
			Height: 760,
			Center: true,
		},
	})
	if proxyAddr != "" {
		if hadPrev {
			_ = os.Setenv(argsEnv, prevEnv)
		} else {
			_ = os.Unsetenv(argsEnv)
		}
	}
	if w == nil {
		return protonVerifyResult{}, errors.New(
			"无法打开验证窗口：WebView2 运行时不可用，请安装 Microsoft Edge WebView2 Runtime 后重试 " +
				"(https://developer.microsoft.com/microsoft-edge/webview2/)")
	}

	var (
		mu      sync.Mutex
		done    bool
		result  protonVerifyResult
		failure error
	)

	// complete ends the dialog from any path. It runs on the webview thread
	// (the bind callback, or a Dispatch from the context watcher) while the
	// message loop is still pumping, so Destroy — which posts WM_CLOSE — is
	// processed by that loop: the window is really destroyed (wndproc:
	// WM_CLOSE → DestroyWindow → WM_DESTROY → Terminate → Run returns).
	// The previous Terminate-only path exited the loop but left the HWND
	// alive, so a solved challenge still showed a window frozen on the
	// "verification complete" page.
	complete := func(res protonVerifyResult, fail error) {
		mu.Lock()
		if done {
			mu.Unlock()
			return
		}
		done = true
		result = res
		failure = fail
		mu.Unlock()
		w.Destroy()
	}

	if err := w.Bind("vegshVerifyBridge", func(raw string) {
		if strings.TrimSpace(raw) == "" {
			return
		}
		var msg struct {
			Type    string `json:"type"`
			Payload *struct {
				Token string `json:"token"`
				Type  string `json:"type"`
				Text  string `json:"text"`
			} `json:"payload"`
		}
		if json.Unmarshal([]byte(raw), &msg) != nil {
			return // the Android client ignores non-JSON noise the same way
		}
		switch msg.Type {
		case "HUMAN_VERIFICATION_SUCCESS":
			token := ""
			typ := ""
			if msg.Payload != nil {
				token = strings.TrimSpace(msg.Payload.Token)
				typ = strings.TrimSpace(msg.Payload.Type)
			}
			if typ == "" {
				typ = "captcha"
			}
			if token != "" {
				// The page says the human is done: close the window and let
				// the registration continue automatically.
				complete(protonVerifyResult{Token: token, Type: typ}, nil)
			}
		case "CLOSE":
			complete(protonVerifyResult{}, errors.New("验证窗口已关闭，未完成人机验证"))
		case "ERROR", "NOTIFICATION":
			if msg.Payload != nil && strings.TrimSpace(msg.Payload.Text) != "" {
				text := msg.Payload.Text
				u.sync(func() { u.addLog(tr("Proton 验证页: ")+text, false) })
			}
		}
		// "LOADED" / "RESIZE" need no handling: this window has no progress
		// chrome to hide, unlike the Android dialog.
	}); err != nil {
		return protonVerifyResult{}, err
	}

	// Future documents (redirects, reloads) get the listener at creation time.
	w.Init(protonHVBridgeJS)

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			w.Dispatch(func() { complete(protonVerifyResult{}, ctx.Err()) })
		case <-stopWatch:
		}
	}()

	w.Navigate(ch.WebURL)

	// Re-evaluate the (idempotent) listener into the live document on a
	// timer — the Android client re-injects on every page lifecycle callback
	// for the same reason: whatever the async document-created registration
	// raced, the listener is on the page well before a human can solve a
	// CAPTCHA.
	go func() {
		inject := func() { w.Dispatch(func() { w.Eval(protonHVBridgeJS) }) }
		// Immediate first attempt: called during the navigation it is queued
		// into the new document (WebView2 runs it around ContentLoading);
		// later ticks re-patch the live document until the dialog ends.
		inject()
		ticker := time.NewTicker(750 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopWatch:
				return
			case <-ticker.C:
				inject()
			}
		}
	}()

	w.Run()

	mu.Lock()
	defer mu.Unlock()
	if done {
		return result, failure
	}
	// Run returned without a message: the window was closed by the user
	// (WM_DESTROY) or the context died without the watcher winning the race.
	if err := ctx.Err(); err != nil {
		return protonVerifyResult{}, err
	}
	return protonVerifyResult{}, errors.New("验证窗口已关闭，未完成人机验证")
}
