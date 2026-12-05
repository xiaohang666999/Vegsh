//go:build windows

package app

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"vegsh/internal/core"
)

func (u *natUI) doConnect() {
	m := u.m
	if m.connecting || m.working {
		return
	}
	m.connecting = true
	m.working = true
	m.cancelling = false
	u.connectAsync()
}

// connectAsync runs the connect pipeline in the background; the caller has
// already set the busy flags (doConnect for a plain connect, doSwitch after
// its disconnect phase finished on the GUI thread).
func (u *natUI) connectAsync() {
	m := u.m
	u.stateEpoch.Add(1)
	m.connectAt = time.Now()
	// The pipeline gets its own context so the button can cancel one attempt
	// without touching the window's lifetime.
	ctx, cancel := context.WithCancel(u.ctx)
	u.connectCancel = cancel
	u.persistSession()
	o := defaultConnectOptions(m.proto, m.set.CaptureMode == captureTun, m.set.Rescan)
	// Settings-page knobs ride on top of the session choices: ports, DNS,
	// IPv6, MTU, system proxy and split tunnelling.
	m.set.apply(&o)
	// Only an endpoint the user explicitly pinned becomes -pick. Falling back
	// to the best endpoint here would pin the connect to that single
	// candidate: no rotation to the next cached endpoint, no fresh-scan retry
	// - one half-dead endpoint then fails the whole connect (and every
	// protocol's best going half-dead looks like "nothing connects").
	o.pick = m.pin
	// Psiphon / OpenVPN / Proton are orthogonal exit switches, never protocols,
	// and are mutually exclusive: V3 (Proton) wins when several somehow arrive
	// set, then V2. In WARP mode they need a plain WG/AWG/MASQUE underlay; in
	// subscription mode the imported node is the underlay, so the leftover
	// proto must not veto them.
	switch {
	case m.proton && u.exitOK():
		o.protonMode = true
		o.protonRegion = m.set.ProtonRegion
	case m.openvpn && u.exitOK():
		o.openvpnMode = true
		o.openvpnRegion = m.set.OpenVPNRegion
		o.openvpnNodePin = m.set.OpenVPNNode
	case m.psiphon && u.exitOK():
		o.psiphonMode = true
	}
	if m.proto == protoWWarp {
		// WARP-in-WARP: runConnectCmd normalises this into the engine's chain
		// form (outer carrier + inner tunnel + auto-picked outer endpoint);
		// the GUI only contributes the two protocol choices.
		o.outerProto = m.outerProto
		o.innerProto = m.innerProto
	}
	proto := m.proto
	// Tee the mihomo core's stdout into the log panel: the pipe is drained by a
	// scanner that feeds each line back to the GUI thread, and closes by itself
	// once the core dies (EOF) or the window does (ctx).
	pr, pw := io.Pipe()
	o.coreLog = pw
	// A busy session makes the core emit thousands of lines a minute. Posting
	// one u.sync per line blocked the reader on the UI thread and buried the
	// repaint queue — the "after a while the window stops responding" report.
	// Lines are queued instead and flushed in batches; a full queue DROPS rather
	// than blocks, because blocking here would back up into the core's stdout
	// and stall the tunnel itself.
	type coreLine struct {
		lv  int
		msg string
	}
	lines := make(chan coreLine, 1024)
	dropped := 0
	go func() {
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		batch := make([]coreLine, 0, 64)
		flush := func() {
			if len(batch) == 0 {
				return
			}
			out := batch
			batch = make([]coreLine, 0, 64)
			u.sync(func() {
				for _, l := range out {
					u.addLogFull(l.msg, l.lv, true)
				}
				u.invalidate()
			})
		}
		for {
			select {
			case <-u.ctx.Done():
				return
			case l, ok := <-lines:
				if !ok {
					flush()
					return
				}
				batch = append(batch, l)
				if len(batch) >= 64 {
					flush()
				}
			case <-t.C:
				flush()
			}
		}
	}()
	go func() {
		sc := bufio.NewScanner(pr)
		// Closing the read end unblocks the exec copier once the scanner exits
		// (window closed), so the pipe can never wedge the child's stdout.
		defer pr.Close()
		defer close(lines)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			select {
			case <-u.ctx.Done():
				return
			default:
			}
			lv, msg := parseCoreLine(line)
			select {
			case lines <- coreLine{lv: lv, msg: msg}:
			default:
				dropped++
				if dropped == 1 || dropped%2000 == 0 {
					n := dropped
					u.sync(func() {
						u.addLog(trf("核心日志过多，已丢弃 %d 行（连接不受影响）", n), false)
					})
				}
			}
		}
	}()
	go func() {
		connectStage = u.connectStageHook
		defer func() { connectStage = nil }()
		// The Proton registration inside the pipeline raises human-verification
		// challenges; route them to the in-app WebView2 dialog for the whole
		// connect, exactly like the stage hook.
		protonHVPrompt = u.showProtonVerifyDialog
		defer func() { protonHVPrompt = nil }()
		err := runConnectCmd(ctx, o)
		_ = pw.Close()
		cancel()
		u.sync(func() {
			u.connectCancel = nil
			u.stateEpoch.Add(1)
			u.m.connecting = false
			u.m.working = false
			u.m.cancelling = false
			u.m.connectAt = time.Time{}
			// Reflect the outcome immediately: leaving connected untouched here
			// let the button flash "connect" between the spinner stopping and
			// the status loop's next 2s poll picking up the new state.
			u.m.connected = err == nil
			// Refresh the status from disk too: the cached one predates this
			// connect, and its stale proxy_warn flashed the blocked banner for
			// a second even when this connect set the proxy fine.
			if st, lerr := loadState(); lerr == nil {
				u.m.status = st
			}
			if err != nil {
				if errors.Is(err, context.Canceled) {
					u.m.connected = false
					u.m.spin = 0
					u.addLog(tr("已取消连接"), false)
					u.invalidate()
					// The attempt may have started a core before it noticed the
					// cancellation: reap it and put the host proxy back, or the
					// next connect finds the mixed port taken.
					go func() {
						if dir, derr := coreDir(); derr == nil {
							core.KillStaleCores(core.CoreInDir(dir))
						}
						_ = runDisconnectCmd(context.Background(), options{mixedPort: core.DefaultMixedPort})
					}()
					return
				}
				u.addLog(err.Error(), true)
			} else {
				u.addLog("已连接", false)
				// A new session starts with a clean slate: any "proxy lost" note
				// from a previous run describes a session that no longer exists.
				u.m.proxyLost = false
				clearProxyLost()
				// No automatic pool refresh after connecting: the user decides
				// when to refresh via the button in the region picker.
				if u.m.openvpn {
					u.loadVPNGateCacheOnly()
				}
			}
			u.applyEndpoints(proto)
			u.invalidate()
		})
	}()
	u.invalidate()
}

func (u *natUI) connectStageHook(s string) {
	u.sync(func() {
		u.addLogStage(s)
		u.invalidate()
	})
}

// cancelConnect aborts an attempt that is still in flight. The pipeline notices
// its context and returns; the disconnect cleanup runs alongside it so a core
// that was already started does not outlive the cancelled attempt.
func (u *natUI) cancelConnect() {
	cancel := u.connectCancel
	if cancel == nil {
		return
	}
	u.connectCancel = nil
	cancel()
	u.m.cancelling = true
	u.addLog(tr("正在取消连接…"), false)
	u.invalidate()
	// Nothing else happens here on purpose. The pipeline returns at its next
	// checkpoint and connectAsync's completion owns the cleanup; running the
	// disconnect in parallel raced it — the pipeline could start its core right
	// after the cleanup finished, and the attempt then reported success minutes
	// after the user had cancelled.
}

func (u *natUI) doDisconnect() {
	// Not connecting: the button shows a busy "断开中" while working, so the
	// connect animation/label must not appear for a disconnect.
	u.stateEpoch.Add(1)
	u.m.working = true
	go func() {
		err := runDisconnectCmd(u.ctx, options{mixedPort: core.DefaultMixedPort})
		u.sync(func() {
			u.stateEpoch.Add(1)
			u.m.connecting = false
			u.m.working = false
			u.m.connected = false
			// The session this note described is over; leaving it behind would
			// make the next launch read a stale warning.
			u.m.proxyLost = false
			clearProxyLost()
			if err != nil {
				u.addLog(err.Error(), true)
			} else {
				u.addLog("已断开", false)
			}
			// Refresh from disk so the tiles/banner reflect the disconnect
			// immediately instead of on the next 2s poll.
			if st, lerr := loadState(); lerr == nil {
				u.m.status = st
			}
			u.invalidate()
		})
	}()
	u.invalidate()
}

// doSwitch swaps protocols on a live connection: disconnect, then reconnect
// with the new selection. The working flag keeps the button busy for the
// whole sequence; the elevated proxy daemon (when needed) makes both the
// restore and the re-set silent — no second UAC prompt.
func (u *natUI) doSwitch() {
	u.doReconnect("切换协议：断开当前连接并重连…")
}

// doReconnect tears down the live session and brings it back with the current
// settings. Endpoint changes (a picked WARP node, an auto-select switch, a
// finished endpoint sweep, a refreshed VPN Gate pool) all ride this path —
// reason is the one log line explaining why the disconnect happened. A busy
// or missing session makes it a no-op: the new choice simply waits for the
// next manual connect.
func (u *natUI) doReconnect(reason string) {
	m := u.m
	if m.working || m.connecting {
		return
	}
	m.connecting = true
	m.working = true
	u.addLog(reason, false)
	go func() {
		_ = runDisconnectCmd(u.ctx, options{mixedPort: core.DefaultMixedPort})
		u.sync(func() { u.connectAsync() })
	}()
	u.invalidate()
}

// warpAutoReconnect re-establishes a live WARP session after the endpoint
// choice changed: connected WARP sessions pick up the new selection
// immediately instead of waiting for the user to disconnect by hand. A
// subscription session, or one with nothing live, is skipped.
func (u *natUI) warpAutoReconnect(reason string) {
	m := u.m
	if m.set.ConnMode == "subscription" {
		return
	}
	if !m.connected || m.working || m.connecting {
		return
	}
	u.doReconnect(reason)
}

// warpAutoReconnectAfterScan runs once the endpoint sweep has fully landed
// and the cache has been re-applied: a live WARP session is moved onto the
// fresh pool without waiting for a manual disconnect.
//
// It also settles which node the session should aim at. A node the user picked
// while the sweep was running is a fresh, explicit choice and wins outright.
// Otherwise a manual selection before the sweep is replaced by the node the
// sweep ranked first — i.e. the row right under 自动选择 — because a latency
// test is a request for the fastest node, and keeping a stale pin made the
// test look like it had done nothing.
func (u *natUI) warpAutoReconnectAfterScan(scanErr error) {
	if scanErr != nil {
		return
	}
	if !u.m.scanPickAt.Before(u.m.scanStartedAt) {
		// The user chose during this sweep: dial exactly that.
		if u.m.pin == "" {
			u.warpAutoReconnect(tr("延迟测试完成：重新连接…"))
			return
		}
		u.warpAutoReconnect(trf("延迟测试完成：重新连接到 %s…", u.m.pin))
		return
	}
	best, ok := u.fastestEndpoint()
	if !ok {
		// Nothing measured to move to: leave the current choice alone rather
		// than reconnecting to the same node for no reason.
		return
	}
	if u.m.pin != best.Endpoint {
		if u.m.pin == "" {
			u.addLog(trf("延迟测试完成：自动选择 %s（本次测速最快）", best.Endpoint), false)
		} else {
			u.addLog(trf("延迟测试完成：由手动节点切换为自动选择 %s（本次测速最快）", best.Endpoint), false)
		}
		u.m.pin = best.Endpoint
		u.mutateSettings(func(s *clientSettings) { s.Pin = best.Endpoint })
	}
	u.warpAutoReconnect(trf("延迟测试完成：重新连接到 %s…", best.Endpoint))
}

// fastestEndpoint is the node a finished sweep puts directly under the 自动选择
// row: the rows are latency-sorted (subnet diversity already applied by the
// scan), so the first visible endpoint is exactly that node. Reading it from
// the same list the table draws means the row the user sees highlighted is the
// row the reconnect dials.
//
// The first row wins outright — that is the row right under 自动选择, which is
// what a finished latency test promises. Only when it cannot be dialled (a row
// restored from an older cache that never measured as working) does the pick
// fall to the first row that can, rather than leaving the session on a node the
// test was meant to replace.
func (u *natUI) fastestEndpoint() (cachedEndpoint, bool) {
	rows := u.visibleNodeRows()
	if len(rows) > 0 && rows[0].Endpoint != "" && rows[0].Working {
		return rows[0], true
	}
	for _, ce := range rows {
		if ce.Working && ce.Endpoint != "" {
			return ce, true
		}
	}
	return cachedEndpoint{}, false
}

func (u *natUI) doCore() {
	if u.m.coreBusy {
		return
	}
	dir, err := coreDir()
	if err != nil {
		u.addLog(err.Error(), true)
		return
	}
	u.m.coreBusy = true
	u.addLog("下载/检查 Clash 核心…", false)
	go func() {
		_, err := core.EnsureBinary(dir, "")
		u.sync(func() {
			u.m.coreBusy = false
			if err != nil {
				u.addLog("核心失败: "+err.Error(), true)
			} else {
				u.addLog("核心已就绪", false)
			}
			u.refreshCoreCard(dir)
			u.invalidate()
		})
		if err == nil {
			// The binary may have been replaced at the same path: drop the
			// cached probe result and re-ask the new core what it supports.
			resetCoreCapabilityCache()
			go u.probeCore()
		}
	}()
	u.invalidate()
}

func (u *natUI) refreshCoreCard(dir string) {
	u.m.coreInstalled = false
	u.m.coreSize = 0
	if fi, err := os.Stat(core.CoreInDir(dir)); err == nil && !fi.IsDir() {
		u.m.coreInstalled = true
		u.m.coreSize = fi.Size()
	}
}
