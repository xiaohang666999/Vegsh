package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"vegsh/internal/core"
)

// restoreHostProxy puts WinINET back the way it was before the session, and
// falls back to simply switching it off when no snapshot was persisted: a
// connect that died before saving one still left the proxy pointing at a port
// that is about to stop listening, and "no internet after quitting" is exactly
// that leftover.
func restoreHostProxy(state clientState) {
	if state.TUN || state.NoProxy {
		return
	}
	var snap core.ProxySnapshot
	if len(state.ProxySnap) > 0 && json.Unmarshal(state.ProxySnap, &snap) == nil {
		err := core.UnsetSystemProxy(&snap)
		if err == nil {
			return
		}
		if proxyHelperAllowed() && core.RestoreSystemProxyElevated(&snap) == nil {
			return
		}
		fmt.Fprintln(os.Stderr, errPal.warn("restore system proxy: "+err.Error()))
	} else if core.SystemProxyEnabledAt(state.MixedPort) {
		// No snapshot: the proxy is ours, so switch it off rather than leave the
		// host pointed at a dead port.
		off := &core.ProxySnapshot{}
		if err := core.UnsetSystemProxy(off); err != nil {
			if proxyHelperAllowed() {
				_ = core.RestoreSystemProxyElevated(off)
			}
			fmt.Fprintln(os.Stderr, errPal.warn("clear system proxy: "+err.Error()))
		}
	}
	if core.SystemProxyEnabledAt(state.MixedPort) {
		// Restoring the snapshot is not enough when the snapshot itself points at
		// our own mixed port: that happens when a previous exit failed to clean
		// up, so every later connect records the dead proxy as "what the user
		// had" and faithfully restores it. Force it off instead of only warning —
		// a leftover proxy is the "closed the app and now nothing loads" report,
		// and a warning the user never sees does not fix their browser.
		off := &core.ProxySnapshot{}
		if err := core.UnsetSystemProxy(off); err != nil {
			if proxyHelperAllowed() {
				_ = core.RestoreSystemProxyElevated(off)
			}
			fmt.Fprintln(os.Stderr, errPal.warn("clear system proxy: "+err.Error()))
		}
	}
	if core.SystemProxyEnabledAt(state.MixedPort) {
		fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf(
			"系统代理仍指向 127.0.0.1:%d，请手动关闭系统代理，或以管理员身份运行本程序后断开", state.MixedPort)))
	}
}

// clearProxyIfOurs is the state-less fallback: with no state file there is no
// snapshot to restore, but a host proxy still pointing at our port has to go.
// Covers every port this install could have used (the configured one and the
// default), so a hand-edited port does not escape the cleanup.
func clearProxyIfOurs(ports ...int) {
	for _, port := range ports {
		if port <= 0 || !core.SystemProxyEnabledAt(port) {
			continue
		}
		off := &core.ProxySnapshot{}
		if err := core.UnsetSystemProxy(off); err != nil {
			if proxyHelperAllowed() {
				_ = core.RestoreSystemProxyElevated(off)
			}
			fmt.Fprintln(os.Stderr, errPal.warn("clear system proxy: "+err.Error()))
			return
		}
	}
}

// disconnect stops the core and restores the system proxy.
// coreBinaryPath resolves the bundled core, for the program-level firewall rule
// that stops Windows asking "allow mihomo.exe?" on the first shared connect.
func coreBinaryPath(opts options) string {
	if opts.corePath != "" {
		return opts.corePath
	}
	cDir, err := coreDir()
	if err != nil {
		return ""
	}
	return core.CoreInDir(cDir)
}

func runDisconnectCmd(ctx context.Context, opts options) error {
	state, err := loadState()
	if err != nil {
		// No state file means no snapshot, but the host proxy may still point at
		// this client's port from a session that died badly. Clean it anyway:
		// returning here is what left users with a dead proxy and no internet.
		ports := []int{opts.mixedPort, core.DefaultMixedPort}
		if s := loadSettings(); s.MixedPort > 0 {
			ports = append(ports, s.MixedPort)
		}
		clearProxyIfOurs(ports...)
		return err
	}
	cDir, err := coreDir()
	if err != nil {
		return err
	}
	bin := core.CoreInDir(cDir)
	if opts.corePath != "" {
		bin = opts.corePath
	}
	c, err := core.New(core.Config{
		BinaryPath: bin,
		WorkDir:    cDir,
		MixedPort:  state.MixedPort,
		APIPort:    state.APIPort,
		TUN:        state.TUN,
	})
	if err != nil {
		return err
	}
	// The host proxy goes first. It is a local registry write, and leaving it
	// pointing at a mixed port whose core is about to die is the failure users
	// actually feel — every page times out until they find the Windows proxy
	// settings. Restoring before the process kills means a wedged kill (or the
	// caller's timeout) cannot strand it.
	restoreHostProxy(state)

	if state.CorePID > 0 {
		// The core was started by an earlier connect (CLI: a different process,
		// GUI: a different Core instance), so only the recorded pid can reach
		// it. The image path is verified before the kill: a reused pid must
		// never take an unrelated process down with it.
		if err := core.KillByPID(state.CorePID, bin); err != nil {
			fmt.Fprintln(os.Stderr, errPal.warn(err.Error()))
		}
	} else if err := c.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, errPal.warn("stop core: "+err.Error()))
	}
	// Stop the external Psiphon process before restoring the host proxy, so no
	// traffic is left pointing at a dead localhost SOCKS listener.
	if state.PsiphonMode && state.PsiphonPID > 0 {
		if pexe, perr := resolvePsiphonExe(opts, cDir); perr == nil {
			if kerr := core.KillByPID(state.PsiphonPID, pexe); kerr != nil {
				fmt.Fprintln(os.Stderr, errPal.warn("stop psiphon: "+kerr.Error()))
			}
		} else {
			fmt.Fprintln(os.Stderr, errPal.warn("psiphon exe not found: "+perr.Error()))
		}
	}
	state.Connected = false
	// The recorded core is gone now; zero the pid so a later connect does not
	// "kill" it again (KillByPID treats an already-dead pid as success, which
	// printed a misleading "killed stale core" line on every connect).
	state.CorePID = 0
	state.PsiphonMode = false
	state.PsiphonPID = 0
	state.PsiphonSocksPort = 0
	// The OpenVPN exit is part of the same session: clearing it here is what
	// keeps a later health repair or reconnect from resurrecting a relay the
	// user already disconnected.
	state.OpenVPNMode = false
	state.OpenVPNRegion = ""
	state.OpenVPNNode = nil
	// Same for the Proton exit: clearing it here keeps a later health repair
	// or reconnect from resurrecting a server the user already disconnected.
	state.ProtonMode = false
	state.ProtonRegion = ""
	state.ProtonNode = nil
	_ = saveState(state)
	fmt.Fprintln(os.Stderr, errPal.ok("disconnected"))
	return nil
}
