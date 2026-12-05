package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"vegsh/internal/core"
)

// runConnectPsiphon wires the V1 Psiphon exit as a two-axis session: the base
// protocol (WG/AWG/MASQUE) comes up first and its own outbound carries Psiphon's
// server dials, then Psiphon exposes a localhost SOCKS5 that becomes the client's
// final egress. The host's public exit is Psiphon's, not the base protocol's.
//
// Direct Psiphon — a bare socks5 exit with no base protocol (the "wrong plan 2")
// — is deliberately gone: on the networks V1 targets Psiphon cannot dial its own
// servers directly, so a session without an underlay never establishes a tunnel.
func runConnectPsiphon(ctx context.Context, opts options) error {
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// V1 supports Psiphon only on a plain WG/AWG/MASQUE underlay, never on a
	// chain — a WARP-in-WARP is two WARP devices and Psiphon's SOCKS has no
	// place in it. Refuse rather than render something undefined.
	if opts.proto == protoWWarp || opts.proto == protoMASQUEMASQUE || opts.through != "" {
		return fmt.Errorf("Psiphon 暂不支持与嵌套协议（GOOL / MASQUE in MASQUE）组合：请用 wg / awg / masque 作为基础协议")
	}
	// outer is a package global a nested scan sets; a long-lived GUI process must
	// not inherit a stale chain, or the config would name an outbound that is not
	// in the two-axis render (Psiphon never chains).
	outer = nil
	cDir, err := coreDir()
	if err != nil {
		return err
	}
	exe, err := resolvePsiphonExe(opts, cDir)
	if err != nil {
		return err
	}
	baseConfig, err := resolvePsiphonClientConfig(cDir)
	if err != nil {
		return err
	}

	label := protoLabel(opts.proto) + "+Psiphon"
	stageMsg(fmt.Sprintf("[%s] 开始连接：先起基础协议，Psiphon 骑在其上…", label))

	if err := ensureAccount(ctx, opts); err != nil {
		return fmt.Errorf("account: %w", err)
	}
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}
	var cands []cachedEndpoint
	if opts.pick != "" {
		best, ok := pickForced(results, opts.pick)
		if !ok {
			return fmt.Errorf("endpoint %q not in the cached scan (is -proto correct? try --scan-now)", opts.pick)
		}
		cands = []cachedEndpoint{best}
	} else {
		for _, ce := range results {
			if ce.Working && ce.Endpoint != "" {
				cands = append(cands, ce)
			}
		}
		if len(cands) > connectMaxAttempts {
			cands = cands[:connectMaxAttempts]
		}
		if len(cands) == 0 {
			// Nothing usable in the cache/scan: rescan rather than give up.
			if !opts.scanNow {
				stageMsg(fmt.Sprintf("[%s] 无可用基础端点，重新扫描…", label))
				opts.scanNow = true
				return runConnectPsiphon(ctx, opts)
			}
			return fmt.Errorf("no working endpoint found")
		}
	}

	// A read-only install falls back to %APPDATA% for writable data. Restore
	// the core/geodata shipped next to the exe before probing for them, or the
	// first launch would try (and often fail) to download a 60 MB core.
	syncBundledResources(cDir)
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		return err
	}
	if !protoSupportedBy(bin, cDir, opts.proto) {
		return fmt.Errorf("当前 Core 不支持 %s 协议配置，请升级 Core（Mihomo 官方最新版）", protoLabel(opts.proto))
	}
	// Reap anything a previous session left behind: the core and the Psiphon
	// sidecar both outlive the CLI, and both hold ports the new session needs.
	if st, lerr := loadState(); lerr == nil {
		if st.Connected && !st.TUN && len(st.ProxySnap) > 0 {
			var snap core.ProxySnapshot
			if json.Unmarshal(st.ProxySnap, &snap) == nil {
				_ = core.UnsetSystemProxy(&snap)
			}
		}
		if st.CorePID > 0 {
			if kerr := core.KillByPID(st.CorePID, core.CoreInDir(cDir)); kerr == nil {
				fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("killed stale core (pid %d)", st.CorePID)))
			}
		}
		if st.PsiphonPID > 0 {
			if kerr := core.KillByPID(st.PsiphonPID, exe); kerr == nil {
				fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("killed stale psiphon (pid %d)", st.PsiphonPID)))
			}
		}
	}

	// A fixed local SOCKS port lets mihomo's config name the Psiphon exit before
	// Psiphon exists — Psiphon needs mihomo (its upstream) and mihomo's rules
	// need Psiphon's port, so a dynamic port would deadlock the two.
	psPort, err := pickFreePort()
	if err != nil {
		return err
	}
	launch := psiphonLaunch{
		ExePath:        exe,
		DataDir:        filepath.Join(cDir, "psiphon-data"),
		BaseConfigPath: baseConfig,
		Upstream:       fmt.Sprintf("socks5://127.0.0.1:%d", underlaySocksPort(opts.mixedPort)),
		SocksPort:      psPort,
		EgressRegion:   opts.psiphonRegion,
	}
	opts.psiphonMode = true
	opts.psiphonSocksPort = psPort

	var lastErr error
	for i, ce := range cands {
		if i > 0 {
			stageMsg(fmt.Sprintf("[%s] 基础端点 %s 不通，换下一个…", label, cands[i-1].Endpoint))
		}
		stageMsg(fmt.Sprintf("[%s] 连接基础端点 %s（第 %d/%d 个）…", label, ce.Endpoint, i+1, len(cands)))
		state, serr := connectPsiphonOn(ctx, opts, ce, run, bin, cDir, label, launch)
		if serr == nil {
			if err := saveState(state); err != nil {
				fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
			}
			stageMsg(fmt.Sprintf("[%s] 连接成功（出口 = Psiphon）", label))
			fmt.Fprintln(os.Stderr, errPal.ok(state.statusLine()))
			if opts.tunMode {
				fmt.Fprintln(os.Stderr, errPal.warn("TUN mode requires running with administrator rights"))
			}
			// A CLI connect returns while both cores keep serving, so the session
			// outlives this process and needs exactly one watcher. The guard is
			// Psiphon-aware: it repairs a Psiphon session by restarting Psiphon,
			// never by rotating the underlay (see psiphon_health.go).
			if !opts.noGuard {
				ensureSessionGuard(state, opts.followDataGuardSetting)
			}
			return nil
		}
		// A blocked psiphon.exe is an environment problem, not a bad endpoint.
		// Retrying the remaining WARP endpoints (and rescanning afterwards)
		// only produced eight identical failures and a wall of misleading
		// "underlay 数据面不可用" follow-on errors.
		if errors.Is(serr, errPsiphonPolicyBlocked) {
			return fmt.Errorf("Psiphon 出口不可用（与基础端点无关，重试无用）：%w", serr)
		}
		lastErr = serr
		fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("基础端点 %s: %v", ce.Endpoint, serr)))
		// Deliberately NOT markEndpointDead: a Psiphon tunnel failure does not
		// prove the underlay endpoint is dead (Psiphon owns its own servers),
		// and evicting a healthy WARP endpoint here would poison the cache.
	}
	// Every candidate failed: the scan snapshot is stale as a whole. Rescan
	// once (as runConnectCmd does) instead of reporting a dead network — a
	// fresh sweep is what finds endpoints the last one missed.
	if opts.pick == "" && !opts.scanNow {
		stageMsg(fmt.Sprintf("[%s] 基础端点全部不通，重新扫描端点…", label))
		opts.scanNow = true
		return runConnectPsiphon(ctx, opts)
	}
	return fmt.Errorf("connect failed: Psiphon 隧道验证失败于 %d 个基础端点: %w", len(cands), lastErr)
}

// connectPsiphonOn runs one two-axis attempt: render the base-protocol + Psiphon
// config, start mihomo, let startAndVerify's hook bring Psiphon up behind it and
// wait for a real tunnel, then verify traffic through the mixed port (which now
// exits via Psiphon). The base protocol is never verified on its own — the only
// thing that matters is that the final exit passes real traffic.
func connectPsiphonOn(ctx context.Context, opts options, ce cachedEndpoint, run protoRun, bin, cDir, label string, l psiphonLaunch) (clientState, error) {
	l.EgressRegion = guardPsiphonRegion(label, l.EgressRegion)
	ps := &Psiphon{}
	state, err := startAndVerify(ctx, opts, ce, run, bin, cDir, label, func() error {
		// Fail fast. The scan verifies an endpoint inside its own netstack, which
		// says nothing about whether mihomo's outbound can actually forward
		// through it — and a dead underlay must cost seconds, not the whole
		// Psiphon tunnel wait. Probe the underlay inbound once before Psiphon.
		under := underlaySocksPort(opts.mixedPort)
		if err := probeUnderlaySocks(ctx, under, underlayProbeTimeout); err != nil {
			return fmt.Errorf("underlay 数据面不可用 (socks 127.0.0.1:%d): %w", under, err)
		}
		stageMsg(fmt.Sprintf("[%s] underlay 数据面可用，启动 Psiphon（上游 %s）…", label, l.Upstream))
		if err := ps.Start(ctx, l); err != nil {
			return fmt.Errorf("psiphon start: %w", err)
		}
		if err := ps.WaitForSocks(ctx, psiphonSocksWait); err != nil {
			return fmt.Errorf("psiphon socks not ready: %w", err)
		}
		stageMsg(fmt.Sprintf("[%s] Psiphon SOCKS 127.0.0.1:%d 就绪，等待隧道…", label, ps.Port()))
		if err := ps.WaitForTunnel(ctx, psiphonTunnelWait); err != nil {
			return err
		}
		stageMsg(fmt.Sprintf("[%s] Psiphon 隧道已建立", label))
		return nil
	})
	if err != nil {
		_ = ps.Stop()
		return clientState{}, err
	}
	// Give Psiphon another draw when it landed on an unusably slow server: the
	// exit alone decides its throughput (measured spread ~150–700 KB/s behind the
	// same underlay). A restart reuses the SAME SOCKS port, so mihomo's rendered
	// config keeps pointing at it. Slow-but-working is accepted, never failed.
	// With the availability gate off this speed probe is skipped entirely: the
	// user asked to keep the exit they picked, not to re-draw for a faster one.
	for attempt := 0; !opts.skipAvailabilityCheck; attempt++ {
		bps := measureDownBps(opts.mixedPort, psiphonSpeedProbeBytes, psiphonSpeedProbeTimeout)
		if bps <= 0 {
			break
		}
		stageMsg(fmt.Sprintf("[%s] Psiphon 出口速度 ≈ %d KB/s", label, bps/1024))
		if bps >= psiphonMinBps || attempt >= psiphonSpeedRetries {
			break
		}
		stageMsg(fmt.Sprintf("[%s] 出口过慢（<%d KB/s），重启 Psiphon 换服务器…", label, psiphonMinBps/1024))
		if serr := ps.Stop(); serr != nil {
			break
		}
		if serr := ps.Start(ctx, l); serr != nil {
			break
		}
		if serr := ps.WaitForSocks(ctx, psiphonSocksWait); serr != nil {
			break
		}
		if serr := ps.WaitForTunnel(ctx, psiphonTunnelWait); serr != nil {
			break
		}
	}
	// startAndVerify already proved a real request completed through the mixed
	// port (which exits via Psiphon) — record that as the terminal lifecycle
	// state, distinct from "SOCKS up" and "tunnel established".
	ps.MarkRealTrafficReady()
	// Refresh the egress-region list from the server entries Psiphon just
	// downloaded, once per connect. If the datastore is still locked by the
	// live process this silently no-ops; Stop() retries after exit.
	refreshPsiphonRegionsFromDataStore(l.DataDir)
	// Proto stays the base protocol (A1): the exit switch lives in PsiphonMode,
	// so a "WG" session with Psiphon on is Proto=wg + PsiphonMode=true, never a
	// fabricated "Psiphon" protocol that health/repair would mis-route.
	state.PsiphonMode = true
	state.PsiphonPID = ps.PID()
	state.PsiphonSocksPort = ps.Port()
	state.PsiphonRegion = l.EgressRegion
	return state, nil
}
