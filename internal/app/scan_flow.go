package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"vegsh/internal/cache"
)

// register needs this too - its tunnel fallback registers through one of the
// sampled addresses.
func setupScan(opts options) (protoRun, []netip.Addr, error) {
	// -proto is the tunnel that crosses this network, which under -through is the
	// outer one; what gets scanned then runs inside it.
	proto := opts.proto
	if opts.through != "" {
		proto = opts.innerProto
	}
	run, err := parseProto(proto)
	if err != nil {
		return run, nil, err
	}

	// The endpoint family and the tunnel's family are two different questions.
	// -6 / ip_family says what the tunnel carries (WARP's own v6 address, v6-only
	// inside); it says nothing about how the encrypted UDP gets to Cloudflare.
	// WARP's endpoints are IPv4 anycast and reachable everywhere, while its
	// 2606:4700:d0::/48 v6 pool is blocked on many networks — scanning v6 because
	// the user picked "IPv6 only" is exactly what made that mode look broken.
	// So: scan IPv4 unless the host has no IPv4 route at all.
	scanV6 := !haveAddrFamily(false) && haveAddrFamily(true)
	pools = poolsFor(run, scanV6)
	if len(opts.targets) > 0 {
		pools = opts.targets
	}
	// With -interface, interfaceAddr is the authoritative family check (per-interface,
	// precise error); the host-wide check only runs without it.
	if opts.iface != "" {
		if !deviceBindSupported {
			return run, nil, fmt.Errorf("-interface requires Linux (SO_BINDTODEVICE)")
		}
		ip, err := interfaceAddr(opts.iface, scanV6)
		if err != nil {
			return run, nil, err
		}
		scanInterface = opts.iface
		scanSourceIP = ip
	} else if opts.through == "" && !haveAddrFamily(scanV6) {
		// With -through the endpoints are dialled from inside the outer tunnel,
		// which carries both families whatever the host has.
		return run, nil, fmt.Errorf("no routable %s address on this host - nothing to scan", famName(scanV6))
	} else if opts.through == "" && scanV6 && !v6EgressReachable(1500*time.Millisecond) {
		// An address exists but the IPv6 internet does not answer. Failing here
		// (1.5s) is the difference between a clear reason and a port sweep that
		// runs for minutes and then reports "no reachable WARP port".
		return run, nil, fmt.Errorf("本机没有可用的 IPv6 出网（IPv6 探测超时）：当前网络无法直连 Cloudflare 的 IPv6 端点。请改用 IPv4 或双栈")
	}

	sample := opts.perSubnet
	if opts.full {
		sample = 0
	}
	return run, expandPools(sample), nil
}

func runScanCmd(ctx context.Context, opts options) error {
	if err := loadScanAccount(opts.accountPath); err != nil {
		return err
	}
	run, ips, err := setupScan(opts)
	if err != nil {
		return err
	}
	if run.isMASQUE() && masqueAcct == nil {
		return fmt.Errorf("%s holds no MASQUE device: run \"vegsh register\" again", opts.accountPath)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	if opts.through != "" {
		n, err := dialOuter(ctx, opts, time.Duration(opts.timeoutSec)*time.Second)
		if err != nil {
			return err
		}
		defer n.tunnel.Close()
		outer = n
	}
	ph, err := runScanUI(ctx, cancel, opts, run, ips, time.Duration(opts.timeoutSec)*time.Second, "", "")
	if err != nil {
		// runScan already reported the failure through the emit seam.
		os.Exit(1)
	}

	if filtered(opts) {
		ph = applyFilters(ph, opts)
		pools = poolsWithHits(ph)
	}

	// Nothing to report: say so on stderr and fail, instead of leaving a report
	// file whose only content is "No working endpoints found".
	if !anyEndpoint(ph) {
		return fmt.Errorf("%s", noEndpointMsg(opts))
	}

	if (opts.speed || opts.bestBy == bestKeySpeed) && showsSpeed(opts) {
		if !opts.speed {
			fmt.Fprintln(os.Stderr, errPal.dim("\n-best-by speed ranks by throughput, so the speedtest phase runs even without -speed"))
		}
		runWithUI(opts, cancel, false, "", "q to skip the rest", func(emit emitter) {
			measureSpeed(ctx, ph, time.Duration(opts.timeoutSec)*time.Second, emit)
		})
	}

	// Persist the sweep for connect: its endpoint pick, rotation and dead-marking
	// all read this entry, and until now a standalone scan never healed a stale
	// cache (scanTTL is hours, so connects kept rotating through corpse
	// endpoints). Chained (-through) sweeps are skipped: those endpoints are
	// only proven through the outer tunnel.
	if opts.through == "" {
		if ces := projectCacheEndpoints(ph); len(ces) > 0 {
			if store, err := cache.Open(cache.Options{TTL: scanTTL}); err == nil {
				cs := cachedScan{Proto: opts.proto, IPv6: scanFamilyV6(), At: time.Now(), Results: ces}
				if raw, err := json.Marshal(cs); err == nil {
					_ = store.Put(scanCacheKey(opts.proto, scanFamilyV6()), raw)
					fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf("cached %d working endpoint(s) for later connects", len(ces))))
				}
			}
		}
	}

	// Held rather than returned: the scan itself succeeded, so the report file is
	// still written and only the exit status carries the failure.
	var outErr error
	switch {
	case opts.best:
		outErr = printBest(os.Stdout, ph)
	case opts.conf == confStdout:
	default:
		writeConsole(os.Stdout, ph, consoleRenderer(os.Stdout), opts.tunPingCheck)
	}

	if opts.conf != "" {
		if err := writeConfFile(opts, ph); outErr == nil {
			outErr = err
		}
	}

	if opts.noReport {
		return outErr
	}

	reportPath := opts.output
	if reportPath == "" && (opts.best || opts.conf == confStdout) {
		return outErr
	}
	if reportPath == "" {
		reportPath = fmt.Sprintf("warp-report-%s.txt", time.Now().Format("2006-01-02-150405"))
	}
	if err := writeToFile(reportPath, ph, opts.tunPingCheck); err != nil {
		fmt.Fprintln(os.Stderr, errPal.fail(fmt.Sprintf("failed to write %s: %v", reportPath, err)))
	} else {
		fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf("\nFull report written to %s", reportPath)))
	}
	return outErr
}

func runScanUI(ctx context.Context, cancel context.CancelFunc, opts options, run protoRun, ips []netip.Addr, timeout time.Duration, header, quitHint string) (phaseResult, error) {
	var ph phaseResult
	var scanErr error
	if err := runWithUI(opts, cancel, opts.tunPingCheck, header, quitHint, func(emit emitter) {
		ph, scanErr = runScan(ctx, opts, run, ips, timeout, emit)
	}); err != nil {
		return phaseResult{}, err
	}
	return ph, scanErr
}

func runScan(ctx context.Context, opts options, run protoRun, ips []netip.Addr, timeout time.Duration, emit emitter) (phaseResult, error) {
	if scanSourceIP.IsValid() {
		emit(stepMsg{done: true, label: "Interface", summary: fmt.Sprintf("%s (%s)", opts.iface, scanSourceIP)})
	}
	if outer != nil {
		emit(stepMsg{done: true, label: "Through", summary: outer.label})
	}
	ports := masqueEndpointPorts
	if opts.port != 0 {
		ports = []int{opts.port}
		warpPorts = ports
		emit(stepMsg{done: true, label: "Port", summary: fmt.Sprintf("%d (pinned, phase 1 skipped)", opts.port)})
	}
	if opts.sweepPorts == sweepAll {
		warpPorts = allWarpPorts()
		emit(stepMsg{done: true, label: "Ports", summary: fmt.Sprintf("sweeping all %d known ports (phase 1 skipped)", len(warpPorts))})
	}
	if !run.isMASQUE() && opts.port == 0 && opts.sweepPorts != sweepAll {
		open, err := reachablePorts(ctx, run, ips, timeout, portProbeSample, opts.tunnelParallel, emit)
		if err != nil {
			emit(stepMsg{fail: true, summary: fmt.Sprintf("phase 1 failed: %v", err)})
			return phaseResult{}, err
		}
		if len(open) == 0 {
			emit(stepMsg{fail: true, summary: "no WARP port is reachable on this network"})
			if len(ips) > 0 && ips[0].Is6() {
				return phaseResult{}, fmt.Errorf("IPv6 下没有任何 WARP 端口可达：当前网络无法直连 Cloudflare 的 IPv6 端点（2606:4700:d0::/48）。这是网络限制，不是客户端故障")
			}
			return phaseResult{}, fmt.Errorf("no reachable WARP port")
		}
		warpPorts = open
	}

	if !run.isMASQUE() {
		ports = warpPorts
	}
	targets := probeTargets(run, opts.sweepPorts != "", ips, ports)
	results := make([]endpointResult, len(targets))
	pings := opts.tunPingCount
	label := fmt.Sprintf("Phase 2: verifying tunnels (proto=%s)", run.name)
	emit(barBeginMsg{label: label, total: len(targets)})
	// Early stop: a connect needs one working endpoint, not all of them, and the
	// user is waiting on this scan. Once enough are verified the remaining jobs
	// return immediately, so the pool drains fast instead of paying a full
	// handshake per candidate. Only the connect path sets earlyStop; a plain
	// `scan` (and the GUI's endpoint list) still measures everything.
	var goodCount int32
	earlyStop := opts.earlyStop
	work := func(tn tunnel, i int) {
		defer emit(probedMsg{})
		if earlyStop > 0 && atomic.LoadInt32(&goodCount) >= int32(earlyStop) {
			return
		}
		ip := targets[i].ip
		r := endpointResult{ip: ip}
		if t, endpoint, ok, rtt, loss, torn := tunnelProbe(ctx, tn, targets[i], timeout, pings, opts.wantMeta); ok {
			r.exit, r.endpoint, r.ok, r.durable = t, endpoint, true, true
			if pings > 0 {
				r.tunPing, r.loss, r.measured, r.durable = rtt, loss, true, !torn
			}
			// Host ICMP measures the direct path, which a nested run does not take;
			// from inside the outer tunnel the same echo walks the real one.
			if outer == nil {
				if hrtt, pok := pingHost(ip, timeout); pok {
					r.epPing = hrtt
				}
			} else if hrtt, pok := outer.pingTo(ip, timeout); pok {
				r.epPing = hrtt
			}
			found := foundMsg{endpoint: endpoint, epPing: r.epPing, tunPing: r.tunPing, loss: r.loss, measured: r.measured, torn: !r.durable}
			if opts.wantMeta {
				found.exit, found.colo = exitRegion(t), exitColo(t)
			}
			emit(found)
			// Stream the find to the caller as it lands. Only the GUI's
			// endpoint rescan sets onFound, so the connect path and the CLI
			// pay nothing for this.
			if opts.onFound != nil {
				opts.onFound(r)
			}
		}
		if r.durable {
			atomic.AddInt32(&goodCount, 1)
		}
		results[i] = r
	}
	if err := runTunnelPool(opts.tunnelParallel, run, len(targets), work); err != nil {
		emit(stepMsg{fail: true, summary: err.Error()})
		return phaseResult{}, err
	}
	emit(barEndMsg{label: label, summary: "done"})

	emit(doneMsg{})
	return phaseResult{run, results}, nil
}
