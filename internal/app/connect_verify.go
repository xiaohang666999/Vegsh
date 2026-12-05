package app

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"vegsh/internal/cache"
	"vegsh/internal/core"
)

// underlayProbeHost is a tiny, reliable HTTP endpoint: gstatic's generate_204
// answers 204 with an empty body, so the status line alone is a full round-trip.
const underlayProbeHost = "www.gstatic.com:80"

// probeUnderlaySocks proves the underlay actually carries data end to end: it
// opens a SOCKS5 connection through the base protocol's dedicated localhost SOCKS
// and requires a real HTTP response. A bare SOCKS CONNECT is NOT enough — for a
// WireGuard-family outbound mihomo dials on the gVisor stack and can answer the
// CONNECT before any packet has crossed the tunnel, so "connect succeeded" is a
// false positive on exactly the dead underlay this check exists to catch.
func probeUnderlaySocks(ctx context.Context, port int, timeout time.Duration) error {
	if port <= 0 {
		return fmt.Errorf("underlay socks 端口未知")
	}
	conn, err := socks5Dial(ctx, port, underlayProbeHost, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "GET /generate_204 HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", underlayProbeHost); err != nil {
		return fmt.Errorf("underlay 写入失败: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return fmt.Errorf("underlay 无响应（基础协议 outbound 未承载流量）: %w", err)
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return fmt.Errorf("underlay 响应异常: %q", strings.TrimSpace(line))
	}
	return nil
}

// socks5Dial opens a no-auth SOCKS5 connection through the localhost SOCKS at
// socksPort to addr ("host:port"), sending the host as a domain name so the exit
// resolves it (SOCKS5h) — the probe then never depends on the host's resolver.
func socks5Dial(ctx context.Context, socksPort int, addr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("probe addr %q: %w", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("probe addr %q: %w", addr, err)
	}
	if host == "" || len(host) > 255 {
		return nil, fmt.Errorf("probe host %q invalid", host)
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)))
	if err != nil {
		return nil, fmt.Errorf("连接 underlay SOCKS 失败: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	// Greeting: VER=5, NMETHODS=1, METHODS=[0x00] (no auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	var greeting [2]byte
	if _, err := io.ReadFull(conn, greeting[:]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("underlay SOCKS 无响应: %w", err)
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("underlay SOCKS 未接受无认证 (% x)", greeting[:])
	}
	// CONNECT host:port with ATYP=0x03 (domain name).
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		conn.Close()
		return nil, fmt.Errorf("underlay CONNECT 无响应: %w", err)
	}
	if head[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("underlay 拒绝 CONNECT (SOCKS code %d)", head[1])
	}
	// Drain the bound address that follows the reply head.
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			conn.Close()
			return nil, err
		}
		skip = int(l[0]) + 2
	default:
		conn.Close()
		return nil, fmt.Errorf("underlay 响应地址类型未知 (%d)", head[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, skip)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// startAndVerify renders the config for one endpoint, starts the core, and
// proves the tunnel passes traffic through the local mixed port — all BEFORE
// the system proxy is touched, so the host is never pointed at a tunnel that
// does not pass traffic. Only after the data plane is verified is the proxy
// set (and a blocked proxy edit degrades to a warning, never a teardown of a
// working tunnel). On verification failure the core is stopped and nothing
// host-side was mutated, so the candidate loop retries on a clean machine.
// The optional afterReady hook runs once the core is listening but before the
// data plane is verified: the Psiphon exit uses it to bring its sidecar up (and
// wait for a real tunnel) so the verification below already exercises the final
// egress. Every non-Psiphon caller passes nil and the flow is unchanged.
func startAndVerify(ctx context.Context, opts options, ce cachedEndpoint, run protoRun, bin, cDir, label string, afterReady func() error) (clientState, error) {
	// Last gate before anything is rendered. The build ships no device identity,
	// so a repair in a process that never connected (app restarted with
	// auto-repair) must not write an empty private key into a config that then
	// looks valid and passes nothing.
	if err := validateAccountFor(opts); err != nil {
		return clientState{}, err
	}
	// Capability-gate the performance tunings before rendering: enable the
	// additive globals only if this core parses them, and fall back to the
	// shipped gvisor/bbr when a chosen ip-stack/cc override is unsupported.
	resolveTuning(&opts, bin, cDir)
	configYAML, err := renderClientConfig(opts, ce, run)
	if err != nil {
		return clientState{}, err
	}
	c, err := core.New(core.Config{
		BinaryPath: bin,
		WorkDir:    cDir,
		MixedPort:  opts.mixedPort,
		APIPort:    opts.apiPort,
		TUN:        opts.tunMode,
		// A coreLog is attached only by the GUI (its log panel tee): that is
		// exactly the session type whose core must die with the client. The
		// CLI connect returns and leaves the core serving on purpose.
		TieCoreToClient: opts.coreLog != nil,
		LogWriter:       opts.coreLog,
	})
	if err != nil {
		return clientState{}, err
	}
	if c.Running() {
		return clientState{}, fmt.Errorf("core already running - disconnect first")
	}
	stageMsg(fmt.Sprintf("[%s] 生成并写入 Clash 配置…", label))
	if err := c.WriteConfig(configYAML); err != nil {
		return clientState{}, err
	}
	stageMsg(fmt.Sprintf("[%s] 启动 Clash 核心…", label))
	if err := c.Start(); err != nil {
		return clientState{}, err
	}
	stageMsg(fmt.Sprintf("[%s] Core 已启动 (PID=%d)，等待隧道就绪…", label, c.PID()))
	waitFor := 15 * time.Second
	if opts.psiphonMode {
		// mihomo binds its local mixed/API ports in ~1s; Psiphon's own
		// readiness is awaited separately in connectPsiphonOn's hook.
		waitFor = 8 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, waitFor)
	defer cancel()
	if err := c.WaitReady(waitCtx); err != nil {
		_ = c.Stop()
		// A crash carries an actionable cause; say it here rather than leaving
		// the user with "not ready" five times in a row.
		var crash *core.CrashError
		if errors.As(err, &crash) {
			stageMsg(fmt.Sprintf("[%s] %s", label, crash.Hint()))
		}
		return clientState{}, err
	}
	stageMsg(fmt.Sprintf("[%s] 隧道就绪，开始数据面验证…", label))
	if afterReady != nil {
		if err := afterReady(); err != nil {
			_ = c.Stop()
			return clientState{}, err
		}
	}
	// The chained openvpn/wireguard exit handshakes lazily on its first dial
	// and outlives the inbound's 5s dial timeout, so the tunnel is warmed up
	// with repeated requests before verifyTunnel judges it. A relay (or a
	// Proton entry) that cannot link within the window is a dead candidate,
	// not a slow one.
	if opts.openvpnMode || opts.protonMode {
		warmKind := "OpenVPN 中继"
		if opts.protonMode {
			warmKind = "Proton 隧道"
		}
		stageMsg(fmt.Sprintf("[%s] 预热%s（握手窗口 %s）…", label, warmKind, openvpnWarmupWindow))
		warmCtx, cancelWarm := context.WithCancel(ctx)
		// Both select arms return or continue past this block; without a defer
		// the watcher's context stayed live on the success path (and on the
		// handshake-timeout path), leaking a goroutine per failed relay.
		defer cancelWarm()
		fatalCh, stopWatch := watchOpenVPNLogs(warmCtx, opts.apiPort)
		warmDone := make(chan error, 1)
		go func() { warmDone <- warmupOpenVPN(warmCtx, opts.mixedPort, label, warmKind) }()
		select {
		case werr := <-warmDone:
			stopWatch()
			if werr != nil {
				// The warm-up is a handshake proof, so with the availability
				// gate switched off a slow relay that misses the window must
				// not fail the connect: the user asked to use the node as-is,
				// and the status loop reports whether it actually carries
				// traffic. A definitive AUTH_FAILED still ends the attempt.
				if !opts.skipAvailabilityCheck {
					_ = c.Stop()
					return clientState{}, werr
				}
				stageMsg(fmt.Sprintf("[%s] 中继握手窗口内未确认（%v），可用性验证已关闭，继续连接…", label, werr))
			}
		case reason := <-fatalCh:
			// AUTH_FAILED is terminal for this relay: retrying the same node
			// only spends the rest of the window before rotating anyway.
			cancelWarm()
			stopWatch()
			_ = c.Stop()
			return clientState{}, &authRejectError{reason: reason}
		}
	}

	// mihomo listening says nothing about the tunnel: with a dead endpoint the
	// proxy accepts CONNECT, the dial through the dark tunnel times out, and
	// every page fails. Only completed round-trips through the mixed port
	// (HTTPS, DNS via the hostname, optional IPv6, exit IP) prove it. The
	// system proxy is still untouched here — a failed candidate leaves no
	// host mutation to undo.
	//
	// The settings page's "连接时验证节点可用性" switch replaces this whole
	// gate: off means the connect goes straight to Connected with no probe and
	// no throughput transfer, so a node is never judged unavailable for being
	// slow (or for stalling under the probe payload). The status loop fills
	// the exit fields in live once the session is up.
	var probe clientState
	if opts.skipAvailabilityCheck {
		stageMsg(fmt.Sprintf("[%s] 已关闭可用性验证：跳数据面探测与测速，直接连接…", label))
	} else {
		var perr error
		probe, perr = verifyTunnel(opts, func(msg string) { stageMsg(fmt.Sprintf("[%s] %s", label, msg)) })
		if perr != nil {
			_ = c.Stop()
			return clientState{}, fmt.Errorf("数据面验证失败: %w", perr)
		}
	}

	// A relay that passed every data-plane check can still be unusable: the
	// verification transfer also measured its throughput, and a VPN Gate relay
	// under the floor makes every page crawl. Remember the measurement for the
	// picker's ranking, then rotate — bounded by the loop, so a network where
	// every relay is slow still ends connected instead of failing.
	if opts.openvpnMode && opts.openvpnNode != nil && probe.MeasuredBps > 0 {
		bps := probe.MeasuredBps
		rememberVPNGateSpeed(opts.openvpnNode.id(), bps)
		stageMsg(fmt.Sprintf("[%s] 出口实测速度 ≈ %d KB/s", label, bps/1024))
		// A pinned relay is the user's choice: report its speed, never rotate
		// away from it on speed alone.
		if opts.openvpnSpeedGate && opts.openvpnNodePin == "" && bps < openvpnMinBps {
			if !opts.openvpnAcceptSlow {
				_ = c.Stop()
				return clientState{}, &slowRelayError{bps: bps}
			}
			stageMsg(fmt.Sprintf("[%s] 出口偏慢（低于 %d KB/s），但已无更快的候选，保留当前连接", label, openvpnMinBps/1024))
		}
	}

	// A plain WARP/MASQUE endpoint can pass the small payload check yet
	// deliver only a few tens of KB/s. The picker ranked it by ping alone,
	// so rotate to another cached endpoint instead of calling that a usable
	// connection. Bounded: after warpSpeedRetries rejects the rest of the
	// candidates are accepted, so a genuinely slow network still connects.
	if opts.speedGate && !opts.openvpnMode && !opts.psiphonMode &&
		opts.pick == "" && !opts.acceptSlowWarp &&
		probe.MeasuredBps > 0 && probe.MeasuredBps < warpMinBps {
		bps := probe.MeasuredBps
		// A 128 KiB probe sits inside TCP slow start; a healthy endpoint can
		// look slow there. Confirm with a larger transfer on the now-warm
		// tunnel before giving up on a working endpoint.
		if confirm := measureDownBps(opts.mixedPort, warpConfirmBytes, warpConfirmTimeout); confirm >= warpMinBps {
			bps = confirm
			probe.MeasuredBps = confirm
			stageMsg(fmt.Sprintf("[%s] 复测下行 ≈ %d KB/s，端点正常", label, confirm/1024))
		} else {
			if confirm > 0 {
				bps = confirm
			}
			stageMsg(fmt.Sprintf("[%s] 下行实测 ≈ %d KB/s，低于 %d KB/s，换端点…", label, bps/1024, warpMinBps/1024))
			_ = c.Stop()
			return clientState{}, &slowWarpError{bps: bps}
		}
	}
	if probe.MeasuredBps > 0 {
		stageMsg(fmt.Sprintf("[%s] 下行实测 ≈ %d KB/s", label, probe.MeasuredBps/1024))
	}

	// The user-facing protocol: a dialer-proxy chain is WARP-in-WARP or MASQUE
	// in MASQUE, not the carrier it happens to be rendered as.
	protoName := run.name
	if chainUserProto != "" {
		protoName = chainUserProto
	} else if opts.through != "" {
		protoName = protoWWarp
	}
	// ce.Country/Colo describe the WARP *carrier* (usually US). For a
	// two-axis session (Psiphon / VPN Gate exit) the user-facing exit is a
	// different country: seeding the carrier geo is exactly what makes the
	// flag show US first and GB later. Leave those fields to the exit probe.
	country, colo, city := ce.Country, ce.Colo, ce.NodeCity
	if opts.psiphonMode || opts.openvpnMode || opts.protonMode {
		country, colo, city = "", "", ""
	}
	state := clientState{
		Proto:     protoName,
		Endpoint:  ce.Endpoint,
		Country:   country,
		Colo:      colo,
		NodeCity:  city,
		LatencyMS: ce.EpPingMS,
		TunLatMS:  ce.TunPingMS,
		Connected: true,
		MixedPort: opts.mixedPort,
		APIPort:   opts.apiPort,
		CorePID:   c.PID(),
		TUN:       opts.tunMode,
		AllowLan:  opts.allowLan,
		Family:    opts.ipFamily(),
		NoProxy:   opts.noProxy,
		StartedAt: time.Now().Format(time.RFC3339),
		// Recorded so a health repair rebuilds the same session, not a default
		// one: see clientState.ProxyMode.
		ProxyMode:    opts.proxyMode,
		DNS:          opts.dns,
		DNSLeak:      opts.dnsLeak,
		DomainDirect: strings.Join(opts.domainDirect, ","),
		DomainProxy:  strings.Join(opts.domainProxy, ","),
	}
	state.MeasuredBps = probe.MeasuredBps
	// The exit descriptor travels in state: health repair rebuilds the session
	// from state.json alone, and without the relay it would silently drop the
	// OpenVPN exit and reconnect to the bare underlay.
	//
	// It also carries the exit's own geo, because ce.Country/ce.Colo describe
	// the WARP *carrier*. When the probe below only reaches an IP echo (VPN
	// Gate exits occasionally cannot reach Cloudflare), leaving the carrier's
	// country in place painted the underlay's flag on the home page while the
	// exit was Thai.
	if opts.openvpnMode && opts.openvpnNode != nil {
		node := *opts.openvpnNode
		state.OpenVPNMode = true
		state.OpenVPNRegion = opts.openvpnRegion
		state.OpenVPNNode = &node
		if cc := strings.ToUpper(node.CountryShort); cc != "" {
			state.Country = cc
		}
		state.Colo = ""
		state.NodeCity = ""
	}
	// Same descriptor contract for the Proton exit: health repair rebuilds
	// from state.json alone, and the node carries the exit's own country —
	// never the WARP carrier's.
	if opts.protonMode && opts.protonNode != nil {
		node := *opts.protonNode
		state.ProtonMode = true
		state.ProtonRegion = opts.protonRegion
		state.ProtonNode = &node
		if cc := strings.ToUpper(node.ExitCountry); cc != "" {
			state.Country = cc
		}
		state.Colo = ""
		state.NodeCity = ""
	}
	// The exit IP may legitimately stay empty when every probe URL refuses
	// this egress (CN nodes 403 speed.cloudflare.com): the round-trip itself
	// proved the tunnel. The status loop keeps filling the fields in live.
	state.ExitIP = probe.ExitIP
	if probe.Country != "" {
		state.Country = probe.Country
	}
	if probe.Colo != "" {
		state.Colo = probe.Colo
	}
	if probe.NodeCity != "" {
		state.NodeCity = probe.NodeCity
	}

	// Data plane proven — now, and only now, point the host at the tunnel.
	// TUN mode leaves the proxy untouched (the tun device routes everything),
	// and -no-proxy skips the WinINET edit entirely (manual/headless setups
	// point apps at the mixed port themselves).
	// Last checkpoint: the tunnel is up and verified, but if the user cancelled
	// while that was happening, pointing the host at it would be a session
	// nobody asked for. Returning here leaves the core to the caller's cleanup.
	if err := ctx.Err(); err != nil {
		return clientState{}, err
	}
	if !opts.tunMode && !opts.noProxy {
		stageMsg(fmt.Sprintf("[%s] 数据面验证通过，设置系统代理…", label))
		snap, err := core.SetSystemProxy(opts.mixedPort)
		if err != nil && proxyHelperAllowed() {
			// Security software on some hosts blocks every non-elevated
			// write path (registry, wininet API, even reg.exe). The elevated
			// daemon takes over: one UAC prompt now, and every later proxy
			// edit this session (switch, disconnect, exit) is silent.
			stageMsg(fmt.Sprintf("[%s] 代理写入被拦截，启动后台授权服务（仅本次需要 UAC 确认）…", label))
			if herr := core.SetSystemProxyElevated(opts.mixedPort); herr == nil {
				err = nil
			} else {
				stageMsg(fmt.Sprintf("[%s] 后台授权失败: %v", label, herr))
			}
		}
		if err != nil {
			// The core is up and the mixed port serves verified traffic; a
			// blocked host-side proxy edit (antivirus proxy-hijack heuristic,
			// locked-down machine) must not tear down a working tunnel. Stay
			// connected and surface a warning with the manual fallback.
			state.ProxyWarn = err.Error()
			stageMsg(fmt.Sprintf("[%s] 系统代理设置被拦截：请手动把系统/浏览器代理指向 127.0.0.1:%d", label, opts.mixedPort))
		} else if raw, err := json.Marshal(snap); err == nil {
			state.ProxySnap = raw
		}
	}
	return state, nil
}

// markEndpointDead persists a tunnel-verification failure in the scan cache so
// later connects skip straight past the endpoint instead of timing out on it
// again. Endpoints CF has silenced for this network only recover on a fresh
// scan, which is also the only thing that un-does the mark.
func markEndpointDead(opts options, ce cachedEndpoint) {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return
	}
	// scanKeyFor, not opts.proto: a chained connect must mark the endpoint
	// dead in the chain's own cache (wwarp), not in the outer carrier's plain
	// cache where it never gets looked up again.
	key := scanCacheKey(scanKeyFor(opts), scanFamilyV6())
	raw, ok := store.Get(key)
	if !ok {
		return
	}
	var cs cachedScan
	if json.Unmarshal(raw, &cs) != nil {
		return
	}
	changed := false
	for i := range cs.Results {
		if cs.Results[i].Endpoint == ce.Endpoint && cs.Results[i].Working {
			cs.Results[i].Working = false
			changed = true
		}
	}
	if !changed {
		return
	}
	if raw, err := json.Marshal(cs); err == nil {
		_ = store.Put(key, raw)
	}
}
