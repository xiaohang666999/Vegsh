package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"vegsh/internal/core"
)

// connectStage, when set by the native GUI, receives human-readable progress
// lines at each step of the connect pipeline. The CLI path never sets it, so
// its behaviour is unchanged.
var connectStage func(string)

func stageMsg(s string) {
	if connectStage != nil {
		connectStage(s)
	}
}

const (
	// connectMaxAttempts caps how many cached endpoints one connect tries in
	// best-first order before falling back to a fresh scan. Five, because on
	// DPI-torn networks the vanilla-WG pool loses endpoints to mid-stream
	// teardown faster than the scan retires them.
	connectMaxAttempts = 5
)

const (
	// connectEarlyStop is how many durable endpoints the connect-path scan
	// verifies before it stops: enough for the ranking to pick a good one,
	// without paying a full handshake for every candidate the user is not
	// waiting on.
	connectEarlyStop = 4
)

const (
	// psiphonTunnelWait bounds how long a Psiphon sidecar gets to reach a
	// server through a given underlay. 75s was measured on filtered networks
	// but with 5 serial candidates it turned a dead underlay into a
	// multi-minute connect; a healthy underlay is established in well under
	// 30s, and the health guard still repairs a genuinely slow one later.
	psiphonTunnelWait = 30 * time.Second
)

const (
	// psiphonSocksWait: the local SOCKS listener binds in under a second. 60s
	// only made a dead sidecar look alive for a whole minute.
	psiphonSocksWait = 12 * time.Second
)

const (
	// underlayProbeTimeout: one short round trip proves mihomo forwards through
	// the underlay. 5s, not 3: a subscription front node is not pre-scanned and
	// its cold TLS+WS handshake to the relay can exceed 3s on the first dial.
	underlayProbeTimeout = 5 * time.Second
)

const (
	// verifyRetryDelay spaces the two tunnel probes: the first request races
	// the WG handshake (whose trigger packet is dropped), so one retry absorbs
	// a healthy-but-slow endpoint.
	verifyRetryDelay = 2 * time.Second
)

const (
	// openvpnMaxAttempts caps base-endpoint × relay combinations in one connect.
	// A VPN Gate relay that cannot handshake is common; the candidates arrive
	// already ordered (residential block first, then the datacenter fleet), so six
	// attempts give the failover chain room without turning one connect into a
	// multi-minute walk through dead nodes.
	openvpnMaxAttempts = 6
)

const (
	// openvpnWarmupWindow is how long one relay gets to complete its OpenVPN
	// handshake. mihomo detaches the handshake from the inbound dial (see
	// openvpnHandshakeTimeout), so the first client request necessarily fails;
	// repeated requests keep the outbound dialling until the tunnel is up. The
	// outbound itself gives up after openvpnHandshakeTimeout seconds, so waiting
	// longer than that only delays the next candidate.
	openvpnWarmupWindow = time.Duration(openvpnHandshakeTimeout+2) * time.Second
)

const (
	// openvpnWarmupReqTimeout bounds one warm-up request. It has to outlast the
	// outbound's own handshake (2s direct, 5-8s when the relay is carried by a
	// tunnel): at 4s every request was cancelled mid-handshake and the retry
	// restarted it, so a healthy relay never linked and the connect rotated
	// through the whole candidate list reporting "handshake timeout".
	openvpnWarmupReqTimeout = 12 * time.Second
)

const (
	// openvpnSpeedProbeBytes / openvpnSpeedProbeTimeout are the verification
	// transfer for an OpenVPN exit. Larger than the generic 128 KiB gate
	// because the same transfer also feeds the speed ranking: 128 KiB is
	// dominated by TCP slow start and cannot separate a fast relay from one
	// that merely avoided stalling.
	// A public VPNGate relay often needs a long TLS/HTTP first byte. 512 KiB in
	// 12s used to time out while waiting for response headers even though the
	// small HTTPS probe had already passed, killing a usable relay (and a user
	// pinned to it) as "隧道能握手但无法传输数据". Halve the payload and give the
	// first byte room; the speed gate below still filters genuinely slow relays.
	openvpnSpeedProbeBytes = 256 * 1024
)

const (
	openvpnSpeedProbeTimeout = 20 * time.Second
)

const (
	// openvpnMinBps is the usable-speed floor. Relays below it make every page
	// crawl; the connect loop rotates past up to openvpnSpeedRetries of them,
	// then keeps the next working relay anyway because slow beats nothing.
	// The floor sits far above the generic gate's ~11 KB/s, which this relay
	// class was passing while delivering ~14 KB/s.
	openvpnMinBps = 150 * 1024
)

const (
	openvpnSpeedRetries = 2
)

const (
	// warpMinBps is the downlink floor for a plain WARP/MASQUE session. The
	// picker ranks cached endpoints by ping only, so a handshake that passes
	// at a few tens of KB/s would otherwise be reported as "connected".
	// Below this the connect loop rotates to the next endpoint at most once.
	warpMinBps = 64 * 1024
)

const (
	warpSpeedRetries = 1
)

const (
	// The verification transfer is only 128 KiB, so TCP slow start can
	// under-report a healthy endpoint. Re-measure with a warmer, larger
	// transfer before deciding it is unusable.
	warpConfirmBytes = 512 * 1024
)

const (
	warpConfirmTimeout = 15 * time.Second
)

// slowRelayError marks a relay that passed every data-plane check but measured
// below the usable-speed floor. The connect loop rotates past it without
// blacklisting it (the relay works, so a later connect may still use it when
// nothing faster is left), and the speed memory keeps it out of the front.
type slowRelayError struct{ bps int64 }

func (e *slowRelayError) Error() string {
	return fmt.Sprintf("出口实测速度过慢（≈%d KB/s，低于 %d KB/s）", e.bps/1024, openvpnMinBps/1024)
}

// authRejectError marks a relay that answered the OpenVPN handshake with
// AUTH_FAILED. The rejection is definitive (a retry never succeeds) and it
// proves the base endpoint forwarded the handshake, so the connect loop drops
// this relay on every base at once — no base self-check, no repeat attempts.
type authRejectError struct{ reason string }

func (e *authRejectError) Error() string {
	return fmt.Sprintf("OpenVPN 出口认证被拒绝（%s），立即换节点", e.reason)
}

// slowWarpError marks a WARP/MASQUE endpoint that passed every data-plane
// check but measured below the usable downlink floor. The endpoint works, so
// it must NOT be marked dead: the connect loop simply tries another one.
type slowWarpError struct{ bps int64 }

func (e *slowWarpError) Error() string {
	return fmt.Sprintf("端点下行实测过慢（≈%d KB/s，低于 %d KB/s）", e.bps/1024, warpMinBps/1024)
}

// proxyHelperAllowed gates the UAC elevation fallback: only the windowsgui
// build (double-clicked GUI) may relaunch itself elevated — a console binary
// would flash a terminal window — and only a process that is not elevated
// already (an elevated one never sees the block).
func proxyHelperAllowed() bool {
	return windowsGUIBuild == "1" && !core.IsElevated()
}

// connect: register (if needed) → scan (cached) → pick best → render config →
// start mihomo core → verify the tunnel really passes traffic → set system
// proxy → report the exit IP/latency/country. A dark tunnel (dead or
// rate-silenced endpoint) is rotated out, never reported as success: it is
// exactly the state where the proxy is "connected" but every page times out.
// The system proxy is only touched AFTER the data plane is verified, so the
// host is never pointed at a tunnel that does not pass traffic.
func runConnectCmd(ctx context.Context, opts options) error {
	err := runConnectInner(ctx, opts)
	// The steps below report their own errors, and a step that dies because the
	// context was cancelled usually wraps that into "registration failed: ...".
	// The caller has to tell "the user cancelled" from "this failed", so the
	// cancellation wins whenever it is the real reason.
	if err != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func runConnectInner(ctx context.Context, opts options) error {
	// Only a user-initiated connect applies the downlink floor. A health
	// repair calls startAndVerify directly and must never refuse a working
	// tunnel just because the network is slow at that moment. The settings
	// page can switch the whole availability gate off, which retires this
	// floor along with the throughput probe inside startAndVerify.
	opts.speedGate = !opts.skipAvailabilityCheck
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// The core binds fixed ports; another Clash-family client on this machine
	// holds 7890 and every candidate then dies after the bind wait, which reads
	// as "all relays failed". Resolve once, before any mode branches, so the
	// system proxy, the probes and state.json all agree on the same ports.
	resolveCorePorts(&opts)
	// LAN sharing listens on 0.0.0.0, and Windows prompts for any non-loopback
	// listener unless a firewall rule already covers it. That prompt is the
	// "mihomo asks for network permission" report, and a user who dismisses it
	// leaves allow-lan enabled but unreachable. Adding the rule first means the
	// core never triggers the prompt, and the port actually answers from the LAN.
	if opts.allowLan {
		if err := core.EnsureLanFirewall(opts.mixedPort, coreBinaryPath(opts)); err != nil {
			stageMsg("局域网共享：未能自动放行端口 " + itoa(int64(opts.mixedPort)) + "（" + err.Error() + "）；若其它设备连不上，请手动允许 mihomo.exe 通过防火墙")
		} else {
			stageMsg("局域网共享：端口 " + itoa(int64(opts.mixedPort)) + " 已放行（专用/域网络）")
		}
	}
	// TUN needs an elevated process to create the adapter and edit routes. Fail
	// here, before any account/scan work, so the user sees the real reason
	// instead of a core that dies at startup with a driver error.
	if opts.tunMode && !core.IsElevated() {
		return fmt.Errorf("TUN 模式需要管理员权限：请以管理员身份重新运行本程序")
	}
	// Mode B: an imported Clash node is the first hop and WARP plays no part.
	// This has to branch before the account/scan work below — a subscription
	// connect that registered a WARP device and swept the endpoint space was
	// both a 1-2 minute detour and a lie about "订阅模式不使用 WARP".
	if opts.connMode == "subscription" {
		return runConnectSubscription(ctx, opts)
	}
	// V3 Proton exit: same two-axis shape, exit is a Proton free WireGuard
	// server rendered as mihomo's wireguard outbound chained behind the base.
	// Checked before OpenVPN so an explicit --proton wins when both flags
	// somehow arrive, matching the settings file's precedence.
	if opts.protonMode {
		return runConnectProton(ctx, opts)
	}
	// V2 OpenVPN exit: same two-axis shape as Psiphon (base protocol carries the
	// exit's dials), but the exit is mihomo's native openvpn outbound instead of
	// an external SOCKS sidecar, so it has its own node pool and verification.
	if opts.openvpnMode {
		return runConnectOpenVPN(ctx, opts)
	}
	// V1 Psiphon exit: Psiphon is an independent localhost SOCKS5 egress, not a
	// WARP transport. It has its own connect pipeline (no account, no scan, no
	// endpoint manager) and does not touch the WARP lifecycle below.
	if opts.psiphonMode {
		return runConnectPsiphon(ctx, opts)
	}
	// outer is a package global the nested scan sets; a long-lived GUI process
	// must not inherit a stale chain from an earlier run.
	if opts.through == "" {
		outer = nil
	}

	// The account globals (warpPrivateKey, masqueAcct, outerAcct) feed every
	// config render below. The warm-cache path never enters doScan, so the
	// account must be loaded-and-applied here: without it a cached connect
	// silently renders the hardcoded default device instead of the registered
	// one (and MASQUE/chain connects fail their account checks outright).
	if err := ensureAccount(ctx, opts); err != nil {
		return fmt.Errorf("account: %w", err)
	}

	// The user-facing protocol name every stage log below is stamped with.
	userProto := opts.proto
	// Chained connects render as their carrier (wwarp → wg/awg, masque-mm →
	// masque), so the state file must be told which name to record; otherwise a
	// MASQUE-in-MASQUE session would be saved as plain MASQUE H3 and come back
	// as one tunnel instead of two.
	chainUserProto = userProto
	label := protoLabel(userProto)
	stageMsg(fmt.Sprintf("[%s] 开始连接…", label))
	// The user is waiting on this connect and needs one endpoint, so stop the
	// scan once a few are verified (the ranking still has room to pick a good
	// one). A plain `scan` leaves this at 0 and measures everything.
	if opts.earlyStop == 0 {
		opts.earlyStop = connectEarlyStop
	}

	// MASQUE in MASQUE (H3 in H3) is the masque twin of WARP-in-WARP: the inner
	// CONNECT-IP tunnel is dialled from inside the outer one, so Cloudflare
	// sees the outer edge and the inner tunnel is handed a second exit. Like
	// wwarp it is normalised into the engine's chain form — opts.proto becomes
	// the inner run (masque), opts.through the outer endpoint — and the render
	// emits two masque outbounds with dialer-proxy.
	if opts.proto == protoMASQUEMASQUE {
		opts.outerProto = protoMASQUE
		opts.innerProto = protoMASQUE
		if opts.through == "" {
			stageMsg(fmt.Sprintf("[%s] 选择外层端点…", label))
			endpoint, err := pickOuterEndpoint(ctx, opts)
			if err != nil {
				return err
			}
			opts.through = endpoint
			opts.outerAutoPicked = true
			stageMsg(fmt.Sprintf("[%s] 外层端点 %s", label, endpoint))
		}
		// One outer netstack, one worker: parallel inner dials would all share
		// the single outer QUIC connection.
		if opts.tunnelParallel == defaultTunnelJobs {
			opts.tunnelParallel = nestedTunnelJobs
		}
		opts.proto = protoMASQUE
	}

	// WARP-in-WARP is one of the five first-class protocols but not a wire
	// protocol: normalise it into the engine's chain form — proto = outer
	// carrier, innerProto = inner tunnel, through = outer endpoint — before
	// anything below looks at opts.
	if opts.proto == protoWWarp {
		if opts.outerProto == "" {
			opts.outerProto = protoWG
		}
		for _, p := range []string{opts.outerProto, opts.innerProto} {
			if p != protoWG && p != protoAWG {
				return fmt.Errorf("WARP-in-WARP 的外层/内层协议必须是 wg 或 awg，不是 %q", p)
			}
		}
		if opts.through == "" {
			stageMsg(fmt.Sprintf("[%s] 选择外层端点…", label))
			if _, ok := cachedScanFor(opts.outerProto, scanFamilyV6()); !ok {
				stageMsg(fmt.Sprintf("[%s] 外层端点无缓存，先扫描外层（约 1-2 分钟）…", label))
			}
			endpoint, err := pickOuterEndpoint(ctx, opts)
			if err != nil {
				return err
			}
			opts.through = endpoint
			opts.outerAutoPicked = true
			stageMsg(fmt.Sprintf("[%s] 外层端点 %s", label, endpoint))
		}
		// One outer netstack, one worker: parallel inner tunnels tear it down
		// (the same nestedTunnelJobs applyNestedJobs enforces for -through).
		// Lowered only after the outer endpoint is picked, so the outer's own
		// scan above still runs at full parallelism.
		if opts.tunnelParallel == defaultTunnelJobs {
			opts.tunnelParallel = nestedTunnelJobs
		}
		opts.proto = opts.outerProto
	}

	// A cold cache means the scan step registers a WARP account and sweeps
	// the whole endpoint space — minutes, not seconds. Tell the user before
	// the silence so the click does not look dead.
	if opts.scanNow {
		stageMsg(fmt.Sprintf("[%s] 重新扫描端点，约 1-2 分钟，请稍候…", label))
	} else if _, ok := cachedScanFor(scanKeyFor(opts), scanFamilyV6()); !ok {
		stageMsg(fmt.Sprintf("[%s] 首次使用：注册账号并扫描端点，约 1-2 分钟，请稍候…", label))
	}
	stageMsg(fmt.Sprintf("[%s] 扫描 WARP 节点…", label))
	results, run, err := runCachedScan(ctx, opts)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	// A chained scan dials the outer tunnel in-process; a warm cache does
	// not, and the mihomo render still needs the outer's identity (endpoint,
	// protocol, account keys — never its netstack). Rebuild the lightweight
	// half so a cached chain connect renders the same two-proxy config a
	// fresh one does.
	if opts.through != "" && outer == nil {
		endpoint, err := parseEndpointSpec("-through", opts.through)
		if err != nil {
			return err
		}
		outerRun, err := parseProto(opts.proto)
		if err != nil {
			return err
		}
		// A masque outer is authenticated by the same enrolled device as the
		// inner hop, so the WireGuard outer account is not needed for it.
		if outerAcct == nil && !outerRun.isMASQUE() {
			return fmt.Errorf("account holds no outer device: run \"register\" again")
		}
		outer = &nest{
			run:      outerRun,
			endpoint: endpoint,
			label:    fmt.Sprintf("%s (%s)", endpoint, outerRun.name),
		}
	}

	// -pick pins one endpoint; otherwise the working set is tried in cached
	// (best-first) order until one passes live tunnel verification.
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
			// A cache that is "fresh" but holds no working endpoint is useless to
			// this connect: the earlier scan may simply have run while this
			// protocol had nothing (AWG / MASQUE-H2 caches go empty that way, and
			// then never get refreshed). Rescan once instead of failing instantly
			// — an immediate failure is exactly what "clicking connect does
			// nothing, no 连接中" was.
			if !opts.scanNow {
				stageMsg(fmt.Sprintf("[%s] 缓存中无可用端点，重新扫描…", label))
				opts.scanNow = true
				return runConnectCmd(ctx, opts)
			}
			return fmt.Errorf("no working endpoint found")
		}
	}
	stageMsg(fmt.Sprintf("[%s] 可用端点 %d 个，首选 %s (%s %s)",
		label, len(cands), cands[0].Endpoint, cands[0].Country, cands[0].Colo))
	fmt.Fprintln(os.Stderr, errPal.ok(fmt.Sprintf("best endpoint: %s (%s) → %s %s",
		cands[0].Endpoint, label, cands[0].Country, cands[0].Colo)))

	// Two hops need two edges. If the outer hop landed on the same endpoint the
	// inner one is about to use, the "second exit" would be one tunnel talking
	// to itself, so move the outer to the next working endpoint.
	if outer != nil && outer.run.isMASQUE() && strings.EqualFold(outer.endpoint, cands[0].Endpoint) {
		for _, ce := range results {
			if ce.Working && ce.Endpoint != "" && !strings.EqualFold(ce.Endpoint, cands[0].Endpoint) {
				stageMsg(fmt.Sprintf("[%s] 外层换一个边缘：%s", label, ce.Endpoint))
				outer.endpoint = ce.Endpoint
				break
			}
		}
	}
	if outer != nil && outer.run.isMASQUE() {
		stageMsg(fmt.Sprintf("[%s] 外层 %s → 内层 %s", label, outer.endpoint, cands[0].Endpoint))
	}

	cDir, err := coreDir()
	if err != nil {
		return err
	}
	stageMsg(fmt.Sprintf("[%s] 准备 Clash 核心…", label))
	// A read-only install falls back to %APPDATA% for writable data. Restore
	// the core/geodata shipped next to the exe before probing for them, or the
	// first launch would try (and often fail) to download a 60 MB core.
	syncBundledResources(cDir)
	bin, err := core.EnsureBinary(cDir, opts.corePath)
	if err != nil {
		return fmt.Errorf("Clash 核心不可用（应位于 %s）：%w；请放入 mihomo.exe 或用底栏「核心」按钮下载", core.CoreInDir(cDir), err)
	}
	// Capability gate: never render a protocol the running core cannot parse.
	// Each probe feeds the real binary a minimal config of exactly the shape
	// connect renders and asks `mihomo -t`; anything less than a clean pass
	// means "upgrade the core" — the honest answer up front instead of an
	// unknown-field error after the config is written.
	gates := []string{userProto}
	if opts.through != "" {
		gates = append(gates, opts.innerProto)
	}
	if userProto == protoWWarp {
		gates = append(gates, opts.outerProto)
	}
	for _, p := range gates {
		if !protoSupportedBy(bin, cDir, p) {
			return fmt.Errorf("当前 Core 不支持 %s 协议配置，请升级 Core（Mihomo 官方最新版）", protoLabel(p))
		}
	}
	stageMsg(fmt.Sprintf("[%s] Clash 核心就绪，协议配置校验通过", label))
	// A client that died without disconnecting (crash, Task Manager, security
	// software) leaves its core running; that core holds the mixed and API
	// ports, and every endpoint of this connect then fails with "port still in
	// use" no matter how good it is. state.json remembers one PID and is not
	// even written when the crash comes first, so sweep by binary path.
	if n := core.KillStaleCores(bin); n > 0 {
		stageMsg(fmt.Sprintf("[%s] 清理了 %d 个残留内核进程", label, n))
	}
	// A previous core can outlive its client (crash, kill -9 of the GUI): it
	// keeps the mixed/api ports bound and the new core fails to serve. Reap
	// any recorded PID before spawning our own — KillByPID verifies the image
	// path, so a recycled PID never takes out an unrelated process.
	if st, err := loadState(); err == nil && st.CorePID > 0 {
		// A live prior connect also left the system proxy pointing at itself.
		// Restore the pre-connect baseline now, so the snapshot this connect
		// takes captures the user's real proxy state instead of our leftovers.
		if st.Connected && !st.TUN && len(st.ProxySnap) > 0 {
			var snap core.ProxySnapshot
			if json.Unmarshal(st.ProxySnap, &snap) == nil {
				_ = core.UnsetSystemProxy(&snap)
			}
		}
		if kerr := core.KillByPID(st.CorePID, bin); kerr == nil {
			fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("killed stale core (pid %d)", st.CorePID)))
		}
	}

	var lastErr error
	slowWarpRejects := 0
	for i, ce := range cands {
		if i > 0 {
			stageMsg(fmt.Sprintf("[%s] 端点 %s 隧道不通，换下一个…", label, cands[i-1].Endpoint))
		}
		stageMsg(fmt.Sprintf("[%s] 连接 %s（第 %d/%d 个）…", label, ce.Endpoint, i+1, len(cands)))
		state, serr := startAndVerify(ctx, opts, ce, run, bin, cDir, label, nil)
		if serr == nil {
			if err := saveState(state); err != nil {
				fmt.Fprintln(os.Stderr, errPal.warn("state not persisted: "+err.Error()))
			}
			stageMsg(fmt.Sprintf("[%s] 连接成功", label))
			fmt.Fprintln(os.Stderr, errPal.ok(state.statusLine()))
			if state.ProxyWarn != "" {
				fmt.Fprintln(os.Stderr, errPal.warn("系统代理设置被拦截: "+state.ProxyWarn))
				fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("请手动把系统/浏览器代理指向 127.0.0.1:%d，或将本程序加入安全软件白名单后重连", opts.mixedPort)))
			}
			if opts.tunMode {
				fmt.Fprintln(os.Stderr, errPal.warn("TUN mode requires running with administrator rights"))
			}
			// A CLI connect returns while its core keeps serving, so a watcher
			// must outlive this process. GUI-created guards follow the saved
			// guardian switch during the session; CLI guards keep their default.
			if !opts.noGuard {
				ensureSessionGuard(state, opts.followDataGuardSetting)
			}
			return nil
		}
		lastErr = serr
		// A cancelled attempt stops here: marking the endpoint dead or trying
		// the next one would keep a session the user already abandoned alive,
		// and the retry loop could still end up reporting success.
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// A slow-but-working endpoint is not dead. Keep it in the cache and
		// spend the next attempt on a different one; after the retry budget
		// is used, accept the next working tunnel whatever its speed.
		var slowWarp *slowWarpError
		if errors.As(serr, &slowWarp) {
			slowWarpRejects++
			if slowWarpRejects > warpSpeedRetries {
				opts.acceptSlowWarp = true
				stageMsg(fmt.Sprintf("[%s] 连续 %d 个端点偏慢，后续保留当前连接", label, slowWarpRejects))
			}
			continue
		}
		fmt.Fprintln(os.Stderr, errPal.warn(fmt.Sprintf("endpoint %s: %v", ce.Endpoint, serr)))
		markEndpointDead(opts, ce)
		stageMsg(fmt.Sprintf("[%s] 端点 %s 已标记为 failed", label, ce.Endpoint))
	}

	// Every cached candidate failed: the cache is stale as a whole, not just
	// one endpoint. A fresh scan heals it for this connect and every later one.
	if opts.pick == "" && !opts.scanNow {
		stageMsg(fmt.Sprintf("[%s] 缓存端点全部失活，重新扫描端点，约 1-2 分钟…", label))
		opts.scanNow = true
		// A chain pins its outer endpoint once, so when every inner candidate
		// died the outer itself is the suspect. Drop an auto-picked outer so
		// the retry rescans and re-picks it; a -through the user asked for
		// stays pinned, exactly like -pick does for the inner.
		if opts.outerAutoPicked {
			opts.through = ""
			opts.outerAutoPicked = false
			stageMsg(fmt.Sprintf("[%s] 外层端点一并重选…", label))
		}
		return runConnectCmd(ctx, opts)
	}

	// Reflect reality in state.json: the stale core was reaped at the top, so
	// an untouched connected:true would leave the GUI showing a tunnel that
	// is not there.
	if st, err := loadState(); err == nil && st.Connected {
		st.Connected = false
		_ = saveState(st)
	}
	return fmt.Errorf("connect failed: tunnel verification failed on %d endpoint(s): %w", len(cands), lastErr)
}

// pickOuterEndpoint resolves the outer carrier endpoint for a WARP-in-WARP
// connect: it runs (or loads) the ordinary cached scan for the outer protocol
// and returns its best working endpoint. The outer half of a chain is just a
// plain tunnel, so its scan is the plain one — never the chained scan, which
// is what the inner half uses.
func pickOuterEndpoint(ctx context.Context, opts options) (string, error) {
	outerOpts := opts
	outerOpts.proto = opts.outerProto
	outerOpts.through = ""
	// Inherit scanNow: a fresh-scan retry (every inner candidate died on this
	// outer) must rescan the outer pool too, or the same dead endpoint wins
	// the re-pick straight from the stale cache.
	outerOpts.scanNow = opts.scanNow
	outerOpts.pick = ""
	results, _, err := runCachedScan(ctx, outerOpts)
	if err != nil {
		return "", fmt.Errorf("outer endpoint scan failed: %w", err)
	}
	best, ok := pickBest(results)
	if !ok {
		return "", fmt.Errorf("no working outer endpoint for %s: run a scan first", opts.outerProto)
	}
	return best.Endpoint, nil
}
