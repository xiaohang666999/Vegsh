package app

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"vegsh/internal/core"
)

// healthResult is one check's outcome.
type healthResult struct {
	OK     bool
	ExitIP string
	Err    error
}

// healthVerdict is what one data-plane check means for the session: how many
// consecutive failures to carry forward, whether enough have stacked up to
// rotate endpoints, and whether a working answer just ended a bad streak.
//
// The three-way decision is kept out of the loop because it is the whole reason
// a transient hiccup costs nothing and a torn-down endpoint costs one rotation:
// one answer clears every failure before it, and nothing short of the limit
// moves the session. Getting either wrong is invisible in a log review and
// obvious in front of a browser.
type healthVerdict struct {
	fails     int
	repair    bool
	recovered bool
}

func judgeHealth(fails int, ok bool) healthVerdict {
	if ok {
		// One completed request through the proxy clears the lot: DNS hiccups,
		// a single EOF and one slow answer are all failures too, and none of
		// them means the endpoint went anywhere.
		return healthVerdict{fails: 0, recovered: fails > 0}
	}
	fails++
	if fails < healthFailLimit {
		return healthVerdict{fails: fails}
	}
	// Enough missed checks to call it dead - and start counting from zero, so
	// the successor endpoint is judged on what it does, not its predecessor.
	return healthVerdict{fails: 0, repair: true}
}

// dataPlanePingURL is the single liveness check the guardian runs: one tiny
// HTTPS round-trip through the local mixed port, once a second. It exercises
// DNS + TCP + TLS + HTTP inside the tunnel in one go, which is the only kind
// of evidence that separates a live data plane from a torn-down endpoint
// whose handshake still succeeds.
const dataPlanePingURL = "https://google.com/generate_204"

func healthProbeClient(mixedPort int) *http.Client {
	healthProbeMu.Lock()
	defer healthProbeMu.Unlock()
	if c, ok := healthProbeClients[mixedPort]; ok {
		return c
	}
	c := &http.Client{
		Timeout: healthProbeTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	healthProbeClients[mixedPort] = c
	return c
}

// pingDataPlane performs one round-trip to https://google.com/generate_204
// through the mixed port. Any 2xx counts as reachable; anything else -
// timeout, refused, HTTP error - is a failure the caller may count.
func pingDataPlane(mixedPort int) error {
	req, err := http.NewRequest(http.MethodGet, dataPlanePingURL, nil)
	if err != nil {
		return err
	}
	resp, err := healthProbeClient(mixedPort).Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}

// checkDataPlane asks the question status used to assume the answer to: does a
// real HTTPS request through the local mixed port complete right now? A v6-only
// session is probed against a v6 literal, because the v4 google host is one
// this tunnel intentionally cannot reach.
func checkDataPlane(mixedPort int, family string) healthResult {
	if mixedPort <= 0 {
		return healthResult{Err: fmt.Errorf("no mixed port in state")}
	}
	if family == famV6 {
		ip, err := fetchV6Probe(mixedPort)
		if err != nil {
			return healthResult{Err: err}
		}
		return healthResult{OK: true, ExitIP: ip}
	}
	if err := pingDataPlane(mixedPort); err != nil {
		return healthResult{Err: err}
	}
	if family == famBoth {
		if _, err := fetchV6Probe(mixedPort); err != nil {
			return healthResult{Err: fmt.Errorf("IPv6: %w", err)}
		}
	}
	return healthResult{OK: true}
}

// optionsFromState rebuilds connect options from a persisted session, so a
// repair can re-render and re-verify the same kind of tunnel. Ports, protocol
// and mode come from the state; the endpoint deliberately does not - rotating
// away from the dead one is the whole point.
//
// A Psiphon session IS represented here, but only for its underlay half: the
// base protocol is a WARP layer, so rotating it is a legitimate repair, while
// the exit sidecar is not something options express. repairOnce recognises
// opts.psiphonMode and brings Psiphon back up on whatever endpoint it picks.
func optionsFromState(st clientState) options {
	proto := st.Proto
	if proto == "" {
		proto = protoAWG
	}
	// The persisted protocol for a chain is the user-facing "wwarp"; repairing
	// it needs its outer endpoint, which the state does not carry, so a chain
	// is repaired by a fresh pick rather than reproduced here.
	opts := defaultConnectOptions(proto, st.TUN, false)
	opts.mixedPort = st.MixedPort
	opts.apiPort = st.APIPort
	if opts.mixedPort == 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	if opts.apiPort == 0 {
		opts.apiPort = core.DefaultAPIPort
	}
	// Address family is a property of the session's endpoint, not something to
	// default away: markEndpointDead and runCachedScan both key the endpoint
	// cache on it, so guessing v4 here silently no-ops the eviction of a v6
	// endpoint and repairs onto it forever.
	opts.ipv6 = endpointIsV6(st.Endpoint)
	opts.family = st.Family
	switch opts.family {
	case famV4, famV6, famBoth:
	default:
		opts.family = famV4
		if opts.ipv6 {
			opts.family = famV6
		}
	}
	opts.allowLan = st.AllowLan
	// The preset and the DNS settings are part of what the user asked for, not
	// per-process defaults: a repair that forgets them turns 绕过大陆 into
	// "proxy everything" and switches DNS leak protection off.
	if st.ProxyMode != "" {
		opts.proxyMode = st.ProxyMode
	}
	opts.dns = st.DNS
	opts.dnsLeak = st.DNSLeak
	opts.domainDirect = splitStoredList(st.DomainDirect)
	opts.domainProxy = splitStoredList(st.DomainProxy)
	// A Psiphon session re-launches its exit with the same region it was
	// started with, so a repair never swaps the user's chosen country.
	opts.psiphonRegion = st.PsiphonRegion
	// Mode B: the front node and the whole proxy list live in settings.json,
	// not in state.json. A repair that skipped them would render a WARP config
	// for a session that never used WARP.
	if st.SubMode {
		opts.connMode = "subscription"
		s := loadSettings()
		opts.customProxies = s.CustomProxies
		opts.activeProxy = s.ActiveProxy
		if s.SubAutoSelect {
			if best := bestMeasuredProxy(s.CustomProxies); best != "" {
				opts.activeProxy = best
			}
		}
	}
	// An OpenVPN session must come back as the SAME kind of session: without the
	// exit descriptor a repair would rebuild the bare underlay and silently
	// drop the relay the user picked.
	if st.OpenVPNMode {
		opts.openvpnMode = true
		opts.openvpnRegion = st.OpenVPNRegion
		opts.openvpnNode = st.OpenVPNNode
		// subscriptionRelayCandidates orders by the pin, not by openvpnNode, so
		// without this a repair would rotate off the relay the user fixed — the
		// exact silent swap the pinned-failure dialog exists to prevent.
		opts.openvpnNodePin = loadSettings().OpenVPNNode
		// The relay is IPv4-only; a v6 endpoint family would fail verification
		// on a chain that can never carry it.
		opts.ipv6 = false
		opts.family = famV4
	}
	// A Proton session must come back as the SAME kind of session: without
	// the exit descriptor a repair would rebuild the bare underlay and
	// silently drop the Proton hop. The account itself lives in proton.json
	// and is re-loaded by the render.
	if st.ProtonMode {
		opts.protonMode = true
		opts.protonRegion = st.ProtonRegion
		opts.protonNode = st.ProtonNode
		// The settings pin rides along like the OpenVPN one above: a repair
		// must not rotate off the server the user fixed in the picker.
		opts.protonNodePin = loadSettings().ProtonNode
		opts.ipv6 = false
		opts.family = famV4
	}
	return opts
}

// splitStoredList turns a comma-separated list stored in state back into its
// entries. It is deliberately not splitList: that one upper-cases and exits the
// process on an empty value, which is right for a command-line flag and wrong
// for a domain list read back from disk.
func splitStoredList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// endpointIsV6 says whether an "host:port" pair is IPv6 - the same question the
// scan asked of every candidate, answered the same way.
func endpointIsV6(endpoint string) bool {
	host, _, err := net.SplitHostPort(endpoint)
	if err != nil {
		host = endpoint
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Is6()
}

// stopRecordedCore kills the core the state names, if any. Called before a
// repair hands the ports to a fresh one: two mihomo instances cannot share a
// mixed port, and the dying one would answer the readiness check of the new.
func stopRecordedCore(st clientState) error {
	if st.CorePID <= 0 {
		return nil
	}
	cDir, err := coreDir()
	if err != nil {
		return err
	}
	bin := core.CoreInDir(cDir)
	if err := core.KillByPID(st.CorePID, bin); err != nil {
		return err
	}
	// A killed core does not release its sockets the instant TerminateProcess
	// returns, and the replacement core binding too early is what leaves this
	// exact failure class behind: a core that failed its bind yet keeps
	// running and being probed. core.Start waits for the ports itself, so this
	// only has to not race it.
	return nil
}

// stopRecordedPsiphon kills the external Psiphon sidecar the state names, if
// any. The mirror of stopRecordedCore for the exit sidecar: without it a
// giveUp (or a rollback) leaves a Psiphon process listening on localhost with
// nobody pointing at it — a stray that holds its SOCKS port and keeps dialing
// through an underlay that is being torn down.
func stopRecordedPsiphon(st clientState) error {
	if st.PsiphonPID <= 0 {
		return nil
	}
	cDir, err := coreDir()
	if err != nil {
		return err
	}
	exe, err := resolvePsiphonExe(options{}, cDir)
	if err != nil {
		// The state still records the PID; not knowing the image path (e.g. the
		// exe was moved) must not abort the rest of the teardown.
		return err
	}
	return core.KillByPID(st.PsiphonPID, exe)
}

// nextCandidates is the working-and-not-yet-tried set a repair may attempt,
// best-first and capped like an ordinary connect.
func nextCandidates(results []cachedEndpoint, tried map[string]bool, max int) []cachedEndpoint {
	var cands []cachedEndpoint
	for _, ce := range results {
		if !ce.Working || ce.Endpoint == "" || tried[ce.Endpoint] {
			continue
		}
		cands = append(cands, ce)
		if len(cands) >= max {
			break
		}
	}
	return cands
}
