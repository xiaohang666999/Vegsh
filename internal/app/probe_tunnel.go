package app

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// probeTimeout bounds one source's round-trip. Deliberately short: with a dead
// endpoint the attempt hangs for the whole timeout, and a probe that walks
// three sources is otherwise long enough to look like a stalled connect.
const probeTimeout = 5 * time.Second

// probeBudget caps one whole probe regardless of how many sources it walks. A
// healthy tunnel answers the first source in well under a second, so the budget
// only ever bites on the failing path - and there it is what decides how soon a
// torn-down endpoint is noticed: every second of extra per-probe time is a
// second of "connected" over a browser that loads nothing.
const probeBudget = 9 * time.Second

func exitProbeClient(mixedPort int) *http.Client {
	exitProbeMu.Lock()
	defer exitProbeMu.Unlock()
	if c, ok := exitProbeClients[mixedPort]; ok {
		return c
	}
	c := &http.Client{
		Timeout: probeTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	exitProbeClients[mixedPort] = c
	return c
}

func fetchExitProbe(mixedPort int) (clientState, error) {
	var out clientState
	client := exitProbeClient(mixedPort)
	var (
		lastErr  error
		lastCode int
		proven   bool
	)
	started := time.Now()
	for _, u := range dataPlaneSources {
		if time.Since(started) > probeBudget {
			// Out of budget: whatever else the sources might have said, the
			// answer a user waiting for the internet can use is already no.
			if lastErr == nil && lastCode == 0 {
				lastErr = fmt.Errorf("probe via tunnel: no source answered within %s", probeBudget)
			}
			break
		}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		// speed.cloudflare.com/meta answers 403 (or an empty {}) without a
		// Referer; every other /meta caller (fetchMeta, the speed test) sets
		// metaReferer. Without it the primary source always refuses, so the
		// probe could never populate colo/country/city from a live tunnel.
		if strings.HasPrefix(u, "https://speed.cloudflare.com") {
			req.Header.Set("Referer", metaReferer)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body := make([]byte, 4096)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		raw := string(body[:n])
		code := resp.StatusCode
		if code < 200 || code >= 300 {
			// Not evidence. 502/504 is mihomo reporting that its own dial
			// through the tunnel timed out - the canonical dark tunnel - and
			// a 4xx is an edge refusing this exit. Try the next source
			// instead of either trusting or dooming the tunnel on it.
			if lastErr == nil {
				lastCode = code
			}
			continue
		}
		proven = true
		m := parseMeta(raw)
		if m.colo != "" {
			out.Country, out.Colo, out.NodeCity = m.loc, m.colo, m.coloCity
		}
		if m.ip != "" {
			// Cloudflare's meta body carries clientIp, so the primary source
			// alone answers IP + colo + country and we can stop here.
			out.ExitIP = m.ip
		}
		if out.ExitIP == "" {
			if ip := traceField(raw, "ip"); ip != "" {
				out.ExitIP = ip
			}
		}
		if out.ExitIP == "" {
			// ipify answers with the bare address as the whole body.
			if ip := strings.TrimSpace(raw); net.ParseIP(ip) != nil {
				out.ExitIP = ip
			}
		}
		if out.ExitIP != "" {
			break
		}
	}
	if !proven {
		if lastErr != nil {
			return out, lastErr
		}
		return out, fmt.Errorf("probe via tunnel: HTTP %d", lastCode)
	}
	return out, nil
}

// traceField pulls one "key=value" line out of Cloudflare's /cdn-cgi/trace body.
func traceField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// probeDNSTunnel proves the DNS path through the proxy, which the round-trip
// above only proves implicitly: every source there is a hostname, so a failed
// lookup surfaces as the same generic error a dead tunnel gives. Resolving
// explicitly separates the two, because DNS failing while TCP still connects
// has a different fix (the resolver list) from the tunnel being torn down.
func probeDNSTunnel(mixedPort int) error {
	client := &http.Client{
		Timeout: probeTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	resp, err := client.Get("https://dns.google/resolve?name=cloudflare.com&type=A")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("DNS over proxy: HTTP %d", resp.StatusCode)
	}
	if !strings.Contains(string(body[:n]), "\"Answer\"") {
		return fmt.Errorf("DNS over proxy: no answer record")
	}
	return nil
}

// fetchV6Probe proves the tunnel carries IPv6 by fetching cloudflare's trace
// from a v6-only literal address through the proxy: no DNS involved, so the
// round-trip exercises exactly the v6 data path.
func fetchV6Probe(mixedPort int) (string, error) {
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	resp, err := client.Get("https://[2606:4700:4700::1111]/cdn-cgi/trace")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	for _, line := range strings.Split(string(body[:n]), "\n") {
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			ip := strings.TrimSpace(v)
			if strings.Contains(ip, ":") {
				return ip, nil
			}
		}
	}
	return "", fmt.Errorf("no IPv6 exit in trace reply")
}

// fetchSessionProbe probes a live session with a source its tunnel can reach:
// v6-only sessions use the v6 literal, everything else the hostname sources.
func fetchSessionProbe(mixedPort int, family string) (clientState, error) {
	if family == famV6 {
		ip, err := fetchV6Probe(mixedPort)
		if err != nil {
			return clientState{}, err
		}
		return clientState{ExitIP: ip}, nil
	}
	return fetchExitProbe(mixedPort)
}

// writeLanBlock emits allow-lan, bind-address and the optional authentication
// entry. Shared by the WARP renderer and the subscription renderer so the two
// cannot drift: allow-lan with a loopback bind looks enabled but is unreachable,
// and a missing authentication line would silently drop the user's password.
func writeLanBlock(b *strings.Builder, opts options) {
	fmt.Fprintf(b, "allow-lan: %t\n", opts.allowLan)
	if !opts.allowLan {
		b.WriteString("bind-address: 127.0.0.1\n")
		return
	}
	b.WriteString("bind-address: \"*\"\n")
	if opts.lanAuth != "" {
		// mihomo's shape is a list of "user:pass" strings.
		fmt.Fprintf(b, "authentication:\n  - %q\n", opts.lanAuth)
	}
}

// verifyTunnel is the data-plane gate between "the core process is listening"
// and "Connected": a tunnel counts only after a real HTTPS round-trip through
// the mixed port, an IPv6 round-trip when the config asked for v6, and an exit
// IP query. logf receives one line per check so the GUI log can narrate the
// state machine (Handshaking → Tunnel Ready → Data Plane Verification).
func verifyTunnel(opts options, logf func(string)) (clientState, error) {
	family := opts.ipFamily()
	if family == famV6 {
		return verifyTunnelV6Only(opts, logf)
	}
	logf("数据面验证：HTTPS 经隧道访问…")
	probe, perr := fetchExitProbe(opts.mixedPort)
	if perr != nil {
		// The first probe races the WG handshake (whose trigger packet is
		// dropped), so one retry absorbs a healthy-but-slow endpoint.
		time.Sleep(verifyRetryDelay)
		logf("首次探测未通过，重试…")
		probe, perr = fetchExitProbe(opts.mixedPort)
	}
	if perr != nil {
		// Say which half broke. Every probe source is a hostname, so a
		// completed request already implies the resolver worked; an explicit
		// lookup here only separates "DNS is dead" from "the tunnel is dark",
		// which need different fixes and used to look identical in the log.
		if derr := probeDNSTunnel(opts.mixedPort); derr != nil {
			return probe, fmt.Errorf("HTTPS 请求超时/失败（且隧道内 DNS 不可用）: %w (DNS: %v)", perr, derr)
		}
		return probe, fmt.Errorf("HTTPS 请求超时/失败（隧道内 DNS 正常）: %w", perr)
	}
	logf("HTTPS 数据面验证成功")

	// Throughput gate: a tunnel that answers a tiny request but cannot carry a
	// real payload is the "connected but nothing loads" state — a half-dead
	// endpoint that handshakes and then stalls, or an exit throttled to nothing.
	// One meaningful transfer has to complete, so such a tunnel fails HERE, where
	// the candidate loop can rotate, instead of reaching the user as Connected.
	// An OpenVPN exit downloads a larger payload: the same transfer also feeds
	// the speed ranking, and 128 KiB cannot tell a healthy relay from one that
	// merely avoided stalling.
	payloadBytes, payloadTimeout := verifyPayloadBytes, verifyPayloadTimeout
	if opts.openvpnMode {
		payloadBytes, payloadTimeout = openvpnSpeedProbeBytes, openvpnSpeedProbeTimeout
	}
	logf("数据面验证：吞吐（下载载荷）…")
	bps, terr := probeThroughput(opts.mixedPort, payloadBytes, payloadTimeout)
	if terr != nil {
		// The small HTTPS probe above already proved the tunnel carries data.
		// A pinned relay is an explicit user choice: on slow public VPNGate
		// relays the bulk transfer can time out while ordinary browsing still
		// works, and failing here silently rotates the user to another country.
		// Keep the relay, report zero speed, and let the speed gate (which is
		// deliberately disabled for pins) decide instead.
		if opts.openvpnMode && opts.openvpnNodePin != "" {
			logf("固定节点吞吐探测超时，保留用户选择的出口（小请求已通）")
			probe.MeasuredBps = 0
		} else {
			return probe, fmt.Errorf("隧道能握手但无法传输数据: %w", terr)
		}
	} else {
		probe.MeasuredBps = bps
		logf("吞吐验证成功")
	}

	// DNS, as its own line: the round-trip above proves it implicitly (every
	// source is a hostname resolved inside the tunnel), so this is a report,
	// not a gate - a third-party lookup service being unreachable must not
	// fail a tunnel that just carried traffic.
	if derr := probeDNSTunnel(opts.mixedPort); derr == nil {
		logf("DNS 数据面验证成功")
	} else {
		logf("提示：DNS 复核服务不可用（" + derr.Error() + "）")
	}

	if family != famV4 {
		logf("数据面验证：IPv6 经隧道访问…")
		if v6, err := fetchV6Probe(opts.mixedPort); err == nil {
			logf("IPv6 数据面验证成功，出口 " + v6)
		} else {
			return probe, fmt.Errorf("IPv6 验证失败: %w", err)
		}
	}

	if probe.ExitIP == "" {
		// The tunnel itself is proven (HTTPS crossed it); only the echo
		// services refused. Report it honestly instead of failing a live
		// tunnel — the status loop keeps retrying the exit fields.
		logf("警告：出口 IP 获取失败（探测源站拒绝），隧道已验证存活")
	} else {
		logf("出口 IP: " + probe.ExitIP)
	}
	return probe, nil
}

// verifyTunnelV6Only is the v6-only gate. The shared probe sources are v4
// hostnames, so a v6-only tunnel would fail them by design; the gate is a
// request to a v6 literal instead, which exercises DNS-free IPv6 end to end.
// Throughput is not re-probed here: the v6 trace round-trip already crossed the
// tunnel with a real TLS payload, and the only v6-literal transfer available is
// that same trace, so a second copy would measure nothing new.
func verifyTunnelV6Only(opts options, logf func(string)) (clientState, error) {
	logf("数据面验证：IPv6 经隧道访问…")
	v6, err := fetchV6Probe(opts.mixedPort)
	if err != nil {
		// Same race as the v4 path: the first packet wakes the WG handshake.
		time.Sleep(verifyRetryDelay)
		logf("首次 IPv6 探测未通过，重试…")
		v6, err = fetchV6Probe(opts.mixedPort)
	}
	if err != nil {
		if derr := probeDNSTunnel(opts.mixedPort); derr != nil {
			return clientState{}, fmt.Errorf("IPv6 请求超时/失败（且隧道内 DNS 不可用）: %w (DNS: %v)", err, derr)
		}
		// DNS inside the tunnel answered, so the tunnel itself is up and only the
		// IPv6 leg failed. In subscription mode that is the node's own egress
		// lacking IPv6 — the client did its part (ipv6:true, the probe routed
		// through the node), so say whose limitation it is.
		if opts.connMode == "subscription" {
			return clientState{}, fmt.Errorf("IPv6 请求超时/失败（隧道内 DNS 正常，但节点出站不通 IPv6）: %w；该节点可能只支持 IPv4 出站，请在「设置 → IP 协议」改用 IPv4 或双栈", err)
		}
		return clientState{}, fmt.Errorf("IPv6 请求超时/失败（隧道内 DNS 正常）: %w", err)
	}
	logf("IPv6 数据面验证成功，出口 " + v6)
	if derr := probeDNSTunnel(opts.mixedPort); derr == nil {
		logf("DNS 数据面验证成功")
	} else {
		logf("提示：DNS 复核服务不可用（" + derr.Error() + "）")
	}
	return clientState{ExitIP: v6}, nil
}

// measureDownBps downloads through the tunnel and returns the achieved bytes per
// second (0 when the probe could not run at all).
func measureDownBps(mixedPort, bytes int, timeout time.Duration) int64 {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", bytes))
	if err != nil {
		return 0
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0
	}
	start := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(bytes)))
	el := time.Since(start).Seconds()
	if el <= 0 || n <= 0 {
		return 0
	}
	return int64(float64(n) / el)
}

// probeThroughput downloads want bytes through the tunnel and requires the full
// amount inside the timeout, so a stalled or half-dead data plane is caught at
// connect time rather than surfacing as "connected, but pages never load". The
// returned bits per second cover the body transfer only (TLS setup and the
// request are already done), which is what the speed floor compares.
func probeThroughput(mixedPort, want int, timeout time.Duration) (int64, error) {
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(mixedPort))),
		},
	}
	resp, err := client.Get(fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", want))
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	start := time.Now()
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, int64(want)))
	elapsed := time.Since(start).Seconds()
	var bps int64
	if elapsed > 0 && n > 0 {
		bps = int64(float64(n) / elapsed)
	}
	if err != nil {
		return bps, fmt.Errorf("传输中断于 %d/%d 字节: %w", n, want, err)
	}
	if n < int64(want) {
		return bps, fmt.Errorf("仅收到 %d/%d 字节", n, want)
	}
	return bps, nil
}
