package app

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// fetchVPNGateDirect is the ordinary HTTPS fetch. It is tried first because it
// is cheap when the network allows it; the WARP fallback exists for networks
// that block the API outright (mainland China is the normal case here).
func fetchVPNGateDirect(ctx context.Context) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, vpnGateFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, vpnGateAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vegsh/"+shortVersion())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VPN Gate API: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// fetchVPNGateViaProxy asks the API through the running core's mixed port. The
// GUI uses it to refresh the country list once a session exists: on networks
// that block vpngate.net directly, the just-verified tunnel is already the
// working route and no in-process netstack has to be built.
func fetchVPNGateViaProxy(ctx context.Context, mixedPort int) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, vpnGateFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, vpnGateAPIURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "vegsh/"+shortVersion())
	client := vpnGateProxyClient(mixedPort, vpnGateFetchTimeout)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VPN Gate API: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// vpnGateProxyClient routes requests through the running core's mixed port; it
// is also what lets ip-api enrichment ride the already-verified tunnel.
func vpnGateProxyClient(mixedPort int, timeout time.Duration) *http.Client {
	proxyURL := "http://127.0.0.1:" + strconv.Itoa(mixedPort)
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: http.ProxyURL(mustParseURL(proxyURL)),
		},
	}
}

// fetchVPNGateNodesViaWARP is the GUI/refresh variant: it fetches the CSV
// through a throwaway WARP tunnel, then measures every node's TCP latency
// through that same netstack before closing it. Measuring through the tunnel is
// what makes the numbers usable on a network that blocks direct TCP, and it is
// exactly what the Android client does.
func fetchVPNGateNodesViaWARP(ctx context.Context, results []cachedEndpoint, run protoRun, prefer string, onNode func(vpnGateNode)) ([]vpnGateNode, error) {
	outer = nil
	t, err := newTunnel(run)
	if err != nil {
		return nil, err
	}
	defer t.Close()

	var lastErr error
	tried := 0
	for _, ce := range orderVPNGateEndpoints(results, prefer) {
		if !ce.Working || ce.Endpoint == "" {
			continue
		}
		if tried >= 3 {
			break
		}
		tried++
		hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		ok := t.handshake(hctx, ce.Endpoint, 6*time.Second)
		cancel()
		if !ok {
			lastErr = fmt.Errorf("endpoint %s handshake failed", ce.Endpoint)
			continue
		}
		body, ferr := fetchVPNGateOverStack(ctx, t)
		if ferr != nil {
			lastErr = ferr
			continue
		}
		nodes := parseVPNGateCSVEach(body, onNode)
		if len(nodes) == 0 {
			lastErr = fmt.Errorf("VPN Gate 节点列表为空")
			continue
		}
		if stack := t.stack(); stack != nil && stack.tnet != nil {
			// 8s, not 20: this only labels each relay as 家宽/机房. It ran after
			// the list was already parsed, so its full budget was pure wait on the
			// "正在获取节点" spinner — a 39-second fetch was mostly this. A relay
			// that misses the window just shows without the tag.
			enrichCtx, enrichCancel := context.WithTimeout(ctx, 8*time.Second)
			_, _ = enrichVPNGateClasses(enrichCtx, newStackHTTPClient(stack, 15*time.Second), nodes)
			enrichCancel()
			probeVPNGateLatency(ctx, nodes, func(c context.Context, addr string) (net.Conn, error) {
				return stack.tnet.DialContext(c, "tcp", addr)
			})
		}
		sortVPNGateNodesByLatency(nodes)
		saveVPNGateUnderlay(ce.Endpoint)
		return nodes, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no working endpoint for WARP fetch")
	}
	return nil, lastErr
}

// orderVPNGateEndpoints puts the user's selected endpoint first, then the last
// endpoint that worked for a fetch, then the cached scan order. Duplicates are
// dropped so a preference never costs one of the three handshake slots.
func orderVPNGateEndpoints(results []cachedEndpoint, prefer string) []cachedEndpoint {
	var ordered []cachedEndpoint
	seen := map[string]bool{}
	hostOf := func(ep string) string {
		if h, _, err := net.SplitHostPort(ep); err == nil {
			return h
		}
		return ep
	}
	add := func(ce cachedEndpoint) {
		if ce.Endpoint == "" || seen[ce.Endpoint] {
			return
		}
		seen[ce.Endpoint] = true
		ordered = append(ordered, ce)
	}
	prefs := []string{prefer, loadVPNGateUnderlay()}
	for _, ep := range prefs {
		if ep == "" {
			continue
		}
		found := false
		for _, ce := range results {
			if ce.Endpoint == ep || ce.IP == hostOf(ep) {
				ce.Working = true
				add(ce)
				found = true
				break
			}
		}
		if !found {
			host := hostOf(ep)
			if _, _, err := net.SplitHostPort(ep); err != nil {
				// A bare address has no port to dial; let the cached scan
				// supply that endpoint instead of guessing a wireguard port.
				continue
			}
			add(cachedEndpoint{Endpoint: ep, IP: host, Working: true})
		}
	}
	for _, ce := range results {
		if ce.Working {
			add(ce)
		}
	}
	return ordered
}

// fetchVPNGateOverStack performs one HTTPS round-trip through the tunnel's
// gVisor stack. The URL is fixed, so the request is written directly instead of
// plumbing a netstack dialer through net/http.
func fetchVPNGateOverStack(ctx context.Context, t tunnel) ([]byte, error) {
	stack := t.stack()
	if stack == nil || stack.tnet == nil {
		return nil, fmt.Errorf("tunnel has no netstack")
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := stack.tnet.DialContext(dctx, "tcp", net.JoinHostPort(vpnGateHost, "443"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, &tls.Config{ServerName: vpnGateHost, MinVersion: tls.VersionTLS12})
	deadline, ok := dctx.Deadline()
	if ok {
		_ = tlsConn.SetDeadline(deadline)
	}
	req := "GET /api/iphone/ HTTP/1.1\r\nHost: " + vpnGateHost +
		"\r\nUser-Agent: vegsh/" + shortVersion() +
		"\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(tlsConn, req); err != nil {
		return nil, err
	}
	hr := &http.Request{Method: http.MethodGet}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), hr)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("VPN Gate API: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
}

// parseVPNGateCSV turns the API body into nodes. A real CSV reader is used
// because CountryLong and Operator are free text: a comma inside them would
// silently shift every later column under a naive SplitN, moving a valid node
// into the profile field or dropping it entirely.
func parseVPNGateCSV(raw []byte) []vpnGateNode {
	return parseVPNGateCSVEach(raw, nil)
}

// parseVPNGateCSVEach emits a node as soon as its row is decoded. The GUI uses
// this callback to grow the refreshed country list incrementally instead of
// leaving the picker blank until classification and ordering have finished.
func parseVPNGateCSVEach(raw []byte, onNode func(vpnGateNode)) []vpnGateNode {
	var clean strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "*") {
			continue
		}
		clean.WriteString(line)
		clean.WriteString("\n")
	}
	r := csv.NewReader(strings.NewReader(clean.String()))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true

	var out []vpnGateNode
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}
		if len(rec) < 15 {
			continue
		}
		if strings.HasPrefix(rec[0], "#") || strings.EqualFold(strings.TrimSpace(rec[1]), "IP") {
			continue
		}
		rawProfile := strings.TrimSpace(rec[14])
		if rawProfile == "" {
			continue
		}
		prof, err := base64.StdEncoding.DecodeString(rawProfile)
		if err != nil {
			continue
		}
		ovpn, err := parseOVPNProfile(string(prof))
		if err != nil {
			continue
		}
		host := strings.TrimSpace(rec[0])
		ip := strings.TrimSpace(rec[1])
		// The config's remote is the real landing address; the CSV IP column
		// occasionally disagrees (same rule as the Android parser).
		if ovpn.Remote != "" && net.ParseIP(ovpn.Remote) != nil {
			ip = ovpn.Remote
		}
		if ip == "" || ovpn.Port <= 0 {
			continue
		}
		score, _ := strconv.Atoi(strings.TrimSpace(rec[2]))
		ping, _ := strconv.Atoi(strings.TrimSpace(rec[3]))
		speed, _ := strconv.ParseInt(strings.TrimSpace(rec[4]), 10, 64)
		sessions, _ := strconv.Atoi(strings.TrimSpace(rec[7]))
		// Default to residential and let ip-api promote to datacenter: the pool
		// is volunteer-run home lines first, and the picker has no unknown
		// bucket, so enrichment failure must not leave the label blank.
		// public-vpn-* is the author's datacenter VPS fleet and needs no
		// round-trip at all.
		class := "residential"
		if strings.HasPrefix(strings.ToLower(host), "public-vpn") {
			class = "datacenter"
		}
		node := vpnGateNode{
			HostName:     host,
			IP:           ip,
			Port:         ovpn.Port,
			Proto:        ovpn.Proto,
			CountryLong:  strings.TrimSpace(rec[5]),
			CountryShort: strings.ToUpper(strings.TrimSpace(rec[6])),
			Score:        score,
			Speed:        speed,
			PingMS:       ping,
			Sessions:     sessions,
			Operator:     strings.TrimSpace(rec[12]),
			Class:        class,
			Profile:      string(prof),
		}
		out = append(out, node)
		if onNode != nil {
			onNode(node)
		}
		if len(out) >= vpnGateMaxNodes {
			break
		}
	}
	sortVPNGateNodes(out)
	return out
}

// sortVPNGateNodes orders by the API's own quality score, then speed. TCP
// nodes come first: mihomo's OpenVPN outbound handles both, but TCP survives
// more networks and VPN Gate's UDP nodes are the ones most often rate-limited.
func sortVPNGateNodes(nodes []vpnGateNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		if (a.Proto == "tcp") != (b.Proto == "tcp") {
			return a.Proto == "tcp"
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Speed > b.Speed
	})
}

// vpnGateCandidates filters by country (empty = all), measures reachability and
// orders the nodes a connect will try, using the phone client's failover logic:
//
//   - a pinned relay first;
//   - then the same country, same class (another residential for a residential
//     pin, another datacenter for a datacenter pin);
//   - then the same country's other classes;
//   - then abroad, same class first, then everything else.
//
// Without a pin, a country preference gets its own country (residential, then
// datacenter, latency inside each block) before abroad; auto mode
// orders the whole pool the same way. Nothing is ever excluded by class: the
// rank only decides what is tried first.
//
// The local TCP probe is only an ordering aid: what matters is that the relay
// answers from inside the WARP underlay, which the connect itself proves. A
// node that fails to answer locally is kept as a late candidate — the API is
// reachable through WARP even when direct TCP is blocked, and dropping every
// such node would contradict the fallback fetch.
func vpnGateCandidates(ctx context.Context, nodes []vpnGateNode, region, pin string, max int) []vpnGateNode {
	region = strings.ToUpper(strings.TrimSpace(region))
	valid := make([]vpnGateNode, 0, len(nodes))
	var pinNode *vpnGateNode
	for i := range nodes {
		n := nodes[i]
		if n.IP == "" || n.Port <= 0 || n.Profile == "" {
			continue
		}
		valid = append(valid, n)
		if pin != "" && n.id() == pin && pinNode == nil {
			pn := n
			pinNode = &pn
		}
	}
	if len(valid) == 0 {
		return nil
	}
	// Attach this client's own measurements before anything sorts or probes:
	// the sort below ranks measured-fast relays first and measured-slow ones
	// behind untested candidates, and the pinned node must carry its speed too.
	speeds := vpnGateSpeedSnapshot()
	for i := range valid {
		if bps, ok := speeds[valid[i].id()]; ok {
			valid[i].MeasuredBps = bps
		}
	}
	if pinNode != nil {
		if bps, ok := speeds[pinNode.id()]; ok {
			pinNode.MeasuredBps = bps
		}
	}
	targetCC := region
	targetCls := ""
	if pinNode != nil {
		targetCC = strings.ToUpper(pinNode.CountryShort)
		targetCls = pinNode.classKey()
	}

	// Probe the head of the target country, chosen by class + API ping so the
	// probe budget is spent on the blocks that would actually be tried first.
	// A pinned node outside that head is probed too.
	probePool := valid
	if targetCC != "" {
		var in []vpnGateNode
		for _, n := range valid {
			if strings.EqualFold(n.CountryShort, targetCC) {
				in = append(in, n)
			}
		}
		if len(in) > 0 {
			probePool = in
		}
	}
	probePool = append([]vpnGateNode(nil), probePool...)
	sortVPNGateNodesByLatency(probePool)
	const probeMax = 18
	n := len(probePool)
	if n > probeMax {
		n = probeMax
	}
	probe := append([]vpnGateNode(nil), probePool[:n]...)
	if pinNode != nil {
		found := false
		for _, p := range probe {
			if p.id() == pinNode.id() {
				found = true
				break
			}
		}
		if !found {
			probe = append(probe, *pinNode)
		}
	}
	measureVPNGateLatency(ctx, probe)
	lat := make(map[string]int64, len(probe))
	for _, p := range probe {
		if p.LatencyMS > 0 {
			lat[p.id()] = p.LatencyMS
		}
	}
	for i := range valid {
		if l, ok := lat[valid[i].id()]; ok {
			valid[i].LatencyMS = l
		}
	}

	var ordered []vpnGateNode
	seen := make(map[string]bool, len(valid))
	add := func(n vpnGateNode) {
		if n.id() == "" || seen[n.id()] {
			return
		}
		seen[n.id()] = true
		ordered = append(ordered, n)
	}
	addAll := func(pool []vpnGateNode) {
		pool = append([]vpnGateNode(nil), pool...)
		sortVPNGateNodesByLatency(pool)
		for _, n := range pool {
			add(n)
		}
	}
	if pinNode != nil {
		add(*pinNode)
	}
	var inCountry, abroad []vpnGateNode
	for _, n := range valid {
		if targetCC != "" && strings.EqualFold(n.CountryShort, targetCC) {
			inCountry = append(inCountry, n)
		} else {
			abroad = append(abroad, n)
		}
	}
	sameCls := func(pool []vpnGateNode) []vpnGateNode {
		var out []vpnGateNode
		for _, n := range pool {
			if n.classKey() == targetCls {
				out = append(out, n)
			}
		}
		return out
	}
	otherCls := func(pool []vpnGateNode) []vpnGateNode {
		var out []vpnGateNode
		for _, n := range pool {
			if n.classKey() != targetCls {
				out = append(out, n)
			}
		}
		return out
	}
	switch {
	case targetCls != "":
		addAll(sameCls(inCountry))
		addAll(otherCls(inCountry))
		addAll(sameCls(abroad))
		addAll(abroad)
	case targetCC != "":
		addAll(inCountry)
		addAll(abroad)
	default:
		addAll(valid)
	}
	ordered = freshVPNGateNodes(ordered)
	// Failure memory must never empty the country the user picked. Six relays
	// that failed in the last ten minutes are not a reason to connect to another
	// country behind the user's back: retry them first and say so. This is the
	// "I chose the US and it went to Japan" report — every US relay had a recent
	// failure, so the filter dropped them all and the last-good JP relay took
	// the front of the list.
	if targetCC != "" && !hasCountry(ordered, targetCC) {
		if retry := nodesInCountry(valid, targetCC); len(retry) > 0 {
			sortVPNGateNodesByLatency(retry)
			stageMsg(fmt.Sprintf("所选地区（%s）的节点都在 %s 内失败过，仍优先重试该地区",
				targetCC, vpnGateFailTTL))
			ordered = append(retry, ordered...)
		}
	}
	// A pinned relay is an explicit user choice: the failure memory serves auto
	// selection and must never overrule it. When the memory just filtered the
	// pin out, put it back at the front and say so — the connect tries it first
	// and reports clearly if it has to fall back, instead of asking mid-connect
	// or silently moving to a different relay while the UI still shows the pin.
	if pinNode != nil {
		found := false
		for _, n := range ordered {
			if n.id() == pinNode.id() {
				found = true
				break
			}
		}
		if !found {
			ordered = append([]vpnGateNode{*pinNode}, ordered...)
			stageMsg(fmt.Sprintf("固定节点 %s 在 %s 内失败过，仍按你的固定选择优先尝试", pinNode.id(), vpnGateFailTTL))
		}
	}
	if max > 0 && len(ordered) > max {
		ordered = ordered[:max]
	}
	return ordered
}

// hasCountry reports whether the list still has a relay in cc.
func hasCountry(nodes []vpnGateNode, cc string) bool {
	for _, n := range nodes {
		if strings.EqualFold(n.CountryShort, cc) {
			return true
		}
	}
	return false
}

// nodesInCountry filters the pool by country, keeping the caller's order.
func nodesInCountry(nodes []vpnGateNode, cc string) []vpnGateNode {
	var out []vpnGateNode
	for _, n := range nodes {
		if strings.EqualFold(n.CountryShort, cc) {
			out = append(out, n)
		}
	}
	return out
}

// vpnGateCountry is one selectable egress country, derived from the pool rather
// than a hardcoded list: offering a country no live node serves would only
// produce a connect that fails after a full candidate round.
type vpnGateCountry struct {
	CC    string
	Name  string
	Count int
	// Responded is how many nodes answered the local TCP probe, and MinLatency
	// is the best measured round-trip. Countries with a measurement sort ahead
	// of the ones that could not be probed, exactly like the phone client.
	Responded  int
	MinLatency int64
}

func vpnGateCountries(nodes []vpnGateNode) []vpnGateCountry {
	byCC := map[string]*vpnGateCountry{}
	for _, n := range nodes {
		cc := strings.ToUpper(n.CountryShort)
		if cc == "" {
			continue
		}
		c, ok := byCC[cc]
		if !ok {
			c = &vpnGateCountry{CC: cc, Name: n.CountryLong}
			byCC[cc] = c
		}
		c.Count++
		if n.LatencyMS > 0 {
			c.Responded++
		}
		// Ordering uses the same display latency as the phone picker: the
		// measured handshake when there is one, otherwise the self-reported
		// value, so countries sort sensibly before the probe finishes. The
		// responded count stays measured-only.
		lat := n.LatencyMS
		if lat <= 0 {
			lat = int64(n.PingMS)
		}
		if lat > 0 && (c.MinLatency == 0 || lat < c.MinLatency) {
			c.MinLatency = lat
		}
	}
	out := make([]vpnGateCountry, 0, len(byCC))
	for _, c := range byCC {
		out = append(out, *c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		am, bm := a.MinLatency > 0, b.MinLatency > 0
		if am != bm {
			return am
		}
		if am && a.MinLatency != b.MinLatency {
			return a.MinLatency < b.MinLatency
		}
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		return a.Name < b.Name
	})
	return out
}

// fetchVPNGateViaSubscription fetches the VPN Gate list through an imported
// node. It is the subscription-mode counterpart of fetchVPNGateNodesViaWARP:
// the same subscription node the session will use carries the request, so a
// network where vpngate.net is blocked directly still gets a fresh list, and
// the mode never has to build a WARP tunnel it promised not to use.
//
// The list is returned WITHOUT a latency column on purpose. A SOCKS handshake
// through one subscription node answers in ~1 ms because mihomo replies as soon
// as the outbound is accepted, not when the tunnel's first byte lands; painting
// that as "1ms" would rank dead relays first. The pool is ordered by line class
// + this client's measured speed + the API's own ping, and 延迟测试 fills exact
// numbers with a real OpenVPN handshake.
func fetchVPNGateViaSubscription(ctx context.Context, proxies []ProxySpec, active string, onNode func(vpnGateNode)) ([]vpnGateNode, error) {
	if len(proxies) == 0 {
		return nil, fmt.Errorf("订阅模式还没有导入节点，请先在「节点」页导入订阅")
	}
	var out []vpnGateNode
	err := withTempCore(ctx, "订阅节点抓取", func(mixedPort, apiPort int) []byte {
		return subscriptionCarrierConfig(proxies, active, mixedPort, apiPort)
	}, func(mixedPort, _ int) error {
		raw, err := fetchVPNGateViaProxy(ctx, mixedPort)
		if err != nil {
			return err
		}
		nodes := parseVPNGateCSVEach(raw, onNode)
		if len(nodes) == 0 {
			return fmt.Errorf("VPN Gate 返回的列表为空")
		}
		_, _ = enrichVPNGateClasses(ctx, vpnGateProxyClient(mixedPort, 15*time.Second), nodes)
		sortVPNGateNodesByLatency(nodes)
		out = nodes
		return nil
	})
	return out, err
}
