package app

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
)

// scanNotices reads Psiphon JSON notice lines (one per line on stdout/stderr)
// and updates state. Non-JSON lines (plain logs) are ignored.
func (p *Psiphon) scanNotices(r io.Reader) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		p.handleNotice(strings.TrimSpace(sc.Text()))
	}
}

// Verified against real official Psiphon ConsoleClient output: notices are
// JSON lines on stdout AND stderr, shaped
// {"data":{"port":58431},"noticeType":"ListeningSocksProxyPort","timestamp":"..."}
// The key is "noticeType" (not "notice").
type psiphonNotice struct {
	Notice  string          `json:"noticeType"`
	Data    json.RawMessage `json:"data"`
	Message string          `json:"message"`
}

func (p *Psiphon) handleNotice(line string) {
	if line == "" {
		return
	}
	var n psiphonNotice
	if err := json.Unmarshal([]byte(line), &n); err != nil {
		return
	}
	// Any notice carrying a positive established count means a real tunnel
	// exists. Reading the count here, not only in the switch below, keeps
	// readiness correct across Psiphon versions that report it under a
	// differently-named notice.
	if count := noticeTunnelCount(n.Data); count > 0 {
		p.mu.Lock()
		if p.state < psiphonTunnelReady {
			p.state = psiphonTunnelReady
		}
		p.mu.Unlock()
	}
	switch n.Notice {
	case "ListeningSocksProxyPort":
		if port := noticePort(n.Data); port > 0 {
			p.mu.Lock()
			p.socksPort = port
			if p.state < psiphonSocksReady {
				p.state = psiphonSocksReady
			}
			p.mu.Unlock()
		}
	case "Tunnels":
		// Any established tunnel counts as TUNNEL_READY.
		p.mu.Lock()
		if p.state < psiphonTunnelReady {
			p.state = psiphonTunnelReady
		}
		p.mu.Unlock()
	case "ListeningHttpProxyPort":
		// ignored for V1 (we use the SOCKS port)
	case "AvailableEgressRegions":
		// Psiphon emits this whenever it refreshes its server list (it checks
		// for updates on every run), so the UI's region dropdown tracks the
		// live egress set without a timer of our own.
		if regions := noticeRegions(n.Data); len(regions) > 0 {
			savePsiphonRegions(regions)
		}
	}
}

// noticeRegions parses the AvailableEgressRegions payload: {"regions":["US",…]}.
func noticeRegions(raw json.RawMessage) []string {
	var m struct {
		Regions []string `json:"regions"`
	}
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m.Regions
}

// noticeTunnelCount extracts establishedTunnelsCount from a notice payload when
// present (0 otherwise). Real Psiphon reports it as a plain JSON number.
func noticeTunnelCount(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var m struct {
		EstablishedTunnelsCount int `json:"establishedTunnelsCount"`
	}
	if json.Unmarshal(raw, &m) == nil {
		return m.EstablishedTunnelsCount
	}
	return 0
}

// noticePort parses the port payload of the ListeningSocksProxyPort notice.
// VERIFIED against real official Psiphon output: the payload is {"port":N}.
// The bare-integer and {"socksPort":N} shapes are kept as tolerance for other
// Psiphon versions.
func noticePort(raw json.RawMessage) int {
	var i int
	if json.Unmarshal(raw, &i) == nil && i > 0 {
		return i
	}
	var m map[string]int
	if json.Unmarshal(raw, &m) == nil {
		if m["port"] > 0 {
			return m["port"]
		}
		if m["socksPort"] > 0 {
			return m["socksPort"]
		}
	}
	return 0
}
