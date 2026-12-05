package app

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strings"

	"vegsh/internal/cache"
)

func mustParseURL(u string) *url.URL {
	parsed, err := url.Parse(u)
	if err != nil {
		return nil
	}
	return parsed
}

// pickBest chooses the best working endpoint per the client's criteria.
func pickBest(results []cachedEndpoint) (cachedEndpoint, bool) {
	best := cachedEndpoint{}
	found := false
	for _, ce := range results {
		if !ce.Working || ce.Endpoint == "" {
			continue
		}
		if !found || betterEndpoint(ce, best) {
			best, found = ce, true
		}
	}
	return best, found
}

// pickForced selects the cached endpoint matching addr (bare host or host:port,
// the form -best prints); it must be a working entry.
func pickForced(results []cachedEndpoint, addr string) (cachedEndpoint, bool) {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	for _, ce := range results {
		if !ce.Working {
			continue
		}
		if ce.Endpoint == addr || ce.IP == host {
			return ce, true
		}
	}
	return cachedEndpoint{}, false
}

// cachedScanFor returns the stored scan for proto, when one exists and is fresh.
func cachedScanFor(proto string, ipv6 bool) (cachedScan, bool) {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return cachedScan{}, false
	}
	raw, ok := store.Get(scanCacheKey(proto, ipv6))
	if !ok {
		return cachedScan{}, false
	}
	var cs cachedScan
	if json.Unmarshal(raw, &cs) != nil {
		return cachedScan{}, false
	}
	return cs, true
}

// endpointRankMode selects how pickBest orders working endpoints. It mirrors
// report.go's bestBy global: the connect/scan path sets it from the user's
// endpoint_rank choice, and it defaults to ping so an untouched install keeps
// the historical latency ordering.
var endpointRankMode = rankPing

func betterEndpoint(a, b cachedEndpoint) bool {
	// Speed tier (S1-1), only when opted in. Two measured endpoints compete by
	// throughput first, but a small edge is noise: they fall back to loss and
	// latency unless one is at least speedTierRatio times the other. A measured
	// endpoint outranks an unmeasured one — its capacity is proven, not assumed.
	if endpointRankMode == rankSpeed {
		switch {
		case a.Speed > 0 && b.Speed > 0:
			if a.Speed >= b.Speed*speedTierRatio {
				return true
			}
			if b.Speed >= a.Speed*speedTierRatio {
				return false
			}
		case a.Speed > 0:
			return true
		case b.Speed > 0:
			return false
		}
	}
	// Prefer lower in-tunnel latency when present, else endpoint ping.
	al := a.TunPingMS
	bl := b.TunPingMS
	if al <= 0 {
		al = a.EpPingMS
	}
	if bl <= 0 {
		bl = b.EpPingMS
	}
	if al <= 0 {
		return false
	}
	if bl <= 0 {
		return true
	}
	if a.Loss != b.Loss {
		return a.Loss < b.Loss
	}
	return al < bl
}

// sessionProtocolLabel is the user-facing name of the base protocol stored in
// clientState.Proto. It is deliberately separate from protoLabel (which stamps
// a run's stage logs): MASQUE-H3 reads as MASQUEH3 in the composed session name,
// matching the product's WG/AWG/MASQUE naming.
func sessionProtocolLabel(proto string) string {
	switch proto {
	case protoMASQUE:
		return "MASQUEH3"
	case protoMASQUEH2:
		return "MASQUEH2"
	case protoMASQUEMASQUE:
		return "MASQUE-in-MASQUE"
	case protoWWarp:
		return "GOOL"
	}
	if proto == "" {
		return "?"
	}
	return protoLabel(proto)
}

// sessionLabel is the composed name of the whole session: the base protocol with
// the Psiphon exit switch appended when it is on. The two axes stay distinct — a
// "WG-Psiphon" session is Proto=wg plus PsiphonMode=true, never a protocol of its
// own, which is exactly what keeps health/repair from mis-routing it.
func (s clientState) sessionLabel() string {
	label := sessionProtocolLabel(s.Proto)
	if s.PsiphonMode {
		label += "-Psiphon"
	}
	if s.OpenVPNMode {
		label += "-OpenVPN"
	}
	if s.ProtonMode {
		label += "-Proton"
	}
	return label
}

// relayRow is the exit node in host:port (country) form — the VPN Gate relay
// for an OpenVPN session, the Proton entry for a Proton session — or "" for a
// session without a stacked exit. It is a helper because status prints the
// relay in both of its layouts.
func relayRow(s clientState) string {
	if s.ProtonMode && s.ProtonNode != nil {
		id := s.ProtonNode.label()
		if s.ProtonNode.ExitCountry != "" {
			id += " (" + s.ProtonNode.ExitCountry + ")"
		}
		return id
	}
	if !s.OpenVPNMode || s.OpenVPNNode == nil {
		return ""
	}
	id := s.OpenVPNNode.id()
	if s.OpenVPNNode.CountryShort != "" {
		id += " (" + s.OpenVPNNode.CountryShort + ")"
	}
	return id
}

// statusLine renders the human-readable one-line status shown by `status`.
func (s clientState) statusLine() string {
	if !s.Connected {
		return "disconnected"
	}
	parts := []string{"connected"}
	parts = append(parts, "session="+s.sessionLabel())
	parts = append(parts, "proto="+s.Proto)
	if s.Endpoint != "" {
		parts = append(parts, "endpoint="+s.Endpoint)
	}
	if s.ExitIP != "" {
		parts = append(parts, "exit="+s.ExitIP)
	}
	if s.OpenVPNMode && s.OpenVPNNode != nil {
		parts = append(parts, "relay="+s.OpenVPNNode.id())
	}
	if s.ProtonMode && s.ProtonNode != nil {
		parts = append(parts, "relay="+s.ProtonNode.label())
	}
	if s.Country != "" {
		parts = append(parts, "country="+s.Country)
	}
	if s.Colo != "" {
		parts = append(parts, "colo="+s.Colo)
	}
	if s.LatencyMS > 0 {
		parts = append(parts, fmt.Sprintf("latency=%dms", s.LatencyMS))
	}
	if s.ProxyWarn != "" {
		parts = append(parts, "proxy=manual")
	}
	return strings.Join(parts, " ")
}
