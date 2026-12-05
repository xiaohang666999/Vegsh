package app

import (
	"strings"
)

// domainDirectList / domainProxyList are the two domain suffix lists.
func (s clientSettings) domainDirectList() []string { return fieldList(s.DomainDirect) }

func (s clientSettings) domainProxyList() []string { return fieldList(s.DomainProxy) }

// subSourceByID returns the managed subscription with this id, or nil. The
// pointer addresses the live slice element so callers may edit it in place.
func (s *clientSettings) subSourceByID(id string) *SubSource {
	if id == "" {
		return nil
	}
	for i := range s.SubSources {
		if s.SubSources[i].ID == id {
			return &s.SubSources[i]
		}
	}
	return nil
}

// nodesOfSub counts the imported nodes belonging to one subscription.
func (s *clientSettings) nodesOfSub(id string) int {
	n := 0
	for i := range s.CustomProxies {
		if s.CustomProxies[i].SubID == id {
			n++
		}
	}
	return n
}

// fieldList splits a comma/semicolon/whitespace separated list, de-duplicated.
func fieldList(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	seen := make(map[string]bool, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		key := strings.ToLower(f)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

// starred reports whether an endpoint is a favourite.
func (s clientSettings) starred(endpoint string) bool {
	for _, e := range s.Starred {
		if e == endpoint {
			return true
		}
	}
	return false
}

// toggleStar adds or removes an endpoint from the favourites, returning the new
// list. Sorted on write so the file stays diff-friendly.
func toggleStar(list []string, endpoint string) []string {
	out := make([]string, 0, len(list)+1)
	found := false
	for _, e := range list {
		if e == endpoint {
			found = true
			continue
		}
		out = append(out, e)
	}
	if !found {
		out = append(out, endpoint)
	}
	sortStrings(out)
	return out
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// apply folds the preference file into the options a connect will run with.
// Session choices (proto, rescan, psiphon, pinned endpoint, protocol pair)
// stay the caller's: they describe this connect, not the preference file.
func (s clientSettings) apply(o *options) {
	if s.MixedPort > 0 {
		o.mixedPort = s.MixedPort
	}
	if s.APIPort > 0 {
		o.apiPort = s.APIPort
	}
	o.allowLan = s.AllowLan
	// Only a complete pair becomes an authentication entry; normalize already
	// cleared half-filled ones.
	if s.AllowLan && s.LanUser != "" && s.LanPass != "" {
		o.lanAuth = s.LanUser + ":" + s.LanPass
	}
	o.family = s.IPFamily
	// The scan cache and the endpoint pools are keyed by a single family; a
	// dual-stack tunnel still scans v4 endpoints (it carries both either way).
	o.ipv6 = s.IPFamily == famV6
	o.mtu = s.MTU
	if s.TimeoutSec > 0 {
		o.timeoutSec = s.TimeoutSec
	}
	o.dns = strings.TrimSpace(s.DNSCustom)
	o.noDNS = s.DNSOff
	o.dnsLeak = s.DNSLeak && !s.DNSOff
	// Capture mode, not the old proxy switch: TUN also leaves WinINET alone.
	o.tunMode = s.CaptureMode == captureTun
	o.noProxy = s.CaptureMode != captureProxy
	o.proxyMode = s.ProxyMode
	o.domainDirect = s.domainDirectList()
	o.domainProxy = s.domainProxyList()
	// The "数据面守护" switch, inverted: AutoRepair on enables automatic
	// recovery; off (noGuard true) prevents repair. The GUI's status loop keeps
	// probing google either way, and a detached GUI guard follows this setting
	// during a live session. CLI paths leave both fields at their zero values,
	// preserving their default auto-repair behavior.
	o.noGuard = !s.AutoRepair
	o.followDataGuardSetting = true
	// The connect-time availability gate is the settings page's switch,
	// inverted: every CLI path leaves skipAvailabilityCheck at its zero value
	// (gate on), which is exactly the behaviour those paths had before the
	// switch existed.
	o.skipAvailabilityCheck = !s.AvailabilityCheck
	o.endpointRank = normalizeRank(s.EndpointRank)
	o.ipStack = normalizeStack(s.IPStack)
	o.congestion = normalizeCC(s.Congestion)
	overrideTuningFromEnv(o)
	o.psiphonRegion = s.PsiphonRegion
	o.openvpnRegion = s.OpenVPNRegion
	o.openvpnNodePin = s.OpenVPNNode
	o.protonRegion = s.ProtonRegion
	o.protonNodePin = s.ProtonNode
	// Mode B: imported Clash proxies become the base outbound. Leaving these
	// empty in mode A is exactly the previous behaviour.
	o.connMode = s.ConnMode
	o.customProxies = s.CustomProxies
	o.activeProxy = s.ActiveProxy
	if s.ConnMode == "subscription" && s.SubAutoSelect {
		if best := bestMeasuredProxy(s.CustomProxies); best != "" {
			o.activeProxy = best
		}
	}
}
