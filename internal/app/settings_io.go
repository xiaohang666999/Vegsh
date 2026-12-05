package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"vegsh/internal/core"
)

func settingsPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, settingsName), nil
}

// loadSettings returns the persisted preferences. A missing file is normal (a
// fresh install), and a corrupt one is never fatal: either way the caller gets
// defaults and the next save rewrites the file.
func loadSettings() clientSettings {
	s := defaultSettings()
	p, err := settingsPath()
	if err != nil {
		return s
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return s
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return defaultSettings()
	}
	// A file written before capture modes and IP families existed carries the
	// old independent switches instead. Migrate only when the new key is truly
	// absent: after this release writes the file, an explicit value wins even
	// when it matches the default.
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) == nil {
		if _, ok := keys["capture_mode"]; !ok && s.Tun != nil && *s.Tun {
			s.CaptureMode = captureTun
		}
		if _, ok := keys["ip_family"]; !ok && s.IPv6 != nil && *s.IPv6 {
			s.IPFamily = famV6
		}
	}
	// The old rule mode plus the geo switch is today's bypass preset; plain
	// rule mode becomes custom (normalize handles that mapping).
	var legacy struct {
		GeoSplit bool `json:"geo_split"`
	}
	if json.Unmarshal(raw, &legacy) == nil && legacy.GeoSplit && s.ProxyMode == legacyModeRule {
		s.ProxyMode = modeBypass
	}
	// Subscriptions used to be a URL-only list with no names or groups. Migrate
	// each remembered URL into a managed SubSource once; normalize then clears
	// the legacy list so it is never written again.
	if len(s.SubSources) == 0 && len(s.Subscriptions) > 0 {
		for _, u := range s.Subscriptions {
			if u = strings.TrimSpace(u); u != "" {
				s.SubSources = append(s.SubSources, SubSource{
					ID: newSubID(), Name: subNameFromURL(u), URL: u, Kind: "url",
				})
			}
		}
		// Legacy nodes carry no source link. With exactly one migrated source
		// they almost certainly all came from it, so adopt them; with several
		// there is no honest way to tell, so they stay ungrouped under "全部".
		if len(s.SubSources) == 1 {
			id := s.SubSources[0].ID
			for i := range s.CustomProxies {
				if s.CustomProxies[i].SubID == "" {
					s.CustomProxies[i].SubID = id
				}
			}
		}
	}
	s.normalize()
	return s
}

func saveSettings(s clientSettings) error {
	p, err := settingsPath()
	if err != nil {
		return err
	}
	s.normalize()
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, raw, 0o600)
}

// normalize clamps everything that reaches the renderer. A hand-edited file
// must not be able to produce a core config that fails to parse, nor an
// unopenable window — a bad port, MTU or page name here would look like "the
// client is broken", not "the file is wrong".
func (s *clientSettings) normalize() {
	// Mode B defaults to off: an upgraded install must keep the WARP path.
	if s.ConnMode != "subscription" {
		s.ConnMode = "warp"
	}
	if len(s.SubSources) > 64 {
		s.SubSources = s.SubSources[:64]
	}
	seenSub := make(map[string]bool, len(s.SubSources))
	subs := s.SubSources[:0]
	for _, src := range s.SubSources {
		src.Name = strings.TrimSpace(src.Name)
		src.Group = strings.TrimSpace(src.Group)
		src.URL = strings.TrimSpace(src.URL)
		if src.ID == "" || seenSub[src.ID] {
			src.ID = newSubID()
		}
		seenSub[src.ID] = true
		if src.Name == "" {
			if src.URL != "" {
				src.Name = subNameFromURL(src.URL)
			} else {
				src.Name = "订阅"
			}
		}
		switch src.Kind {
		case "url", "file", "clipboard", "qr", "single":
		default:
			if src.URL != "" {
				src.Kind = "url"
			} else {
				src.Kind = "single"
			}
		}
		subs = append(subs, src)
	}
	s.SubSources = subs
	// The legacy URL-only list is migration input only; never persist it again.
	s.Subscriptions = nil
	// ActiveSub is a view filter: keep it only when it names a live source.
	if s.ActiveSub != "" && s.subSourceByID(s.ActiveSub) == nil {
		s.ActiveSub = ""
	}
	if len(s.CustomProxies) > 512 {
		s.CustomProxies = s.CustomProxies[:512]
	}
	switch s.Theme {
	case themeLight, themeDark, themeAuto:
	case "":
		// Absent in an older file: nothing was ever chosen, so follow the
		// system instead of forcing the light theme.
		s.Theme = themeAuto
	default:
		// A hand-edited nonsense value still needs a real theme; the system
		// one is the same answer a fresh install gets.
		s.Theme = themeAuto
	}
	switch s.Lang {
	case langZH, langEN:
	default:
		s.Lang = langZH
	}
	if s.Proto == "" {
		s.Proto = protoAWG
	}
	if _, err := parseProto(s.Proto); err != nil {
		s.Proto = protoAWG
	}
	if s.OuterProto == "" {
		s.OuterProto = protoWG
	}
	if s.InnerProto == "" {
		s.InnerProto = protoWG
	}
	if s.CaptureMode == "" {
		if s.Tun != nil && *s.Tun {
			s.CaptureMode = captureTun
		} else {
			s.CaptureMode = captureProxy
		}
	}
	switch s.CaptureMode {
	case captureProxy, captureTun:
	default:
		s.CaptureMode = captureProxy
	}
	if s.IPFamily == "" {
		if s.IPv6 != nil && *s.IPv6 {
			s.IPFamily = famV6
		} else {
			s.IPFamily = famV4
		}
	}
	switch s.IPFamily {
	case famV4, famV6, famBoth:
	default:
		s.IPFamily = famV4
	}
	// A nested tunnel's inner MTU (1220) is below IPv6's 1280-byte minimum, so
	// those protocols cannot carry v6 at all. Clamp rather than render a
	// config whose v6 half silently blackholes. Subscription mode has no WARP
	// tunnel: the imported node decides what it carries, so the proto gate
	// does not apply there.
	if s.ConnMode != "subscription" && !protoV6Capable(s.Proto) {
		s.IPFamily = famV4
	}
	// OpenVPN is IPv4-only end to end: VPN Gate hands out v4 relays and mihomo's
	// openvpn outbound carries no v6 half. Psiphon's exit is likewise v4 in
	// practice and unverified for v6, so both stacked exits lock the family.
	// The exits also replace the same thing, so a file with several on is
	// resolved to the newest switch: Proton (V3) beats OpenVPN (V2) beats
	// Psiphon (V1). Proton's free tier hands out an IPv4 tunnel address, so it
	// locks the family too.
	if s.Proton {
		s.OpenVPN = false
		s.Psiphon = false
	}
	if s.OpenVPN {
		s.Psiphon = false
	}
	if s.Proton || s.OpenVPN || s.Psiphon {
		s.IPFamily = famV4
	}
	s.Pin = strings.TrimSpace(s.Pin)
	if s.Pin != "" && s.IPFamily != famBoth {
		v6 := endpointIsV6(s.Pin)
		if (s.IPFamily == famV4 && v6) || (s.IPFamily == famV6 && !v6) {
			s.Pin = ""
		}
	}
	s.Tun, s.SystemProxy, s.IPv6 = nil, nil, nil
	switch s.ProxyMode {
	case modeBypass, modeBlacklist, modeGlobal, modeDirect, modeCustom:
	case legacyModeRule:
		s.ProxyMode = modeCustom
	default:
		s.ProxyMode = modeCustom
	}
	// Internalized choices: the settings page no longer exposes these, so the
	// shipped defaults are forced on every load and save. A hand-edited file
	// cannot re-enable a knob the UI can no longer show or explain.
	s.APIPort = core.DefaultAPIPort
	s.MTU = 0
	s.TimeoutSec = 2
	s.Rescan = false
	s.DNSCustom = ""
	s.DNSOff = false
	s.DNSLeak = true

	// LAN credentials: a colon is the user/password separator inside mihomo's
	// single "user:pass" entry, so it cannot appear in either half; both are
	// trimmed so a stray space in the dialog does not silently change the
	// password. A half-filled pair is kept in the file (the user is midway
	// through filling it in) but apply() only renders a complete one.
	s.LanUser = strings.TrimSpace(strings.ReplaceAll(s.LanUser, ":", ""))
	s.LanPass = strings.TrimSpace(strings.ReplaceAll(s.LanPass, ":", ""))
	if s.MixedPort < 1 || s.MixedPort > 65535 {
		s.MixedPort = core.DefaultMixedPort
	}
	if s.APIPort == s.MixedPort {
		s.APIPort = s.MixedPort + 1
	}
	// Performance tuning: clamp to the known spellings so a hand-edited file
	// cannot render a transport the core rejects. Empty keeps the defaults.
	s.EndpointRank = normalizeRank(s.EndpointRank)
	s.IPStack = normalizeStack(s.IPStack)
	s.Congestion = normalizeCC(s.Congestion)
	// The egress region is an ISO alpha-2 hint or empty for automatic.
	s.PsiphonRegion = strings.ToUpper(strings.TrimSpace(s.PsiphonRegion))
	if len(s.PsiphonRegion) != 2 {
		s.PsiphonRegion = ""
	}
	s.OpenVPNRegion = strings.ToUpper(strings.TrimSpace(s.OpenVPNRegion))
	if len(s.OpenVPNRegion) != 2 {
		s.OpenVPNRegion = ""
	}
	s.OpenVPNNode = strings.TrimSpace(s.OpenVPNNode)
	s.ProtonRegion = strings.ToUpper(strings.TrimSpace(s.ProtonRegion))
	if len(s.ProtonRegion) != 2 {
		s.ProtonRegion = ""
	}
	s.ProtonNode = strings.TrimSpace(s.ProtonNode)
	out := s.Starred[:0]
	for _, e := range s.Starred {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	s.Starred = out
}
