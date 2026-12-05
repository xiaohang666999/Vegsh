package app

import (
	"vegsh/internal/core"
)

// clientSettings is the persisted preference set. It is deliberately separate
// from clientState: a session is ephemeral (it can end at any moment, and
// disconnect clears it), while these choices are the user's and must survive a
// restart, a crash, or a reconnect. Everything a settings page can change lives
// here, so the file is also the single place to look when asking "what is this
// install configured to do".
type clientSettings struct {
	// Appearance. Applied live — switching theme or language repaints the
	// window, it does not restart it.
	Theme string `json:"theme"`
	Lang  string `json:"lang"`

	// Session choices, remembered so a restart starts where you left off.
	Proto      string `json:"proto"`
	OuterProto string `json:"outer_proto"`
	InnerProto string `json:"inner_proto"`
	Rescan     bool   `json:"rescan"`
	Psiphon    bool   `json:"psiphon"`
	// OpenVPN is the V2 egress switch: a VPN Gate relay dialled from inside the
	// base protocol. Mutually exclusive with Psiphon — both replace the final
	// exit, and a session can only land in one place.
	OpenVPN bool `json:"openvpn"`
	// Proton is the V3 egress switch: a Proton free WireGuard server chained
	// behind the base protocol. Mutually exclusive with the other two exits
	// (normalize resolves a file carrying several down to the newest switch).
	Proton bool `json:"proton,omitempty"`
	// AutoRepair is the settings page's "数据面守护" switch: it controls whether
	// a live session may be repaired (rotate the endpoint, restart Psiphon, or
	// swap a VPN Gate relay) after its data plane fails. The GUI still probes
	// google once per second while connected when this is off, but leaves repair
	// to the user. Defaults to true, and a settings.json written before this
	// switch was exposed loads as true because the default struct value is not
	// overwritten by a missing JSON key. Grouped on the settings page with AvailabilityCheck.
	AutoRepair bool `json:"auto_repair"`
	// PsiphonRegion is the preferred Psiphon exit country (ISO alpha-2, upper
	// case). Empty means "automatic" — Psiphon picks the region itself.
	PsiphonRegion string `json:"psiphon_region"`
	// OpenVPNRegion is the preferred VPN Gate exit country (ISO alpha-2, upper
	// case). Empty means "automatic" — the fastest reachable node wins.
	OpenVPNRegion string `json:"openvpn_region"`
	// ProtonRegion is the preferred Proton exit country (ISO alpha-2, upper
	// case). Empty means "automatic" — the least-loaded server wins.
	ProtonRegion string `json:"proton_region,omitempty"`
	// ProtonNode pins one Proton server (ProtonServerNode.key(): name +
	// entry IP). Empty means "any node in the region, least-loaded first".
	ProtonNode string `json:"proton_node,omitempty"`
	// OpenVPNNode pins one relay inside that country (country-ip-port, the same
	// id the picker shows). Empty means "auto": the connect picks by latency.
	OpenVPNNode string `json:"openvpn_node"`
	// Pin is the endpoint the user picked as the default node; empty means the
	// fastest cached endpoint wins.
	Pin string `json:"pin"`

	// Mode B (Clash subscription): imported proxies are the base outbound.
	// ConnMode empty or "warp" keeps the original WARP pipeline untouched, so
	// an upgraded 1.0.4 install behaves exactly as before.
	ConnMode      string      `json:"conn_mode,omitempty"`
	Subscriptions []string    `json:"subscriptions,omitempty"`
	CustomProxies []ProxySpec `json:"custom_proxies,omitempty"`
	ActiveProxy   string      `json:"active_proxy,omitempty"`
	// SubAutoSelect makes the connect pick the lowest-latency measured proxy
	// instead of the one the user clicked. DelayMS is filled by the node
	// page's "延迟测试" action.
	SubAutoSelect bool `json:"sub_auto_select,omitempty"`
	// SubSources are the managed subscriptions (name + group + origin). Each
	// imported node carries the matching SubID. Subscriptions []string above is
	// the legacy URL-only list, kept so an old file still loads; loadSettings
	// migrates it into SubSources and normalize keeps the two in sync.
	SubSources []SubSource `json:"sub_sources,omitempty"`
	// ActiveSub is the subscription the node page is filtered to ("" = all).
	// It is a VIEW filter only: the connect pipeline still uses ActiveProxy
	// over the full CustomProxies, so switching the view never drops a tunnel.
	ActiveSub string `json:"active_sub,omitempty"`

	// Local proxy: where clients point, where the core's API listens, and
	// whether other devices on the LAN may use the mixed port.
	MixedPort int  `json:"mixed_port"`
	APIPort   int  `json:"api_port"`
	AllowLan  bool `json:"allow_lan"`
	// LanUser/LanPass gate the LAN listener. Empty means "no auth", which is the
	// common case on a home network; setting both makes mihomo demand
	// user:password on the mixed port.
	LanUser     string `json:"lan_user,omitempty"`
	LanPass     string `json:"lan_pass,omitempty"`
	CaptureMode string `json:"capture_mode"`

	// Network. IPFamily is the tunnel's address family (v4/v6/both); it is
	// separate from the endpoint scan family, which only ever asks whether the
	// cached endpoint pool is v4 or v6.
	IPFamily   string `json:"ip_family"`
	MTU        int    `json:"mtu"`
	TimeoutSec int    `json:"timeout_sec"`

	// Performance tuning. EndpointRank orders the working endpoints a connect
	// tries: "ping" (lowest latency, the historical default) or "speed"
	// (steady-state throughput tiers, latency only within a tier). Empty keeps
	// ping, so an upgraded install behaves exactly as before until opted in.
	EndpointRank string `json:"endpoint_rank,omitempty"`
	// IPStack and Congestion override the MASQUE inner gVisor stack and the QUIC
	// congestion controller. Empty keeps the shipped defaults (gvisor / bbr);
	// the renderer falls back to those if the running core rejects a choice.
	IPStack    string `json:"ip_stack,omitempty"`
	Congestion string `json:"congestion_controller,omitempty"`

	// DNS: DNSCustom is a comma separated resolver list (empty = not set);
	// DNSOff stops the client from handing any resolver to the tunnel at all;
	// DNSLeak routes resolver queries through the tunnel and, in TUN mode,
	// hijacks every port-53 packet so no query escapes outside the tunnel.
	DNSCustom string `json:"dns_custom"`
	DNSOff    bool   `json:"dns_off"`
	DNSLeak   bool   `json:"dns_leak"`

	// ProxyMode is the routing preset: bypass (mainland direct, rest proxied),
	// blacklist (only DomainProxy is proxied), global (everything proxied),
	// direct (nothing proxied), or custom (domain lists, rest proxied).
	ProxyMode string `json:"proxy_mode"`

	// Domain lists: comma separated suffixes routed straight (DomainDirect) or
	// through the exit (DomainProxy). They become DOMAIN-SUFFIX rules, which
	// need no geo data. The list order decides: proxy rules are emitted first,
	// so a domain in both lists goes through the tunnel.
	DomainDirect string `json:"domain_direct"`
	DomainProxy  string `json:"domain_proxy"`

	// Behaviour.
	AutoConnect bool `json:"auto_connect"`
	AutoStart   bool `json:"auto_start"`
	// AvailabilityCheck is the connect-time availability gate: a real request
	// through the fresh tunnel plus a throughput probe, with a per-protocol
	// speed floor, and a node that cannot carry the payload or measures below
	// the floor is rotated away from (or, on WARP, marked dead). Off means
	// "connect directly": no probe, no floor, no endpoint retired for being
	// slow. Defaults to true, and a settings.json written before this switch
	// existed loads as true because the default struct value is not
	// overwritten by a missing JSON key.
	AvailabilityCheck bool `json:"availability_check"`

	// Starred holds endpoints marked as favourites; the node list shows them
	// first and they survive a rescan.
	Starred []string `json:"starred"`

	// Pre-capture-mode fields: read once to migrate an old settings.json, then
	// cleared by normalize so they are never written again. Pointers keep
	// "absent" distinguishable from an explicit false.
	Tun         *bool `json:"tun,omitempty"`
	SystemProxy *bool `json:"system_proxy,omitempty"`
	IPv6        *bool `json:"ipv6,omitempty"`
}

const settingsName = "settings.json"

// defaultSettings is the shipped preference set. The availability gate ships
// enabled: a tunnel only counts as connected after it carried real traffic at a
// usable rate.
func defaultSettings() clientSettings {
	return clientSettings{
		// Appearance follows the Windows app mode unless the user picks a
		// side explicitly: a dark-system user is not greeted by a white
		// window on first launch.
		Theme:             themeAuto,
		Lang:              langZH,
		Proto:             protoAWG,
		OuterProto:        protoWG,
		InnerProto:        protoWG,
		AutoRepair:        true,
		AvailabilityCheck: true,
		MixedPort:         core.DefaultMixedPort,
		APIPort:           core.DefaultAPIPort,
		CaptureMode:       captureProxy,
		IPFamily:          famV4,
		TimeoutSec:        2,
		DNSLeak:           true,
		ProxyMode:         modeCustom,
	}
}
