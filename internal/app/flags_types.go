package app

import (
	"io"
	"net/netip"
)

type options struct {
	tunnelParallel int
	timeoutSec     int
	perSubnet      int
	tunPingCount   int
	threshold      int
	mtu            int
	// speedGate enables the connect-time downlink floor for a plain
	// WARP/MASQUE session; a health repair must never inherit it.
	speedGate      bool
	acceptSlowWarp bool
	port           int
	proto          string
	listen         string
	endpoint       string
	output         string
	conf           string
	confType       string
	bestBy         string
	sweepPorts     string
	pingTarget     string
	dns            string
	proxy          string
	relay          string
	freshAccount   bool
	iface          string
	accountPath    string
	genI1          string
	i1Host         string
	target         string
	through        string
	innerProto     string
	outerProto     string
	node           string
	country        string
	excludeNode    string
	excludeCountry string
	targets        []netip.Prefix
	colos          []string
	countries      []string
	dropColos      []string
	dropCountries  []string
	best           bool
	noReport       bool
	tableOff       bool
	noDNS          bool
	i1Explicit     bool
	tunPingCheck   bool
	speed          bool
	genJunk        bool
	wantMeta       bool
	ipv6           bool
	full           bool
	plain          bool
	emoji          bool

	// Client-core settings (connect / disconnect / status).
	tunMode   bool
	allowLan  bool
	lanAuth   string // "user:pass" for the LAN listener, empty = no auth
	mixedPort int
	apiPort   int
	corePath  string
	// Performance tuning (S1-1 / S1-4 / S1-5). endpointRank orders the working
	// endpoints (ping default, speed opt-in); ipStack/congestion override the
	// MASQUE transport (empty = shipped gvisor/bbr); tuningsOK is set by the
	// connect's capability gate and decides whether the additive globals render.
	endpointRank string
	ipStack      string
	congestion   string
	tuningsOK    bool
	// Mode B (Clash subscription): imported proxies replace the WARP base.
	// Empty connMode means mode A and must not change any existing behaviour.
	connMode      string
	customProxies []ProxySpec
	activeProxy   string
	scanNow       bool
	topN          int
	pick          string
	noProxy       bool
	// family is the tunnel address family (v4/v6/both). Empty means v4 for the
	// CLI; ipv6 stays the endpoint-pool selector -6 has always meant.
	family string
	// Routing (set by the settings page, no flags yet): proxyMode is the
	// routing preset, the domain lists become DOMAIN-SUFFIX rules, and the
	// bypass preset adds the region split — which the renderer only emits when
	// the core actually has its geo data.
	proxyMode    string
	domainDirect []string
	domainProxy  []string
	// dnsLeak routes resolver queries through the tunnel and, in TUN mode,
	// requests the core hijack port 53.
	dnsLeak bool
	// noGuard disables background automatic repair (the settings page's
	// "数据面守护" switch, inverted). The GUI status loop still probes google
	// while connected.
	noGuard bool
	// followDataGuardSetting makes a detached guard read the GUI's persisted
	// switch each cycle, so turning repair off takes effect for a live GUI session.
	// CLI-created guards leave this false and retain their default repair policy.
	followDataGuardSetting bool
	// earlyStop, when > 0, lets a scan stop verifying once that many durable
	// endpoints are found. Set by the connect path (the user is waiting, and a
	// connect needs one endpoint); 0 for a plain `scan`, which measures all.
	earlyStop int
	// onFound, when set, fires once per verified-OK endpoint as the scan
	// discovers it. Only the native GUI's rescan sets it: the mode page lists
	// matches live instead of waiting for the whole sweep. Headless callers
	// leave it nil and see no difference.
	onFound func(endpointResult)

	// Psiphon exit mode (V1): run an external Psiphon executable that exposes a
	// localhost SOCKS5 proxy; vegsh routes mihomo's egress through it.
	// psiphonSocksPort is filled at runtime from the ListeningSocksProxyPort
	// notice and is not a user-facing flag.
	psiphonMode      bool
	psiphonExe       string
	psiphonSocksPort int
	// psiphonRegion is the Psiphon egress region: an ISO alpha-2 hint the
	// Psiphon core honours via its EgressRegion config field. Empty (the
	// default) means "automatic" — Psiphon picks whatever server it likes.
	psiphonRegion string

	// OpenVPN exit (V2): mihomo's native openvpn outbound, chained behind the
	// base protocol via dialer-proxy and pointed at one VPN Gate relay.
	// openvpnNode is filled by the connect pipeline (or restored from state by
	// the health guard); openvpnRegion is the ISO alpha-2 preference ("" = the
	// fastest reachable node).
	openvpnMode   bool
	openvpnRegion string
	// openvpnNodePin is the user's explicit relay pick from the node picker
	// (country-ip-port). The connect pipeline still rotates past it on failure;
	// it only decides which node is tried first.
	openvpnNodePin string
	openvpnNode    *vpnGateNode
	// openvpnSpeedGate enables the connect-time speed floor: a working relay
	// whose measured throughput is below the floor is rotated out. The health
	// repair leaves it off — a repair must restore the session, not shop for a
	// faster relay — while every interactive connect turns it on.
	openvpnSpeedGate bool
	// openvpnAcceptSlow is set by the connect loop once the speed-retry budget
	// is spent, so the next working relay is kept even if it is still slow:
	// slow beats nothing.
	openvpnAcceptSlow bool

	// Proton exit (V3): a Proton free WireGuard server chained behind the
	// base protocol via dialer-proxy. protonNode/protonAccount are filled by
	// the connect pipeline (or restored from state by the health guard);
	// protonRegion is the ISO alpha-2 preference ("" = auto, Proton's own
	// score order wins). protonForceServers makes the ensure refetch the pool
	// even while fresh — the retry pass after every combination failed must
	// not re-pick the same stale list.
	protonMode         bool
	protonRegion       string
	protonNodePin      string
	protonNode         *ProtonServerNode
	protonAccount      *ProtonGuestAccount
	protonForceServers bool

	// skipAvailabilityCheck is the settings page's "连接时验证节点可用性"
	// switch, inverted: with it set, a connect skips the whole data-plane
	// availability gate — the round-trip, the throughput probe and every
	// per-protocol speed floor — and uses the chosen node as-is instead of
	// rotating away from it or retiring it for measuring slowly. The zero
	// value keeps the gate on, so every path that never sets it (health
	// repair) behaves exactly as before.
	skipAvailabilityCheck bool

	// coreLog, set by the GUIs, receives a copy of the core process's
	// stdout/stderr for the log panel. Never a flag.
	coreLog io.Writer

	// outerAutoPicked records that a chained connect picked the outer
	// endpoint itself (as opposed to a -through the user asked for), so the
	// fresh-scan retry knows it may re-pick it. Never a flag.
	outerAutoPicked bool
}

// ipFamily resolves the tunnel's address family. The CLI's -6 has always meant
// "v6 endpoints, v6 tunnel", so it doubles as the family when no explicit one
// was set.
func (o options) ipFamily() string {
	switch o.family {
	case famV4, famV6, famBoth:
		return o.family
	}
	if o.ipv6 {
		return famV6
	}
	return famV4
}

type flagSpec struct {
	short string
	long  string
	meta  string
	help  string
}

type flagGroup struct {
	title string
	specs []flagSpec
}

const defaultTunnelJobs = 10
