package app

import (
	"time"
)

const (
	vpnGateAPIURL = "https://www.vpngate.net/api/iphone/"
)

const (
	vpnGateHost = "www.vpngate.net"
)

const (
	vpnGateCacheName = "vpngate-nodes-v2.json"
)

const (
	// vpnGateUnderlayName remembers the last WARP endpoint that carried a
	// successful fetch, so the fallback does not depend on a fresh scan cache
	// being present (same role as the Android client's last-endpoint.json).
	vpnGateUnderlayName = "vpngate-underlay.json"
)

const (
	// vpnGateCacheTTL is how long a fetched list is served before a refresh.
	// VPN Gate nodes churn fast, but re-fetching on every dropdown open would
	// hammer the API for a list that is only minutes stale.
	vpnGateCacheTTL = 3 * time.Hour
)

const (
	// vpnGateMaxNodes caps the cached pool: the API can return hundreds of
	// entries, most of them dead, and the cache file is read on UI paths.
	vpnGateMaxNodes = 200
)

const (
	// vpnGateConnectNodes is the candidate cap handed to one connect, matching
	// the phone client's OPENVPN_CANDIDATE_CAP. The attempt cap is smaller; the
	// 10-minute failure memory moves later retries down this list.
	vpnGateConnectNodes = 24
)

const (
	// vpnGateFetchTimeout bounds the direct fetch; the WARP fallback has its
	// own, longer budget because a handshake and a TLS round-trip ride on it.
	//
	// 6s, not 12: on a blocked network the direct attempt fails fast (RST or
	// DNS poison) and every extra second is pure wait before the fallback that
	// actually works. A reachable network answers well inside this window.
	vpnGateFetchTimeout = 6 * time.Second
)

const (
	// vpnGateProbeJobs / vpnGateProbeTimeout match the Android client: eight
	// concurrent TCP probes, three seconds each. Only TCP profiles are probed;
	// a UDP node keeps the API's self-reported ping.
	vpnGateProbeJobs = 8
)

const (
	vpnGateProbeTimeout = 3 * time.Second
)

const (
	// ipAPIEndpoint is the batch enrichment endpoint the phone client uses. One
	// request covers 100 IPs and returns the ISP/AS/hosting flags that the node
	// classification is built from.
	ipAPIEndpoint = "http://ip-api.com/batch?fields=status,countryCode,isp,org,as,mobile,proxy,hosting,query"
)

const (
	// vpnGateFailTTL is how long a relay that just failed is kept out of the
	// candidate list. Ten minutes is the phone client's window: long enough that
	// a manual retry does not walk straight back into the same dead node, short
	// enough that a transient outage does not blacklist a node for the session.
	vpnGateFailTTL = 10 * time.Minute
)

const (
	vpnGateFailName = "vpngate-failed.json"
)

const (
	// vpnGateLastTTL bounds the last known-good relay hint. Long enough to make
	// a reconnect fast, short enough that a relay that disappeared from the pool
	// is not chased after the cache has refreshed several times.
	vpnGateLastTTL = 6 * time.Hour
)

const (
	vpnGateLastName = "vpngate-last.json"
)

const (
	// vpnGateSpeedTTL bounds the measured-throughput memory. VPN Gate relays are
	// volunteer lines whose speed moves by the hour; a stale "fast" verdict must
	// not outlive the cache it was measured against.
	vpnGateSpeedTTL = 6 * time.Hour
)

const (
	vpnGateSpeedName = "vpngate-speeds.json"
)
