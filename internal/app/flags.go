package app

import (
	"fmt"
)

var (
	netSpecs = []flagSpec{
		{"t", "timeout", "SEC", "per-request timeout"},
		{"6", "ipv6", "", "use IPv6 endpoint pools instead of IPv4"},
		{"", "target", "ADDR", "use these addresses instead of the built-in pools: comma-separated IPs or CIDRs"},
		{"I", "interface", "NAME", "work through this interface (bind to device; Linux, may need CAP_NET_RAW)"},
		{"a", "account", "FILE", "cached WARP account file"},
	}
)

var (
	scanGroup = flagGroup{"Scan tuning", append([]flagSpec{
		{"jt", "tunnel-jobs", "N", "phase 2 tunnel workers"},
		{"P", "tun-ping", "", fmt.Sprintf("add the TUN PING/LOSS columns: RTT and packet loss measured inside the tunnel to %s, and flag endpoints DPI tears down mid-stream; off by default for speed", pingTarget)},
		{"", "ping-target", "ADDR", fmt.Sprintf("IP address or hostname the TUN PING/LOSS columns measure to, resolved inside the tunnel (default %s); needs -tun-ping", pingTarget)},
		{"", "tun-ping-count", "N", fmt.Sprintf("echoes per durability burst, %dms apart - a longer burst catches tunnels DPI kills late (default %d, implies -tun-ping)", pingInterval.Milliseconds(), durabilityPings)},
		{"", "speed", "", "add the SPEED column: after the scan, download-test every endpoint the tables pick, one at a time (slow, and it does not change the ranking)"},
		{"n", "sample", "N", "addresses to sample per subnet"},
		{"f", "full", "", "scan all 256 addresses per subnet (overrides -sample)"},
		{"", "port", "N", "probe only this port on every endpoint instead of picking the first reachable one (skips phase 1)"},
		{"", "sweep-ports", "open|all", fmt.Sprintf("report every port of an endpoint as its own result instead of keeping the first that answers: %s sweeps the ports phase 1 found, %s sweeps every known WARP port and skips phase 1 (slow - meant for -target)", sweepOpen, sweepAll)},
	}, netSpecs...)}
)

var (
	nestGroup = flagGroup{"WARP-in-WARP", []flagSpec{
		{"", "through", "ADDR", "scan from inside a tunnel to this endpoint (IP or ip:port, as -best prints): results then exit through that endpoint's region (-tunnel-jobs drops to 1)"},
		{"", "inner-proto", "wg|awg", "protocol of the tunnels being scanned, which run inside the -through one where DPI cannot see them; -proto stays the outer tunnel, the one that crosses your network"},
		{"", "outer-proto", "wg|awg", "with -proto wwarp: the outer carrier protocol of the chain (the inner one is -inner-proto); the outer endpoint is auto-picked from its plain scan unless -through pins it"},
	}}
)

var (
	masqueGroup = flagGroup{"MASQUE", []flagSpec{
		{"", "masque-sni", "HOST", "SNI to present to the MASQUE endpoint; a different name often gets through DPI"},
		{"", "masque-attempts", "N", "how many times to re-check a failing MASQUE endpoint before calling it dead"},
	}}
)

var (
	protoGroup = flagGroup{"Protocol", []flagSpec{
		{"p", "proto", "wg|awg|wwarp|masque|masque-h2|masque-mm", "tunnel protocol: wg (WireGuard), awg (AmneziaWG), wwarp (WARP-in-WARP: two wg/awg outbounds chained via dialer-proxy), masque (CONNECT-IP over HTTP/3/QUIC), masque-h2 (CONNECT-IP over HTTP/2/TCP) or masque-mm (MASQUE in MASQUE: an H3 CONNECT-IP tunnel dialled from inside another one, so the exit address is the inner tunnel's)"},
	}}
)

var (
	awgGroup = flagGroup{"AmneziaWG obfuscation parameters", []flagSpec{
		{"", "gen-junk", "", "randomize junk params per run (overridden by -jc/-jmin/-jmax)"},
		{"", "gen-i1", "PROTO", "generate the init packet per run: quic, dns, sip, stun or random"},
		{"", "i1-sni", "HOST", "host to mimic in the generated I1 (default: a random well-known host)"},
		{"", "jc", "N", "junk packet count"},
		{"", "jmin", "N", "min junk packet size"},
		{"", "jmax", "N", "max junk packet size"},
		{"", "i1", "PKT", "custom init packet, or \"none\" to send none (default: built-in iCloud probe)"},
	}}
)

var (
	outputGroup = flagGroup{"Output", []flagSpec{
		{"o", "output", "FILE", "full per-endpoint report file (default warpscout-report-<timestamp>.txt)"},
		{"", "no-report", "", "skip the report file entirely (overrides -o)"},
		{"", "conf", "FILE", "write a ready-to-import config for the best endpoint (\"-\" prints it instead)"},
		{"", "conf-type", "KIND", "format of -conf: native (wg/awg .conf, usque config.json), mihomo or mihomo-json"},
		{"", "table-off", "", "add \"Table = off\" to the generated config: bring the interface up without touching routes"},
		{"", "mtu", "N", "set MTU in the generated config (default: leave the line out)"},
		{"", "dns", "LIST", "DNS servers in the generated config: comma-separated (default: Cloudflare, following -6)"},
		{"", "no-dns", "", "leave the DNS line out of the generated config"},
		{"", "node", "COLO", "keep only endpoints landing on these edge nodes: comma-separated IATA codes"},
		{"", "country", "ISO", "keep only endpoints whose edge node sits in these countries: comma-separated ISO codes"},
		{"", "exclude-node", "COLO", "drop endpoints landing on these edge nodes: comma-separated IATA codes"},
		{"", "exclude-country", "ISO", "drop endpoints whose edge node sits in these countries: comma-separated ISO codes"},
		{"", "best", "", "print just the best endpoint as ip:port on stdout (for scripts and pipes)"},
		{"", "best-by", "ping|speed", "what makes an endpoint best, both for -best/-conf and for the order of every table: lowest ping (default) or highest download speed (runs the -speed phase, so it takes much longer)"},
		{"", "plain", "", "force plain line output (no live TUI)"},
		{"", "emoji", "", "prefix the colo region with a country flag emoji (rendering depends on the terminal)"},
	}}
)

var (
	registerGroup = flagGroup{"Registration", append([]flagSpec{
		{"x", "proxy", "URL", "http(s)/socks5 proxy for registration"},
		{"", "relay", "URL", "relay to try when the API is unreachable, before the WARP tunnel (\"none\" disables it)"},
		{"", "fresh", "", "ignore the existing account file and register a brand-new account"},
	}, netSpecs...)}
)

var (
	findJunkGroup = flagGroup{"Search tuning", append([]flagSpec{
		{"jt", "tunnel-jobs", "N", "tunnel workers per attempt"},
		{"n", "sample", "N", "addresses to sample per subnet"},
		{"", "threshold", "PCT", "accept a junk set once this share of sampled endpoints works"},
	}, netSpecs...)}
)

var (
	findSNIGroup = flagGroup{"Search tuning", append([]flagSpec{
		{"p", "proto", "masque|masque-h2", "which MASQUE transport to search an SNI for: QUIC or TCP"},
		{"jt", "tunnel-jobs", "N", "tunnel workers per round"},
		{"", "threshold", "PCT", "accept an SNI once this share of the endpoints works"},
		{"", "masque-attempts", "N", "how many times to re-check a failing MASQUE endpoint before calling it dead"},
	}, netSpecs...)}
)

var (
	socksGroup = flagGroup{"SOCKS proxy", []flagSpec{
		{"e", "endpoint", "ADDR", "WARP endpoint to tunnel through (IP or ip:port, as \"scan -best\" prints)"},
		{"P", "port", "N", "port the SOCKS5 server listens on"},
		{"l", "listen", "ADDR", "address the SOCKS5 server listens on"},
		{"t", "timeout", "SEC", "per-request timeout"},
		{"I", "interface", "NAME", "work through this interface (bind to device; Linux, may need CAP_NET_RAW)"},
		{"a", "account", "FILE", "cached WARP account file"},
	}}
)

var (
	connectGroup = flagGroup{"Client core", []flagSpec{
		{"", "tun", "", "route all traffic through a TUN device instead of the system proxy (needs administrator rights)"},
		{"", "mixed-port", "PORT", "local HTTP+SOCKS port handed to system apps (default 7890)"},
		{"", "api-port", "PORT", "core REST controller port (default 9090)"},
		{"", "core", "PATH", "path to a mihomo core binary; when omitted the client provisions one"},
		{"", "pick", "ENDPOINT", "force connecting through this cached endpoint instead of auto-picking the best"},
		{"", "web", "", "GUI subcommand only: serve the browser dashboard instead of the native window"},
		{"", "scan-now", "", "re-scan this run instead of reusing a fresh cached scan"},
		{"", "no-proxy", "", "skip the WinINET system-proxy step; apps reach the tunnel via the mixed port directly"},
		{"", "psiphon", "", "Psiphon exit (V1): bring the base protocol up first, then exit through a local Psiphon sidecar (the final IP becomes Psiphon's)"},
		{"", "psiphon-exe", "PATH", "path to the Psiphon executable (else PSIPHON_EXE env or <coreDir>/psiphon.exe)"},
		{"", "openvpn", "", "OpenVPN exit (V2): chain a VPN Gate relay behind the base protocol (IPv4 only; wins over --psiphon)"},
		{"", "openvpn-region", "ISO", "preferred VPN Gate exit country (ISO alpha-2, empty = fastest reachable node)"},
		{"", "proton", "", "Proton exit (V3): chain a Proton free WireGuard server behind the base protocol (wins over --openvpn/--psiphon)"},
		{"", "proton-region", "ISO", "preferred Proton exit country (ISO alpha-2, empty = auto by Proton score)"},
		{"", "top", "N", "reserved: number of top endpoints to keep in the cache"},
	}}
)

var (
	findJunkI1Group = flagGroup{"AmneziaWG init packet", []flagSpec{
		{"", "gen-i1", "PROTO", "generate the init packet per attempt: quic, dns, sip, stun or random"},
		{"", "i1-sni", "HOST", "host to mimic in the generated I1 (default: a random well-known host)"},
	}}
)

var (
	plainGroup = flagGroup{"Output", []flagSpec{
		{"", "plain", "", "force plain line output (no live TUI)"},
	}}
)
