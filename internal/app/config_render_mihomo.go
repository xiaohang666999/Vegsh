package app

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// mihomoAddr carries the tunnel-side address(es). A dual-stack outbound names
// both so mihomo can route each family through the same device.
func mihomoAddr(v4, v6, family string) []kv {
	switch family {
	case famV6:
		return []kv{{"ipv6", v6}}
	case famBoth:
		return []kv{{"ip", v4}, {"ipv6", v6}}
	default:
		return []kv{{"ip", v4}}
	}
}

// mihomo lists proxies by name, so several warpscout configs pasted into one
// file have to differ by protocol. The endpoint address stays out of it: the run
// already picked the single best one, and the name would go stale on the next scan.
func mihomoName(run protoRun) string {
	switch run.kind {
	case kindAWG:
		return "AWG WARP"
	case kindMASQUE:
		return "MASQUE H3 WARP"
	case kindMASQUEH2:
		return "MASQUE H2 WARP"
	}
	return "WG WARP"
}

func renderMihomoConf(o options, endpoint string, run protoRun) ([]byte, error) {
	proxies, err := mihomoProxies(o, endpoint, run)
	if err != nil {
		return nil, err
	}
	if o.confType == confTypeMihomoJSON {
		return mihomoJSON(proxies)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "proxies:\n")
	for _, p := range proxies {
		writeYAML(&b, p, "  ", "- ")
	}
	return []byte(b.String()), nil
}

// renderProxiesYAML renders just the proxies list body (no "proxies:" header),
// so a caller assembling a larger config can splice several outbounds together.
func renderProxiesYAML(proxies [][]kv) string {
	var b strings.Builder
	for _, p := range proxies {
		writeYAML(&b, p, "  ", "- ")
	}
	return b.String()
}

// mihomoSocksProxy builds the Psiphon socks5 outbound node. Psiphon listens on
// 127.0.0.1 at the fixed port vegsh picked before starting it (the port is
// fixed, not dynamic, so this config can be rendered before Psiphon is up).
func mihomoSocksProxy(port int) []kv {
	return []kv{
		{k: "name", v: quoted(mihomoPsiphonName)},
		{k: "type", v: "socks5"},
		{k: "server", v: "127.0.0.1"},
		{k: "port", v: port},
	}
}

// mihomoOpenVPNProxy renders one VPN Gate relay as a native openvpn outbound.
// The PEM blocks are `quoted`, which both YAML and JSON turn into a single
// escaped line — a raw multi-line string would fork the YAML document.
// capMTU is the nested budget (outer tunnel MTU minus encapsulation). mihomo
// defaults the openvpn tunnel MTU to 1500, and a VPN Gate profile carries no
// MTU line, so a UDP relay would otherwise write 1500-byte datagrams into a
// 1280-ish base tunnel: every full-size packet fragments, and one lost fragment
// costs the whole packet. TCP relays carry the same packets as a byte stream
// (the base stack segments them), so they keep the default.
func mihomoOpenVPNProxy(p ovpnProfile, capMTU int) []kv {
	p = normalizeOVPNProfile(p)
	if p.Proto == "udp" && capMTU > 0 && (p.MTU <= 0 || p.MTU > capMTU) {
		p.MTU = capMTU
	}
	out := []kv{
		{k: "name", v: quoted(mihomoOpenVPNName)},
		{k: "type", v: "openvpn"},
		{k: "server", v: p.Remote},
		{k: "port", v: p.Port},
		{k: "proto", v: p.Proto},
		{k: "dev", v: p.Dev},
	}
	if p.Cipher != "" {
		out = append(out, kv{k: "cipher", v: p.Cipher})
	}
	if len(p.DataCiphers) > 0 {
		out = append(out, kv{k: "data-ciphers", v: p.DataCiphers})
	}
	if p.Auth != "" {
		out = append(out, kv{k: "auth", v: p.Auth})
	}
	if p.CA != "" {
		out = append(out, kv{k: "ca", v: quoted(p.CA)})
	}
	if p.Cert != "" {
		out = append(out, kv{k: "cert", v: quoted(p.Cert)})
	}
	if p.Key != "" {
		out = append(out, kv{k: "key", v: quoted(p.Key)})
	}
	if p.TLSAuth != "" {
		out = append(out, kv{k: "tls-auth", v: quoted(p.TLSAuth)})
	}
	if p.TLSCrypt != "" {
		out = append(out, kv{k: "tls-crypt", v: quoted(p.TLSCrypt)})
	}
	if p.TLSCryptV2 != "" {
		out = append(out, kv{k: "tls-crypt-v2", v: quoted(p.TLSCryptV2)})
	}
	if p.KeyDirection != "" {
		out = append(out, kv{k: "key-direction", v: p.KeyDirection})
	}
	if p.CompLZO != "" {
		out = append(out, kv{k: "comp-lzo", v: p.CompLZO})
	}
	if p.MTU > 0 {
		out = append(out, kv{k: "mtu", v: p.MTU})
	}
	if p.Ping > 0 {
		out = append(out, kv{k: "ping", v: p.Ping})
	}
	if p.PingRestart > 0 {
		out = append(out, kv{k: "ping-restart", v: p.PingRestart})
	}
	// udp: true advertises the outbound's UDP relay capability to mihomo; it is
	// not the transport (proto is). handshake-timeout is the outbound's own
	// ceiling, detached from the inbound's 5s dial timeout.
	return append(out,
		kv{k: "udp", v: true},
		kv{k: "handshake-timeout", v: openvpnHandshakeTimeout},
	)
}

// mihomoProtonProxy renders one Proton free WireGuard server as a native
// wireguard outbound: Proton's X25519 key pair (derived from the guest
// account's Ed25519 seed), the entry IP:51820 endpoint, and the 10.2.0.2
// tunnel address Proton hands its clients. The caller appends dialer-proxy
// so the WG handshake itself rides the base protocol — mihomo's WireGuard
// bind dials through the outbound's chained dialer, which is what makes the
// WARP → Proton double tunnel work exactly like the Android client's.
func mihomoProtonProxy(acct ProtonGuestAccount, node ProtonServerNode, capMTU int) []kv {
	port := node.Port
	if port <= 0 {
		port = protonDefaultWGPort
	}
	mtu := 1280
	if capMTU > 0 && capMTU < mtu {
		// The inner WG packet is UDP inside the base tunnel; never above the
		// underlay's own budget (same rule as the nested chain render).
		mtu = capMTU
	}
	peer := []kv{
		{"server", node.EntryIP},
		{"port", port},
		{"public-key", node.X25519PublicKey},
		{"allowed-ips", allowedIPsList(famV4)},
		{"persistent-keepalive", keepalive},
	}
	out := []kv{
		{k: "name", v: quoted(mihomoProtonName)},
		{k: "type", v: "wireguard"},
		{k: "private-key", v: acct.WGPrivateKeyBase64},
		{k: "ip", v: protonTunnelIPv4},
		{k: "peers", v: [][]kv{peer}},
		{k: "mtu", v: mtu},
		{k: "udp", v: true},
	}
	return out
}

func normalizeOVPNProfile(p ovpnProfile) ovpnProfile {
	if p.Dev == "" {
		p.Dev = "tun"
	}
	if p.Proto != "udp" {
		p.Proto = "tcp"
	}
	if p.CompLZO == "no" {
		p.CompLZO = ""
	}
	return p
}

// underlaySocksPort is the localhost SOCKS port reserved for Psiphon's upstream.
func underlaySocksPort(mixedPort int) int { return mixedPort + psiphonUnderlayPortGap }

func mihomoProxies(o options, endpoint string, run protoRun) ([][]kv, error) {
	if o.psiphonMode {
		// Two-axis V1 exit: Psiphon rides ON the base protocol. The base
		// outbound carries Psiphon's own server dials; the localhost socks5 node
		// is the final exit the client traffic lands on. The endpoint-less shape
		// is the legacy "Psiphon direct" (wrong plan 2) — production always pins
		// an endpoint, so this branch only feeds the render helper.
		if endpoint == "" {
			return [][]kv{mihomoSocksProxy(o.psiphonSocksPort)}, nil
		}
		base, err := mihomoProxy(o, mihomoName(run), endpoint, run, o.mtu, confDNSList(o))
		if err != nil {
			return nil, err
		}
		return [][]kv{base, mihomoSocksProxy(o.psiphonSocksPort)}, nil
	}
	if outer == nil {
		p, err := mihomoProxy(o, mihomoName(run), endpoint, run, o.mtu, confDNSList(o))
		if err != nil {
			return nil, err
		}
		return [][]kv{p}, nil
	}

	// mihomo expresses the chain itself: the outer tunnel is a proxy of its own
	// and the inner one dials through it. The outer carries no DNS - it is only
	// the carrier, and the resolvers belong at the end of the chain.
	outerName := mihomoName(outer.run) + mihomoOuterSuffix
	renderOuter := func() ([]kv, error) {
		return mihomoProxy(o, outerName, outer.endpoint, outer.run, o.mtu, nil)
	}
	var op []kv
	var err error
	if outer.run.isMASQUE() {
		// MASQUE in MASQUE: both hops authenticate with the same enrolled
		// device, so the outer must NOT be rendered under the WireGuard
		// account keys (withOuterKeys would hand mihomo an unrelated key pair
		// and the outer tunnel would fail its CONNECT-IP request).
		op, err = renderOuter()
	} else {
		err = withOuterKeys(func() error {
			var rerr error
			op, rerr = renderOuter()
			return rerr
		})
	}
	if err != nil {
		return nil, err
	}

	// The inner half keeps its account IPv4 (172.16.0.2). Unlike the .conf
	// render — where two kernel interfaces on one host genuinely collide and
	// withChainAddr moves the inner one off — mihomo gives every wireguard
	// adapter its own gVisor stack, so the addresses never meet. Offsetting the
	// inner here would only make Cloudflare drop the inner tunnel's packets: it
	// routes the 172.16.0.2 every WARP device is assigned, nothing else. The
	// in-process scan nests two 172.16.0.2 netstacks the same way and works.
	innerSuffix := mihomoChainSuffix
	if outer.run.isMASQUE() {
		// "MASQUE H3 WARP-in-MASQUE" tells the reader which hop type is nested;
		// "-in-WARP" would describe a wwarp pair even when both hops are masque.
		innerSuffix = "-in-MASQUE"
	}
	inner, err := mihomoProxy(o, mihomoName(run)+innerSuffix, endpoint, run, nestedMTU(o.mtu), confDNSList(o))
	if err != nil {
		return nil, err
	}
	return [][]kv{op, append(inner, kv{"dialer-proxy", quoted(outerName)})}, nil
}

func mihomoProxy(o options, name, endpoint string, run protoRun, mtu int, dns []string) ([]kv, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return nil, fmt.Errorf("endpoint %q: %w", endpoint, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("endpoint %q: %w", endpoint, err)
	}

	p, err := mihomoPeer(run, o.ipFamily(), host, port, effectiveStack(o), effectiveCC(o))
	if err != nil {
		return nil, err
	}
	p = append([]kv{{"name", quoted(name)}}, p...)
	// The MASQUE outbound's inner gVisor stack is 1280 bytes; mihomo uses
	// that as its fallback too, but spelling it out keeps the rendered config
	// identical in shape to the scan tunnel and capability probe, and keeps
	// it stable if a future core changes its default.
	effectiveMTU := mtu
	if effectiveMTU <= 0 && run.isMASQUE() {
		effectiveMTU = tunnelMTU
	}
	if effectiveMTU > 0 {
		p = append(p, kv{"mtu", effectiveMTU})
	}
	p = append(p, kv{"udp", true})
	if len(dns) > 0 {
		p = append(p, kv{"remote-dns-resolve", true}, kv{"dns", dns})
	}
	return p, nil
}

func mihomoPeer(run protoRun, family string, host string, port int, stack, cc string) ([]kv, error) {
	if run.isMASQUE() {
		if masqueAcct == nil {
			return nil, fmt.Errorf("no MASQUE device in the account file")
		}
		pub, err := pemBody(masqueAcct.PeerPublicKey)
		if err != nil {
			return nil, err
		}
		p := []kv{{"type", "masque"}, {"server", host}, {"port", port}}
		// mihomo's default is HTTP/3; the TCP transport is the same type with a
		// network selector rather than a type of its own.
		if run.isH2() {
			p = append(p, kv{"network", "h2"})
		}
		p = append(p,
			kv{"sni", masqueSNI},
			kv{"private-key", masqueAcct.PrivateKey},
			kv{"public-key", pub},
		)
		p = append(p, mihomoAddr(masqueAcct.IPv4, masqueAcct.IPv6, family)...)
		// Fast-fail on the data plane: mihomo's masque outbound takes an
		// integer handshake ceiling, and its default leaves a dark edge
		// hanging for tens of seconds. 5s is inside the 3-5s band that
		// Gool.txt's P0 asks for, and it is verified against this core:
		// `handshake-timeout` is the connect-latency knob it actually parses
		// (idle-timeout / keepalive are accepted but ignored).
		//
		// Throughput tuning for an exit carried inside this tunnel: QUIC
		// defaults to CUBIC, and one lost datagram then costs both the outer
		// window and the inner TCP retransmit, which is what pinned a
		// VPN Gate exit to a few Mbps here. BBR rides out loss instead.
		// The inner packets default to mihomo's minimal mips stack; the
		// bundled core ships with_gvisor, whose TCP stack is the more
		// complete of the two. Both are optionized (S1-5): the shipped
		// defaults are bbr/gvisor, and the connect's capability gate falls
		// back to them when the running core rejects an override.
		return append(p,
			kv{"congestion-controller", cc},
			kv{"ip-stack", []kv{{"mode", stack}}},
			kv{"handshake-timeout", 5},
		), nil
	}

	// The single-peer fields mihomo still accepts at the top level are its legacy
	// syntax; a peers list is the current one.
	peer := []kv{
		{"server", host},
		{"port", port},
		{"public-key", warpPublicKey},
		{"allowed-ips", allowedIPsList(family)},
		{"persistent-keepalive", keepalive},
	}
	p := []kv{
		{"type", "wireguard"},
		{"private-key", warpPrivateKey},
	}
	p = append(p, mihomoAddr(warpAddress, warpAddressV6, family)...)
	p = append(p, kv{"peers", [][]kv{peer}})
	if !run.isAWG() {
		return p, nil
	}

	awg := []kv{{"jc", awgJc}, {"jmin", awgJmin}, {"jmax", awgJmax}, {"s1", 0}, {"s2", 0}}
	for i, h := range []int{1, 2, 3, 4} {
		awg = append(awg, kv{fmt.Sprintf("h%d", i+1), h})
	}
	if awgI1 != "" {
		awg = append(awg, kv{"i1", awgI1})
	}
	return append(p, kv{"amnezia-wg-option", awg}), nil
}
