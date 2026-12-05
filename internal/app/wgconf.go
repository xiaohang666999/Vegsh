package app

import (
	"os"
)

const confStdout = "-"

func writeConf(o options, endpoint string, run protoRun) error {
	conf, err := renderConfFor(o, endpoint, run)
	if err != nil {
		return err
	}
	if o.conf == confStdout {
		_, err := os.Stdout.Write(conf)
		return err
	}
	return os.WriteFile(o.conf, conf, 0600)
}

func renderConfFor(o options, endpoint string, run protoRun) ([]byte, error) {
	if isMihomo(o.confType) {
		return renderMihomoConf(o, endpoint, run)
	}
	if run.isMASQUE() {
		return renderMasqueConf(endpoint, run.isH2())
	}
	return []byte(renderConf(o, endpoint, run)), nil
}

const (
	confTypeNative = "native"
)

const (
	confTypeMihomo = "mihomo"
)

const (
	confTypeMihomoJSON = "mihomo-json"
)

var confTypes = []string{confTypeNative, confTypeMihomo, confTypeMihomoJSON}

func isMihomo(confType string) bool {
	return confType == confTypeMihomo || confType == confTypeMihomoJSON
}

const (
	// Overseas only. mihomo queries every resolver in parallel and takes the
	// fastest answer, so a domestic entry here wins by RTT alone — and it answers
	// CDN front domains with an edge that 502s (or, for a plain lookup, hands the
	// query to the local ISP resolver, which is the leak the DNS test reports).
	// Both paths must stay outside the country for a tunnelled session to be
	// private, so the domestic pair is gone rather than merely demoted.
	warpDNSv4 = "8.8.8.8, 1.1.1.1, 1.0.0.1"
)

const (
	warpDNSv6 = "2606:4700:4700::1111, 2606:4700:4700::1001"
)

const (
	mihomoOuterSuffix = " OUTER"
)

const (
	mihomoChainSuffix = "-in-WARP"
)

const (
	// mihomoPsiphonName is the socks5 outbound (and, for clients, the exit).
	mihomoPsiphonName = "Psiphon"
)

const (
	// mihomoBaseGroup is the selector that carries the base protocol's outbound.
	// It is the underlay: Psiphon's own server dials go through it.
	mihomoBaseGroup = "WARP"
)

const (
	// mihomoExitGroup is the selector clients land on (Psiphon's socks5).
	mihomoExitGroup = "PSIPHON"
)

const (
	// OpenVPN exit (V2): one native openvpn outbound chained behind the base
	// protocol. The group and proxy names must differ — mihomo rejects a
	// selector that lists itself ("loop is detected in ProxyGroup").
	mihomoOpenVPNName = "OpenVPN Exit"
)

const (
	mihomoOpenVPNGroup = "OPENVPN"
)

const (
	// Proton exit (V3): one WireGuard outbound to a Proton free server,
	// chained behind the base protocol. Group and proxy names must differ,
	// same as the OpenVPN pair (mihomo rejects a selector that lists itself).
	mihomoProtonName = "Proton VPN Exit"
)

const (
	mihomoProtonGroup = "PROTON"
)

const (
	// openvpnHandshakeTimeout is the outbound's own ceiling. mihomo detaches it
	// from the inbound dial timeout, so a slow public relay still completes the
	// handshake while the first client request has already given up; the
	// connect flow warms the tunnel with retries inside this window.
	//
	// 30s, not 20s: the relays that actually answer are carried through a tunnel
	// and often need 20-28s to link (measured: 2s direct, 5-8s typical, 20s+ on a
	// jittery volunteer line). At 20s those were killed mid-handshake and
	// reported as dead. cfnew (same VPN Gate source, same mihomo outbound) uses
	// 30. openvpnWarmupWindow follows this value automatically, so the connect
	// path waits exactly as long as the outbound is willing to try.
	openvpnHandshakeTimeout = 30
)

const (
	// psiphonUnderlayPortGap is the offset of the dedicated SOCKS inbound that
	// exists only for Psiphon's own dials. Routing that inbound to the base
	// protocol — instead of relying on process detection — is what makes the
	// loop guard deterministic (Psiphon never reaches itself).
	psiphonUnderlayPortGap = 1
)
