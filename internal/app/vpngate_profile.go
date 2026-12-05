package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// vpnGateNode is one VPN Gate relay with its decoded OpenVPN profile.
type vpnGateNode struct {
	HostName     string `json:"host_name"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Proto        string `json:"proto"`
	CountryLong  string `json:"country_long"`
	CountryShort string `json:"country_short"`
	Score        int    `json:"score"`
	Speed        int64  `json:"speed"`
	// PingMS is the API's own measurement (CSV "Ping"), kept as a fallback for
	// nodes the local probe cannot reach.
	PingMS   int    `json:"ping_ms"`
	Sessions int    `json:"sessions"`
	Operator string `json:"operator"`
	// Class is the two-way line classification (residential or datacenter).
	// public-vpn-* is the author's datacenter fleet; every other volunteer
	// relay stays residential unless ip-api proves hosting.
	Class   string `json:"class"`
	Profile string `json:"profile"`
	// LatencyMS is measured locally (through the WARP underlay when the list
	// itself had to be fetched that way); never persisted.
	LatencyMS int64 `json:"-"`
	// MeasuredBps is this client's own connect-time throughput for the relay
	// (vpngate-speeds.json), not the API's self-reported speed. It only ranks
	// candidates; it never excludes one.
	MeasuredBps int64 `json:"-"`
	// ProbeState / ProbeMS come from the MANUAL ping test only:
	// "" = 未检测, "ok" = one real generate_204 round trip through the relay
	// (ProbeMS is its latency), "fail" = it did not answer. No throughput is
	// measured. Session-local on purpose: a pool refresh resets every row to
	// 未检测.
	ProbeState string `json:"-"`
	ProbeMS    int64  `json:"-"`
	// ProbeErr is the short reason a row failed (端口不可达 / 握手超时).
	// A bare 「失败」 left the user unable to tell a dead relay from a slow one.
	ProbeErr string `json:"-"`
}

func (n vpnGateNode) endpoint() string { return net.JoinHostPort(n.IP, strconv.Itoa(n.Port)) }

// id is the stable pick key shared with the settings file, in the same
// country-ip-port shape the Android client uses.
func (n vpnGateNode) id() string {
	return strings.ToLower(n.CountryShort) + "-" + n.IP + "-" + strconv.Itoa(n.Port)
}

// classKey is the class the picker groups and numbers by, and it only ever
// answers 家宽 or 机房. The host prefix is checked first because public-vpn-*
// is the project author's own datacenter fleet; older caches may still carry it
// as "unknown" (ip-api enrichment used to downgrade the offline prior), and
// that host is authoritative either way. Everything not proven hosting is a
// volunteer relay and stays residential - there is no third bucket to show.
func (n vpnGateNode) classKey() string {
	if strings.HasPrefix(strings.ToLower(n.HostName), "public-vpn") {
		return "datacenter"
	}
	if n.Class == "datacenter" {
		return "datacenter"
	}
	return "residential"
}

// classTag is the short node-class label used in slot names (JP家宽01).
func (n vpnGateNode) classTag() string {
	if n.classKey() == "datacenter" {
		return tr("机房")
	}
	return tr("家宽")
}

// classRank is the display order: the residential block first, the datacenter
// fleet second. No class is ever hidden; the rank only decides what is tried
// first.
func (n vpnGateNode) classRank() int {
	if n.classKey() == "residential" {
		return 0
	}
	return 1
}

// hardDCASN is the hard datacenter ASN table. A hit here is conclusive.
var hardDCASN = map[int]bool{
	16509: true, 14618: true, 15169: true, 396982: true, 8075: true,
	13335: true, 14061: true, 20473: true, 63949: true, 16276: true,
	24940: true, 51167: true, 9009: true, 36352: true, 53667: true,
	29802: true, 40676: true, 46844: true, 62240: true,
}

// residentialBrands is the consumer-ISP brand list. A brand hit is strong
// evidence of a residential access line; "telecom"/"broadband" alone is not,
// because carriers and transit providers would be mislabelled.
var residentialBrands = []string{
	"korea telecom", "kt corporation", "sk broadband", "skb-as-kr", "lg u+", "lgu+", "lg uplus",
	"softbank", "kddi", "comcast", "charter", "spectrum", "frontier", "fidium",
	"consolidated communications", "so-net", "sony network communications", "jcom",
	"chubu telecommunications", "commufa", "ctcx", "asahi net", "asahi-net", "ocn",
	"ntt-me", "wakwak", "xephion", "rostelecom", "er-telecom", "wave broadband",
	"cable & wireless panama", "lg powercomm", "powervis", "lg hellovision",
	"hellovision", "cjckn", "cmb kwangju", "biglobe", "plala", "nifty", "@nifty",
	"orange", "etisalat", "arteria", "hawaiian telcom", "tt dotcom", "ttnet",
}

var dcKeywords = []string{
	"hosting", "cloud", "server", "datacenter", "data center", "data-centre", "colocation",
	" vps", "vps ", "dedicated", " idc", "amazon", "google llc", "microsoft", "oracle",
	"digitalocean", "linode", "vultr", "hetzner", "ovh", "contabo", "alibaba", "tencent",
	"cloudflare", "choopa", "leaseweb", "m247", "psychz", "quadranet", "colocrossing",
}

func parseASN(s string) int {
	s = strings.TrimSpace(strings.ToUpper(s))
	if !strings.HasPrefix(s, "AS") {
		return 0
	}
	s = s[2:]
	end := 0
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == 0 {
		return 0
	}
	v, err := strconv.Atoi(s[:end])
	if err != nil {
		return 0
	}
	return v
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// newStackHTTPClient routes ordinary net/http requests through a temporary WARP
// netstack, so ip-api is enriched over the same route that delivered the list.
func newStackHTTPClient(stack *ipStack, timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return stack.tnet.DialContext(ctx, network, addr)
			},
		},
	}
}

// crossCheckClasses asks the second source about every IP the first source
// left as residential, then merges the two verdicts. A datacenter claim from
// EITHER source wins: hosting flags and DC ASNs are strong positive evidence,
// while "residential" is only the absence of such evidence. There is
// deliberately no third bucket - no API answer, timeout or disagreement can
// ever produce 未知. The picker only ever shows 家宽 or 机房.
func crossCheckClasses(ctx context.Context, client *http.Client, nodes []vpnGateNode) {
	ips := make([]string, 0, 64)
	seen := map[string]bool{}
	for i := range nodes {
		if nodes[i].classKey() == "datacenter" || seen[nodes[i].IP] {
			continue
		}
		seen[nodes[i].IP] = true
		ips = append(ips, nodes[i].IP)
	}
	if len(ips) == 0 {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	var mu sync.Mutex
	dcIPs := map[string]bool{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-checkCtx.Done():
				return
			}
			defer func() { <-sem }()
			req, err := http.NewRequestWithContext(checkCtx, http.MethodGet, ipWhoEndpoint+ip, nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			var r ipWhoResult
			if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&r); err != nil || !r.Success {
				return
			}
			blob := strings.ToLower(strings.TrimSpace(r.Connection.ISP + " " + r.Connection.Org))
			if containsAny(blob, dcKeywords) || hardDCASN[r.Connection.ASN] {
				mu.Lock()
				dcIPs[ip] = true
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	// Final normalisation: only two labels survive, whatever either API said.
	for i := range nodes {
		if dcIPs[nodes[i].IP] || strings.HasPrefix(strings.ToLower(nodes[i].HostName), "public-vpn") {
			nodes[i].Class = "datacenter"
		} else if nodes[i].Class != "datacenter" {
			nodes[i].Class = "residential"
		}
	}
}

// ovpnProfile is the subset of OpenVPN directives mihomo's outbound parses. A
// VPN Gate profile always carries its certificates inline.
type ovpnProfile struct {
	Remote        string
	Port          int
	Proto         string
	Dev           string
	Cipher        string
	DataCiphers   []string
	Auth          string
	CA            string
	Cert          string
	Key           string
	TLSAuth       string
	TLSCrypt      string
	TLSCryptV2    string
	KeyDirection  string
	CompLZO       string
	MTU           int
	Ping          int
	PingRestart   int
	RemoteCertTLS string
}

// parseOVPNProfile reads the directives this client renders. Inline <ca>,
// <cert>, <key>, <tls-auth>, <tls-crypt> and <tls-crypt-v2> blocks are kept
// verbatim; file references are ignored because VPN Gate never uses them.
func parseOVPNProfile(raw string) (ovpnProfile, error) {
	var p ovpnProfile
	blocks := map[string]string{}
	var cur string
	var body strings.Builder
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "<") && strings.HasSuffix(line, ">") && !strings.HasPrefix(line, "</") {
			cur = strings.ToLower(strings.Trim(line, "<>"))
			body.Reset()
			continue
		}
		if strings.HasPrefix(line, "</") {
			if cur != "" {
				blocks[cur] = body.String()
			}
			cur = ""
			continue
		}
		if cur != "" {
			body.WriteString(line)
			body.WriteString("\n")
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "remote":
			if len(fields) >= 3 && p.Remote == "" {
				if port, err := strconv.Atoi(fields[2]); err == nil {
					p.Remote, p.Port = fields[1], port
				}
			}
		case "proto":
			if len(fields) >= 2 {
				p.Proto = normalizeOVPNProto(fields[1])
			}
		case "dev":
			if len(fields) >= 2 {
				p.Dev = fields[1]
			}
		case "cipher":
			if len(fields) >= 2 {
				p.Cipher = fields[1]
			}
		case "data-ciphers":
			if len(fields) >= 2 {
				p.DataCiphers = strings.Split(fields[1], ":")
			}
		case "auth":
			if len(fields) >= 2 {
				p.Auth = fields[1]
			}
		case "key-direction":
			if len(fields) >= 2 {
				p.KeyDirection = fields[1]
			}
		case "comp-lzo":
			if len(fields) >= 2 {
				p.CompLZO = fields[1]
			} else {
				p.CompLZO = "yes"
			}
		case "mtu":
			if len(fields) >= 2 {
				p.MTU, _ = strconv.Atoi(fields[1])
			}
		case "ping":
			if len(fields) >= 2 {
				p.Ping, _ = strconv.Atoi(fields[1])
			}
		case "ping-restart":
			if len(fields) >= 2 {
				p.PingRestart, _ = strconv.Atoi(fields[1])
			}
		case "remote-cert-tls":
			if len(fields) >= 2 {
				p.RemoteCertTLS = fields[1]
			}
		}
	}
	p.CA = blocks["ca"]
	p.Cert = blocks["cert"]
	p.Key = blocks["key"]
	p.TLSAuth = blocks["tls-auth"]
	p.TLSCrypt = blocks["tls-crypt"]
	p.TLSCryptV2 = blocks["tls-crypt-v2"]
	if p.Dev == "" {
		p.Dev = "tun"
	}
	if p.Proto == "" {
		p.Proto = "tcp"
	}
	if p.Remote == "" || p.Port <= 0 {
		return p, fmt.Errorf("profile has no remote")
	}
	if p.CA == "" || p.Cert == "" || p.Key == "" {
		return p, fmt.Errorf("profile is missing inline credentials")
	}
	return p, nil
}

func normalizeOVPNProto(v string) string {
	switch strings.ToLower(v) {
	case "tcp", "tcp-client", "tcp4", "tcp6":
		return "tcp"
	case "udp", "udp4", "udp6":
		return "udp"
	}
	return "tcp"
}
