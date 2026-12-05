//go:build windows

package app

import (
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/lxn/walk"
)

// speedText formats a bytes/sec rate for the traffic card.
func speedText(bps int64) string {
	switch {
	case bps >= 1<<20:
		return fmt.Sprintf("%.1f MB/s", float64(bps)/(1<<20))
	case bps >= 1<<10:
		return fmt.Sprintf("%.1f KB/s", float64(bps)/(1<<10))
	default:
		return fmt.Sprintf("%d B/s", bps)
	}
}

// fetchLocalProbe asks a geo endpoint directly (no tunnel) for the machine's
// public IP and where it sits, so the home tiles have a country to show before
// the first connect. Sources in order: Cloudflare meta, then ip-api (its plain
// HTTP endpoint answers where CF's TLS one is unreachable). Each source is
// tried direct AND through the WinINET system proxy, because on exactly the
// networks this client exists for direct egress is what is broken — while the
// user's other tooling already talks through a local proxy.
func fetchLocalProbe() (ip, cc, city string, err error) {
	var lastErr error
	for _, url := range []string{
		"https://speed.cloudflare.com/meta",
		"http://ip-api.com/json/?fields=query,countryCode,country,city&lang=zh-CN",
	} {
		for _, client := range localProbeClients() {
			var r struct {
				// cloudflare meta
				ClientIP string `json:"clientIp"`
				Country  string `json:"country"`
				City     string `json:"city"`
				Colo     struct {
					City string `json:"city"`
				} `json:"colo"`
				// ip-api
				Query       string `json:"query"`
				CountryCode string `json:"countryCode"`
			}
			req, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				lastErr = err
				continue
			}
			// Same as fetchMeta: /meta answers 403 (or {}) without a Referer,
			// so the CF source in this idle probe was always dead and the tile
			// only ever got its country from the ip-api fallback.
			if strings.HasPrefix(url, "https://speed.cloudflare.com") {
				req.Header.Set("Referer", metaReferer)
			}
			resp, err := client.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			body := make([]byte, 8192)
			n, _ := resp.Body.Read(body)
			resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				lastErr = fmt.Errorf("local probe: HTTP %d", resp.StatusCode)
				continue
			}
			if err := json.Unmarshal(body[:n], &r); err != nil {
				lastErr = err
				continue
			}
			ip, cc := r.ClientIP, r.Country
			if ip == "" {
				ip, cc = r.Query, r.CountryCode
			}
			if r.City == "" {
				r.City = r.Colo.City
			}
			if ip == "" {
				lastErr = fmt.Errorf("local probe: no ip in reply")
				continue
			}
			return strings.TrimSpace(ip), cc, r.City, nil
		}
	}
	return "", "", "", lastErr
}

func probeClientFor(proxyURL string) *http.Client {
	probeClientMu.Lock()
	defer probeClientMu.Unlock()
	if c, ok := probeClients[proxyURL]; ok {
		return c
	}
	t := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			t.Proxy = http.ProxyURL(pu)
		}
	}
	c := &http.Client{Timeout: 6 * time.Second, Transport: t}
	probeClients[proxyURL] = c
	return c
}

func localProbeClients() []*http.Client {
	clients := []*http.Client{probeClientFor("")}
	k, err := registry.OpenKey(registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err == nil {
		defer k.Close()
		en, _, _ := k.GetIntegerValue("ProxyEnable")
		srv, _, _ := k.GetStringValue("ProxyServer")
		if en == 1 && srv != "" {
			if !strings.Contains(srv, "://") {
				srv = "http://" + srv
			}
			clients = append(clients, probeClientFor(srv))
		}
	}
	return clients
}

// directLatency times a plain TCP handshake: the idle-state stand-in for the
// tunnel delay the status loop measures through mihomo. AliDNS first (it
// answers where international anycast is filtered), then 1.1.1.1.
func directLatency() int64 {
	for _, addr := range []string{"223.5.5.5:443", "1.1.1.1:443"} {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			continue
		}
		_ = conn.Close()
		return time.Since(start).Milliseconds()
	}
	return 0
}

// localLanIP returns the machine's LAN address (UDP connect does not send a
// packet, it just resolves the outbound route).
// virtualAdapterMarkers are name fragments of adapters that exist only inside
// this machine: Docker/WSL/Hyper-V vEthernet, VMware, VirtualBox, VPN taps. A
// phone on the same Wi-Fi cannot route to any of them, so picking one makes
// "LAN sharing" look broken while the port really is listening on 0.0.0.0.
var virtualAdapterMarkers = []string{
	"vethernet", "virtual", "vmware", "virtualbox", "hyper-v", "docker",
	"wsl", "loopback", "tap-", "tun", "tailscale", "zerotier", "wireguard",
	"clash", "mihomo", "npcap", "vpn", "teredo", "isatap", "6to4",
}

func isVirtualAdapterName(name string) bool {
	low := strings.ToLower(name)
	for _, m := range virtualAdapterMarkers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

// lanScore ranks an IPv4 address as "what another device on this network should
// dial". 192.168/16 is the home-router default and wins; 10/8 is the corporate
// equivalent; 172.16/12 is deliberately last because Docker and WSL both live
// there and a stale container network otherwise wins over the real adapter.
func lanScore(ip net.IP) int {
	ip4 := ip.To4()
	if ip4 == nil {
		return -1
	}
	switch {
	case ip4[0] == 192 && ip4[1] == 168:
		return 100
	case ip4[0] == 10:
		return 90
	case ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31:
		return 10
	case ip4[0] == 169 && ip4[1] == 254:
		return -1 // APIPA: no DHCP lease, useless
	default:
		return 50
	}
}

// localLanIP returns the address other devices on the same network should use.
//
// The UDP-dial trick alone is not enough: with Docker, WSL or Hyper-V installed
// the kernel may answer with a vEthernet address (172.17.x.x) that no phone can
// reach. That is exactly how "the port is listening but the phone cannot
// connect" happens, and it also put a 172.x address on the home page where the
// user expects their real 192.168.x one.
func localLanIP() string {
	best, bestScore := "", -1
	if ifaces, err := net.Interfaces(); err == nil {
		for _, ifi := range ifaces {
			if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
				continue
			}
			if isVirtualAdapterName(ifi.Name) {
				continue
			}
			addrs, aerr := ifi.Addrs()
			if aerr != nil {
				continue
			}
			for _, a := range addrs {
				ipn, ok := a.(*net.IPNet)
				if !ok || !ipn.IP.IsGlobalUnicast() || ipn.IP.IsLinkLocalUnicast() {
					continue
				}
				if s := lanScore(ipn.IP); s > bestScore {
					best, bestScore = ipn.IP.To4().String(), s
				}
			}
		}
	}
	if best != "" {
		return best
	}
	// No physical adapter answered: fall back to whatever route the kernel
	// would take, so a machine with only a virtual adapter still shows
	// something rather than an empty tile.
	conn, err := net.DialTimeout("udp", "8.8.8.8:80", time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.IP.String()
	}
	return ""
}

// displayIP is what the home IP tile shows: the tunnel's exit once connected,
// the machine's own LAN address before that. While connected an empty exit IP
// must stay empty rather than fall back to the LAN address - showing the
// machine's own IP on a live tunnel is worse than showing a pending dash.
func (u *natUI) displayIP() string {
	if u.m.connected {
		return strings.TrimSpace(u.m.status.ExitIP)
	}
	if u.m.localLan != "" {
		return u.m.localLan
	}
	return u.m.localIP
}

// displayGeo is the country/city pair under the IP: exit geo when connected,
// the machine's public-IP geo while idle. An OpenVPN session prefers the relay
// node's own country over the stored one: the node is what the user picked and
// what the exit IP belongs to, while the stored geo can still name the WARP
// carrier until the next probe corrects it.
func (u *natUI) displayGeo() (cc, city string) {
	if u.m.connected {
		// The Proton entry carries its own exit country; prefer it over the
		// stored geo for the same reason as the OpenVPN relay above.
		if u.m.status.ProtonMode && u.m.status.ProtonNode != nil {
			if ncc := strings.ToUpper(strings.TrimSpace(u.m.status.ProtonNode.ExitCountry)); ncc != "" {
				return ncc, u.m.status.NodeCity
			}
		}
		if u.m.status.OpenVPNMode && u.m.status.OpenVPNNode != nil {
			if ncc := strings.ToUpper(strings.TrimSpace(u.m.status.OpenVPNNode.CountryShort)); ncc != "" {
				return ncc, u.m.status.NodeCity
			}
		}
		return u.m.status.Country, u.m.status.NodeCity
	}
	return u.m.localCC, u.m.localCity
}

// drawFlag paints a small flag chip for an ISO alpha-2 code with plain canvas
// fills: stripes and a glyph approximate every flag traffic can realistically
// exit through; unknown codes get a neutral chip with the code itself.
func (u *natUI) drawFlag(c *walk.Canvas, x, y, w, h float64, cc string) {
	if cc == "" {
		return
	}
	white := rx(255, 255, 255)
	stripes := func(cols ...walk.Color) { // horizontal bands
		sh := h / float64(len(cols))
		for i, col := range cols {
			u.fillRect(c, col, u.r(x, y+float64(i)*sh, w, sh+0.5))
		}
	}
	vstripes := func(cols ...walk.Color) { // vertical bands
		sw := w / float64(len(cols))
		for i, col := range cols {
			u.fillRect(c, col, u.r(x+float64(i)*sw, y, sw+0.5, h))
		}
	}
	disc := func(col walk.Color, dx, dy, dw, dh float64) {
		b := u.brush(col)
		_ = c.FillEllipsePixels(b, u.r(x+dx*w, y+dy*h, dw*w, dh*h))
		b.Dispose()
	}
	star := func(col walk.Color, fx float64) {
		u.textC(c, "★", u.f.f8, col, u.r(x+fx*w, y+2, w*0.45, h-4))
	}
	// starAt draws a five-pointed star as a body disc plus five thick rays.
	// A ★ glyph at this size is a smudge, and GDI+ here has no polygon fill, so
	// this is the smallest shape that still reads as "star" on a 40px flag —
	// which is what the PRC flag needs five of, not one.
	starAt := func(col walk.Color, cx, cy, r float64) {
		u.circleFill(c, col, cx, cy, r*0.40)
		for i := 0; i < 5; i++ {
			ang := -math.Pi/2 + float64(i)*2*math.Pi/5
			cs, sn := math.Cos(ang), math.Sin(ang)
			u.thickLine(c, col, cx+cs*r*0.30, cy+sn*r*0.30, cx+cs*r, cy+sn*r, r*0.45)
		}
	}
	switch cc {
	case "CN":
		// 五星红旗: one large star and four small ones on the arc that points at
		// it, in the flag's own 30x20 unit grid.
		u.fillRect(c, rx(238, 28, 37), u.r(x, y, w, h))
		u64 := w / 30
		yellow := rx(255, 222, 0)
		starAt(yellow, x+5*u64, y+5*u64, 3*u64)
		for _, p := range [][2]float64{{10, 2}, {12, 4}, {12, 7}, {10, 9}} {
			starAt(yellow, x+p[0]*u64, y+p[1]*u64, 1.1*u64)
		}
	case "SG":
		stripes(rx(239, 51, 64), white)
		star(rx(255, 222, 0), 0.05)
	case "US":
		for i := 0; i < 7; i++ {
			col := rx(178, 34, 52)
			if i%2 == 1 {
				col = white
			}
			u.fillRect(c, col, u.r(x, y+float64(i)*h/7, w, h/7+0.5))
		}
		u.fillRect(c, rx(60, 59, 110), u.r(x, y, w*0.42, h*0.55))
	case "JP":
		u.fillRect(c, white, u.r(x, y, w, h))
		disc(rx(188, 0, 45), 0.26, 0.22, 0.44, 0.56)
	case "DE":
		stripes(rx(0, 0, 0), rx(221, 0, 0), rx(255, 206, 0))
	case "FR":
		vstripes(rx(0, 35, 149), white, rx(237, 41, 57))
	case "IT":
		vstripes(rx(0, 146, 70), white, rx(206, 43, 55))
	case "NL":
		stripes(rx(174, 28, 40), white, rx(33, 70, 139))
	case "RU":
		stripes(white, rx(0, 57, 166), rx(213, 43, 30))
	case "GB":
		u.fillRect(c, rx(1, 33, 105), u.r(x, y, w, h))
		u.fillRect(c, white, u.r(x, y+h*0.4, w, h*0.2))
		u.fillRect(c, white, u.r(x+w*0.4, y, w*0.2, h))
		u.fillRect(c, rx(200, 16, 46), u.r(x, y+h*0.44, w, h*0.12))
		u.fillRect(c, rx(200, 16, 46), u.r(x+w*0.44, y, w*0.12, h))
	case "KR":
		u.fillRect(c, white, u.r(x, y, w, h))
		disc(rx(205, 46, 58), 0.25, 0.28, 0.34, 0.34)
		disc(rx(0, 71, 160), 0.25, 0.42, 0.34, 0.34)
	case "HK":
		u.fillRect(c, rx(222, 41, 16), u.r(x, y, w, h))
		star(white, 0.28)
	case "TW":
		u.fillRect(c, rx(254, 0, 0), u.r(x, y, w, h))
		u.fillRect(c, rx(0, 0, 149), u.r(x, y, w*0.5, h*0.5))
		star(white, 0.05)
	case "IN":
		stripes(rx(255, 153, 51), white, rx(19, 136, 8))
		disc(rx(0, 0, 128), 0.35, 0.3, 0.3, 0.4)
	case "BR":
		u.fillRect(c, rx(0, 156, 59), u.r(x, y, w, h))
		disc(rx(255, 223, 0), 0.15, 0.15, 0.7, 0.7)
		disc(rx(0, 39, 118), 0.3, 0.32, 0.4, 0.36)
	case "CA":
		u.fillRect(c, white, u.r(x, y, w, h))
		u.fillRect(c, rx(216, 6, 33), u.r(x, y, w*0.25, h))
		u.fillRect(c, rx(216, 6, 33), u.r(x+w*0.75, y, w*0.25, h))
		star(rx(216, 6, 33), 0.3)
	case "SE":
		u.fillRect(c, rx(0, 106, 167), u.r(x, y, w, h))
		u.fillRect(c, rx(252, 204, 2), u.r(x+w*0.25, y, w*0.14, h))
		u.fillRect(c, rx(252, 204, 2), u.r(x, y+h*0.42, w, h*0.16))
	case "CH":
		u.fillRect(c, rx(218, 41, 28), u.r(x, y, w, h))
		u.fillRect(c, white, u.r(x+w*0.42, y+h*0.15, w*0.16, h*0.7))
		u.fillRect(c, white, u.r(x+w*0.15, y+h*0.42, w*0.7, h*0.16))
	case "ES":
		u.fillRect(c, rx(170, 21, 27), u.r(x, y, w, h*0.25))
		u.fillRect(c, rx(241, 191, 0), u.r(x, y+h*0.25, w, h*0.5))
		u.fillRect(c, rx(170, 21, 27), u.r(x, y+h*0.75, w, h*0.25))
	case "MX":
		vstripes(rx(0, 104, 71), white, rx(206, 17, 38))
	case "VN":
		u.fillRect(c, rx(218, 37, 29), u.r(x, y, w, h))
		star(rx(255, 205, 0), 0.28)
	case "TH":
		u.fillRect(c, rx(165, 25, 49), u.r(x, y, w, h*0.15))
		u.fillRect(c, white, u.r(x, y+h*0.15, w, h*0.15))
		u.fillRect(c, rx(45, 42, 74), u.r(x, y+h*0.3, w, h*0.4))
		u.fillRect(c, white, u.r(x, y+h*0.7, w, h*0.15))
		u.fillRect(c, rx(165, 25, 49), u.r(x, y+h*0.85, w, h*0.15))
	case "AE":
		u.fillRect(c, rx(0, 129, 63), u.r(x, y, w, h))
		u.fillRect(c, white, u.r(x+w*0.25, y+h/3, w*0.75, h/3+0.5))
		u.fillRect(c, rx(0, 0, 0), u.r(x+w*0.25, y+2*h/3, w*0.75, h/3+0.5))
		u.fillRect(c, rx(239, 51, 64), u.r(x, y, w*0.25, h))
	case "TR":
		u.fillRect(c, rx(227, 10, 23), u.r(x, y, w, h))
		disc(white, 0.15, 0.25, 0.3, 0.5)
		disc(rx(227, 10, 23), 0.22, 0.28, 0.3, 0.44)
		star(white, 0.5)
	case "AU", "NZ":
		u.fillRect(c, rx(1, 33, 105), u.r(x, y, w, h))
		u.fillRect(c, white, u.r(x, y+h*0.18, w*0.45, h*0.14))
		u.fillRect(c, white, u.r(x+w*0.16, y, w*0.14, h*0.55))
		u.fillRect(c, rx(200, 16, 46), u.r(x+w*0.19, y, w*0.08, h*0.55))
		u.fillRect(c, rx(200, 16, 46), u.r(x, y+h*0.21, w*0.45, h*0.08))
		if cc == "AU" {
			star(white, 0.55)
		} else {
			star(rx(200, 16, 46), 0.55)
		}
	case "ID":
		u.fillRect(c, rx(206, 17, 38), u.r(x, y, w, h*0.5))
		u.fillRect(c, white, u.r(x, y+h*0.5, w, h*0.5))
	case "MY":
		for i := 0; i < 7; i++ {
			col := rx(255, 0, 0)
			if i%2 == 1 {
				col = white
			}
			u.fillRect(c, col, u.r(x, y+float64(i)*h/7, w, h/7+0.5))
		}
		u.fillRect(c, rx(1, 0, 102), u.r(x, y, w*0.4, h*0.55))
		star(rx(255, 222, 0), 0.02)
	case "PH":
		u.fillRect(c, rx(0, 56, 168), u.r(x, y, w, h*0.5))
		u.fillRect(c, rx(206, 17, 38), u.r(x, y+h*0.5, w, h*0.5))
		disc(white, 0.05, 0.3, 0.35, 0.4)
	default:
		u.fillRound(c, th.chip, u.r(x, y, w, h), 2)
		u.textC(c, cc, u.f.f8, th.dim, u.r(x, y, w, h))
	}
	u.strokeRound(c, th.line, u.r(x, y, w, h), 2)
}

// parseCoreLine maps one mihomo logfmt line (time="..." level=... msg="...")
// to a log level and a clean message for the log panel.
func parseCoreLine(line string) (int, string) {
	lv := 0
	switch extractLogfmt(line, "level") {
	case "warning", "warn":
		lv = 1
	case "error", "fatal":
		lv = 2
	}
	if msg := extractLogfmt(line, "msg"); msg != "" {
		return lv, msg
	}
	return lv, line
}

// extractLogfmt pulls the value of key from a logfmt line. Values are quoted
// (msg="...") or bare words (level=info).
func extractLogfmt(line, key string) string {
	i := strings.Index(line, key+"=")
	if i < 0 {
		return ""
	}
	rest := line[i+len(key)+1:]
	if !strings.HasPrefix(rest, `"`) {
		if j := strings.IndexByte(rest, ' '); j >= 0 {
			rest = rest[:j]
		}
		return rest
	}
	rest = rest[1:]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return rest
}

// coloCountry maps a Cloudflare colo code (metro IATA) to its ISO country,
// so the endpoint list and status tiles can show a flag next to it.
var coloCountry = map[string]string{
	// United States
	"LAX": "US", "SEA": "US", "SJC": "US", "SFO": "US", "DFW": "US",
	"IAD": "US", "EWR": "US", "JFK": "US", "ORD": "US", "MIA": "US",
	"ATL": "US", "BOS": "US", "PHX": "US", "DEN": "US", "LAS": "US",
	"PDX": "US", "MCI": "US", "SLC": "US", "DTW": "US", "MSP": "US",
	"CLT": "US", "BNA": "US", "PIT": "US", "CLE": "US", "IND": "US",
	"CMH": "US", "RDU": "US", "TPA": "US", "AUS": "US", "SAT": "US",
	// Canada
	"YYZ": "CA", "YVR": "CA", "YOW": "CA", "YUL": "CA", "YYC": "CA",
	// Latin America
	"GRU": "BR", "GIG": "BR", "POA": "BR", "CWB": "BR", "BOG": "CO",
	"LIM": "PE", "SCL": "CL", "EZE": "AR", "MEX": "MX", "QRO": "MX",
	"CCS": "VE", "SJO": "CR", "PTY": "PA",
	// Europe
	"LHR": "GB", "MAN": "GB", "EDI": "GB", "AMS": "NL", "FRA": "DE",
	"MUC": "DE", "DUS": "DE", "HAM": "DE", "BER": "DE", "CDG": "FR",
	"MRS": "FR", "LYS": "FR", "MXP": "IT", "FCO": "IT", "MAD": "ES",
	"BCN": "ES", "ARN": "SE", "CPH": "DK", "OSL": "NO", "HEL": "FI",
	"WAW": "PL", "VIE": "AT", "ZRH": "CH", "GVA": "CH", "BRU": "BE",
	"LIS": "PT", "PRG": "CZ", "BUD": "HU", "OTP": "RO", "SOF": "BG",
	"ATH": "GR", "DUB": "IE", "LUX": "LU", "KEF": "IS",
	// Middle East / Africa
	"DXB": "AE", "FJR": "AE", "DOH": "QA", "KWI": "KW", "RUH": "SA",
	"TLV": "IL", "IST": "TR", "JNB": "ZA", "CPT": "ZA", "NBO": "KE",
	"LOS": "NG", "CAI": "EG", "CMN": "MA",
	// Asia-Pacific
	"SIN": "SG", "HKG": "HK", "NRT": "JP", "KIX": "JP", "ICN": "KR",
	"TPE": "TW", "BOM": "IN", "DEL": "IN", "MAA": "IN", "BLR": "IN",
	"BKK": "TH", "SGN": "VN", "HAN": "VN", "MNL": "PH", "CGK": "ID",
	"DPS": "ID", "KUL": "MY", "PEN": "MY", "SYD": "AU", "MEL": "AU",
	"PER": "AU", "BNE": "AU", "AKL": "NZ", "WLG": "NZ",
	// CIS
	"SVO": "RU", "LED": "RU", "ALA": "KZ", "TAS": "UZ", "KBP": "UA",
	"MSQ": "BY",
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

func latencyText(ms int64) string {
	if ms <= 0 {
		return "—"
	}
	return strconv.FormatInt(ms, 10) + "ms"
}

func sizeText(b int64) string {
	if b >= 1<<20 {
		return strconv.FormatFloat(float64(b)/(1<<20), 'f', 1, 64) + " MB"
	}
	return strconv.FormatInt(b/1024, 10) + " KB"
}
