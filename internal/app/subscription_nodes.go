package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// nameCountryWords maps the country words subscriptions actually put in node
// names to an ISO alpha-2 code. Chinese first (the CN providers label nodes
// this way), English second.
var nameCountryWords = map[string]string{
	"美国": "US", "香港": "HK", "台湾": "TW", "日本": "JP", "新加坡": "SG",
	"韩国": "KR", "德国": "DE", "英国": "GB", "法国": "FR", "荷兰": "NL",
	"俄罗斯": "RU", "加拿大": "CA", "澳大利亚": "AU", "澳洲": "AU", "印度": "IN",
	"土耳其": "TR", "阿联酋": "AE", "越南": "VN", "泰国": "TH", "马来": "MY",
	"马来西亚": "MY", "印尼": "ID", "菲律宾": "PH", "巴西": "BR", "阿根廷": "AR",
	"墨西哥": "MX", "瑞士": "CH", "瑞典": "SE", "挪威": "NO", "芬兰": "FI",
	"丹麦": "DK", "波兰": "PL", "西班牙": "ES", "意大利": "IT", "葡萄牙": "PT",
	"爱尔兰": "IE", "奥地利": "AT", "比利时": "BE", "乌克兰": "UA", "以色列": "IL",
	"南非": "ZA", "埃及": "EG", "沙特": "SA", "哈萨克": "KZ", "澳门": "MO",
	"蒙古": "MN", "巴基斯坦": "PK", "柬埔寨": "KH", "缅甸": "MM", "尼泊尔": "NP",
	"斯里兰卡": "LK", "孟加拉": "BD", "捷克": "CZ", "希腊": "GR", "匈牙利": "HU",
	"罗马尼亚": "RO", "保加利亚": "BG", "克罗地亚": "HR", "塞尔维亚": "RS",
	"智利": "CL", "哥伦比亚": "CO", "秘鲁": "PE", "新西兰": "NZ", "伊朗": "IR",
	"伊拉克": "IQ", "卡塔尔": "QA", "科威特": "KW", "阿曼": "OM", "约旦": "JO",
	"亚美尼亚": "AM", "格鲁吉亚": "GE", "阿塞拜疆": "AZ", "白俄罗斯": "BY",
	"斯洛伐克": "SK", "斯洛文尼亚": "SI", "立陶宛": "LT", "拉脱维亚": "LV",
	"爱沙尼亚": "EE", "美国西部": "US", "美国东部": "US", "中国": "CN",
}

// nameCountryCodes is the allowlist for the "US-443-WS" prefix form. It is a
// list, not any two letters: "443-WS-TLS" contains WS (Samoa), "CF" and "CDN"
// are infrastructure words, and guessing from those would paint wrong flags.
var nameCountryCodes = map[string]bool{
	"US": true, "HK": true, "TW": true, "JP": true, "SG": true, "KR": true,
	"DE": true, "GB": true, "UK": true, "FR": true, "NL": true, "RU": true,
	"CA": true, "AU": true, "IN": true, "TR": true, "AE": true, "VN": true,
	"TH": true, "MY": true, "ID": true, "PH": true, "BR": true, "AR": true,
	"MX": true, "CH": true, "SE": true, "NO": true, "FI": true, "DK": true,
	"PL": true, "ES": true, "IT": true, "PT": true, "IE": true, "AT": true,
	"BE": true, "UA": true, "IL": true, "ZA": true, "EG": true, "SA": true,
	"KZ": true, "MO": true, "MN": true, "PK": true, "KH": true, "MM": true,
	"NP": true, "LK": true, "BD": true, "CZ": true, "GR": true, "HU": true,
	"RO": true, "BG": true, "HR": true, "RS": true, "CL": true, "CO": true,
	"PE": true, "NZ": true, "IR": true, "IQ": true, "QA": true, "KW": true,
	"OM": true, "JO": true, "AM": true, "GE": true, "AZ": true, "BY": true,
	"SK": true, "SI": true, "LT": true, "LV": true, "EE": true, "CN": true,
	"IS": true, "LU": true, "MT": true, "CY": true, "PR": true, "GU": true,
}

// stripFlagEmoji removes regional-indicator flag emoji from a name and returns
// the first country they encode. Subscriptions that render "🇺🇸 US-443-WS" put
// the country there; keeping the emoji would also paint a tofu box in the
// card, because the list draws its own flag chip.
func stripFlagEmoji(s string) (clean, cc string) {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r >= 0x1F1E6 && r <= 0x1F1FF && i+1 < len(runes) &&
			runes[i+1] >= 0x1F1E6 && runes[i+1] <= 0x1F1FF {
			if cc == "" {
				cc = string([]rune{'A' + (r - 0x1F1E6), 'A' + (runes[i+1] - 0x1F1E6)})
			}
			i++
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String()), cc
}

// countryFromName derives the country a node name advertises: flag emoji first,
// then a leading ISO code ("US-443-WS-TLS"), then a country word ("美国节点").
// It returns "" when the name says nothing — a neutral card beats a wrong flag.
func countryFromName(raw string) string {
	_, cc := stripFlagEmoji(raw)
	if cc != "" {
		if nameCountryCodes[cc] {
			return cc
		}
		return ""
	}
	// Leading / bracketed two-letter code, e.g. "US-443", "[SG] 节点", "jp01".
	upper := strings.ToUpper(raw)
	for _, sep := range []string{"-", "_", " ", "|", "]", "】", "·"} {
		if idx := strings.Index(upper, sep); idx == 2 && nameCountryCodes[upper[:2]] {
			return upper[:2]
		}
	}
	if len(upper) >= 2 && nameCountryCodes[upper[:2]] {
		// "JP01" / "SG443": a code glued to a digit is still a country tag.
		if len(upper) > 2 && upper[2] >= '0' && upper[2] <= '9' {
			return upper[:2]
		}
	}
	for word, code := range nameCountryWords {
		if strings.Contains(raw, word) {
			return code
		}
	}
	return ""
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if n < 1 {
		n = 1
	}
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// SafeProxyName 生成一个 YAML 安全、去重、避开保留名的节点名。
//
// prefix is empty for subscription imports: the name the provider shipped is
// what the user sees in every other Clash client, and a "SUB-" prefix on all
// 100+ nodes made the list unreadable.
func SafeProxyName(prefix, raw string, used map[string]bool) string {
	if used == nil {
		used = map[string]bool{}
	}
	base := sanitizeName(raw)
	if base == "" {
		base = "Node"
	}
	const maxLen = 48
	p := []rune(prefix)
	// 预留 "-NN" 去重后缀的空间
	room := maxLen - len(p) - 4
	if room < 1 {
		room = 1
	}
	base = truncateRunes(base, room)
	candidate := prefix + base
	if isReserved(candidate) || used[candidate] {
		for i := 2; ; i++ {
			suffix := "-" + strconv.Itoa(i)
			avail := maxLen - len(p) - len([]rune(suffix))
			nc := prefix + truncateRunes(base, avail) + suffix
			if !isReserved(nc) && !used[nc] {
				candidate = nc
				break
			}
		}
	}
	used[candidate] = true
	return candidate
}

// isBlockedIP 拒绝内网/回环/链路本地/未指定地址。
func isBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsPrivate() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 0/8、10/8、127/8、172.16/12、192.168/16、169.254/16
		if ip4[0] == 0 || ip4[0] == 10 || ip4[0] == 127 {
			return true
		}
		if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
			return true
		}
		if ip4[0] == 192 && ip4[1] == 168 {
			return true
		}
		if ip4[0] == 169 && ip4[1] == 254 {
			return true
		}
	}
	return false
}

func checkHostSafe(ctx context.Context, host string) error {
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("fetch subscription: resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("fetch subscription: no ip for %q", host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip.IP) {
			return fmt.Errorf("fetch subscription: host %q resolves to blocked address %s", host, ip.IP)
		}
	}
	return nil
}

func fragmentName(u *url.URL) string {
	return u.Fragment // url.Parse 已做百分号解码
}

func setServerPort(fields map[string]any, u *url.URL) {
	if h := u.Hostname(); h != "" {
		putField(fields, "server", h, false)
	}
	if p := u.Port(); p != "" {
		putField(fields, "port", p, true)
	}
}

func copyQuery(fields map[string]any, q url.Values) {
	for k, vs := range q {
		if len(vs) == 0 {
			continue
		}
		v := vs[0]
		nk := normKey(k)
		switch nk {
		case "encryption": // vless 固定 none，忽略
			continue
		case "security":
			sec := strings.ToLower(v)
			if sec != "none" && sec != "" {
				putFieldN(fields, "tls", true, false)
			}
			continue
		case "sni", "peer":
			putFieldN(fields, "servername", v, true)
			putFieldN(fields, "sni", v, true)
			continue
		}
		target := nk
		if a, ok := queryKeyAliases[nk]; ok {
			target = a
		}
		putFieldN(fields, target, v, true)
	}
}

func parseUserinfo(sp *ProxySpec, u *url.URL) {
	if u.User == nil {
		return
	}
	user := u.User.Username()
	pass, _ := u.User.Password()
	switch sp.Type {
	case "vless":
		putField(sp.Fields, "uuid", user, false)
	case "trojan", "hysteria2":
		putField(sp.Fields, "password", user, false)
	case "tuic":
		putField(sp.Fields, "uuid", user, false)
		if pass != "" {
			putField(sp.Fields, "password", pass, false)
		}
	case "wireguard":
		putField(sp.Fields, "private-key", user, false)
	case "socks5", "http":
		putField(sp.Fields, "username", user, false)
		if pass != "" {
			putField(sp.Fields, "password", pass, false)
		}
	}
}

func parseHierarchical(sp *ProxySpec, u *url.URL) error {
	sp.Name = fragmentName(u)
	setServerPort(sp.Fields, u)
	copyQuery(sp.Fields, u.Query())
	normalizeTransport(sp.Fields)
	parseUserinfo(sp, u)
	return nil
}

// normalizeTransport folds the flat query keys into the nested options mihomo
// actually reads.
//
// A vless://…?type=ws&path=/ws&host=cdn.example link used to come out as
//
//	network: ws
//	path: /ws
//	host: cdn.example
//
// mihomo ignores the last two — it only reads ws-opts.path and
// ws-opts.headers.Host — so the WebSocket upgrade never happens and every probe
// ends in "502 Bad Gateway" or a timeout, while v2rayN and Clash clients (which
// map the flat keys themselves) connect fine. That is exactly the report:
// "same subscription works everywhere else, 0/N here".
func normalizeTransport(fields map[string]any) {
	netw := strings.ToLower(strings.TrimSpace(fieldString(fields["network"])))
	switch netw {
	case "ws", "websocket":
		path := fieldString(fields["path"])
		host := fieldString(fields["host"])
		if path == "" && host == "" {
			return
		}
		opts, _ := fields["ws-opts"].(map[string]any)
		if opts == nil {
			opts = map[string]any{}
		}
		if path != "" {
			if _, ok := opts["path"]; !ok {
				opts["path"] = path
			}
		}
		if host != "" {
			headers, _ := opts["headers"].(map[string]any)
			if headers == nil {
				headers = map[string]any{}
			}
			if _, ok := headers["Host"]; !ok {
				headers["Host"] = host
			}
			opts["headers"] = headers
		}
		fields["ws-opts"] = opts
		delete(fields, "path")
		delete(fields, "host")
	case "grpc":
		svc := fieldString(fields["grpc-service-name"])
		if svc == "" {
			return
		}
		opts, _ := fields["grpc-opts"].(map[string]any)
		if opts == nil {
			opts = map[string]any{}
		}
		if _, ok := opts["grpc-service-name"]; !ok {
			opts["grpc-service-name"] = svc
		}
		fields["grpc-opts"] = opts
		delete(fields, "grpc-service-name")
	case "h2", "http":
		path := fieldString(fields["path"])
		host := fieldString(fields["host"])
		if path == "" && host == "" {
			return
		}
		opts, _ := fields["h2-opts"].(map[string]any)
		if opts == nil {
			opts = map[string]any{}
		}
		if path != "" {
			if _, ok := opts["path"]; !ok {
				opts["path"] = path
			}
		}
		if host != "" {
			if _, ok := opts["host"]; !ok {
				opts["host"] = []any{host}
			}
		}
		fields["h2-opts"] = opts
		delete(fields, "path")
		delete(fields, "host")
	}
}

func fieldString(v any) string {
	s, _ := v.(string)
	return s
}

// opaquePayload 取 scheme:// 之后、? 或 # 之前的部分（用于 base64 整体编码的链接）。
func opaquePayload(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "?#"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

func parsePlugin(sp *ProxySpec, p string) {
	seg := strings.Split(p, ";")
	putField(sp.Fields, "plugin", seg[0], false)
	if len(seg) > 1 {
		opts := map[string]any{}
		for _, kv := range seg[1:] {
			if i := strings.IndexByte(kv, '='); i > 0 {
				opts[kv[:i]] = kv[i+1:]
			}
		}
		if len(opts) > 0 {
			sp.Fields["plugin-opts"] = normalizeValue(opts)
		}
	}
}

func parseSS(sp *ProxySpec, raw string, u *url.URL) error {
	sp.Name = fragmentName(u)
	q := u.Query()
	copyQuery(sp.Fields, q)
	if p := q.Get("plugin"); p != "" {
		parsePlugin(sp, p)
	}

	if u.User != nil {
		// SIP002: ss://base64(method:password)@host:port
		user := u.User.Username()
		pass, hasPass := u.User.Password()
		var method, password string
		switch {
		case hasPass: // 明文 method:password
			method, password = user, pass
		default:
			dec, e := decodeB64(user)
			if e == nil && strings.Contains(string(dec), ":") {
				parts := strings.SplitN(string(dec), ":", 2)
				method, password = parts[0], parts[1]
			} else if parts := strings.SplitN(user, ":", 2); len(parts) == 2 {
				method, password = parts[0], parts[1]
			} else {
				method = user
			}
		}
		putField(sp.Fields, "cipher", method, false)
		putField(sp.Fields, "password", password, false)
		setServerPort(sp.Fields, u)
		return nil
	}

	// 旧式: ss://base64(method:password@host:port)
	pl := opaquePayload(raw)
	if u.RawQuery != "" { // 有些实现把 / 当作 query 前的分隔
		pl = strings.TrimSuffix(pl, "/")
	}
	dec, err := decodeB64(pl)
	if err != nil {
		return err
	}
	at := strings.LastIndex(string(dec), "@")
	if at < 0 {
		return fmt.Errorf("bad ss payload: missing @")
	}
	cred, dest := string(dec)[:at], string(dec)[at+1:]
	parts := strings.SplitN(cred, ":", 2)
	if len(parts) != 2 {
		return fmt.Errorf("bad ss credential")
	}
	putField(sp.Fields, "cipher", parts[0], false)
	putField(sp.Fields, "password", parts[1], false)
	host, port, e := net.SplitHostPort(dest)
	if e != nil {
		if i := strings.LastIndexByte(dest, ':'); i > 0 {
			host, port = dest[:i], dest[i+1:]
		} else {
			return fmt.Errorf("bad ss server")
		}
	}
	putField(sp.Fields, "server", host, false)
	putField(sp.Fields, "port", port, true)
	return nil
}

func parseSSR(sp *ProxySpec, raw string, u *url.URL) error {
	pl := opaquePayload(raw)
	dec, err := decodeB64(pl)
	if err != nil {
		return err
	}
	text := string(dec)
	var mainPart, params string
	if i := strings.Index(text, "/?"); i >= 0 {
		mainPart, params = text[:i], text[i+2:]
	} else {
		mainPart = text
	}
	remarks := ""
	if params != "" {
		pq, _ := url.ParseQuery(params)
		if v := pq.Get("obfsparam"); v != "" {
			if d, e := decodeB64(v); e == nil {
				v = string(d)
			}
			putField(sp.Fields, "obfs-param", v, false)
		}
		if v := pq.Get("protoparam"); v != "" {
			if d, e := decodeB64(v); e == nil {
				v = string(d)
			}
			putField(sp.Fields, "protocol-param", v, false)
		}
		if v := pq.Get("remarks"); v != "" {
			if d, e := decodeB64(v); e == nil {
				remarks = string(d)
			} else {
				remarks = v
			}
		}
	}
	sp.Name = remarks
	if sp.Name == "" {
		sp.Name = fragmentName(u)
	}
	parts := strings.Split(mainPart, ":")
	if len(parts) < 6 {
		return fmt.Errorf("bad ssr payload")
	}
	n := len(parts)
	server := strings.Join(parts[:n-5], ":")
	port := parts[n-5]
	protocol := parts[n-4]
	cipher := parts[n-3]
	obfs := parts[n-2]
	passb64 := parts[n-1]
	password := passb64
	if d, e := decodeB64(passb64); e == nil {
		password = string(d)
	}
	putField(sp.Fields, "server", server, false)
	putField(sp.Fields, "port", port, true)
	putField(sp.Fields, "protocol", protocol, false)
	putField(sp.Fields, "cipher", cipher, false)
	putField(sp.Fields, "obfs", obfs, false)
	putField(sp.Fields, "password", password, false)
	return nil
}

func vmessFromJSON(sp *ProxySpec, m map[string]any) string {
	name := ""
	for k, v := range m {
		nk := normKey(k)
		if nk == "ps" {
			name = toStr(v)
			continue
		}
		if nk == "tls" {
			b := false
			switch vv := v.(type) {
			case bool:
				b = vv
			case string:
				b = vv == "tls" || vv == "true" || vv == "1"
			case float64:
				b = vv != 0
			}
			putFieldN(sp.Fields, "tls", b, false)
			continue
		}
		target := k
		if a, ok := vmessJSONAliases[nk]; ok {
			if a == "" {
				continue
			}
			target = a
		}
		putField(sp.Fields, target, v, true)
	}
	return name
}

func parseVmess(sp *ProxySpec, raw string, u *url.URL) error {
	pl := opaquePayload(raw)
	dec, err := decodeB64(pl)
	if err == nil {
		var m map[string]any
		if json.Unmarshal(dec, &m) == nil && len(m) > 0 {
			name := vmessFromJSON(sp, m)
			if name == "" {
				name = fragmentName(u)
			}
			sp.Name = name
			return nil
		}
	}
	// 带查询参数的形式：vmess://uuid@host:port?...
	sp.Name = fragmentName(u)
	setServerPort(sp.Fields, u)
	copyQuery(sp.Fields, u.Query())
	if u.User != nil {
		putField(sp.Fields, "uuid", u.User.Username(), false)
	}
	return nil
}
