package app

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// ProxySpec 是单个代理节点：Name/Type 单独成字段，其余配置全部落在 Fields。
// Fields 的值类型被约束为 string / int / bool / []any / map[string]any，
// 便于渲染层统一处理。
type ProxySpec struct {
	Name   string
	Type   string
	Fields map[string]any
	// DelayMS is the last measured HTTP round trip through this proxy via the
	// mihomo delay API. 0 means "not tested yet" — those sort to the end.
	DelayMS int `json:"delay_ms,omitempty"`
	// DelayErr marks a node that WAS tested and did not answer (timeout /
	// refused / blocked). Without it a failed node and an untested one both
	// carried DelayMS=0 and the list showed "—" for both, so the user could not
	// tell "not measured yet" from "dead".
	DelayErr bool `json:"delay_err,omitempty"`
	// CC is the ISO alpha-2 country the node's name advertises (a 🇺🇸 flag
	// emoji, a "US-" prefix, or a Chinese country word). Empty means unknown —
	// the card then draws no flag rather than a wrong one.
	CC string `json:"cc,omitempty"`
	// SubID links this node to the subscription it came from (SubSource.ID).
	// Empty means a legacy/orphan node imported before subscriptions had
	// identities; those show under "全部" and the ungrouped bucket.
	SubID string `json:"sub_id,omitempty"`
}

// SubSource is one remembered subscription: a stable identity plus the display
// name, group and origin the user manages. URL is empty for non-URL imports
// (file / clipboard / QR / single node), which cannot be re-fetched. Kind tells
// the refresh loop which sources are re-downloadable.
type SubSource struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	URL   string `json:"url,omitempty"`
	Group string `json:"group,omitempty"`
	Kind  string `json:"kind,omitempty"`
}

// ParsedInput 是一次订阅解析的结果，Source 标识识别到的输入形态。
type ParsedInput struct {
	Proxies []ProxySpec
	Source  string
}

// newSubID returns a collision-resistant subscription identity. It is stable for
// the life of the source so editing its name/group/URL never orphans its nodes.
func newSubID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand never fails on the supported platforms; fall back to a
		// time-derived id rather than panicking inside an import dialog.
		return "sub" + strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

// subNameFromURL derives a default display name from a subscription URL: the
// host without its port, falling back to the whole URL when it cannot parse.
// The user can override it in the import dialog.
func subNameFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return strings.TrimSpace(raw)
	}
	host := u.Hostname()
	if host == "" {
		return u.Host
	}
	return host
}

// allowedFields 为「规范化后的键」集合。规范化规则见 normKey：小写、下划线转连字符。
// 既包含分享链接能映射出的 mihomo 字段，也包含常见 mihomo proxy 字段。
var allowedFields = map[string]bool{
	// 基础连接
	"server": true, "port": true, "cipher": true, "password": true, "uuid": true,
	"alterid": true, "network": true, "tls": true, "servername": true, "sni": true,
	"skip-cert-verify": true, "udp": true, "flow": true, "alpn": true,
	"path": true, "host": true, "headers": true,
	// ss / ssr
	"plugin": true, "plugin-opts": true, "protocol": true, "protocol-param": true,
	"obfs": true, "obfs-param": true, "obfs-password": true, "method": true,
	// vless / reality / vmess / trojan
	"client-fingerprint": true, "fingerprint": true, "reality-opts": true,
	"grpc-opts": true, "ws-opts": true, "h2-opts": true, "http-opts": true,
	"quic-opts": true, "grpc-service-name": true, "short-id": true,
	"spider-x": true, "mode": true, "packet-encoding": true,
	"global-padding": true, "authenticated-length": true,
	// hysteria2 / tuic
	"auth": true, "auth-str": true, "up": true, "down": true,
	"ca": true, "ca-str": true, "congestion-controller": true,
	"recv-window-conn": true, "recv-window": true, "disable-mtu-discovery": true,
	"cwnd": true, "max-open-streams": true, "heartbeat-interval": true,
	"hop-interval": true, "reduce-rtt": true, "request-timeout": true,
	"max-udp-relay-packet-size": true, "udp-relay-mode": true, "fast-open": true,
	// wireguard
	"private-key": true, "public-key": true, "pre-shared-key": true,
	"ip": true, "ipv6": true, "reserved": true, "mtu": true,
	"remote-dns-resolve": true, "local-address": true, "allowed-ips": true,
	"dns": true, "peers": true, "persistent-keepalive": true,
	// 其它常见字段
	"username": true, "tfo": true, "tcp-fast-open": true, "udp-over-tcp": true,
	"udp-over-tcp-version": true, "uot": true, "mptcp": true, "ip-version": true,
	"ecc": true, "allow-insecure": true,
}

// deniedFields 是「明确丢弃」的键。
//
// 说明：blacklist 里的 port / mixed-port / external-controller / proxy-groups /
// rules / tun 等，指的是 Clash 顶层全局配置键——ParseSubscription 只取 proxies
// 列表（规则 1），这些顶层键天然被丢弃；而每个节点自身的 server port 是白名单中
// 的核心字段，必须保留，否则节点不可用。dialer-proxy / interface-name /
// routing-mark 是能改写本机路由的危险节点字段，即便出现在节点里也强制剔除。
// name / type 被单独提取进 ProxySpec 结构体，不进入 Fields。
var deniedFields = map[string]bool{
	"dialer-proxy": true, "interface-name": true, "routing-mark": true,
	"tun": true, "proxy-groups": true, "rules": true,
	"external-controller": true, "mixed-port": true,
	"name": true, "type": true,
	"allow-lan": true, "bind-address": true, "external-ui": true,
	"secret": true, "sniffer": true,
}

// 少数 mihomo 字段是驼峰命名，规范化后需还原成规范键名。
var canonicalKeys = map[string]string{
	"alterid": "alterId",
}

// 需要整数化的字段（键用规范化形式）。
var intFields = map[string]bool{
	"port": true, "alterid": true, "mtu": true,
	"recv-window-conn": true, "recv-window": true, "max-open-streams": true,
	"cwnd": true, "heartbeat-interval": true, "hop-interval": true,
	"request-timeout": true, "max-udp-relay-packet-size": true,
	"persistent-keepalive": true,
}

// 需要布尔化的字段。
var boolFields = map[string]bool{
	"udp": true, "tls": true, "skip-cert-verify": true,
	"disable-mtu-discovery": true, "remote-dns-resolve": true,
	"udp-over-tcp": true, "uot": true, "tfo": true, "fast-open": true,
	"tcp-fast-open": true, "mptcp": true, "reduce-rtt": true,
	"global-padding": true, "authenticated-length": true,
	"allow-insecure": true,
}

// 需要按逗号拆成 []any 的字段。
var listFields = map[string]bool{
	"alpn": true, "local-address": true, "allowed-ips": true, "dns": true,
}

// 需要拆成整数列表的字段（如 wireguard reserved）。
var intListFields = map[string]bool{
	"reserved": true,
}

// 分享链接 query 中的非同名键 → 目标字段（值均为规范化键）。
// fp 是 uTLS 客户端指纹（chrome/firefox…），必须落到 client-fingerprint；
// fingerprint 是证书 SPKI 钉扎，把 "chrome" 填进去会让 CDN 前置的 TLS 握手失败。
var queryKeyAliases = map[string]string{
	"type": "network", "aid": "alterid", "method": "cipher",
	"fp": "client-fingerprint", "clientfingerprint": "client-fingerprint",
	"servicename": "grpc-service-name", "pbk": "public-key",
	"sid": "short-id", "spx": "spider-x",
	"allowinsecure": "skip-cert-verify", "insecure": "skip-cert-verify",
	"cca": "congestion-controller", "congestion": "congestion-controller",
	"upmbps": "up", "downmbps": "down", "obfspassword": "obfs-password",
	"authstr": "auth-str", "header": "headers",
}

// vmess base64 JSON 的键 → 目标字段（空串表示忽略）。
var vmessJSONAliases = map[string]string{
	"add": "server", "port": "port", "id": "uuid", "aid": "alterId",
	"scy": "cipher", "security": "cipher", "net": "network",
	"host": "host", "path": "path", "sni": "servername",
	"servername": "servername", "alpn": "alpn", "fp": "client-fingerprint",
	"headers": "headers", "v": "", "type": "",
}

// 支持的分享链接 scheme。
var supportedSchemes = map[string]bool{
	"ss": true, "ssr": true, "vmess": true, "vless": true, "trojan": true,
	"hysteria2": true, "hy2": true, "tuic": true, "wireguard": true,
	"socks5": true, "http": true, "https": true,
}

var reservedNames = map[string]bool{
	"warp": true, "psiphon": true, "openvpn exit": true,
	// mihomo's own built-ins: a node carrying one of these names shadows the
	// outbound every rule falls back to.
	"direct": true, "reject": true, "global": true, "pass": true,
	"compatible": true, "probe": true, "sub-base": true, "sub-exit": true,
}

func normKey(k string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "_", "-")
}

func canonicalKey(nk string) string {
	if c, ok := canonicalKeys[nk]; ok {
		return c
	}
	return nk
}

func toStr(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// normalizeValue 把任意来源的值收敛到 string/int/bool/[]any/map[string]any。
func normalizeValue(v any) any {
	switch x := v.(type) {
	case nil:
		return nil
	case string:
		return x
	case bool:
		return x
	case int:
		return x
	case int8:
		return int(x)
	case int16:
		return int(x)
	case int32:
		return int(x)
	case int64:
		return int(x)
	case uint:
		return int(x)
	case uint8:
		return int(x)
	case uint16:
		return int(x)
	case uint32:
		return int(x)
	case uint64:
		return int(x)
	case float32:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		if i, e := x.Int64(); e == nil {
			return int(i)
		}
		if f, e := x.Float64(); e == nil {
			return int(f)
		}
		return x.String()
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, vv := range x {
			out[k] = normalizeValue(vv)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, vv := range x {
			out[toStr(k)] = normalizeValue(vv)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, vv := range x {
			out[i] = normalizeValue(vv)
		}
		return out
	case []string:
		out := make([]any, len(x))
		for i, vv := range x {
			out[i] = vv
		}
		return out
	default:
		return fmt.Sprint(x)
	}
}

// coerceVal 在 normalizeValue 之上，把字符串按字段语义转成 int/bool/列表。
func coerceVal(nk string, val any) any {
	v := normalizeValue(val)
	s, ok := v.(string)
	if !ok {
		return v
	}
	s = strings.TrimSpace(s)
	if intFields[nk] {
		if n, e := strconv.Atoi(s); e == nil {
			return n
		}
	}
	if boolFields[nk] {
		if b, e := strconv.ParseBool(s); e == nil {
			return b
		}
		switch strings.ToLower(s) {
		case "1", "yes", "on":
			return true
		case "0", "no", "off", "":
			return false
		}
	}
	if intListFields[nk] {
		parts := strings.Split(s, ",")
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if n, e := strconv.Atoi(p); e == nil {
				out = append(out, n)
			} else {
				out = append(out, p)
			}
		}
		return out
	}
	if listFields[nk] {
		parts := strings.Split(s, ",")
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return v
}

// putFieldN 以「已规范化键」写入一个字段，统一过白名单/黑名单闸。
// conv=true 时附带字符串→语义类型转换（URI query 场景），否则保留原类型（YAML 场景）。
func putFieldN(fields map[string]any, nk string, val any, conv bool) {
	if deniedFields[nk] || !allowedFields[nk] {
		return
	}
	ck := canonicalKey(nk)
	if conv {
		fields[ck] = coerceVal(nk, val)
	} else {
		fields[ck] = normalizeValue(val)
	}
}

func putField(fields map[string]any, key string, val any, conv bool) {
	putFieldN(fields, normKey(key), val, conv)
}

// toMap 兼容 yaml.v3 可能出现的 map[string]any 与 map[any]any。
func toMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, vv := range m {
			out[toStr(k)] = vv
		}
		return out, true
	default:
		return nil, false
	}
}

// decodeB64 兼容标准/URL-safe base64、有无 padding，并容忍空白字符。
func decodeB64(s string) ([]byte, error) {
	s = strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n':
			return -1
		}
		return r
	}, s)
	if s == "" {
		return nil, fmt.Errorf("empty base64")
	}
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	variants := []string{
		s,
		strings.NewReplacer("-", "+", "_", "/").Replace(s),
		strings.NewReplacer("+", "-", "/", "_").Replace(s),
	}
	lastErr := fmt.Errorf("invalid base64")
	for _, v := range variants {
		for _, enc := range encodings {
			if b, err := enc.DecodeString(v); err == nil {
				return b, nil
			} else {
				lastErr = err
			}
		}
		if m := len(v) % 4; m != 0 {
			padded := v + strings.Repeat("=", 4-m)
			for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
				if b, err := enc.DecodeString(padded); err == nil {
					return b, nil
				} else {
					lastErr = err
				}
			}
		}
	}
	return nil, lastErr
}

func shortURI(s string) string {
	if u, err := url.Parse(s); err == nil && u.User != nil {
		u.User = nil // 错误前缀里不透出凭据
		s = u.String()
	}
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func nodeErr(orig string, err error) error {
	return fmt.Errorf("%s: %w", shortURI(orig), err)
}

// sanitizeName 移除换行/冒号/#/引号/控制字符及其它 YAML 危险字符，仅保留安全字符。
func sanitizeName(s string) string {
	const danger = ":#\"'[]{}&*!|>,%@`"
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteRune(' ')
		case strings.ContainsRune(danger, r):
			b.WriteRune(' ')
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' || r == ' ':
			b.WriteRune(r)
		default:
			b.WriteRune(' ')
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func isReserved(s string) bool {
	return reservedNames[strings.ToLower(strings.TrimSpace(s))]
}
