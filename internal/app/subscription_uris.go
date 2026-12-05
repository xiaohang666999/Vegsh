package app

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// ParseNodeURI 解析单个分享链接，返回结构化的 ProxySpec；解析不了返回带 URI 前缀的错误。
func ParseNodeURI(s string) (ProxySpec, error) {
	orig := s
	s = strings.TrimSpace(s)
	if s == "" {
		return ProxySpec{}, nodeErr(orig, fmt.Errorf("empty uri"))
	}
	u, err := url.Parse(s)
	if err != nil {
		return ProxySpec{}, nodeErr(orig, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if !supportedSchemes[scheme] {
		return ProxySpec{}, nodeErr(orig, fmt.Errorf("unsupported scheme %q", scheme))
	}

	sp := ProxySpec{Fields: map[string]any{}}
	switch scheme {
	case "hy2":
		sp.Type = "hysteria2"
	case "https":
		sp.Type = "http"
		putFieldN(sp.Fields, "tls", true, false)
	default:
		sp.Type = scheme
	}

	switch sp.Type {
	case "ss":
		err = parseSS(&sp, orig, u)
	case "ssr":
		err = parseSSR(&sp, orig, u)
	case "vmess":
		err = parseVmess(&sp, orig, u)
	default:
		err = parseHierarchical(&sp, u)
	}
	if err != nil {
		return ProxySpec{}, nodeErr(orig, err)
	}
	if toStr(sp.Fields["server"]) == "" {
		return ProxySpec{}, nodeErr(orig, fmt.Errorf("missing server"))
	}
	return sp, nil
}

func singleURL(text string) string {
	if strings.ContainsAny(text, "\r\n") {
		return ""
	}
	lo := strings.ToLower(text)
	if !strings.HasPrefix(lo, "http://") && !strings.HasPrefix(lo, "https://") {
		return ""
	}
	u, err := url.Parse(text)
	if err != nil || u.Host == "" {
		return ""
	}
	// 带 userinfo 的更可能是 http(s) 代理节点，而非订阅地址
	if u.User != nil {
		return ""
	}
	return text
}

func splitLines(s string) []string {
	parts := strings.Split(s, "\n")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasSupportedScheme(line string) bool {
	i := strings.Index(line, "://")
	if i <= 0 {
		return false
	}
	return supportedSchemes[strings.ToLower(line[:i])]
}

// looksLikeURIList 判断 base64 解码结果是否为「一行行 URI」。
func looksLikeURIList(b []byte) ([]string, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	for _, r := range string(b) {
		if r < 0x20 && r != '\n' && r != '\r' && r != '\t' {
			return nil, false
		}
	}
	var out []string
	for _, l := range splitLines(string(b)) {
		if hasSupportedScheme(l) {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}

func parseURILines(lines []string) ([]ProxySpec, error) {
	var out []ProxySpec
	var firstErr error
	for _, l := range lines {
		if !hasSupportedScheme(l) {
			continue
		}
		sp, err := ParseNodeURI(l)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		out = append(out, sp)
	}
	if len(out) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("no valid proxy uri")
	}
	return out, nil
}

// specFromMap 把 YAML proxies 列表中的一项转成 ProxySpec：name/type 单独提取，
// 其余字段过白名单，值保留原类型。
func specFromMap(m map[string]any) ProxySpec {
	sp := ProxySpec{Fields: map[string]any{}}
	for k, v := range m {
		nk := normKey(k)
		if nk == "name" {
			sp.Name = toStr(v)
			continue
		}
		if nk == "type" {
			sp.Type = strings.ToLower(toStr(v))
			continue
		}
		putField(sp.Fields, k, v, false)
	}
	return sp
}

// finalize 统一为所有节点生成安全、去重、避开保留名的名字，并识别国家。
func finalize(in *ParsedInput) *ParsedInput {
	used := map[string]bool{}
	for i := range in.Proxies {
		p := &in.Proxies[i]
		raw := p.Name
		// The flag emoji is metadata, not part of the name: pull the country
		// out first, then clean the emoji away so the card can draw its own
		// flag chip instead of rendering a tofu box.
		if cc := countryFromName(raw); cc != "" {
			p.CC = cc
		}
		raw, _ = stripFlagEmoji(raw)
		if raw == "" {
			raw = toStr(p.Fields["server"])
		}
		if raw == "" {
			raw = p.Type
		}
		if raw == "" {
			raw = "Node"
		}
		p.Name = SafeProxyName("", raw, used)
		if p.CC == "" {
			p.CC = countryFromName(p.Name)
		}
	}
	return in
}

// ParseSubscription 自动识别订阅形态并解析，输入上限 4MB。
func ParseSubscription(raw []byte) (*ParsedInput, error) {
	return parseSubscription(raw, 0)
}

func parseSubscription(raw []byte, depth int) (*ParsedInput, error) {
	if depth > 3 {
		return nil, fmt.Errorf("parse subscription: too many nested url subscriptions")
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("parse subscription: empty input")
	}
	if len(raw) > maxSubscriptionBytes {
		return nil, fmt.Errorf("parse subscription: input exceeds %d bytes", maxSubscriptionBytes)
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, fmt.Errorf("parse subscription: empty input")
	}

	// ① 单个 http(s) URL → 拉取 body 再递归解析
	if sub := singleURL(text); sub != "" {
		ctx, cancel := context.WithTimeout(context.Background(), subscriptionTotalTimeout)
		defer cancel()
		body, err := FetchSubscription(ctx, sub, defaultFetchTimeout)
		if err != nil {
			return nil, err
		}
		in, err := parseSubscription(body, depth+1)
		if err != nil {
			return nil, err
		}
		in.Source = "url"
		return in, nil
	}

	// ② 完整 Clash YAML（含 proxies:）→ 只取 proxies 列表，忽略所有其它顶层键
	var top map[string]any
	if err := yaml.Unmarshal(raw, &top); err == nil && top != nil {
		if arr, ok := top["proxies"].([]any); ok {
			proxies := make([]ProxySpec, 0, len(arr))
			for _, it := range arr {
				if m, ok := toMap(it); ok {
					proxies = append(proxies, specFromMap(m))
				}
			}
			return finalize(&ParsedInput{Proxies: proxies, Source: "yaml"}), nil
		}
	}

	// ③ base64 解码后得到一行行 URI
	if dec, err := decodeB64(text); err == nil {
		if lines, ok := looksLikeURIList(dec); ok {
			if proxies, err := parseURILines(lines); err == nil {
				return finalize(&ParsedInput{Proxies: proxies, Source: "base64"}), nil
			}
		}
	}

	// ④ 纯文本一行或多行 URI
	proxies, err := parseURILines(splitLines(text))
	if err != nil {
		return nil, fmt.Errorf("parse subscription: %w", err)
	}
	return finalize(&ParsedInput{Proxies: proxies, Source: "uri"}), nil
}
