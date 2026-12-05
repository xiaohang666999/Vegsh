package app

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
)

func confDNS(o options) string {
	if o.noDNS {
		return ""
	}
	if o.dns != "" {
		return o.dns
	}
	switch o.ipFamily() {
	case famV6:
		return warpDNSv6
	case famBoth:
		return warpDNSv4 + ", " + warpDNSv6
	default:
		return warpDNSv4
	}
}

// mihomo takes the resolvers as a list, the .conf as one line.
func confDNSList(o options) []string {
	dns := confDNS(o)
	if dns == "" {
		return nil
	}
	list := strings.Split(dns, ",")
	for i := range list {
		list[i] = strings.TrimSpace(list[i])
	}
	return list
}

// A mihomo proxy is built as data rather than text, because the same fields go
// out as YAML and as JSON; an ordered list keeps the YAML fields in the order
// they are written here, which a map would not.
type kv struct {
	k string
	v any // string, quoted, int, bool, []string, []kv, [][]kv
}

// Proxy names are the only scalars YAML has to quote.
type quoted string

// The list-of-maps case wants "- " on the first key of each item and blanks
// under it, which is why the lead is separate from the indent.
func writeYAML(b *strings.Builder, node []kv, indent, lead string) {
	pad := indent + strings.Repeat(" ", len(lead))
	for i, e := range node {
		prefix := pad
		if i == 0 {
			prefix = indent + lead
		}
		switch v := e.v.(type) {
		case []kv:
			fmt.Fprintf(b, "%s%s:\n", prefix, e.k)
			writeYAML(b, v, pad+"  ", "")
		case [][]kv:
			fmt.Fprintf(b, "%s%s:\n", prefix, e.k)
			for _, item := range v {
				writeYAML(b, item, pad+"  ", "- ")
			}
		default:
			fmt.Fprintf(b, "%s%s: %s\n", prefix, e.k, yamlScalar(e.v))
		}
	}
}

func yamlScalar(v any) string {
	switch t := v.(type) {
	case quoted:
		return fmt.Sprintf("%q", string(t))
	case []string:
		return "['" + strings.Join(t, "', '") + "']"
	}
	return fmt.Sprint(v)
}

// Go maps have no order, so the JSON is written from the same []kv the YAML is
// rather than through map[string]any: the fields come out in the order
// mihomoProxy builds them, the same one -conf-type mihomo prints.
func mihomoJSON(proxies [][]kv) ([]byte, error) {
	var b strings.Builder
	b.WriteString("[\n  ")
	for i, p := range proxies {
		if i > 0 {
			b.WriteString(",\n  ")
		}
		if err := writeJSONObject(&b, p, "  "); err != nil {
			return nil, err
		}
	}
	b.WriteString("\n]\n")
	return []byte(b.String()), nil
}

func writeJSONObject(b *strings.Builder, node []kv, indent string) error {
	b.WriteString("{\n")
	for i, e := range node {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(b, "%s  %q: ", indent, e.k)
		if err := writeJSONValue(b, e.v, indent+"  "); err != nil {
			return err
		}
	}
	fmt.Fprintf(b, "\n%s}", indent)
	return nil
}

func writeJSONValue(b *strings.Builder, v any, indent string) error {
	switch t := v.(type) {
	case []kv:
		return writeJSONObject(b, t, indent)
	case [][]kv:
		b.WriteString("[\n")
		for i, item := range t {
			if i > 0 {
				b.WriteString(",\n")
			}
			b.WriteString(indent + "  ")
			if err := writeJSONObject(b, item, indent+"  "); err != nil {
				return err
			}
		}
		fmt.Fprintf(b, "\n%s]", indent)
		return nil
	case []string:
		// Two resolvers or one allowed-ips entry: a line each reads worse than
		// the list inline.
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = fmt.Sprintf("%q", item)
		}
		fmt.Fprintf(b, "[%s]", strings.Join(parts, ", "))
		return nil
	case quoted:
		v = string(t)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	// The awg i1 value is angle brackets all the way down, and the default
	// encoder would turn every one of them into \u003c.
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	b.WriteString(strings.TrimSuffix(buf.String(), "\n"))
	return nil
}

func pemBody(key string) (string, error) {
	block, _ := pem.Decode([]byte(key))
	if block == nil {
		return "", fmt.Errorf("peer public key is not PEM")
	}
	return base64.StdEncoding.EncodeToString(block.Bytes), nil
}
