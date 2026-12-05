package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// ipAPIResult is one row of an ip-api batch response.
type ipAPIResult struct {
	Status  string `json:"status"`
	Query   string `json:"query"`
	ISP     string `json:"isp"`
	Org     string `json:"org"`
	AS      string `json:"as"`
	Mobile  bool   `json:"mobile"`
	Proxy   bool   `json:"proxy"`
	Hosting bool   `json:"hosting"`
}

// enrichClassify resolves a node into one of the two classes from the ip-api
// evidence. The public-vpn-* host prior is re-asserted before anything else:
// ip-api reports those relays' ISP without a hosting flag, so the old
// three-way code overwrote a conclusive datacenter prior with "unknown" and the
// picker showed the author's own VPS fleet as unknown.
//
// Datacenter evidence is the hosting flag, a hard datacenter ASN, two
// independent hosting signals, or a single hosting keyword that no consumer
// brand or mobile network contradicts. Everything else is residential: the
// VPN Gate pool is volunteer-run, and with no third label a line that cannot be
// proven hosting is better shown as 家宽 than as a made-up datacenter.
func enrichClassify(n *vpnGateNode, r ipAPIResult) {
	if r.Status != "success" {
		return
	}
	if strings.HasPrefix(strings.ToLower(n.HostName), "public-vpn") {
		n.Class = "datacenter"
		return
	}
	blob := strings.ToLower(strings.TrimSpace(r.ISP) + " " + r.Org + " " + r.AS)
	dcGroups := 0
	if r.Hosting {
		dcGroups++
	}
	if containsAny(blob, dcKeywords) {
		dcGroups++
	}
	if asn := parseASN(r.AS); asn > 0 && hardDCASN[asn] {
		n.Class = "datacenter"
		return
	}
	residential := containsAny(blob, residentialBrands) || r.Mobile
	if dcGroups >= 2 || r.Hosting || (dcGroups >= 1 && !residential) {
		n.Class = "datacenter"
		return
	}
	n.Class = "residential"
}

// enrichVPNGateClasses batches up to 100 IPs per request. A failure is not
// fatal: offline priors stay in place and the count reports how many IPs were
// actually enriched.
func enrichVPNGateClasses(ctx context.Context, client *http.Client, nodes []vpnGateNode) (int, error) {
	if client == nil || len(nodes) == 0 {
		return 0, nil
	}
	uniq := make([]string, 0, 128)
	seen := map[string]bool{}
	for _, n := range nodes {
		if n.IP == "" || seen[n.IP] {
			continue
		}
		seen[n.IP] = true
		uniq = append(uniq, n.IP)
	}
	if len(uniq) == 0 {
		return 0, nil
	}
	byIP := map[string]ipAPIResult{}
	for start := 0; start < len(uniq); start += 100 {
		end := start + 100
		if end > len(uniq) {
			end = len(uniq)
		}
		payload, err := json.Marshal(uniq[start:end])
		if err != nil {
			return len(byIP), err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ipAPIEndpoint, bytes.NewReader(payload))
		if err != nil {
			return len(byIP), err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return len(byIP), err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return len(byIP), fmt.Errorf("ip-api HTTP %d", resp.StatusCode)
		}
		var rows []ipAPIResult
		if err := json.Unmarshal(body, &rows); err != nil {
			return len(byIP), err
		}
		for _, r := range rows {
			if r.Query != "" {
				byIP[r.Query] = r
			}
		}
	}
	for i := range nodes {
		if r, ok := byIP[nodes[i].IP]; ok {
			enrichClassify(&nodes[i], r)
		}
	}
	// Second, independent source. Two APIs are required so a single stale or
	// failed classification cannot mislabel a relay, and the merged verdict is
	// always one of the two labels the picker knows.
	crossCheckClasses(ctx, client, nodes)
	return len(byIP), nil
}

// ipWhoEndpoint is the independent second source for the IP class cross-check.
// It is keyless and returns the connection's ISP/Org/ASN, so the same
// datacenter heuristics can be applied from a different data provider than
// ip-api.com.
const ipWhoEndpoint = "https://ipwho.is/"

type ipWhoResult struct {
	Success    bool `json:"success"`
	Connection struct {
		ASN int    `json:"asn"`
		Org string `json:"org"`
		ISP string `json:"isp"`
	} `json:"connection"`
}

// probeResult is one node's measured state for this session, keyed by id so a
// pool rebuild (which recreates every vpnGateNode) cannot lose it.
type probeResult struct {
	State string // "ok" | "fail"
	MS    int64
	Bps   int64
	Err   string
}
