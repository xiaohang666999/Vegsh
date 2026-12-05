package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// vpnGateCacheFile is the on-disk list with its fetch time.
type vpnGateCacheFile struct {
	At    time.Time     `json:"at"`
	Nodes []vpnGateNode `json:"nodes"`
}

func vpnGateCachePath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, vpnGateCacheName), nil
}

// loadVPNGateCache returns the cached list and its age. A missing or corrupt
// file is not an error: it just means "nothing cached yet".
func loadVPNGateCache() ([]vpnGateNode, time.Time) {
	p, err := vpnGateCachePath()
	if err != nil {
		return nil, time.Time{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, time.Time{}
	}
	var f vpnGateCacheFile
	if json.Unmarshal(raw, &f) != nil {
		return nil, time.Time{}
	}
	return f.Nodes, f.At
}

func saveVPNGateCache(nodes []vpnGateNode) {
	p, err := vpnGateCachePath()
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(vpnGateCacheFile{At: time.Now(), Nodes: nodes}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0o600)
}

// vpnGateUnderlayFile is the last endpoint that carried a successful WARP
// fetch. It is deliberately independent of the scan cache's TTL: VPN Gate is
// blocked on exactly the networks where a fetch matters, and reusing a known
// good endpoint avoids a one-to-two minute scan just to read the country list.
type vpnGateUnderlayFile struct {
	Endpoint string    `json:"endpoint"`
	At       time.Time `json:"at"`
}

func vpnGateUnderlayPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, vpnGateUnderlayName), nil
}

func loadVPNGateUnderlay() string {
	p, err := vpnGateUnderlayPath()
	if err != nil {
		return ""
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	var f vpnGateUnderlayFile
	if json.Unmarshal(raw, &f) != nil {
		return ""
	}
	return f.Endpoint
}

func saveVPNGateUnderlay(endpoint string) {
	if endpoint == "" {
		return
	}
	p, err := vpnGateUnderlayPath()
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(vpnGateUnderlayFile{Endpoint: endpoint, At: time.Now()}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0o600)
}

// vpnGateNodesFor returns the pool a connect runs with: a fresh cache when it
// has one, otherwise a live fetch. A stale cache is still preferable to no
// nodes when the network blocks the API, so the fetch failure path falls back
// to it. force skips the cache entirely — a retry after every relay failed must
// not re-pick the same stale nodes.
func vpnGateNodesFor(ctx context.Context, results []cachedEndpoint, run protoRun, force bool) ([]vpnGateNode, error) {
	nodes, at := loadVPNGateCache()
	if !force && len(nodes) > 0 && time.Since(at) < vpnGateCacheTTL {
		return nodes, nil
	}
	var fresh []vpnGateNode
	var err error
	fetchDirect := func() {
		raw, derr := fetchVPNGateDirect(ctx)
		if derr == nil {
			fresh = parseVPNGateCSV(raw)
			if len(fresh) > 0 {
				// Classify before the latency probe so the connect ordering
				// knows which relays are residential. Enrichment failure is
				// non-fatal.
				enrichCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
				_, _ = enrichVPNGateClasses(enrichCtx, &http.Client{Timeout: 15 * time.Second}, fresh)
				cancel()
				return
			}
			derr = fmt.Errorf("VPN Gate 节点列表为空")
		}
		err = derr
	}
	fetchViaWARP := func() bool {
		if len(results) == 0 {
			return false
		}
		stageMsg("VPN Gate 经 WARP 底座获取节点列表…")
		wn, werr := fetchVPNGateNodesViaWARP(ctx, results, run, loadVPNGateUnderlay(), nil)
		if werr == nil && len(wn) > 0 {
			fresh = wn
			return true
		}
		if werr != nil {
			err = werr
		}
		return false
	}
	// When no WARP session is up, vpngate defaults to the WARP route: on the
	// networks this client targets the API is unreachable directly, so the
	// throwaway tunnel is the primary path, with direct as the fallback. A
	// live session keeps direct first (it is cheap and usually answers).
	connected := false
	if st, lerr := loadState(); lerr == nil && st.Connected && st.MixedPort > 0 {
		connected = true
	}
	if connected {
		fetchDirect()
		if len(fresh) == 0 && len(results) > 0 {
			stageMsg("VPN Gate 直连不可用，经 WARP 底座获取节点列表…")
			fetchViaWARP()
		}
	} else {
		if !fetchViaWARP() {
			fetchDirect()
		}
	}
	if len(fresh) == 0 {
		if len(nodes) > 0 {
			stageMsg("VPN Gate 获取失败，使用缓存节点列表")
			return nodes, nil
		}
		if err == nil {
			err = fmt.Errorf("VPN Gate 节点列表为空")
		}
		return nil, err
	}
	saveVPNGateCache(fresh)
	return fresh, nil
}

// vpnGateFailFile persists the 10-minute failure memory. The phone client keeps
// it in RAM; a file lets a CLI retry (a fresh process) avoid the relay that just
// failed, which is exactly the manual "reconnect" case.
type vpnGateFailFile struct {
	At map[string]time.Time `json:"at"`
}

var vpnGateFailMu sync.Mutex

func vpnGateFailPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, vpnGateFailName), nil
}

// loadVPNGateFailuresLocked reads the memory; the caller holds vpnGateFailMu.
func loadVPNGateFailuresLocked() map[string]time.Time {
	p, err := vpnGateFailPath()
	if err != nil {
		return map[string]time.Time{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return map[string]time.Time{}
	}
	var f vpnGateFailFile
	if json.Unmarshal(raw, &f) != nil || f.At == nil {
		return map[string]time.Time{}
	}
	return f.At
}

func saveVPNGateFailuresLocked(m map[string]time.Time) {
	p, err := vpnGateFailPath()
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(vpnGateFailFile{At: m}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0o600)
}

// markVPNGateFailed remembers one relay failure for vpnGateFailTTL.
func markVPNGateFailed(id string) {
	if id == "" {
		return
	}
	vpnGateFailMu.Lock()
	defer vpnGateFailMu.Unlock()
	m := loadVPNGateFailuresLocked()
	now := time.Now()
	for k, at := range m {
		if now.Sub(at) >= vpnGateFailTTL {
			delete(m, k)
		}
	}
	m[id] = now
	saveVPNGateFailuresLocked(m)
}

// clearVPNGateFailure forgets a relay that just worked.
func clearVPNGateFailure(id string) {
	if id == "" {
		return
	}
	vpnGateFailMu.Lock()
	defer vpnGateFailMu.Unlock()
	m := loadVPNGateFailuresLocked()
	if _, ok := m[id]; !ok {
		return
	}
	delete(m, id)
	saveVPNGateFailuresLocked(m)
}

// freshVPNGateNodes drops relays that failed within vpnGateFailTTL. If every
// candidate is in that window the memory is cleared and the full list returned:
// a retry must never end up with zero candidates.
func freshVPNGateNodes(nodes []vpnGateNode) []vpnGateNode {
	if len(nodes) == 0 {
		return nodes
	}
	vpnGateFailMu.Lock()
	defer vpnGateFailMu.Unlock()
	failed := loadVPNGateFailuresLocked()
	if len(failed) == 0 {
		return nodes
	}
	now := time.Now()
	fresh := make([]vpnGateNode, 0, len(nodes))
	skipped := 0
	for _, n := range nodes {
		if at, ok := failed[n.id()]; ok && now.Sub(at) < vpnGateFailTTL {
			skipped++
			continue
		}
		fresh = append(fresh, n)
	}
	if skipped == 0 {
		return nodes
	}
	if len(fresh) == 0 {
		stageMsg(fmt.Sprintf("全部 %d 个出口候选都在 %s 内失败过，清空失败记忆后重试", len(nodes), vpnGateFailTTL))
		saveVPNGateFailuresLocked(map[string]time.Time{})
		return nodes
	}
	return fresh
}

// vpnGateSpeedFile persists this client's own measurements so the next connect
// ranks relays by what they actually delivered, not by VPN Gate's self-reported
// speed or a latency that says nothing about throughput.
type vpnGateSpeedFile struct {
	At map[string]vpnGateSpeedEntry `json:"at"`
}

type vpnGateSpeedEntry struct {
	Bps int64     `json:"bps"`
	At  time.Time `json:"at"`
}

var vpnGateSpeedMu sync.Mutex

func vpnGateSpeedPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, vpnGateSpeedName), nil
}

func loadVPNGateSpeedsLocked() map[string]vpnGateSpeedEntry {
	p, err := vpnGateSpeedPath()
	if err != nil {
		return map[string]vpnGateSpeedEntry{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return map[string]vpnGateSpeedEntry{}
	}
	var f vpnGateSpeedFile
	if json.Unmarshal(raw, &f) != nil || f.At == nil {
		return map[string]vpnGateSpeedEntry{}
	}
	return f.At
}

func saveVPNGateSpeedsLocked(m map[string]vpnGateSpeedEntry) {
	p, err := vpnGateSpeedPath()
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(vpnGateSpeedFile{At: m}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0o600)
}

// rememberVPNGateSpeed records one usable measurement. A relay rejected as slow
// is recorded too: the ranking needs to know it is slow, not forget it exists.
func rememberVPNGateSpeed(id string, bps int64) {
	if id == "" || bps <= 0 {
		return
	}
	vpnGateSpeedMu.Lock()
	defer vpnGateSpeedMu.Unlock()
	m := loadVPNGateSpeedsLocked()
	now := time.Now()
	for k, v := range m {
		if now.Sub(v.At) >= vpnGateSpeedTTL {
			delete(m, k)
		}
	}
	m[id] = vpnGateSpeedEntry{Bps: bps, At: now}
	saveVPNGateSpeedsLocked(m)
}

// vpnGateSpeedSnapshot returns the unexpired bps per relay id. Expired entries
// are ignored here and pruned on the next write.
func vpnGateSpeedSnapshot() map[string]int64 {
	vpnGateSpeedMu.Lock()
	defer vpnGateSpeedMu.Unlock()
	out := map[string]int64{}
	now := time.Now()
	for id, v := range loadVPNGateSpeedsLocked() {
		if now.Sub(v.At) < vpnGateSpeedTTL {
			out[id] = v.Bps
		}
	}
	return out
}

// vpnGateSpeedTier buckets a relay by its measured throughput: fast, untested,
// slow. Untested sits between the two so a fresh candidate gets a chance, while
// a relay measured below the usable floor can never outrank it — including the
// last known-good relay, which used to pin a slow node to the front.
func vpnGateSpeedTier(bps int64) int {
	switch {
	case bps <= 0:
		return 1
	case bps >= openvpnMinBps:
		return 0
	default:
		return 2
	}
}

// vpnGateLastFile is the last relay that carried real traffic. Only the id is
// stored: the profile still comes from the current pool, so a stale file can
// never resurrect a relay that is no longer offered.
type vpnGateLastFile struct {
	ID      string    `json:"id"`
	Country string    `json:"country"`
	At      time.Time `json:"at"`
}

func vpnGateLastPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, vpnGateLastName), nil
}

func rememberLastGoodVPNGate(n vpnGateNode) {
	id := n.id()
	if id == "" {
		return
	}
	p, err := vpnGateLastPath()
	if err != nil {
		return
	}
	raw, err := json.Marshal(vpnGateLastFile{
		ID:      id,
		Country: strings.ToUpper(n.CountryShort),
		At:      time.Now(),
	})
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0o600)
}

func loadLastGoodVPNGate() (vpnGateLastFile, bool) {
	p, err := vpnGateLastPath()
	if err != nil {
		return vpnGateLastFile{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return vpnGateLastFile{}, false
	}
	var f vpnGateLastFile
	if json.Unmarshal(raw, &f) != nil || f.ID == "" {
		return vpnGateLastFile{}, false
	}
	if time.Since(f.At) > vpnGateLastTTL {
		return vpnGateLastFile{}, false
	}
	return f, true
}

// preferLastGoodVPNGate moves the relay that last succeeded to the front. A
// manual pin already leads the list and is never overridden. A country choice
// is also respected while that country still has candidates; only when the
// region has none at all (the abroad fallback the phone client uses) does the
// hint win, which is exactly the case where the region preference is moot.
func preferLastGoodVPNGate(relays []vpnGateNode, pin, region string) []vpnGateNode {
	if pin != "" || len(relays) < 2 {
		return relays
	}
	last, ok := loadLastGoodVPNGate()
	if !ok {
		return relays
	}
	if region != "" && !strings.EqualFold(last.Country, region) {
		// A relay from another country is only promoted when the chosen region
		// has nothing to offer at all. That is now the rare case: the candidate
		// builder keeps the region's relays even when the failure memory has
		// recently dropped them, so "empty" here means the pool genuinely has no
		// node for that country — and connecting somewhere is better than
		// failing outright, as long as connect.go says which country it used.
		for _, n := range relays {
			if strings.EqualFold(n.CountryShort, region) {
				return relays
			}
		}
	}
	for i, n := range relays {
		if n.id() != last.ID {
			continue
		}
		// "Last good" only remembers that a relay carried traffic, not that it
		// was fast. A node measured below the floor must not be promoted over
		// untested relays: that is exactly how the slow node stayed sticky.
		if n.MeasuredBps > 0 && n.MeasuredBps < openvpnMinBps {
			return relays
		}
		if i == 0 {
			return relays
		}
		out := make([]vpnGateNode, 0, len(relays))
		out = append(out, n)
		out = append(out, relays[:i]...)
		out = append(out, relays[i+1:]...)
		return out
	}
	return relays
}
