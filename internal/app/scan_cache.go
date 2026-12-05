package app

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"vegsh/internal/cache"
)

// scanResult is the cacheable projection of a scan we keep for reconnect.
type cachedEndpoint struct {
	Endpoint  string  `json:"endpoint"`
	IP        string  `json:"ip"`
	Country   string  `json:"country"`
	Colo      string  `json:"colo"`
	NodeCity  string  `json:"node_city"`
	NodeISO   string  `json:"node_iso"`
	EpPingMS  int64   `json:"endpoint_ping_ms"`
	TunPingMS int64   `json:"tun_ping_ms"`
	Loss      float32 `json:"loss"`
	Speed     float64 `json:"speed_mbps"`
	Working   bool    `json:"working"`
}

type cachedScan struct {
	Proto   string           `json:"proto"`
	IPv6    bool             `json:"ipv6"`
	At      time.Time        `json:"at"`
	Results []cachedEndpoint `json:"results"`
}

func scanCacheKey(proto string, ipv6 bool) string {
	fam := "v4"
	if ipv6 {
		fam = "v6"
	}
	return "scan-" + proto + "-" + fam
}

// cancelledScanMetaKey marks a scan cache whose scan was stopped by the user.
// The results are still written (the endpoints verified so far are real, and
// they are what the mode page keeps showing), but the payload is reduced to
// the verified-working rows and the marker tells every reader this is a
// fragment: runCachedScan re-opens the full sweep instead of serving it as a
// complete 6-hour-fresh scan to the next connect.
func cancelledScanMetaKey(proto string, ipv6 bool) string {
	return scanCacheKey(proto, ipv6) + "-cancelled"
}

// storeScanCache writes one scan result and clears the "stopped early" marker,
// so a completed sweep always outranks the fragment it replaced.
func storeScanCache(key string, cs cachedScan) error {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return err
	}
	raw, err := json.Marshal(cs)
	if err != nil {
		return err
	}
	if err := store.Put(key, raw); err != nil {
		return err
	}
	return store.Delete(key + "-cancelled")
}

// storeCancelledScanCache persists the verified part of a sweep the user
// stopped. It never replaces a completed scan of the same protocol with fewer
// rows than that scan already holds: stopping a second test must not shrink the
// list the first one built.
func storeCancelledScanCache(key string, cs cachedScan) error {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return err
	}
	if prev, ok := store.Get(key); ok {
		// A fragment never wipes a finished sweep: the rows the earlier run
		// verified are still valid, and a stop after one row must not leave
		// the list with that single row.
		var old cachedScan
		if json.Unmarshal(prev, &old) == nil {
			_, stopped := store.Get(key + "-cancelled")
			if !stopped && len(old.Results) > len(cs.Results) {
				return store.PutTTL(key+"-cancelled", []byte(cs.At.Format(time.RFC3339Nano)), scanTTL)
			}
		}
	}
	raw, err := json.Marshal(cs)
	if err != nil {
		return err
	}
	if err := store.Put(key, raw); err != nil {
		return err
	}
	return store.PutTTL(key+"-cancelled", []byte(cs.At.Format(time.RFC3339Nano)), scanTTL)
}

// scanKeyFor is the cache identity of a scan: the plain protocol for ordinary
// runs, but "wwarp" for any chained scan (-through set), because the numbers
// mean something different there — endpoints measured from inside the outer
// tunnel, not from the host. Sharing one key would let a chained scan overwrite
// the plain cache (and a plain connect then dial endpoints it never measured
// the way it uses them).
func scanKeyFor(opts options) string {
	if opts.through != "" {
		return protoWWarp
	}
	return opts.proto
}

// runCachedScan returns endpoints from a fresh cache, or scans and caches them.
// The returned run is the run the *connect config* renders: the inner protocol
// for a chain (the outer half comes from the `outer` nest), the protocol
// itself otherwise.
func runCachedScan(ctx context.Context, opts options) ([]cachedEndpoint, protoRun, error) {
	endpointRankMode = normalizeRank(opts.endpointRank)
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return nil, protoRun{}, err
	}
	key := scanCacheKey(scanKeyFor(opts), scanFamilyV6())
	if !opts.scanNow {
		// A payload left behind by a stopped sweep is a fragment, not a scan:
		// serving it as complete would hand the connect a handful of rows for
		// the next six hours. Re-open the full sweep instead.
		if _, stopped := store.Get(key + "-cancelled"); stopped {
			opts.scanNow = true
		}
	}
	if !opts.scanNow {
		if raw, ok := store.Get(key); ok {
			var cs cachedScan
			if json.Unmarshal(raw, &cs) == nil {
				if opts.through != "" {
					stageMsg(fmt.Sprintf("[%s] 使用缓存端点（%d 个，扫描于 %s）",
						protoLabel(opts.proto), len(cs.Results), cs.At.Format("01-02 15:04")))
					return cs.Results, mustParseProto(opts.innerProto), nil
				}
				if cs.Proto == opts.proto {
					stageMsg(fmt.Sprintf("[%s] 使用缓存端点（%d 个，扫描于 %s）",
						protoLabel(opts.proto), len(cs.Results), cs.At.Format("01-02 15:04")))
					run := mustParseProto(opts.proto)
					ranked, changed := rankEndpointsBySpeed(ctx, opts, run, cs.Results)
					if changed {
						writeSpeedCache(opts, ranked)
					}
					return ranked, run, nil
				}
			}
		}
	}

	results, run, err := doScan(ctx, opts)
	if err != nil {
		return nil, run, err
	}
	results, _ = rankEndpointsBySpeed(ctx, opts, run, results)
	stageMsg(fmt.Sprintf("[%s] 端点扫描完成（%d 个结果）", protoLabel(opts.proto), len(results)))
	// The cache's Proto records the user-facing protocol the scan ran under
	// ("wwarp" for chains) so a later read can tell the two apart.
	cs := cachedScan{Proto: scanKeyFor(opts), IPv6: scanFamilyV6(), At: time.Now(), Results: results}
	// A write failure is not a scan failure: the caller still gets the results.
	_ = storeScanCache(key, cs)
	return results, run, nil
}

func mustParseProto(p string) protoRun {
	r, err := parseProto(p)
	if err != nil {
		return protoRuns[0]
	}
	return r
}

// doScan runs the existing warpscout scan headlessly and projects the working
// endpoints into cachedEndpoint records.
func doScan(ctx context.Context, opts options) ([]cachedEndpoint, protoRun, error) {
	if err := ensureAccount(ctx, opts); err != nil {
		return nil, protoRun{}, err
	}
	run, ips, err := setupScan(opts)
	if err != nil {
		return nil, run, err
	}
	if run.isMASQUE() && masqueAcct == nil {
		return nil, run, fmt.Errorf("%s holds no MASQUE device: run \"register\" again", opts.accountPath)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if opts.through != "" {
		n, err := dialOuter(ctx, opts, time.Duration(opts.timeoutSec)*time.Second)
		if err != nil {
			return nil, run, err
		}
		defer func() {
			n.tunnel.Close()
			// A closed nest must not capture later dials in this process:
			// newWGTunnel routes through the `outer` global when set, so a
			// stale one makes the next chained scan bind inside a torn
			// netstack ("bind udp 172.16.0.2:0: bad local address").
			outer = nil
		}()
		outer = n
	}

	ph, err := runScan(ctx, opts, run, ips, time.Duration(opts.timeoutSec)*time.Second, plainEmit)
	if err != nil {
		return nil, run, err
	}
	if filtered(opts) {
		ph = applyFilters(ph, opts)
	}

	return projectCacheEndpoints(ph), run, nil
}

// cachedEndpointFromResult projects one verified endpoint into its cacheable
// record. Shared by the batch projection below and the GUI's live rescan, so
// the row shown mid-scan is byte-identical to the one written to the cache.
func cachedEndpointFromResult(r endpointResult) cachedEndpoint {
	return cachedEndpoint{
		Endpoint:  r.endpoint,
		IP:        r.ip.String(),
		Country:   exitRegion(r.exit),
		Colo:      exitColo(r.exit),
		NodeCity:  r.exit.coloCity,
		NodeISO:   r.exit.coloISO,
		EpPingMS:  r.epPing.Milliseconds(),
		TunPingMS: r.tunPing.Milliseconds(),
		Loss:      r.loss,
		Speed:     r.speed,
		Working:   r.ok,
	}
}

// projectCacheEndpoints projects a finished scan into the cacheable records
// connect consumes, best endpoint first — the order connect tries them in.
// Shared by the connect pipeline's internal scan and the standalone scan
// command so both write identical entries.
func projectCacheEndpoints(ph phaseResult) []cachedEndpoint {
	working := workingSorted(ph.results)
	out := make([]cachedEndpoint, 0, len(working))
	for _, r := range working {
		out = append(out, cachedEndpointFromResult(r))
	}
	return out
}

// rankEndpointsBySpeed is the S1-1 ranking probe. When endpoint_rank=speed it
// measures the steady-state throughput of the top few ping-ranked working
// candidates (inside the scan's own netstack — no mihomo restart per endpoint),
// writes the result onto each record, and re-orders the set by throughput tier.
// It returns whether anything was newly measured so the caller knows to persist
// the cache. Chains are left alone: a candidate measured here would not ride the
// outer tunnel, so its number would describe the wrong path.
func rankEndpointsBySpeed(ctx context.Context, opts options, run protoRun, results []cachedEndpoint) ([]cachedEndpoint, bool) {
	if normalizeRank(opts.endpointRank) != rankSpeed || opts.through != "" {
		return results, false
	}
	var idx []int
	for i := range results {
		if results[i].Working && results[i].Endpoint != "" && results[i].Speed <= 0 {
			idx = append(idx, i)
			if len(idx) >= endpointRankProbeCount {
				break
			}
		}
	}
	if len(idx) == 0 {
		// Already measured (a cached scan that ran the probe before): just apply
		// the tier ordering, no network work.
		sortCachedByRank(results)
		return results, false
	}
	if err := ensureAccount(ctx, opts); err != nil {
		return results, false
	}
	tn, err := newTunnel(run)
	if err != nil {
		return results, false
	}
	defer closeAfterDrain(tn)
	timeout := time.Duration(opts.timeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	measured := false
	for _, i := range idx {
		if ctx.Err() != nil {
			break
		}
		ce := results[i]
		if !tn.handshake(ctx, ce.Endpoint, timeout) {
			continue
		}
		if mbps, ok := tn.stack().speedTestMulti(ctx, rankStreams); ok {
			results[i].Speed = mbps
			measured = true
			stageMsg(fmt.Sprintf("[%s] 端点 %s 稳态吞吐 %.1f Mbps", protoLabel(opts.proto), ce.Endpoint, mbps))
		}
	}
	sortCachedByRank(results)
	return results, measured
}

// sortCachedByRank orders working endpoints first, then by the active ranking
// comparator (latency, or throughput tier when speed is opted in). Stable so
// equal candidates keep their scanned order.
func sortCachedByRank(results []cachedEndpoint) {
	sort.SliceStable(results, func(i, j int) bool {
		a, b := results[i], results[j]
		if a.Working != b.Working {
			return a.Working
		}
		if !a.Working {
			return false
		}
		return betterEndpoint(a, b)
	})
}

// writeSpeedCache persists freshly measured throughput back into the scan cache
// so later connects reuse it instead of re-probing. The TTL refresh is intended:
// a speed number is only worth keeping while it is recent.
func writeSpeedCache(opts options, results []cachedEndpoint) {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return
	}
	cs := cachedScan{Proto: scanKeyFor(opts), IPv6: scanFamilyV6(), At: time.Now(), Results: results}
	if raw, err := json.Marshal(cs); err == nil {
		_ = store.Put(scanCacheKey(scanKeyFor(opts), scanFamilyV6()), raw)
	}
}
