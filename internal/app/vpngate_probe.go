package app

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"
)

// probeVPNGateLatency measures TCP connect time for every TCP-profiled node.
// UDP profiles are skipped: a TCP handshake says nothing about them, and the
// API's self-reported Ping stays as the ordering fallback. dial is either the
// host's direct dialer or the temporary WARP netstack's, depending on which
// route actually delivered the list.
func probeVPNGateLatency(ctx context.Context, nodes []vpnGateNode, dial func(context.Context, string) (net.Conn, error)) {
	sem := make(chan struct{}, vpnGateProbeJobs)
	var wg sync.WaitGroup
	for i := range nodes {
		if nodes[i].Proto != "tcp" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(n *vpnGateNode) {
			defer wg.Done()
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, vpnGateProbeTimeout)
			defer cancel()
			start := time.Now()
			conn, err := dial(pctx, n.endpoint())
			if err != nil {
				return
			}
			_ = conn.Close()
			n.LatencyMS = time.Since(start).Milliseconds()
		}(&nodes[i])
	}
	wg.Wait()
}

// measureVPNGateLatency probes over the host's own route (the direct-fetch and
// cached-list cases).
func measureVPNGateLatency(ctx context.Context, nodes []vpnGateNode) {
	probeVPNGateLatency(ctx, nodes, func(c context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(c, "tcp", addr)
	})
}

// sortVPNGateNodesByLatency is the picker's order: the residential block before
// the datacenter fleet, then this client's own measured throughput (fast,
// untested, slow), then measured latency, then the API's own ping/score for
// anything the probe could not reach.
func sortVPNGateNodesByLatency(nodes []vpnGateNode) {
	sort.SliceStable(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		// Reachability outranks every quality signal. A 家宽 node that timed out
		// is not better than a 机房 node that answered: ranking class first put
		// eight dead relays above two working ones, which reads as "the list is
		// mostly broken".
		am, bm := a.LatencyMS > 0, b.LatencyMS > 0
		if am != bm {
			return am
		}
		if ra, rb := a.classRank(), b.classRank(); ra != rb {
			return ra < rb
		}
		at, bt := vpnGateSpeedTier(a.MeasuredBps), vpnGateSpeedTier(b.MeasuredBps)
		if at != bt {
			return at < bt
		}
		if at != 1 && a.MeasuredBps != b.MeasuredBps {
			return a.MeasuredBps > b.MeasuredBps
		}
		if am && a.LatencyMS != b.LatencyMS {
			return a.LatencyMS < b.LatencyMS
		}
		if !am {
			ap, bp := a.PingMS, b.PingMS
			if ap > 0 && bp > 0 && ap != bp {
				return ap < bp
			}
		}
		if (a.Proto == "tcp") != (b.Proto == "tcp") {
			return a.Proto == "tcp"
		}
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		return a.Speed > b.Speed
	})
}

// vpnShortErr trims an error for the one-line popup note.
func vpnShortErr(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return s
}
