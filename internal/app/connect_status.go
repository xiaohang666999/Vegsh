package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"

	"vegsh/internal/cache"
)

// runStatusCmd reports the recorded connection plus whether it is actually
// carrying traffic right now. A recorded state alone is not evidence of
// anything: an endpoint torn down after connect leaves connected:true in the
// file while every page the user opens times out, which is exactly the report
// this command must never give.
func runStatusCmd(ctx context.Context, opts options) error {
	state, err := loadState()
	if err != nil {
		return err
	}
	// A live run can report the current exit even if state was lost.
	if state.Connected && state.MixedPort > 0 {
		// Status may replace a dead watcher, but it must not start one when the
		// GUI's guardian switch is off. A replacement follows that setting so a
		// later switch-off keeps this session in monitor-only mode.
		if !opts.noGuard && loadSettings().AutoRepair {
			ensureSessionGuard(state, true)
		}
		if probe, perr := fetchExitProbe(state.MixedPort); perr == nil {
			state.ExitIP = probe.ExitIP
			if probe.Country != "" {
				state.Country = probe.Country
			}
			if probe.Colo != "" {
				state.Colo = probe.Colo
			}
		} else {
			// The file says connected and the data plane says nothing - say
			// both, and say it in the status line, not only afterwards.
			fmt.Fprintln(os.Stdout, "connected (tunnel up, INTERNET UNAVAILABLE)")
			fmt.Fprintf(os.Stdout, "  %-18s %v\n", "data-plane", perr)
			fmt.Fprintf(os.Stdout, "  %-18s %s\n", "hint", "端点可能已失效，运行 disconnect 后重新 connect 会自动换端点")
			rows := [][2]string{
				{"session", state.sessionLabel()},
				{"protocol", state.Proto},
				{"endpoint", state.Endpoint},
				{"relay", relayRow(state)},
				{"mixed port", strconv.Itoa(state.MixedPort)},
			}
			for _, r := range rows {
				if r[1] == "" || r[1] == "?" {
					continue
				}
				fmt.Fprintf(os.Stdout, "  %-18s %s\n", r[0], r[1])
			}
			return nil
		}
	}
	fmt.Fprintln(os.Stdout, state.statusLine())
	if state.Connected {
		rows := [][2]string{
			{"session", state.sessionLabel()},
			{"protocol", state.Proto},
			{"endpoint", state.Endpoint},
			{"relay", relayRow(state)},
			{"exit IP", state.ExitIP},
			{"country", state.Country},
			{"colo", state.Colo},
			{"node city", state.NodeCity},
			{"endpoint latency", latencyStr(time.Duration(state.LatencyMS) * time.Millisecond)},
			{"in-tunnel latency", latencyStr(time.Duration(state.TunLatMS) * time.Millisecond)},
			{"mixed port", strconv.Itoa(state.MixedPort)},
			{"tun", strconv.FormatBool(state.TUN)},
			{"started", state.StartedAt},
		}
		for _, r := range rows {
			if r[1] == "" || r[1] == "?" {
				continue
			}
			fmt.Fprintf(os.Stdout, "  %-18s %s\n", r[0], r[1])
		}
	}
	return nil
}

// runListCmd prints the cached scan results for the selected protocol.
func runListCmd(ctx context.Context, opts options) error {
	store, err := cache.Open(cache.Options{TTL: scanTTL})
	if err != nil {
		return err
	}
	key := scanCacheKey(opts.proto, scanFamilyV6())
	raw, ok := store.Get(key)
	if !ok {
		fmt.Fprintf(os.Stdout, "no cached scan for proto=%s ipv6=%t\n", opts.proto, scanFamilyV6())
		return nil
	}
	var cs cachedScan
	if err := json.Unmarshal(raw, &cs); err != nil {
		return fmt.Errorf("cache corrupt: %w", err)
	}
	fmt.Fprintf(os.Stdout, "cached scan: proto=%s ipv6=%t at=%s (%d endpoints)\n", cs.Proto, cs.IPv6, cs.At.Format(time.RFC3339), len(cs.Results))
	fmt.Fprintf(os.Stdout, "%-24s %-10s %-12s %-6s %-8s %-8s %-8s\n", "ENDPOINT", "COUNTRY", "COLO", "NODE", "EP-PING", "TUN-PING", "LOSS")
	for _, ce := range cs.Results {
		fmt.Fprintf(os.Stdout, "%-24s %-10s %-12s %-6s %-8s %-8s %.0f%%\n",
			ce.Endpoint, ce.Country, ce.Colo, ce.NodeCity,
			latencyStr(time.Duration(ce.EpPingMS)*time.Millisecond),
			latencyStr(time.Duration(ce.TunPingMS)*time.Millisecond),
			ce.Loss,
		)
	}
	return nil
}
