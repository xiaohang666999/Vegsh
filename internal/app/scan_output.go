package app

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"time"
)

func validateThreshold(pct int) error {
	if pct < 1 || pct > 100 {
		return fmt.Errorf("-threshold (%d) must be between 1 and 100", pct)
	}
	return nil
}

// wantMeta is what only scan sets, and only scan prints the tables that repeat
// the live feed endpoint for endpoint.
func tablesFollow(opts options) bool {
	return opts.wantMeta && !opts.best && opts.conf != confStdout
}

func showsSpeed(opts options) bool {
	if opts.bestBy == bestKeySpeed {
		return true
	}
	if !opts.best && opts.conf != confStdout {
		return true
	}
	return !opts.noReport && opts.output != ""
}

func measureSpeed(ctx context.Context, ph phaseResult, timeout time.Duration, emit emitter) {
	picks := speedTargets(ph.results)
	const label = "Speedtest phase: measuring picked endpoints one at a time"
	emit(barBeginMsg{label: label, total: len(picks)})

	prevGC := debug.SetGCPercent(speedGCPercent)
	defer debug.SetGCPercent(prevGC)

	tn, err := newTunnel(ph.run)
	if err != nil {
		emit(stepMsg{fail: true, summary: fmt.Sprintf("speedtest failed: %v", err)})
		return
	}
	defer closeAfterDrain(tn)

	speeds := make(map[string]float64, len(picks))
	for _, p := range picks {
		if ctx.Err() != nil {
			break
		}
		speeds[p.endpoint] = endpointSpeed(ctx, tn, p.endpoint, timeout)
		emit(speedMsg{endpoint: p.endpoint, mbps: speeds[p.endpoint]})
		emit(probedMsg{})
	}
	for i, r := range ph.results {
		ph.results[i].speed = speeds[r.endpoint]
	}

	emit(barEndMsg{label: label, summary: fastestNote(speeds)})
	emit(doneMsg{})
}

func fastestNote(speeds map[string]float64) string {
	var endpoint string
	var best float64
	for ep, mbps := range speeds {
		if mbps > best {
			best, endpoint = mbps, ep
		}
	}
	if endpoint == "" {
		return "nothing measured"
	}
	return fmt.Sprintf("fastest %s at %s", speedStr(best), endpoint)
}

func closeAfterDrain(tn tunnel) {
	time.Sleep(speedDrain)
	tn.Close()
}

func endpointSpeed(ctx context.Context, tn tunnel, endpoint string, timeout time.Duration) float64 {
	for attempt := 0; attempt < max(tn.attempts(), 1); attempt++ {
		if ctx.Err() != nil {
			break
		}
		if !tn.handshake(ctx, endpoint, timeout) {
			continue
		}
		if mbps, ok := tn.stack().speedTest(ctx); ok {
			return mbps
		}
	}
	return 0
}

func anyEndpoint(ph phaseResult) bool {
	for _, r := range ph.results {
		if r.ok {
			return true
		}
	}
	return false
}

func filtered(opts options) bool {
	return len(opts.colos)+len(opts.countries)+len(opts.dropColos)+len(opts.dropCountries) > 0
}

func applyFilters(ph phaseResult, opts options) phaseResult {
	for _, f := range []struct {
		list []string
		want bool
		by   func(phaseResult, []string, bool) phaseResult
	}{
		{opts.colos, true, filterByColo},
		{opts.countries, true, filterByCountry},
		{opts.dropColos, false, filterByColo},
		{opts.dropCountries, false, filterByCountry},
	} {
		if len(f.list) > 0 {
			ph = f.by(ph, f.list, f.want)
		}
	}
	return ph
}

func noEndpointMsg(opts options) string {
	var filters []string
	if len(opts.colos) > 0 {
		filters = append(filters, "node "+strings.Join(opts.colos, ", "))
	}
	if len(opts.countries) > 0 {
		filters = append(filters, "country "+strings.Join(opts.countries, ", "))
	}
	if len(filters) > 0 {
		return "no endpoint landed on " + strings.Join(filters, " and ")
	}
	if len(opts.dropColos) > 0 {
		filters = append(filters, "node "+strings.Join(opts.dropColos, ", "))
	}
	if len(opts.dropCountries) > 0 {
		filters = append(filters, "country "+strings.Join(opts.dropCountries, ", "))
	}
	if len(filters) > 0 {
		return "every endpoint was excluded by " + strings.Join(filters, " and ")
	}
	if opts.proto == protoMASQUE || opts.proto == protoMASQUEH2 {
		return masqueBlockedMsg
	}
	if opts.genI1 == "" {
		if opts.proto == protoAWG {
			return "no working endpoints found - try -gen-i1 quic"
		}
		return "no working endpoints found - try -p awg -gen-i1 quic"
	}
	return "no working endpoints found"
}

func writeConfFile(opts options, ph phaseResult) error {
	best, ok := bestOverall(ph)
	if !ok {
		return fmt.Errorf("%s", noWorkingMsg)
	}
	// The separator goes to stderr: on a terminal it still splits the config off
	// the progress lines, and "-conf - > file" stays free of a leading blank line.
	if opts.conf == confStdout {
		fmt.Fprintln(os.Stderr)
	}
	if err := writeConf(opts, best.endpoint, ph.run); err != nil {
		return fmt.Errorf("failed to write %s: %v", opts.conf, err)
	}
	if opts.conf == confStdout {
		return nil
	}
	fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf("\n%s config for %s written to %s", ph.run.name, best.endpoint, opts.conf)))
	if outer != nil {
		note := fmt.Sprintf("  it holds both tunnels of the chain (outer %s) - split it in two before use", outer.label)
		if isMihomo(opts.confType) {
			note = fmt.Sprintf("  it chains through %s itself (dialer-proxy)", outer.label)
		}
		fmt.Fprintln(os.Stderr, errPal.dim(note))
	}
	if ph.run.isMASQUE() && !isMihomo(opts.confType) {
		if _, port, err := net.SplitHostPort(best.endpoint); err == nil {
			h2 := ""
			if ph.run.isH2() {
				h2 = " --http2"
			}
			fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf(
				"  run it with: usque socks -c %s -P %s -s %s%s", opts.conf, port, masqueSNI, h2)))
		}
	}
	return nil
}

func bestOverall(ph phaseResult) (endpointResult, bool) {
	var best endpointResult
	found := false
	for _, r := range workingSorted(ph.results) {
		if !found || lessByLossRTT(r, best) {
			best, found = r, true
		}
	}
	return best, found
}

func printBest(w io.Writer, ph phaseResult) error {
	best, ok := bestOverall(ph)
	if !ok {
		return fmt.Errorf("%s", noWorkingMsg)
	}
	fmt.Fprintln(w, best.endpoint)
	return nil
}
