package app

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

func validateSample(n int) error {
	if n < 1 {
		return fmt.Errorf("must be at least 1")
	}
	return nil
}

// Both tunnels are WireGuard: only the wg pools hand out a choice of node, which
// is the whole point of nesting, and MASQUE gives one node per network.
func validateThrough(fs *flag.FlagSet, o options) {
	explicit := explicitFlags(fs)
	if o.proto == protoWWarp {
		// WARP-in-WARP as a first-class protocol: -outer-proto is the carrier,
		// -inner-proto rides inside it, -through (optional) pins the outer
		// endpoint. runConnectCmd normalises this into the engine's chain form.
		for _, f := range []struct{ name, value string }{{"-outer-proto", o.outerProto}, {"-inner-proto", o.innerProto}} {
			if f.value != protoWG && f.value != protoAWG {
				fmt.Fprintf(os.Stderr, "WARP-in-WARP nests two WireGuard tunnels: %s must be %s or %s, not %q\n", f.name, protoWG, protoAWG, f.value)
				os.Exit(2)
			}
		}
		if o.through != "" {
			if _, err := parseEndpointSpec("-through", o.through); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		return
	}
	if explicit["outer-proto"] {
		fmt.Fprintln(os.Stderr, "-outer-proto only applies to -proto wwarp (WARP-in-WARP)")
		os.Exit(2)
	}
	if o.through == "" {
		if explicit["inner-proto"] {
			fmt.Fprintln(os.Stderr, "-inner-proto needs -through ADDR or -proto wwarp")
			os.Exit(2)
		}
		return
	}
	for _, f := range []struct{ name, value string }{{"-proto", o.proto}, {"-inner-proto", o.innerProto}} {
		if f.value != protoWG && f.value != protoAWG {
			fmt.Fprintf(os.Stderr, "-through nests two WireGuard tunnels: %s must be %s or %s, not %q\n", f.name, protoWG, protoAWG, f.value)
			os.Exit(2)
		}
	}
	if _, err := parseEndpointSpec("-through", o.through); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

// Every inner tunnel shares the one outer device and its one netstack, and that
// is the bottleneck: measured on the same 28 endpoints, 28/28 worked at 1 worker,
// 12/28 at 3 and 3/28 at the usual 10, the rest reported as torn down. An
// explicit -jt still wins - the user may be nesting through a fatter path.
const nestedTunnelJobs = 1

func applyNestedJobs(fs *flag.FlagSet, o *options) {
	if o.through == "" || explicitFlags(fs)["jt"] || explicitFlags(fs)["tunnel-jobs"] {
		return
	}
	o.tunnelParallel = nestedTunnelJobs
}

// find-sni is a MASQUE-only command, but it has two transports to search now,
// so -proto is registered and then bounded here rather than pinned.
func validateSNIProto(o options) {
	if o.proto == protoMASQUE || o.proto == protoMASQUEH2 {
		return
	}
	fmt.Fprintf(os.Stderr, "find-sni searches a MASQUE SNI: -proto must be %s or %s, not %q\n", protoMASQUE, protoMASQUEH2, o.proto)
	os.Exit(2)
}

func applyTarget(o *options) {
	if o.target == "" {
		return
	}
	targets, err := parseTargets(o.target)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	o.targets = targets
	o.ipv6 = !targets[0].Addr().Is4()
}

func applyNode(o *options) {
	o.colos = splitList(o.node, "-node")
	o.countries = splitList(o.country, "-country")
	o.dropColos = splitList(o.excludeNode, "-exclude-node")
	o.dropCountries = splitList(o.excludeCountry, "-exclude-country")
}

func splitList(value, flagName string) []string {
	if value == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.ToUpper(strings.TrimSpace(item)); item != "" {
			out = append(out, item)
		}
	}
	if len(out) == 0 {
		fmt.Fprintln(os.Stderr, flagName+" is empty")
		os.Exit(2)
	}
	return out
}

func applyGenI1(fs *flag.FlagSet, o *options) {
	explicit := explicitFlags(fs)
	o.i1Explicit = explicit["i1"] || o.genI1 != ""

	if o.genI1 == "" {
		if explicit["i1-sni"] {
			fmt.Fprintln(os.Stderr, "-i1-sni needs -gen-i1 PROTO")
			os.Exit(2)
		}
		return
	}
	if o.proto != protoAWG {
		fmt.Fprintln(os.Stderr, "-gen-i1 needs AmneziaWG: use -proto awg")
		os.Exit(2)
	}
	if explicit["i1"] {
		fmt.Fprintln(os.Stderr, "-gen-i1 and -i1 set the same init packet: drop one")
		os.Exit(2)
	}
	if err := regenI1(*o); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func applyGenJunk(fs *flag.FlagSet) {
	explicit := explicitFlags(fs)

	jc, jmin, jmax := awgJc, awgJmin, awgJmax
	genJunkParams()
	if explicit["jc"] {
		awgJc = jc
	}
	if explicit["jmin"] {
		awgJmin = jmin
	}
	if explicit["jmax"] {
		awgJmax = jmax
	}
}

func explicitFlags(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

func validateJunkParams() {
	fail := func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, "invalid junk params: "+format+"\n", args...)
		os.Exit(2)
	}
	if awgJc < junkCountLimitMin || awgJc > junkCountLimitMax {
		fail("-jc (%d) must be between %d and %d", awgJc, junkCountLimitMin, junkCountLimitMax)
	}
	if awgJmin > awgJmax {
		fail("-jmin (%d) must be <= -jmax (%d)", awgJmin, awgJmax)
	}
	if awgJmax > tunnelMTU {
		fail("-jmax (%d) must be <= %d", awgJmax, tunnelMTU)
	}
}

func validateMTU(o options) {
	if o.mtu == 0 {
		return
	}
	if o.mtu < mtuMin || o.mtu > mtuMax {
		fmt.Fprintf(os.Stderr, "-mtu (%d) must be between %d and %d\n", o.mtu, mtuMin, mtuMax)
		os.Exit(2)
	}
}

// Both write a machine-readable artifact to stdout, so together they produce a
// config with an endpoint line glued on top of it - not a config any client reads.
func rejectBestConfStdout(o options) {
	if o.best && o.conf == confStdout {
		fmt.Fprintln(os.Stderr, "-best and -conf - both write to stdout: use one or the other")
		os.Exit(2)
	}
}

func validateBestBy(o *options) {
	if o.bestBy == "" {
		return
	}
	if !slices.Contains(bestKeys, o.bestBy) {
		fmt.Fprintf(os.Stderr, "-best-by %q must be one of %s\n", o.bestBy, strings.Join(bestKeys, ", "))
		os.Exit(2)
	}
	bestBy = o.bestBy
}

// -port pins a single port, and MASQUE already reports one result per port, so
// neither combination has anything left to sweep.
func validateSweepPorts(o options) {
	if o.sweepPorts == "" {
		return
	}
	if !slices.Contains(sweepModes, o.sweepPorts) {
		fmt.Fprintf(os.Stderr, "-sweep-ports %q must be one of %s\n", o.sweepPorts, strings.Join(sweepModes, ", "))
		os.Exit(2)
	}
	if o.port != 0 {
		fmt.Fprintln(os.Stderr, "-sweep-ports and -port contradict each other: -port pins a single port")
		os.Exit(2)
	}
	if o.proto == protoMASQUE || o.proto == protoMASQUEH2 {
		fmt.Fprintf(os.Stderr, "-sweep-ports does not apply to -proto %s: every MASQUE port is already its own result\n", o.proto)
		os.Exit(2)
	}
	sweepingPorts = true
}

// A hostname is allowed and resolved inside the tunnel (pingDst), never on the
// host: a local resolver can answer with an address that only routes outside the
// tunnel - on a fake-IP resolver every answer is one. A port or a URL is a
// mistake, the burst speaks ICMP.
func applyPingTarget(o options) {
	if o.pingTarget == "" {
		return
	}
	if !o.tunPingCheck && o.tunPingCount <= 0 {
		fmt.Fprintln(os.Stderr, "-ping-target needs -tun-ping")
		os.Exit(2)
	}
	if addr, err := netip.ParseAddr(o.pingTarget); err == nil {
		pingTarget = addr.String()
		return
	}
	if strings.ContainsAny(o.pingTarget, ":/ ") {
		fmt.Fprintf(os.Stderr, "-ping-target %q must be an IP address or a hostname\n", o.pingTarget)
		os.Exit(2)
	}
	pingTarget = o.pingTarget
}

func validateConfType(o options) {
	if o.confType == "" {
		return
	}
	if !slices.Contains(confTypes, o.confType) {
		fmt.Fprintf(os.Stderr, "-conf-type %q must be one of %s\n", o.confType, strings.Join(confTypes, ", "))
		os.Exit(2)
	}
	if o.conf == "" && o.confType != confTypeNative {
		fmt.Fprintln(os.Stderr, "-conf-type needs -conf FILE")
		os.Exit(2)
	}
	if o.tableOff && isMihomo(o.confType) {
		fmt.Fprintf(os.Stderr, "-table-off does not apply to -conf-type %s: the client owns the routes\n", o.confType)
		os.Exit(2)
	}
}

func applyDNS(o *options) {
	if o.dns == "" && !o.noDNS {
		return
	}
	if o.conf == "" {
		fmt.Fprintln(os.Stderr, "-dns and -no-dns need -conf FILE")
		os.Exit(2)
	}
	if o.dns != "" && o.noDNS {
		fmt.Fprintln(os.Stderr, "-dns and -no-dns contradict each other: drop one")
		os.Exit(2)
	}
	if o.noDNS {
		return
	}

	var servers []string
	for _, item := range strings.Split(o.dns, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if net.ParseIP(item) == nil {
			fmt.Fprintf(os.Stderr, "-dns %q is not an IP address\n", item)
			os.Exit(2)
		}
		servers = append(servers, item)
	}
	if len(servers) == 0 {
		fmt.Fprintln(os.Stderr, "-dns is empty")
		os.Exit(2)
	}
	o.dns = strings.Join(servers, ", ")
}

func rejectMasqueFilters(o options) {
	if o.proto != protoMASQUE && o.proto != protoMASQUEH2 {
		return
	}
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"-node", len(o.colos) > 0},
		{"-country", len(o.countries) > 0},
		{"-exclude-node", len(o.dropColos) > 0},
		{"-exclude-country", len(o.dropCountries) > 0},
	} {
		if f.set {
			fmt.Fprintf(os.Stderr, "%s does not apply to -proto %s: every MASQUE endpoint exits through the same node\n", f.name, o.proto)
			os.Exit(2)
		}
	}
}

func validateMasqueAttempts() {
	if masqueAttempts < 1 {
		fmt.Fprintln(os.Stderr, "-masque-attempts must be at least 1")
		os.Exit(2)
	}
}
