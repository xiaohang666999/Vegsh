package app

import (
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
)

func intFlag(fs *flag.FlagSet, p *int, def int, short, long string) {
	fs.IntVar(p, short, def, "")
	fs.IntVar(p, long, def, "")
}

func intFlagValidate(fs *flag.FlagSet, p *int, def int, short, long string, validate func(int) error) {
	*p = def
	set := func(s string) error {
		n, err := strconv.ParseInt(s, 0, strconv.IntSize)
		if err != nil {
			return fmt.Errorf("parse error")
		}
		if err := validate(int(n)); err != nil {
			return err
		}
		*p = int(n)
		return nil
	}
	for _, name := range []string{short, long} {
		fs.Func(name, "", set)
		fs.Lookup(name).DefValue = strconv.Itoa(def)
	}
}

func strFlag(fs *flag.FlagSet, p *string, def, short, long string) {
	fs.StringVar(p, short, def, "")
	fs.StringVar(p, long, def, "")
}

func boolFlag(fs *flag.FlagSet, p *bool, short, long string) {
	fs.BoolVar(p, short, false, "")
	fs.BoolVar(p, long, false, "")
}

func addNetFlags(fs *flag.FlagSet, o *options) {
	intFlag(fs, &o.timeoutSec, 2, "t", "timeout")
	boolFlag(fs, &o.ipv6, "6", "ipv6")
	strFlag(fs, &o.iface, "", "I", "interface")
	strFlag(fs, &o.accountPath, defaultAccount, "a", "account")
	fs.StringVar(&o.target, "target", "", "")
}

func addAWGFlags(fs *flag.FlagSet, o *options) {
	fs.BoolVar(&o.genJunk, "gen-junk", false, "")
	fs.IntVar(&awgJc, "jc", awgJc, "")
	fs.IntVar(&awgJmin, "jmin", awgJmin, "")
	fs.IntVar(&awgJmax, "jmax", awgJmax, "")
	fs.StringVar(&awgI1, "i1", awgI1, "")
	addI1GenFlags(fs, o)
}

func addI1GenFlags(fs *flag.FlagSet, o *options) {
	fs.StringVar(&o.genI1, "gen-i1", "", "")
	fs.StringVar(&o.i1Host, "i1-sni", "", "")
}

func setupScanFlags(fs *flag.FlagSet, o *options) {
	addNetFlags(fs, o)
	addAWGFlags(fs, o)
	intFlag(fs, &o.tunnelParallel, defaultTunnelJobs, "jt", "tunnel-jobs")
	intFlagValidate(fs, &o.perSubnet, 5, "n", "sample", validateSample)
	fs.IntVar(&o.port, "port", 0, "")
	fs.StringVar(&o.sweepPorts, "sweep-ports", "", "")
	fs.StringVar(&o.pingTarget, "ping-target", "", "")
	strFlag(fs, &o.proto, protoWG, "p", "proto")
	strFlag(fs, &o.output, "", "o", "output")
	fs.BoolVar(&o.noReport, "no-report", false, "")
	boolFlag(fs, &o.tunPingCheck, "P", "tun-ping")
	fs.IntVar(&o.tunPingCount, "tun-ping-count", 0, "")
	fs.BoolVar(&o.speed, "speed", false, "")
	boolFlag(fs, &o.full, "f", "full")
	fs.StringVar(&o.node, "node", "", "")
	fs.StringVar(&o.country, "country", "", "")
	fs.StringVar(&o.excludeNode, "exclude-node", "", "")
	fs.StringVar(&o.excludeCountry, "exclude-country", "", "")
	fs.BoolVar(&o.best, "best", false, "")
	fs.StringVar(&o.bestBy, "best-by", bestKeyPing, "")
	fs.StringVar(&o.conf, "conf", "", "")
	fs.StringVar(&o.confType, "conf-type", confTypeNative, "")
	fs.StringVar(&masqueSNI, "masque-sni", masqueDefaultSNI, "")
	fs.IntVar(&masqueAttempts, "masque-attempts", masqueDefaultAttempts, "")
	fs.StringVar(&o.through, "through", "", "")
	fs.StringVar(&o.innerProto, "inner-proto", protoWG, "")
	fs.StringVar(&o.outerProto, "outer-proto", protoWG, "")
	fs.BoolVar(&o.tableOff, "table-off", false, "")
	fs.IntVar(&o.mtu, "mtu", 0, "")
	fs.StringVar(&o.dns, "dns", "", "")
	fs.BoolVar(&o.noDNS, "no-dns", false, "")
	fs.BoolVar(&o.plain, "plain", false, "")
	fs.BoolVar(&o.emoji, "emoji", false, "")
	o.wantMeta = true
}

func setupRegisterFlags(fs *flag.FlagSet, o *options) {
	addNetFlags(fs, o)
	addAWGFlags(fs, o)
	strFlag(fs, &o.proxy, "", "x", "proxy")
	fs.StringVar(&o.relay, "relay", defaultRelay, "")
	fs.BoolVar(&o.freshAccount, "fresh", false, "")
	fs.BoolVar(&o.plain, "plain", false, "")
	// The tunnel fallback sweeps both protocols anyway; awg goes first because it
	// is the one that survives DPI, which is why the fallback ran at all.
	o.proto = protoAWG
	o.perSubnet = registerSample
}

func setupFindJunkFlags(fs *flag.FlagSet, o *options) {
	addNetFlags(fs, o)
	addI1GenFlags(fs, o)
	intFlag(fs, &o.tunnelParallel, defaultTunnelJobs, "jt", "tunnel-jobs")
	intFlagValidate(fs, &o.perSubnet, findJunkSample, "n", "sample", validateSample)
	fs.IntVar(&o.threshold, "threshold", defaultJunkThreshold, "")
	fs.BoolVar(&o.plain, "plain", false, "")
	o.proto = protoAWG
	o.tunPingCheck = true
}

func setupFindSNIFlags(fs *flag.FlagSet, o *options) {
	addNetFlags(fs, o)
	intFlag(fs, &o.tunnelParallel, masqueRoundTargets, "jt", "tunnel-jobs")
	fs.IntVar(&o.threshold, "threshold", defaultSNIThreshold, "")
	fs.IntVar(&masqueAttempts, "masque-attempts", masqueDefaultAttempts, "")
	fs.BoolVar(&o.plain, "plain", false, "")
	strFlag(fs, &o.proto, protoMASQUE, "p", "proto")
	o.perSubnet = findSNISample
	o.tunPingCheck = true
}

func setupSocksFlags(fs *flag.FlagSet, o *options) {
	intFlag(fs, &o.timeoutSec, 2, "t", "timeout")
	strFlag(fs, &o.iface, "", "I", "interface")
	strFlag(fs, &o.accountPath, defaultAccount, "a", "account")
	strFlag(fs, &o.endpoint, "", "e", "endpoint")
	strFlag(fs, &o.listen, defaultSocksListen, "l", "listen")
	intFlag(fs, &o.port, defaultSocksPort, "P", "port")
	strFlag(fs, &o.proto, protoWG, "p", "proto")
	addAWGFlags(fs, o)
	fs.StringVar(&masqueSNI, "masque-sni", masqueDefaultSNI, "")
	fs.IntVar(&masqueAttempts, "masque-attempts", masqueDefaultAttempts, "")
	fs.StringVar(&o.through, "through", "", "")
	fs.StringVar(&o.innerProto, "inner-proto", protoWG, "")
	o.perSubnet = 1
}

func setupConnectFlags(fs *flag.FlagSet, o *options) {
	// Everything scan needs, plus the client-core knobs.
	addNetFlags(fs, o)
	addAWGFlags(fs, o)
	intFlag(fs, &o.tunnelParallel, defaultTunnelJobs, "jt", "tunnel-jobs")
	intFlagValidate(fs, &o.perSubnet, 1, "n", "sample", validateSample)
	strFlag(fs, &o.proto, protoAWG, "p", "proto")
	boolFlag(fs, &o.tunPingCheck, "P", "tun-ping")
	fs.IntVar(&o.tunPingCount, "tun-ping-count", 0, "")
	fs.StringVar(&o.node, "node", "", "")
	fs.StringVar(&o.country, "country", "", "")
	fs.StringVar(&o.excludeNode, "exclude-node", "", "")
	fs.StringVar(&o.excludeCountry, "exclude-country", "", "")
	fs.StringVar(&o.through, "through", "", "")
	fs.StringVar(&o.innerProto, "inner-proto", protoWG, "")
	fs.StringVar(&o.outerProto, "outer-proto", protoWG, "")
	fs.StringVar(&o.dns, "dns", "", "")
	fs.BoolVar(&o.noDNS, "no-dns", false, "")
	fs.IntVar(&o.mtu, "mtu", 0, "")
	fs.StringVar(&masqueSNI, "masque-sni", masqueDefaultSNI, "")
	fs.IntVar(&masqueAttempts, "masque-attempts", masqueDefaultAttempts, "")
	// Client-core knobs.
	fs.BoolVar(&o.tunMode, "tun", false, "")
	fs.IntVar(&o.mixedPort, "mixed-port", 7890, "")
	fs.IntVar(&o.apiPort, "api-port", 9090, "")
	fs.StringVar(&o.corePath, "core", "", "")
	fs.BoolVar(&o.scanNow, "scan-now", false, "")
	fs.IntVar(&o.topN, "top", 0, "")
	fs.StringVar(&o.pick, "pick", "", "")
	fs.BoolVar(&o.noProxy, "no-proxy", false, "")
	// Performance tuning (S1-1 / S1-5). Empty keeps the shipped defaults; the
	// WARP_ENDPOINT_RANK / WARP_IP_STACK / WARP_CC env vars override these.
	fs.StringVar(&o.endpointRank, "endpoint-rank", "", "ping|speed (default ping)")
	fs.StringVar(&o.ipStack, "ip-stack", "", "gvisor|system|mixed (default gvisor)")
	fs.StringVar(&o.congestion, "cc", "", "bbr|bbr3|cubic|reno (default bbr)")
	// V1 Psiphon exit: --psiphon enables it; --psiphon-exe overrides the binary
	// location (else PSIPHON_EXE env or <coreDir>/psiphon.exe).
	fs.BoolVar(&o.psiphonMode, "psiphon", false, "")
	fs.StringVar(&o.psiphonExe, "psiphon-exe", "", "")
	fs.BoolVar(&o.openvpnMode, "openvpn", false, "")
	fs.StringVar(&o.openvpnRegion, "openvpn-region", "", "")
	// V3 Proton exit: --proton enables it (wins over --openvpn/--psiphon);
	// --proton-region pins the exit country.
	fs.BoolVar(&o.protonMode, "proton", false, "")
	fs.StringVar(&o.protonRegion, "proton-region", "", "")
	// Skip the connect-time availability/speed gate (the settings page's
	// "连接时验证节点可用性" switch): connect directly, even to a node that
	// would be rejected for measuring too slow.
	fs.BoolVar(&o.skipAvailabilityCheck, "no-availability-check", false, "")
	o.wantMeta = true
}

func setupDisconnectFlags(fs *flag.FlagSet, o *options) {
	fs.StringVar(&o.corePath, "core", "", "")
	fs.IntVar(&o.mixedPort, "mixed-port", 7890, "")
}

// Flags a command does not register stay at their zero value, so each step here
// is a no-op for the commands it does not apply to.
func applyCommonFlags(fs *flag.FlagSet, o *options) {
	for _, f := range []struct{ name, value string }{{"conf", o.conf}, {"o", o.output}} {
		if f.name == "conf" && f.value == confStdout {
			continue
		}
		if strings.HasPrefix(f.value, "-") {
			fmt.Fprintf(os.Stderr, "-%s needs a file name, got %q\n", f.name, f.value)
			os.Exit(2)
		}
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "unexpected argument %q\n", fs.Arg(0))
		os.Exit(2)
	}
	overrideTuningFromEnv(o)
	if awgI1 == i1Keyword {
		awgI1 = ""
	}
	// One invariant for everything downstream: pings is the burst length and
	// tunPingCheck is "burst at all", so -tun-ping-count alone turns the measurement on rather than
	// silently measuring nothing.
	o.tunPingCount = max(o.tunPingCount, 0)
	if o.tunPingCount > 0 {
		o.tunPingCheck = true
	} else if o.tunPingCheck {
		o.tunPingCount = durabilityPings
	}
	// Too short a burst hands back dead endpoints as working: measured 8 of 70
	// "working" wg peers at -tun-ping-count 2 (where a tail run does not even fit) and 13 at
	// -tun-ping-count 3, all of which -tun-ping-count 10 proved dead.
	if o.tunPingCount > 0 && o.tunPingCount < minDurabilityPings {
		fmt.Fprintf(os.Stderr, "-tun-ping-count must be at least %d: a shorter burst reports torn-down endpoints as working\n", minDurabilityPings)
		os.Exit(2)
	}
	if o.port < 0 || o.port > 65535 {
		fmt.Fprintln(os.Stderr, "-port must be between 1 and 65535")
		os.Exit(2)
	}
	if o.genJunk {
		if o.proto != protoAWG {
			fmt.Fprintln(os.Stderr, "-gen-junk needs AmneziaWG: use -proto awg")
			os.Exit(2)
		}
		applyGenJunk(fs)
	}
	applyGenI1(fs, o)
	validateJunkParams()
	validateMTU(*o)
	validateConfType(*o)
	validateSweepPorts(*o)
	applyPingTarget(*o)
	validateBestBy(o)
	rejectBestConfStdout(*o)
	applyDNS(o)
	applyTarget(o)
	applyNode(o)
	rejectMasqueFilters(*o)
	validateMasqueAttempts()
	validateThrough(fs, *o)
	applyNestedJobs(fs, o)
}
