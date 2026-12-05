package app

import (
	"net/http"
	"sync"
	"time"
)

const (
	// appName is the program's identity on disk and on the wire: the log file,
	// the %APPDATA% fallback folder and the User-Agent all use it, so it stays
	// lower case and free of spaces.
	appName = "vegsh"
)

const (
	// productName is what the user reads — About page, diagnostics header.
	productName = "VEGSH"
)

const (
	coreDirName = "core"
)

const (
	stateName = "state.json"
)

const (
	// scanTTL is how long a scan result stays "fresh" before a connect re-scans.
	scanTTL = 6 * time.Hour
)

// dataPlaneSources are the URLs a data-plane probe proves itself with, tried in
// order until one answers. Every one is a hostname, so a completed request
// through the mixed port exercises DNS + TCP + TLS + HTTP inside the tunnel in
// one round-trip - the only kind of evidence that distinguishes a live tunnel
// from one whose handshake succeeded and whose packets then went nowhere.
//
// Three of them because each can refuse a given egress for reasons that have
// nothing to do with the tunnel: Cloudflare 403s some CN exits, and an echo
// service can simply be down. One answered request is proof; three refusals
// are not proof of anything, which is why all three failing is a failure.
var dataPlaneSources = []string{
	"https://speed.cloudflare.com/meta",
	// The IP echo sits before Cloudflare's trace on purpose: VPN Gate exits
	// intermittently cannot reach Cloudflare at all, and the probe budget used
	// to be spent entirely on the two Cloudflare sources before this one was
	// tried. ipify answers with the exit IP, which is what the home tile needs;
	// the trace only adds colo/city when Cloudflare is reachable.
	"https://api.ipify.org",
	"https://www.cloudflare.com/cdn-cgi/trace",
}

var (
	exitProbeMu sync.Mutex
)

var (
	exitProbeClients = map[int]*http.Client{}
)

const (
	verifyPayloadBytes = 128 * 1024
)

const (
	verifyPayloadTimeout = 12 * time.Second
)

const (
	psiphonSpeedProbeBytes = 3 * 1024 * 1024
)

const (
	psiphonSpeedProbeTimeout = 10 * time.Second
)

const (
	psiphonMinBps = 150 * 1024
)

const (
	psiphonSpeedRetries = 1
)
