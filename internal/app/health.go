package app

import (
	"net/http"
	"sync"
	"time"
)

const (
	// healthInterval spaces the checks: one ping per second, as the settings
	// page's guardian contract promises. A hanging probe stretches that into a
	// check every healthProbeTimeout+1s instead - the loop stays sequential so
	// a dead tunnel never piles probes up.
	healthInterval = 1 * time.Second
)

const (
	// healthProbeTimeout bounds one ping to https://google.com/generate_204.
	// generate_204 is a ~200-byte answer; anything past 3 seconds is a dead
	// data plane, not a slow one.
	healthProbeTimeout = 3 * time.Second
)

const (
	// healthWarnLimit is how many consecutive failures the log tolerates
	// silently: the second miss in a row is the point where a slow answer
	// stops looking like a blip and starts looking like an outage, so the
	// WARN fires exactly then - once per outage.
	healthWarnLimit = 2
)

const (
	// healthFailLimit consecutive failures before the endpoint counts as dead.
	// One failure can be a busy core or a transient timeout; several within
	// seconds cannot.
	healthFailLimit = 3
)

const (
	// healthOwnerFile holds the pid of whoever currently owns this session's
	// health check and repair. Exactly one owner at a time, enforced by O_EXCL
	// and confirmed by whether that pid still runs - see claimHealthOwner.
	healthOwnerFile = "health-owner"
)

var (
	healthProbeMu sync.Mutex
)

var (
	healthProbeClients = map[int]*http.Client{}
)
