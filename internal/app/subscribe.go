package app

import (
	"time"
)

const (
	maxSubscriptionBytes = 4 << 20
)

const (
	maxFetchBytes = 2 << 20
)

const (
	// A public subconverter has to fetch the source subscription AND often a
	// remote config (e.g. raw.githubusercontent.com) before it can answer.
	// 15s was too tight and 502s from those backends are frequently transient,
	// so allow a longer single attempt and a couple of retries.
	defaultFetchTimeout = 20 * time.Second
)

const (
	subscriptionTotalTimeout = 50 * time.Second
)

const (
	subscriptionMaxAttempts = 3
)
