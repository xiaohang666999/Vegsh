//go:build windows

package app

import (
	"time"
)

const (
	vpnRowAuto = iota
	vpnRowCountry
	vpnRowCountryAuto
	vpnRowNode
)

var (
	regionCacheMTime time.Time
)

var (
	regionCacheList []regionOption
)

var (
	regionCacheInit bool
)
