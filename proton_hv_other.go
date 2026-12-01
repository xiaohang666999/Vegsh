//go:build !windows

package main

import "context"

// On a non-Windows build there is no WebView2 runtime, so a signup that asks
// for a captcha fails with an explicit message instead of hanging.
func init() {
	protonHVHook = func(ctx context.Context, apiBase, hvToken string) (string, error) {
		return "", protonHVUnavailable
	}
}
