package app

import (
	"context"
	"fmt"
	"os"
	"time"
)

func loadScanAccount(path string) error {
	a, err := loadAccount(path)
	if err != nil {
		return fmt.Errorf("no WARP account at %s: run \"vegsh register\" first", path)
	}
	applyAccount(a)
	fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf("Using cached WARP account from %s", path)))
	if a.IPv6 == "" {
		fmt.Fprintln(os.Stderr, errPal.fail("this account file predates per-device addresses - IPv6 falls back to a constant that Cloudflare drops; run \"vegsh register\" again"))
	}
	fmt.Fprintln(os.Stderr)
	return nil
}

func runRegisterCmd(ctx context.Context, opts options) error {
	if err := applyRelay(&opts); err != nil {
		return err
	}
	_, ips, err := setupScan(opts)
	if err != nil {
		return err
	}
	timeout := time.Duration(opts.timeoutSec) * time.Second

	var existing account
	if !opts.freshAccount {
		if existing, err = accountToRotate(opts.accountPath); err != nil {
			return err
		}
	}

	a, err := obtainAccount(ctx, opts, ips, timeout, existing)
	if err != nil {
		if opts.proxy == "" {
			return fmt.Errorf("registration failed: %v\ncould not register directly or through a WARP tunnel; retry with -proxy <http(s)/socks5 URL>", err)
		}
		return fmt.Errorf("registration failed: %v", err)
	}
	if err := saveAccount(opts.accountPath, a); err != nil {
		return fmt.Errorf("could not save account to %s: %v", opts.accountPath, err)
	}
	// The connect pipeline renders from the package globals; without applying
	// here the very first connect after a fresh registration would validate
	// against an empty key and fail until a second attempt reloads the file.
	applyAccount(a)
	what := "Registered fresh WARP account"
	if a.ID == existing.ID {
		what = "Rotated the keys of the existing WARP account"
	}
	fmt.Fprintln(os.Stderr, errPal.ok(fmt.Sprintf("%s -> %s", what, opts.accountPath)))
	return nil
}
