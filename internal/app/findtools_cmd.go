package app

import (
	"context"
	"fmt"
	"time"
)

func runFindJunkCmd(ctx context.Context, opts options) error {
	if err := validateThreshold(opts.threshold); err != nil {
		return err
	}
	if err := loadScanAccount(opts.accountPath); err != nil {
		return err
	}
	run, _, err := setupScan(opts)
	if err != nil {
		return err
	}
	return runFindJunk(ctx, opts, run, time.Duration(opts.timeoutSec)*time.Second)
}

func runFindSNICmd(ctx context.Context, opts options) error {
	validateSNIProto(opts)
	if err := validateThreshold(opts.threshold); err != nil {
		return err
	}
	if err := loadScanAccount(opts.accountPath); err != nil {
		return err
	}
	run, ips, err := setupScan(opts)
	if err != nil {
		return err
	}
	if masqueAcct == nil {
		return fmt.Errorf("%s holds no MASQUE device: run \"vegsh register\" again", opts.accountPath)
	}
	return runFindSNI(ctx, opts, run, ips, time.Duration(opts.timeoutSec)*time.Second)
}
