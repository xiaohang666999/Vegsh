package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// errPsiphonPolicyBlocked marks a Windows Smart App Control / WDAC refusal to
// load psiphon.exe. This is environmental and permanent for that file: rotating
// WARP endpoints or rescanning cannot fix it, so the connect loop aborts at
// once instead of burning every candidate (and confusing the user with a wall
// of "underlay 数据面不可用" follow-on errors).
var errPsiphonPolicyBlocked = errors.New("psiphon.exe blocked by Windows code integrity policy")

// isPolicyBlocked recognises the forms CreateProcess reports when a code
// integrity policy refuses an unsigned image: WinError 4551, "An Application
// Control policy has blocked this file", or a Device Guard message.
func isPolicyBlocked(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "application control policy") ||
		strings.Contains(s, "blocked this file") ||
		strings.Contains(s, "device guard") ||
		strings.Contains(s, "4551")
}

// Psiphon wraps the external Psiphon executable as a localhost SOCKS5 proxy
// (V1 exit). vegsh starts it, learns the dynamic SOCKS port from the
// ListeningSocksProxyPort notice, renders a mihomo config that egresses through
// that port, and stops it on disconnect. Psiphon itself owns server discovery,
// selection, protocol, obfuscation, tactics and the tunnel — vegsh does
// none of that. This file is the lifecycle only: no health guard, no repair
// loop, no endpoint manager, no GUI.
type Psiphon struct {
	mu        sync.Mutex
	cmd       *exec.Cmd
	cancel    context.CancelFunc
	pid       int
	socksPort int
	state     psiphonState
	dataDir   string
	exePath   string
	upstream  string
	done      chan struct{}
}

type psiphonState int

const (
	psiphonStopped psiphonState = iota
	psiphonStarting
	psiphonSocksReady
	psiphonTunnelReady
	psiphonRealTrafficReady
	psiphonFailed
	psiphonStopping
)

// Start launches Psiphon with the given launch parameters and begins parsing its
// notices. It does NOT block on readiness — call WaitForSocks and then
// WaitForTunnel. On failure it cleans up and returns an error.
func (p *Psiphon) Start(ctx context.Context, l psiphonLaunch) error {
	p.mu.Lock()
	if p.cmd != nil {
		p.mu.Unlock()
		return fmt.Errorf("psiphon: already running")
	}
	p.state = psiphonStarting
	p.dataDir = l.DataDir
	p.exePath = l.ExePath
	p.upstream = l.Upstream
	p.socksPort = l.SocksPort
	p.pid = 0

	if err := os.MkdirAll(l.DataDir, 0o755); err != nil {
		p.mu.Unlock()
		return fmt.Errorf("psiphon: data dir: %w", err)
	}
	cfg, err := buildPsiphonConfig(l)
	if err != nil {
		p.mu.Unlock()
		return err
	}
	cb, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		p.mu.Unlock()
		return fmt.Errorf("psiphon: config marshal: %w", err)
	}
	cfgPath := filepath.Join(l.DataDir, "psiphon-config.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		p.mu.Unlock()
		return fmt.Errorf("psiphon: write config: %w", err)
	}

	cmdCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(cmdCtx, l.ExePath, "-config", cfgPath, "-dataRootDirectory", l.DataDir)
	cmd.Dir = l.DataDir
	// psiphon.exe is a console application; spawned from the windowsgui build it
	// would pop its own black console window on every connect (and every guard
	// restart). Suppress it exactly as the core and the guard do.
	hideGuard(cmd)
	stdout, err1 := cmd.StdoutPipe()
	stderr, err2 := cmd.StderrPipe()
	if err1 != nil || err2 != nil {
		cancel()
		p.mu.Unlock()
		return fmt.Errorf("psiphon: pipe: %v/%v", err1, err2)
	}
	p.cmd = cmd
	p.cancel = cancel
	p.done = make(chan struct{})
	p.mu.Unlock()

	if err := cmd.Start(); err != nil {
		cancel()
		p.mu.Lock()
		p.cmd = nil
		p.cancel = nil
		p.done = nil
		p.mu.Unlock()
		if isPolicyBlocked(err) {
			return fmt.Errorf("%w: Windows 智能应用控制/代码完整性策略阻止加载 %s（psiphon.exe 未签名、无发布者信誉）。请在 Windows 安全中心关闭智能应用控制、换用已签名的 psiphon.exe，或暂时改用 OpenVPN 出口（不依赖该进程）: %v",
				errPsiphonPolicyBlocked, l.ExePath, err)
		}
		return fmt.Errorf("psiphon: start %s: %w", l.ExePath, err)
	}
	p.mu.Lock()
	p.pid = cmd.Process.Pid
	p.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); p.scanNotices(stdout) }()
	go func() { defer wg.Done(); p.scanNotices(stderr) }()
	go func() {
		wg.Wait()
		p.mu.Lock()
		if p.done != nil {
			close(p.done)
		}
		p.mu.Unlock()
	}()
	return nil
}

// WaitForSocks blocks until Psiphon reports its SOCKS port, or the process
// exits, or the deadline passes. On timeout/exit it stops Psiphon and returns an
// error so the caller never believes it is CONNECTED on a dead listener.
func (p *Psiphon) WaitForSocks(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		p.mu.Lock()
		port := p.socksPort
		ready := p.state >= psiphonSocksReady
		done := p.done
		p.mu.Unlock()
		if port > 0 && ready {
			return nil
		}
		if done != nil {
			select {
			case <-done:
				p.fail()
				p.Stop()
				return fmt.Errorf("psiphon process exited before SOCKS was ready")
			default:
			}
		}
		select {
		case <-ctx.Done():
			p.fail()
			p.Stop()
			return fmt.Errorf("psiphon wait cancelled: %w", ctx.Err())
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			p.fail()
			p.Stop()
			return fmt.Errorf("psiphon SOCKS not ready within %s", timeout)
		}
	}
}

// WaitForTunnel blocks until Psiphon reports a real established tunnel (the
// `Tunnels` notice), or the process exits, or the deadline passes. This is the
// difference between "the SOCKS listener is up" and "Psiphon actually reached a
// server": a listening SOCKS port with no tunnel accepts CONNECT and then drops
// every request, which is exactly the "connected, nothing loads" lie this guard
// exists to prevent. On timeout the caller decides whether to retry or stop.
func (p *Psiphon) WaitForTunnel(ctx context.Context, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		p.mu.Lock()
		ready := p.state >= psiphonTunnelReady
		done := p.done
		upstream := p.upstream
		p.mu.Unlock()
		if ready {
			return nil
		}
		if done != nil {
			select {
			case <-done:
				p.fail()
				return fmt.Errorf("psiphon 进程在建起隧道前退出")
			default:
			}
		}
		select {
		case <-ctx.Done():
			p.fail()
			return fmt.Errorf("psiphon 等待隧道被取消: %w", ctx.Err())
		case <-time.After(150 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			p.fail()
			u := upstream
			if u == "" {
				u = "(直连)"
			}
			return fmt.Errorf("psiphon 在 %s 内未建立隧道（上游 %s）：检查 underlay 是否可用", timeout, u)
		}
	}
}

// Upstream reports the underlay Psiphon dials through ("" = direct), for logs.
func (p *Psiphon) Upstream() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.upstream
}

// Port returns the dynamic SOCKS port Psiphon reported (0 until ready).
func (p *Psiphon) Port() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.socksPort
}

// PID returns the OS process id of the running Psiphon (0 if not started).
func (p *Psiphon) PID() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.pid
}

// IsRunning reports whether the Psiphon process was started in this instance.
func (p *Psiphon) IsRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cmd != nil
}

// Stop terminates the Psiphon process (via its context) and waits for exit.
func (p *Psiphon) Stop() error {
	p.mu.Lock()
	cancel := p.cancel
	cmd := p.cmd
	done := p.done
	dataDir := p.dataDir
	p.state = psiphonStopping
	p.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		}
	}
	p.mu.Lock()
	p.cmd = nil
	p.cancel = nil
	p.pid = 0
	p.socksPort = 0
	// psiphonFailed is terminal: a launch that never built a tunnel stays
	// marked as failed even after the process is reaped, so callers and logs
	// can tell "torn down after working" from "never worked".
	if p.state != psiphonFailed {
		p.state = psiphonStopped
	}
	p.mu.Unlock()
	// The process is gone, so its bolt datastore lock is released: refresh the
	// region list from the server entries it just downloaded. Per-run cadence —
	// every connect cycle leaves the dropdown with the latest known set.
	refreshPsiphonRegionsFromDataStore(dataDir)
	return nil
}

// fail records that this launch will never reach tunnel readiness.
func (p *Psiphon) fail() {
	p.mu.Lock()
	p.state = psiphonFailed
	p.mu.Unlock()
}

// MarkRealTrafficReady records that a real request completed through the tunnel
// (the caller's data-plane proof). It is the only state that means "usable",
// as opposed to "the SOCKS listener is up" or "a tunnel handshake succeeded".
func (p *Psiphon) MarkRealTrafficReady() {
	p.mu.Lock()
	if p.state < psiphonRealTrafficReady {
		p.state = psiphonRealTrafficReady
	}
	p.mu.Unlock()
}

// State reports the launch lifecycle state, for logs and diagnostics.
func (p *Psiphon) State() psiphonState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}
