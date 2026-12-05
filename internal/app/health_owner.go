package app

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"vegsh/internal/core"
)

func ownerClaimPath() (string, error) {
	home, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, healthOwnerFile), nil
}

// currentHealthOwner is the pid that owns health right now, and whether it is
// still alive. A missing claim means nobody owns it; a claim naming a dead pid
// means nobody owns it either, only messily.
func currentHealthOwner() (pid int, alive bool) {
	p, err := ownerClaimPath()
	if err != nil {
		return 0, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return 0, false
	}
	pid, err = strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if !processAlive(pid) {
		return pid, false
	}
	return pid, true
}

// claimHealthOwner takes ownership of health for pid, when nobody living holds
// it. Idempotent for the same pid: a GUI ticking every two seconds renews the
// same claim rather than fighting itself for it.
func claimHealthOwner(pid int) bool {
	p, err := ownerClaimPath()
	if err != nil {
		return false
	}
	for attempt := 0; attempt < 2; attempt++ {
		f, ferr := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if ferr == nil {
			_, _ = fmt.Fprintf(f, "%d\n", pid)
			_ = f.Close()
			return true
		}
		if !os.IsExist(ferr) {
			return false
		}
		if owner, ok := currentHealthOwner(); ok {
			return owner == pid
		}
		// Stale claim: its owner is gone. Only a clean overwrite could lose a
		// race here, and the loser's next tick re-reads the claim instead of
		// assuming the repair it never started is still wanted.
		_ = os.Remove(p)
	}
	return false
}

// releaseHealthOwner gives the claim back, but only if it is ours - never pull
// a claim another process is mid-repair under.
func releaseHealthOwner(pid int) {
	p, err := ownerClaimPath()
	if err != nil {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	owner, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || owner != pid {
		return
	}
	_ = os.Remove(p)
}

// lostHealthOwner is true when the claim now names another living process: the
// GUI opened and took over, and a second watcher is one too many.
func lostHealthOwner(pid int) bool {
	owner, alive := currentHealthOwner()
	return alive && owner != pid
}

// healthGuardRepairEnabled keeps legacy/CLI guards on by default while allowing
// GUI-created guards to honor the persisted switch on every cycle.
func healthGuardRepairEnabled(opts options, settingsAutoRepair bool) bool {
	return !opts.noGuard && (!opts.followDataGuardSetting || settingsAutoRepair)
}

func currentHealthGuardRepairEnabled(opts options) bool {
	settingsAutoRepair := true
	if opts.followDataGuardSetting {
		settingsAutoRepair = loadSettings().AutoRepair
	}
	return healthGuardRepairEnabled(opts, settingsAutoRepair)
}

func runHealthGuardCmd(ctx context.Context, opts options) error {
	if opts.mixedPort <= 0 {
		opts.mixedPort = core.DefaultMixedPort
	}
	pid := os.Getpid()
	if !claimHealthOwner(pid) {
		// Somebody is already looking after this session - the GUI opened, or
		// a guard from an earlier connect is still alive. Two watchers would
		// eventually discover the same dead endpoint at once and rotate it in
		// opposite directions.
		logf := func(s string) {
			fmt.Fprintln(os.Stderr, time.Now().Format("15:04:05")+" [guard] "+s)
		}
		logf("已有进程负责本会话的健康检查，退出")
		return nil
	}
	defer releaseHealthOwner(pid)

	logf := func(s string) {
		fmt.Fprintln(os.Stderr, time.Now().Format("15:04:05")+" [guard] "+s)
	}
	if currentHealthGuardRepairEnabled(opts) {
		logf(fmt.Sprintf("数据面守护已启动 (port=%d)", opts.mixedPort))
	} else {
		logf(fmt.Sprintf("数据面监控已启动，自动修复关闭 (port=%d)", opts.mixedPort))
	}

	var fails int
	// googleDown tracks the one warned outage currently in flight: the failure
	// line is logged once when the misses pass healthWarnLimit, and the log
	// stays silent about the outage until the data plane answers again - at
	// which point a single recovery line closes it out.
	googleDown := false
	// psiphonRestarts / psiphonUnderlayFails count consecutive Psiphon-side
	// repairs for a Psiphon session; both reset the moment the data plane
	// answers (see psiphon_health.go).
	var (
		psiphonRestarts      int
		psiphonUnderlayFails int
		// proxyTakebacks bounds the tug-of-war with another client that keeps
		// rewriting WinINET. Two attempts is enough to survive a one-off grab;
		// beyond that the honest answer is "this session is not proxied".
		proxyTakebacks int
	)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(healthInterval):
		}
		// Step aside if another process has taken the claim, whoever it is:
		// one session, one repairer. Ownership itself is decided by
		// claimHealthOwner; this only notices when the answer changed.
		if lostHealthOwner(pid) {
			logf("健康检查归属已转交给其他进程，退出守护")
			return nil
		}
		st, err := loadState()
		if err != nil || !st.Connected || st.CorePID <= 0 {
			logf("会话已结束，退出守护")
			return nil
		}
		repairEnabled := currentHealthGuardRepairEnabled(opts)
		// TUN mode routes without the WinINET proxy, a -no-proxy session never
		// had us set it, and a blocked proxy write left it as-is: in all three
		// the host proxy is not our signal, so only read it when we did set it.
		if repairEnabled && !st.TUN && !st.NoProxy && st.ProxyWarn == "" && !core.SystemProxyEnabledAt(st.MixedPort) {
			// Another client (v2rayN and friends rewrite WinINET on their own
			// timer) took the host proxy. Exiting here used to be silent, so the
			// window kept showing "已连接" while every browser went out directly —
			// the user believes they are on Psiphon and are actually on their ISP.
			// Try once to take it back; if that fails, record the loss so the GUI
			// can stop claiming the tunnel is carrying traffic.
			if proxyTakebacks < 2 {
				proxyTakebacks++
				if _, rerr := core.SetSystemProxy(st.MixedPort); rerr == nil {
					logf(fmt.Sprintf("系统代理被其它程序改动，已恢复（第 %d 次）", proxyTakebacks))
					continue
				}
			}
			markProxyLost(st)
			if core.SystemProxyPointsElsewhere(st.MixedPort) {
				// Another client holds the proxy: this tunnel carries nothing, and
				// leaving it lit is the "connected but every page goes direct"
				// report. End the session honestly.
				logf("系统代理被其它程序占用，无法恢复：结束本次会话")
				giveUp(logf)
				return nil
			}
			// The proxy is simply off. That may be deliberate (the user switched
			// to TUN, or is troubleshooting), so keep watching instead of tearing
			// the session down — the UI already shows 直连中.
			logf("系统代理已关闭，本次会话不再经过代理（可在设置里重新开启）")
			return nil
		}
		res := checkDataPlane(st.MixedPort, st.Family)
		verdict := judgeHealth(fails, res.OK)
		fails = verdict.fails
		if !verdict.repair {
			if res.OK {
				psiphonRestarts = 0
				psiphonUnderlayFails = 0
				if googleDown {
					googleDown = false
					logf("[info] google连接已恢复")
				}
				continue
			}
			// Success is silent; a short failure streak is silent too. Only
			// once the streak reaches the limit is the log told, exactly
			// once per outage (the next line would be repair).
			if fails >= healthWarnLimit && !googleDown {
				googleDown = true
				logf("[warn] 连接google服务器失败")
			}
			continue
		}
		if !googleDown {
			googleDown = true
			logf("[warn] 连接google服务器失败")
		}
		// Reload immediately before the first state-changing repair attempt: a
		// switch-off during the HTTP probe should still leave this cycle read-only.
		if !currentHealthGuardRepairEnabled(opts) {
			continue
		}
		// A Proton session is repaired by rotating the Proton entry, not the
		// underlay: the entry pool is what churns, and a bare WARP re-connect
		// would silently drop the Proton hop the user chose.
		if st.ProtonMode {
			if fe := ctx.Err(); fe != nil {
				return nil
			}
			logf("数据面无响应（Proton 出口失效）：正在更换 Proton 出口节点…")
			if _, ok := repairProtonOnce(ctx, st, logf); ok {
				fails = 0
				continue
			}
			if done, derr := loadState(); derr == nil && !done.Connected {
				logf("会话已由用户断开，退出守护")
				return nil
			}
			logf("没有可用的 Proton 节点，结束会话")
			giveUp(logf)
			return nil
		}
		// An OpenVPN session is repaired by rotating the VPN Gate relay, not by
		// rotating the underlay: the relay is the part that churns, and a bare
		// WARP re-connect would silently drop the exit the user chose.
		if st.OpenVPNMode {
			if fe := ctx.Err(); fe != nil {
				return nil
			}
			logf("OpenVPN 出口失效：更换 VPN Gate 节点并重建会话…")
			if _, ok := repairOpenVPNOnce(ctx, st, logf); ok {
				fails = 0
				continue
			}
			if done, derr := loadState(); derr == nil && !done.Connected {
				logf("会话已由用户断开，退出守护")
				return nil
			}
			logf("没有可用的 VPN Gate 节点，结束会话")
			giveUp(logf)
			return nil
		}
		// A Psiphon session is repaired by RESTARTING Psiphon, never by rotating
		// the WARP underlay: the latter would silently swap the final exit back
		// to WARP, which is exactly the mis-route this branch exists to avoid.
		// Give up only after several consecutive failed restarts.
		if st.PsiphonMode {
			if fe := ctx.Err(); fe != nil {
				return nil
			}
			// Which layer failed? Two remedies, one per layer:
			//  - underlay dead: the base protocol is a WARP layer, so rotating
			//    it is the right fix — re-establish it on another endpoint and
			//    bring Psiphon back up on top of it. The exit stays Psiphon.
			//  - underlay alive: the Psiphon sidecar itself is at fault, so
			//    restart it on the SAME port (mihomo's config names it).
			under := underlaySocksPort(st.MixedPort)
			if uerr := probeUnderlaySocks(ctx, under, underlayProbeTimeout); uerr != nil {
				logf(fmt.Sprintf("基础协议 underlay 不可用 (%v)：重建基础协议并在其上恢复 Psiphon", uerr))
				psiphonUnderlayFails++
				if psiphonUnderlayFails > psiphonUnderlayLimit {
					logf(fmt.Sprintf("基础协议连续 %d 次重建失败，结束会话", psiphonUnderlayFails))
					giveUp(logf)
					return nil
				}
				repairOpts := optionsFromState(st)
				repairOpts.mixedPort = st.MixedPort
				repairOpts.apiPort = st.APIPort
				repairOpts.psiphonMode = true
				tried := map[string]bool{}
				if _, ok := repairOnce(ctx, repairOpts, st.Endpoint, tried, logf); ok {
					logf("已在新的基础端点上恢复 Psiphon 会话")
					psiphonUnderlayFails = 0
					fails = 0
					continue
				}
				// Every cached candidate failed: the cache is stale as a whole.
				logf("缓存端点全部失活，重新扫描…")
				repairOpts.scanNow = true
				if _, ok := repairOnce(ctx, repairOpts, st.Endpoint, tried, logf); ok {
					logf("已在新的基础端点上恢复 Psiphon 会话")
					psiphonUnderlayFails = 0
					fails = 0
					continue
				}
				if done, derr := loadState(); derr == nil && !done.Connected {
					logf("会话已由用户断开，退出守护")
					return nil
				}
				logf("无法重建基础协议，结束会话")
				giveUp(logf)
				return nil
			}
			if psiphonRestarts >= psiphonRestartLimit {
				logf(fmt.Sprintf("Psiphon 连续重启 %d 次仍不通，放弃", psiphonRestarts))
				giveUp(logf)
				return nil
			}
			psiphonRestarts++
			logf(fmt.Sprintf("underlay 正常，重启 Psiphon 出口（第 %d/%d 次）…", psiphonRestarts, psiphonRestartLimit))
			if perr := restartPsiphon(ctx, st, logf); perr != nil {
				logf("重启 Psiphon 失败: " + perr.Error())
			} else if r := checkDataPlane(st.MixedPort, st.Family); r.OK {
				logf("Psiphon 重启后数据面已恢复")
				psiphonRestarts = 0
			} else {
				logf("Psiphon 重启后数据面仍不通")
			}
			fails = 0
			continue
		}
		repairOpts := optionsFromState(st)
		repairOpts.mixedPort = st.MixedPort
		repairOpts.apiPort = st.APIPort
		tried := map[string]bool{}
		if fe := ctx.Err(); fe != nil {
			return nil
		}
		if _, ok := repairOnce(ctx, repairOpts, st.Endpoint, tried, logf); ok {
			continue
		}
		// Every cached candidate failed: the cache is stale as a whole. One
		// fresh scan is what a failing connect does too, and it is the only
		// thing that can offer endpoints this host has not lost yet.
		logf("缓存端点全部失活，重新扫描…")
		repairOpts.scanNow = true
		if _, ok := repairOnce(ctx, repairOpts, st.Endpoint, tried, logf); ok {
			continue
		}
		// Not every exhausted repair means the network gave up on us - the
		// user may have disconnected while it worked. Say which it was: a
		// "nothing can be revived" line over a session somebody closed is how
		// a correct shutdown gets reported as an outage.
		if done, derr := loadState(); derr == nil && !done.Connected {
			logf("会话已由用户断开，退出守护")
			return nil
		}
		giveUp(logf)
		return nil
	}
}

// runHealthGuard is the guard's entry point when spawned detached: it parses
// the two ports connect handed it and blocks watching the data plane until the
// session ends. Context lifetime belongs to the process, so nothing here can
// outlive a session that another command already ended.
func runHealthGuard(args []string) int {
	fs := flag.NewFlagSet("guard", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	mixedPort := fs.Int("mixed-port", core.DefaultMixedPort, "local proxy port to probe")
	apiPort := fs.Int("api-port", core.DefaultAPIPort, "core controller port")
	followDataGuardSetting := fs.Bool("follow-data-guard", false, "follow the saved GUI automatic-repair switch")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// The guard runs detached with no console of its own, so its findings would
	// evaporate if they went to stderr. Everything it says lands in the same
	// log every other headless part of the client uses - the whole point of
	// watching the data plane is being able to read afterwards what it saw.
	if home, herr := appDir(); herr == nil {
		if f, ferr := os.OpenFile(filepath.Join(home, "vegsh.log"),
			os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); ferr == nil {
			os.Stderr = f
			log.SetOutput(f)
			log.SetFlags(log.LstdFlags)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	opts := options{
		mixedPort:              *mixedPort,
		apiPort:                *apiPort,
		followDataGuardSetting: *followDataGuardSetting,
	}
	if err := runHealthGuardCmd(ctx, opts); err != nil {
		fmt.Fprintln(os.Stderr, "guard: "+err.Error())
		return 1
	}
	return 0
}

// ensureSessionGuard makes sure a connected session has exactly one watcher.
// It is safe to call from anywhere that observes a session - a connect or a
// status run - because ownership is decided once, by the claim:
//
//	already owned by a living process  -> do nothing
//	nobody owns it                     -> spawn a guard, which claims it
//	claimed by a process since dead    -> the claim is stale, so spawn
//
// That last case is why a killed guard is not the end of monitoring: the next
// process to look at the session replaces it. Nothing polls the guard from
// outside, and nothing needs to.
func ensureSessionGuard(st clientState, followDataGuardSetting bool) {
	// A Psiphon session is watched too, but by a Psiphon-aware guard: the guard
	// reads the state every cycle and repairs a Psiphon session by restarting
	// Psiphon, never by rotating the WARP underlay (see psiphon_health.go).
	if _, alive := currentHealthOwner(); alive {
		return
	}
	spawnHealthGuard(st, followDataGuardSetting)
}

// spawnHealthGuard starts a detached guard for a session this process is about
// to leave behind (a CLI connect returns while the core keeps serving). It is
// launched hidden and never waited on: its lifetime belongs to the session, not
// to this process. GUI-created guards can follow the persisted guardian switch
// so disabling automatic repair takes effect without stopping connectivity checks.
func spawnHealthGuard(st clientState, followDataGuardSetting bool) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	port := st.MixedPort
	if port <= 0 {
		port = core.DefaultMixedPort
	}
	args := []string{"guard", "--mixed-port", strconv.Itoa(port), "--api-port", strconv.Itoa(st.APIPort)}
	if followDataGuardSetting {
		args = append(args, "--follow-data-guard")
	}
	cmd := exec.Command(exe, args...)
	hideGuard(cmd)
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, errPal.warn("health guard not started: "+err.Error()))
		return
	}
	_ = cmd.Process.Release()
	fmt.Fprintln(os.Stderr, errPal.dim(fmt.Sprintf("health guard: pid %d watches the data plane on port %d", cmd.Process.Pid, port)))
}
