//go:build windows

package app

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"vegsh/internal/core"
)

// probeCore stats the core binary and, when present, asks it which protocols
// it can actually parse (`mihomo -t` on a minimal config per protocol). The
// result drives the protocol tiles (unsupported ones are visibly marked) and
// the version line. Runs off the GUI thread; probeCoreCapabilities caches, so
// repeat calls are cheap.
// coreMissingHint explains a missing core in terms the user can act on: the
// two causes look identical in a log line but need different fixes.
func coreMissingHint(dir, bin string) string {
	if _, err := os.Stat(dir); err != nil {
		return tr("内核缺失：当前目录下没有 core 文件夹。请解压整个压缩包后再运行 vegsh.exe（不要只把 exe 单独拿出来）。")
	}
	if fi, err := os.Stat(bin); err == nil && fi.Size() == 0 {
		return tr("内核文件 core\\mihomo.exe 是 0 字节（下载或解压中断），请删掉它后用底栏「核心」按钮重新下载。")
	}
	return tr("内核缺失：core\\mihomo.exe 不存在。多数情况是被杀毒软件隔离，请把 VEGSH 目录加入白名单后，用底栏「核心」按钮重新下载。")
}

func (u *natUI) probeCore() {
	dir, err := coreDir()
	if err != nil {
		return
	}
	u.sync(func() { u.refreshCoreCard(dir) })
	bin := core.CoreInDir(dir)
	if fi, err := os.Stat(bin); err != nil || fi.Size() == 0 {
		// Say which of the two very different problems this is. "Core missing"
		// has two causes that need opposite fixes: the user ran the bare exe
		// without the rest of the archive, or a security product removed
		// mihomo.exe after extraction.
		u.sync(func() {
			u.addLog(coreMissingHint(dir, bin), true)
		})
		return
	}
	ver, supported, perr := probeCoreCapabilities(bin, dir)
	u.sync(func() {
		u.m.coreVersion = ver
		u.m.capab = supported
		if perr != nil {
			u.addLog("Core 能力探测失败: "+perr.Error(), true)
			// A file that exists but cannot be executed is almost always a
			// security product or Smart App Control, not a broken download.
			// Give the exact recovery steps instead of the generic "请升级核心".
			u.addLog(tr("核心文件存在却无法运行时：请把 VEGSH 目录加入杀毒软件白名单；右键 vegsh.exe 与 core\\mihomo.exe → 属性 → 勾选「解除锁定」；Windows 安全中心检查「智能应用控制」是否拦截。完成后重启程序"), true)
		} else {
			var ok []string
			for _, r := range protoRuns {
				if supported[r.name] {
					ok = append(ok, protoLabel(r.name))
				}
			}
			u.addLog("Core "+ver+" 就绪，支持协议: "+strings.Join(ok, "、"), false)
		}
		u.invalidate()
	})
}

func (u *natUI) applyEndpoints(proto string) {
	cs, ok := cachedScanFor(proto, scanFamilyV6())
	if !ok || len(cs.Results) == 0 {
		u.m.endpoints = nil
		u.m.scanFresh = false
		return
	}
	u.m.endpoints = cs.Results
	u.m.scanAt = cs.At
	u.m.scanFresh = time.Since(cs.At) < scanTTL
}

// retryProxySet re-runs the host-side WinINET edit for a live connect whose
// first attempt security software blocked — the user has typically just added
// the client to the suite's trust list. The tunnel itself was already verified
// by the connect, so this only touches the proxy values and the state file.
func (u *natUI) retryProxySet() {
	st, err := loadState()
	if err != nil || !st.Connected || st.MixedPort == 0 {
		return
	}
	u.sync(func() { u.addLog("重新设置系统代理…", false) })
	snap, err := core.SetSystemProxy(st.MixedPort)
	if err != nil && proxyHelperAllowed() {
		u.sync(func() { u.addLog("请求管理员授权设置系统代理（仅本次需要 UAC 确认）…", false) })
		if herr := core.SetSystemProxyElevated(st.MixedPort); herr == nil {
			err = nil
		}
	}
	if err != nil {
		u.sync(func() { u.addLog("系统代理仍被拦截: "+err.Error(), true) })
		return
	}
	if raw, jerr := json.Marshal(snap); jerr == nil {
		st.ProxySnap = raw
	}
	st.ProxyWarn = ""
	if serr := saveState(st); serr != nil {
		u.sync(func() { u.addLog("状态保存失败: "+serr.Error(), true) })
		return
	}
	u.sync(func() { u.addLog("系统代理设置成功", false) })
}
