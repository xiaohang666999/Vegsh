//go:build windows

package app

import (
	"strings"
)

// persistSession copies the session choices into the preference file and saves
// it, so a protocol or switch the user picked survives the process. Called when
// a connect starts and when the window closes.
func (u *natUI) persistSession() {
	m := u.m
	m.set.Proto = m.proto
	m.set.Pin = m.pin
	m.set.Psiphon = m.psiphon
	m.set.OpenVPN = m.openvpn
	m.set.Proton = m.proton
	m.set.OuterProto = m.outerProto
	m.set.InnerProto = m.innerProto
	if err := saveSettings(m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	}
}

// mutateSettings applies fn to the persisted preferences, saves them and marks
// the session as needing a reconnect (a live session read its settings when it
// started; changing them now cannot reach it).
func (u *natUI) mutateSettings(fn func(*clientSettings)) {
	fn(&u.m.set)
	if err := saveSettings(u.m.set); err != nil {
		u.addLog(tr("设置保存失败: ")+err.Error(), true)
	} else if u.m.connected {
		u.m.setDirty = true
	}
	u.invalidate()
}

func guiBuildKind() string {
	if windowsGUIBuild == "1" {
		return "Windows GUI (windowsgui)"
	}
	return "Windows console"
}

func orEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
