//go:build windows

package app

import (
	"strings"

	"vegsh/internal/core"
)

// diagText is what the diagnostics button copies: everything needed to describe
// this install without asking the user to hunt through folders.
// diagHeader is the environment half of the diagnostic snapshot: versions,
// paths and the recorded connection state.
func (u *natUI) diagHeader() string {
	dir, _ := appDir()
	sp, _ := settingsPath()
	cDir, _ := coreDir()
	var b strings.Builder
	b.WriteString(productName + " " + shortVersion() + "\r\n")
	b.WriteString("build: " + guiBuildKind() + "\r\n")
	b.WriteString("lang/theme: " + u.m.set.Lang + " / " + u.m.set.Theme + "\r\n")
	b.WriteString("data: " + dir + "\r\n")
	b.WriteString("core: " + core.CoreInDir(cDir) + "\r\n")
	b.WriteString("core version: " + u.m.coreVersion + "\r\n")
	b.WriteString("settings: " + sp + "\r\n")
	if st, err := loadState(); err == nil {
		b.WriteString("state: " + st.statusLine() + "\r\n")
	}
	return b.String()
}

// diagText is the full snapshot the copy action puts on the clipboard.
func (u *natUI) diagText() string {
	var b strings.Builder
	b.WriteString(u.diagHeader())
	b.WriteString(u.logText())
	return b.String()
}
