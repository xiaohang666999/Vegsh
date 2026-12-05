//go:build windows

package app

// applyLang switches the active UI language and repaints the window.
func (u *natUI) applyLang() {
	uiLang = u.m.set.Lang
	if uiLang != langEN {
		uiLang = langZH
	}
	u.invalidate()
}
