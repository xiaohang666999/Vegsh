//go:build windows

package app

// settingsFieldAnchor is the right-hand field box on a settings card: every
// dropdown on that page is 228 wide and 30 tall, aligned to the card's right
// padding, so one helper keeps the popups over the control that opened them
// even while the single column is scrolled.
func (u *natUI) settingsFieldAnchor(cardY, rowOff float64) (x, y, w, h float64) {
	return u.contentX() + u.contentW() - 16 - 228, cardY + 40 + rowOff, 228, 30
}

// regionAnchor is the Psiphon egress dropdown in the exit/startup card.
func (u *natUI) regionAnchor() (x, y, w, h float64) {
	_, _, exit := u.settingsTops()
	return u.settingsFieldAnchor(exit, 50)
}

// openvpnRegionAnchor is the VPN Gate egress dropdown, one exit-toggle below
// the Psiphon one in the same card.
func (u *natUI) openvpnRegionAnchor() (x, y, w, h float64) {
	_, _, exit := u.settingsTops()
	return u.settingsFieldAnchor(exit, 154)
}

// protonRegionAnchor is the Proton egress dropdown, one exit-toggle below the
// VPN Gate one in the same card.
func (u *natUI) protonRegionAnchor() (x, y, w, h float64) {
	_, _, exit := u.settingsTops()
	return u.settingsFieldAnchor(exit, 258)
}

// familyAnchor is the address-family box in the connection card.
func (u *natUI) familyAnchor() (x, y, w, h float64) {
	conn, _, _ := u.settingsTops()
	return u.settingsFieldAnchor(conn, 162)
}

// presetAnchor is the routing-preset dropdown in the split-rules card.
func (u *natUI) presetAnchor() (x, y, w, h float64) {
	_, routing, _ := u.settingsTops()
	return u.settingsFieldAnchor(routing, 4)
}

// captureAnchor is the capture-mode dropdown at the top of the connection card.
func (u *natUI) captureAnchor() (x, y, w, h float64) {
	conn, _, _ := u.settingsTops()
	return u.settingsFieldAnchor(conn, 4)
}
