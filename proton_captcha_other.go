//go:build !windows

package main

// Proton's in-app captcha dialog is Windows-only (walk.WebView). Headless
// builds leave protonHumanVerify nil; registration then asks the user to
// finish verification in the GUI.
