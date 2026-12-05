//go:build windows

package app

const (
	autoRunKey = `Software\Microsoft\Windows\CurrentVersion\Run`
)

const (
	autoRunValue = "WARPClient"
)
