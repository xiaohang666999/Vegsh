//go:build !windows

package app

import "github.com/charmbracelet/bubbles/spinner"

const (
	glyphOK   = "✔"
	glyphFail = "✗"
)

var scanSpinner = spinner.Dot

func attachParentConsole() {}

func enableVirtualTerminal() {}
