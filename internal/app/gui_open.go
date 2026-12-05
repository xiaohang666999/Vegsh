//go:build windows

package app

import (
	"os"
	"os/exec"
)

// openURL hands a URL to the shell's default handler.
func openURL(url string) {
	if url == "" {
		return
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

// openDir reveals a path in Explorer; a file is revealed by selecting it.
func openDir(path string) {
	if fi, err := os.Stat(path); err == nil && !fi.IsDir() {
		_ = exec.Command("explorer", "/select,"+path).Start()
		return
	}
	_ = exec.Command("explorer", path).Start()
}

func (u *natUI) openDataDir() {
	dir, err := appDir()
	if err != nil {
		u.addLog(err.Error(), true)
		return
	}
	openDir(dir)
}
