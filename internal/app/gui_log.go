//go:build windows

package app

import (
	"strings"
	"time"

	"github.com/lxn/walk"
)

func (u *natUI) addLog(text string, err bool) {
	lv := 0
	if err {
		lv = 2
	}
	u.addLogFull(text, lv, false)
}

// addLogFull appends one line to the log panel.
func (u *natUI) addLogFull(text string, lv int, core bool) {
	u.appendLog(text, lv, core, false)
}

// addLogStage records a line produced by the connection pipeline itself. Those
// lines are the "sessions" view: attempts, endpoint choice, failure and
// disconnect, without the core's own chatter.
func (u *natUI) addLogStage(text string) { u.appendLog(text, 0, false, true) }

func (u *natUI) appendLog(text string, lv int, core, stage bool) {
	u.m.logs = append(u.m.logs, natLog{at: time.Now(), text: text, lv: lv, core: core, stage: stage})
	if len(u.m.logs) > maxLogLines {
		u.trimLogs()
	}
}

// trimLogs keeps the newest lines, giving core chatter at most half the budget
// so the client's own session lines survive a flood. It runs only once the
// panel passes the hard ceiling, so the scan is amortised over thousands of
// appends rather than paid per line.
func (u *natUI) trimLogs() {
	coreBudget := maxCoreLogLines
	out := make([]natLog, 0, trimLogTarget)
	for i := len(u.m.logs) - 1; i >= 0 && len(out) < trimLogTarget; i-- {
		l := u.m.logs[i]
		if l.core {
			if coreBudget == 0 {
				continue
			}
			coreBudget--
		}
		out = append(out, l)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	u.m.logs = out
}

// logText renders every retained line for the clipboard and diagnostics. The
// panel shows one screenful at a time; copying must not inherit that limit.
func (u *natUI) logText() string {
	var b strings.Builder
	for _, l := range u.m.logs {
		b.WriteString(l.at.Format("2006-01-02 15:04:05 "))
		switch {
		case l.lv == 2:
			b.WriteString("ERR  ")
		case l.lv == 1:
			b.WriteString("WARN ")
		case l.core:
			b.WriteString("CORE ")
		default:
			b.WriteString("INFO ")
		}
		b.WriteString(l.text)
		b.WriteString("\r\n")
	}
	return b.String()
}

// setClipboardText retries the hand-off: a screenshot tool or clipboard manager
// can hold the clipboard open for a few dozen milliseconds, and a one-shot
// SetText then fails while the previous content (often an image) stays behind.
// Clearing first matters too: walk sets only CF_UNICODETEXT, and leftover
// formats from a screenshot otherwise survive and paste back as an image.
func setClipboardText(text string) error {
	var err error
	for i := 0; i < 8; i++ {
		if err = walk.Clipboard().Clear(); err != nil {
			time.Sleep(30 * time.Millisecond)
			continue
		}
		if err = walk.Clipboard().SetText(text); err == nil {
			return nil
		}
		time.Sleep(30 * time.Millisecond)
	}
	return err
}
