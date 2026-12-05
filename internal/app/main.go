package app

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
)

const (
	noWorkingMsg = "every matching endpoint was torn down mid-stream"
)

const (
	masqueBlockedMsg = "no MASQUE endpoint passed data - this network blocks it, try -p awg"
)

func runWithUI(opts options, cancel context.CancelFunc, ping bool, header, quitHint string, work func(emitter)) error {
	if usePlainOutput(opts) {
		work(plainEmit)
		return nil
	}

	m := newScanModel(cancel, ping)
	m.header = header
	m.dropLists = tablesFollow(opts)
	if quitHint != "" {
		m.quitHint = quitHint
	}
	p := tea.NewProgram(m, tea.WithOutput(os.Stderr))
	defer enableVirtualTerminal()

	// A terminal the TUI cannot drive is not a reason to fail the run.
	// Fall back to the plain emitter and keep scanning.
	var uiFailed atomic.Bool
	emit := func(msg tea.Msg) {
		if uiFailed.Load() {
			plainEmit(msg)
			return
		}
		p.Send(msg)
	}

	workDone := make(chan struct{})
	go func() {
		work(emit)
		// Only doneMsg quits the program, and an error path returns without one:
		// without this the TUI spins on forever under the failure it just printed.
		emit(doneMsg{})
		close(workDone)
	}()
	if _, err := p.Run(); err != nil {
		uiFailed.Store(true)
		fmt.Fprintln(os.Stderr, errPal.fail("live output unavailable: "+err.Error()))
	}
	<-workDone
	return nil
}

func usePlainOutput(opts options) bool {
	return opts.plain || os.Getenv("NO_COLOR") != "" || !isTerminal(os.Stderr)
}
