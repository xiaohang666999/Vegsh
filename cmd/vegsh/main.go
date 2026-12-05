// Command vegsh is the VEGSH VPN client.
//
// It is intentionally tiny: every subcommand, the native Windows GUI and the
// CLI live in internal/app. Keeping main a one-liner means the program can be
// built and tested like any library, and a reader starting at cmd/vegsh finds
// the real entry point (app.Main) in one hop.
package main

import "vegsh/internal/app"

func main() {
	app.Main()
}
