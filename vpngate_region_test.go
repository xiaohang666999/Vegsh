package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A chosen country must survive the failure memory and the last-good shortcut.
//
// The report behind this test: the user picked the United States, every US relay
// had failed within the ten-minute window, `freshVPNGateNodes` dropped them all,
// and the last-good Japanese relay was promoted to the front — so the client
// connected to Japan while the selector said US.
func TestCandidatesKeepChosenCountry(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)

	now := time.Now().Format(time.RFC3339Nano)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Both US relays failed a minute ago; the last good relay was Japanese.
	write("vpngate-failed.json", `{"at":{"us-1.1.1.1-443":"`+now+`","us-2.2.2.2-443":"`+now+`"}}`)
	write("vpngate-last.json", `{"id":"jp-9.9.9.9-443","country":"JP","at":"`+now+`"}`)

	// Proto left empty: probeVPNGateLatency only dials tcp nodes, so the test
	// exercises the ordering without touching the network.
	nodes := []vpnGateNode{
		{IP: "1.1.1.1", Port: 443, CountryShort: "US", Profile: "p"},
		{IP: "2.2.2.2", Port: 443, CountryShort: "US", Profile: "p"},
		{IP: "9.9.9.9", Port: 443, CountryShort: "JP", Profile: "p"},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	got := preferLastGoodVPNGate(vpnGateCandidates(ctx, nodes, "US", "", 24), "", "US")
	if len(got) == 0 {
		t.Fatal("no candidates")
	}
	if got[0].CountryShort != "US" {
		t.Fatalf("first candidate is %s, want US (region must not be overridden)", got[0].CountryShort)
	}
	if n := len(nodesInCountry(got, "US")); n != 2 {
		t.Fatalf("US relays in the list = %d, want 2 (failure memory must not empty the region)", n)
	}
}

// Without a region the list is free to start anywhere, but it must not crash or
// come back empty, and a foreign last-good relay may lead.
func TestCandidatesWithoutRegion(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)

	nodes := []vpnGateNode{
		{IP: "1.1.1.1", Port: 443, CountryShort: "US", Profile: "p"},
		{IP: "9.9.9.9", Port: 443, CountryShort: "JP", Profile: "p"},
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	got := vpnGateCandidates(ctx, nodes, "", "", 24)
	if len(got) != 2 {
		t.Fatalf("candidates = %d, want 2", len(got))
	}
	if hasCountry(got, "US") == false || hasCountry(got, "JP") == false {
		t.Fatalf("both countries should be present: %+v", got)
	}
}

// The connectivity pass may only demote a relay, never drop it: auto selection
// has to prefer a relay that answered Google, but a pinned relay is the user's
// explicit choice and must stay where they put it.
func TestCandidatesSkipUnreachable(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)

	nodes := []vpnGateNode{
		{IP: "1.1.1.1", Port: 443, CountryShort: "US", Profile: "p", Unreachable: true},
		{IP: "2.2.2.2", Port: 443, CountryShort: "US", Profile: "p"},
		{IP: "3.3.3.3", Port: 443, CountryShort: "US", Profile: "p", Unreachable: true},
		{IP: "4.4.4.4", Port: 443, CountryShort: "JP", Profile: "p"},
	}

	got := vpnReachOrder(nodes)
	if len(got) != len(nodes) {
		t.Fatalf("reach order dropped relays: %d of %d", len(got), len(nodes))
	}
	for i, n := range got[:2] {
		if n.Unreachable {
			t.Fatalf("position %d is an unreachable relay (%s); answering ones must come first", i, n.IP)
		}
	}
	if !got[2].Unreachable || !got[3].Unreachable {
		t.Fatalf("unreachable relays = %s/%s, want the tail", got[2].IP, got[3].IP)
	}

	// Auto selection must land on an answering relay.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sel := vpnGateCandidates(ctx, nodes, "US", "", 24)
	if len(sel) == 0 {
		t.Fatal("no candidates")
	}
	if sel[0].Unreachable {
		t.Fatalf("auto selection picked unreachable %s", sel[0].IP)
	}

	// A pin is exempt: the user's choice is not reordered by a probe. The pin
	// is addressed by the node's own id, the way the picker stores it.
	pin := nodes[0].id()
	pinned := vpnGateCandidates(ctx, nodes, "US", pin, 24)
	if len(pinned) == 0 || pinned[0].id() != pin {
		t.Fatalf("pinned unreachable relay was reordered: %+v", pinned)
	}
}
