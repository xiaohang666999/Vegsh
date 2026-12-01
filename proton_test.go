package main

import (
	"strings"
	"testing"
)

func TestExtractProtonCaptchaToken(t *testing.T) {
	tok, ok := extractProtonCaptchaToken("https://verify.proton.me/?token=abcTOKEN12", "hv-orig")
	if !ok || tok != "abcTOKEN12" {
		t.Fatalf("got %q %v", tok, ok)
	}
	if _, ok := extractProtonCaptchaToken(protonCaptchaURL("hv-orig"), "hv-orig"); ok {
		t.Fatal("captcha page Token must not count as the result")
	}
	tok, ok = extractProtonCaptchaToken("protoncaptcha://success?token=xyz98765", "")
	if !ok || tok != "xyz98765" {
		t.Fatalf("scheme got %q %v", tok, ok)
	}
}

func TestParseProtonLogicals(t *testing.T) {
	raw := []byte(`{"LogicalServers":[
		{"Name":"NL#1","EntryCountry":"NL","ExitCountry":"NL","Domain":"nl-01.protonvpn.net","Load":12,"Tier":0,"Status":1,"City":"Amsterdam",
		 "Servers":[{"EntryIP":"1.2.3.4","Status":1,"X25519PublicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]},
		{"Name":"US-FREE#1","EntryCountry":"US","ExitCountry":"US","Load":90,"Tier":0,"Status":1,
		 "Servers":[{"EntryIP":"5.6.7.8","Status":1,"X25519PublicKey":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}]},
		{"Name":"PLUS","EntryCountry":"CH","ExitCountry":"CH","Load":1,"Tier":1,"Status":1,
		 "Servers":[{"EntryIP":"9.9.9.9","Status":1,"X25519PublicKey":"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="}]},
		{"Name":"DOWN","EntryCountry":"JP","ExitCountry":"JP","Load":1,"Tier":0,"Status":0,
		 "Servers":[{"EntryIP":"8.8.8.8","Status":1,"X25519PublicKey":"DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD="}]}
	]}`)
	nodes := parseProtonLogicals(raw, 0)
	if len(nodes) != 2 {
		t.Fatalf("len=%d want 2: %+v", len(nodes), nodes)
	}
	if nodes[0].CountryShort != "NL" || nodes[0].IP != "1.2.3.4" || nodes[0].Port != protonWGPort {
		t.Fatalf("first = %+v", nodes[0])
	}
	if nodes[0].id() != "nl-1.2.3.4-51820" {
		t.Fatalf("id = %s", nodes[0].id())
	}
}

func TestExtractSignedModulus(t *testing.T) {
	msg := "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nabcDEF==\n-----BEGIN PGP SIGNATURE-----\n\nxxxxx\n-----END PGP SIGNATURE-----"
	got, err := extractSignedModulus(msg)
	if err != nil {
		t.Fatal(err)
	}
	if got != "abcDEF==" {
		t.Fatalf("got %q", got)
	}
	got, err = extractSignedModulus("  plainModulus  ")
	if err != nil || got != "plainModulus" {
		t.Fatalf("plain %q %v", got, err)
	}
}

func TestProtonSettingsNormalize(t *testing.T) {
	s := defaultSettings()
	s.Proton = true
	s.OpenVPN = true
	s.Psiphon = true
	s.IPFamily = famBoth
	s.ProtonRegion = " nl "
	s.normalize()
	if s.OpenVPN || s.Psiphon {
		t.Fatalf("other exits must be off when Proton is on")
	}
	if s.IPFamily != famV4 {
		t.Fatalf("family = %s", s.IPFamily)
	}
	if s.ProtonRegion != "NL" {
		t.Fatalf("region = %q", s.ProtonRegion)
	}
}

func TestMihomoProtonProxyShape(t *testing.T) {
	n := protonNode{IP: "1.2.3.4", Port: 51820, PublicKey: "pub", CountryShort: "NL"}
	out := renderProxiesYAML([][]kv{mihomoProtonProxy(n, "priv", 1220)})
	for _, want := range []string{
		"type: wireguard",
		"name: \"Proton Exit\"",
		"private-key: \"priv\"",
		"server: 1.2.3.4",
		"port: 51820",
		"public-key: \"pub\"",
		"mtu: 1220",
		"ip: 10.2.0.2",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}
