package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
)

// ---------------------------------------------------------------------------
// Human-verification message parsing (the captcha page → host bridge)
// ---------------------------------------------------------------------------

func TestProtonHVParseMessage(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		ok   bool
		msg  protonHVCaptchaMessage
	}{
		{"object", `{"Type":"pm_captcha","Token":"abc123"}`, true, protonHVCaptchaMessage{Type: "pm_captcha", Token: "abc123"}},
		{"height", `{"Type":"pm_height","Height":620}`, true, protonHVCaptchaMessage{Type: "pm_height", Height: 620}},
		{"stringified", `"{\"Type\":\"pm_captcha\",\"Token\":\"tok\"}"`, true, protonHVCaptchaMessage{Type: "pm_captcha", Token: "tok"}},
		{"plain string", `"hello"`, false, protonHVCaptchaMessage{}},
		{"empty", ``, false, protonHVCaptchaMessage{}},
		{"no type", `{"Token":"x"}`, false, protonHVCaptchaMessage{}},
	}
	for _, tc := range cases {
		m, ok := protonHVParseMessage(tc.raw)
		if ok != tc.ok {
			t.Errorf("%s: ok=%v want %v", tc.name, ok, tc.ok)
			continue
		}
		if ok && m != tc.msg {
			t.Errorf("%s: got %+v want %+v", tc.name, m, tc.msg)
		}
	}
}

// ---------------------------------------------------------------------------
// Key pair: the x25519 derivation is the official clients' (SHA-512 of the
// ed25519 seed, clamped), and the PEM is a PKIX ed25519 public key.
// ---------------------------------------------------------------------------

func TestProtonKeyPairDerivation(t *testing.T) {
	kp, err := newProtonKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(kp.PublicPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatalf("PublicPEM is not a PKIX PUBLIC KEY block: %q", kp.PublicPEM)
	}
	if got, want := kp.X25519Priv[0]&0x07, byte(0); got != want {
		t.Fatalf("private key not clamped (low bits set): %x", kp.X25519Priv)
	}
	if got, want := kp.X25519Priv[31]&0xC0, byte(0x40); got != want {
		t.Fatalf("private key not clamped (high bits wrong): %x", kp.X25519Priv)
	}
	// The advertised x25519 public key is the one derived from the private half.
	pub, err := base64.StdEncoding.DecodeString(kp.X25519PubB64)
	if err != nil || len(pub) != 32 {
		t.Fatalf("X25519PubB64 invalid: %q %v", kp.X25519PubB64, err)
	}
	derived, err := curve25519.X25519(kp.X25519Priv, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub, derived) {
		t.Fatalf("public key does not match the private half: %x vs %x", pub, derived)
	}
	// Deterministic: the RFC 8032 test-1 seed maps to clamp(SHA-512(seed)[:32]).
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	x := protonX25519FromSeed(seed)
	h := sha512.Sum512(seed)
	if x[0] != h[0]&0xF8 || x[31] != (h[31]&0x7F)|0x40 || !bytes.Equal(x[1:31], h[1:31]) {
		t.Fatalf("seed derivation wrong: %x vs %x", x, h[:32])
	}
	// A fresh key pair is a different identity every time.
	kp2, _ := newProtonKeyPair()
	if bytes.Equal(kp.X25519Priv, kp2.X25519Priv) {
		t.Fatal("two key pairs share a private key")
	}
}

// ---------------------------------------------------------------------------
// Server list: tier filtering, per-protocol ports, score order, cache
// ---------------------------------------------------------------------------

func TestProtonFetchServers(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/vpn/v2/logicals" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("x-pm-appversion") == "" || r.Header.Get("x-pm-apiversion") == "" {
			t.Errorf("missing x-pm headers")
		}
		if got := r.Header.Get("Authorization"); got != "Bearer tok" {
			t.Errorf("Authorization=%q", got)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000,
			"LogicalServers": []map[string]any{
				{
					"ID": "l-free-jp", "Name": "JP#1", "City": "Tokyo", "ExitCountry": "JP",
					"EntryCountry": "JP", "Tier": 0, "Status": 1, "Score": 1.5, "Load": 20,
					"Servers": []map[string]any{{
						"ID": "p1", "EntryIP": "185.0.0.1", "Domain": "jp-1.protonvpn.net", "Status": 1,
						"X25519PublicKey":  "keyjp",
						"EntryPerProtocol": map[string]any{"WireGuardUDP": map[string]any{"IPv4": "185.0.0.9", "Ports": []int{51820, 443}}},
					}},
				},
				{
					"ID": "l-free-nl", "Name": "NL#2", "ExitCountry": "NL", "Tier": 0, "Status": 1, "Score": 0.5,
					"Servers": []map[string]any{{
						"ID": "p2", "EntryIP": "185.1.0.1", "Status": 1, "X25519PublicKey": "keynl",
					}, {
						"ID": "p3", "EntryIP": "185.1.0.2", "Status": 0, "X25519PublicKey": "dead",
					}},
				},
				{"ID": "l-plus", "ExitCountry": "US", "Tier": 2, "Status": 1, "Servers": []map[string]any{{"ID": "p4", "EntryIP": "1.1.1.1", "Status": 1, "X25519PublicKey": "k"}}},
				{"ID": "l-offline", "ExitCountry": "DE", "Tier": 0, "Status": 0, "Servers": []map[string]any{{"ID": "p5", "EntryIP": "1.1.1.2", "Status": 1, "X25519PublicKey": "k"}}},
			},
		})
	}))
	defer srv.Close()
	c := newProtonClient(0)
	c.base = srv.URL
	acct := &protonAccount{UID: "u", AccessToken: "tok"}
	got, err := protonFetchServers(context.Background(), c, acct)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d servers, want 2 (free + online only): %+v", len(got), got)
	}
	// Score order: NL (0.5) before JP (1.5).
	if got[0].ExitCountry != "NL" || got[1].ExitCountry != "JP" {
		t.Fatalf("order wrong: %+v", got)
	}
	jp := got[1]
	if jp.EntryIP != "185.0.0.9" || jp.Port != 51820 || jp.PublicKey != "keyjp" || jp.Name != "JP#1" {
		t.Fatalf("JP server parsed wrong: %+v", jp)
	}
	nl := got[0]
	if nl.EntryIP != "185.1.0.1" || nl.Port != protonWGDefaultUDP || nl.PhysicalID != "p2" {
		t.Fatalf("NL server parsed wrong: %+v", nl)
	}
	// Cache written, countries sorted.
	cache := loadProtonCache()
	if len(cache.Servers) != 2 || strings.Join(cache.Countries, ",") != "JP,NL" {
		t.Fatalf("cache wrong: %+v", cache)
	}
	if _, err := protonAccountPath(); err != nil {
		t.Fatal(err)
	}
}

func TestProtonCandidatesOrder(t *testing.T) {
	servers := []protonServer{
		{ID: "a", PhysicalID: "1", ExitCountry: "US", Score: 1},
		{ID: "b", PhysicalID: "2", ExitCountry: "JP", Score: 2},
		{ID: "c", PhysicalID: "3", ExitCountry: "JP", Score: 3},
		{ID: "d", PhysicalID: "4", ExitCountry: "NL", Score: 4},
		{ID: "e", PhysicalID: "5", ExitCountry: "JP", Score: 5},
	}
	got := protonCandidates(servers, "jp", "d/4")
	var ids []string
	for _, s := range got {
		ids = append(ids, s.id())
	}
	// last-good first, then the region's servers by score, then the rest.
	want := "d/4,b/2,c/3,e/5"
	if strings.Join(ids, ",") != want {
		t.Fatalf("order=%s want %s", strings.Join(ids, ","), want)
	}
	if len(got) != protonMaxServers {
		t.Fatalf("cap not applied: %d", len(got))
	}
	// No region, no last-good: plain score order.
	got = protonCandidates(servers, "", "")
	if got[0].id() != "a/1" || len(got) != protonMaxServers {
		t.Fatalf("plain order wrong: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// The API client: envelope decoding, HV detour retry, error codes
// ---------------------------------------------------------------------------

func TestProtonClientHVDetour(t *testing.T) {
	var calls int
	var sawHVHeader string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.URL.Path != "/core/v4/users" {
			http.NotFound(w, r)
			return
		}
		sawHVHeader = r.Header.Get("x-pm-human-verification-token")
		if sawHVHeader == "" {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"Code":9001,"Error":"Human verification required","Details":{"HumanVerificationMethods":["captcha"],"HumanVerificationToken":"hv-token-1","WebUrl":"https://verify.proton.me/?x"}}`))
			return
		}
		if r.Header.Get("x-pm-human-verification-token-type") != "captcha" {
			t.Errorf("token-type header missing")
		}
		_, _ = w.Write([]byte(`{"Code":1000,"User":{"ID":"id","UID":"uid"}}`))
	}))
	defer srv.Close()
	c := newProtonClient(0)
	c.base = srv.URL
	prev := protonHVHook
	var hookCalls int
	var hookToken, hookBase string
	protonHVHook = func(ctx context.Context, apiBase, hvToken string) (string, error) {
		hookCalls++
		hookBase, hookToken = apiBase, hvToken
		return "captcha-ok", nil
	}
	defer func() { protonHVHook = prev }()
	var out protonCreateUserResp
	if err := c.do(context.Background(), http.MethodPost, "/core/v4/users", map[string]any{"Username": "x"}, nil, "", &out); err != nil {
		t.Fatal(err)
	}
	if hookCalls != 1 || hookToken != "hv-token-1" || hookBase != srv.URL {
		t.Fatalf("hook not called with the HV token: calls=%d token=%q base=%q", hookCalls, hookToken, hookBase)
	}
	if sawHVHeader != "captcha-ok" || calls != 2 {
		t.Fatalf("retry wrong: header=%q calls=%d", sawHVHeader, calls)
	}
	if out.User.UID != "uid" {
		t.Fatalf("response not decoded: %+v", out)
	}
}

func TestProtonClientErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/v4":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"Code":8002,"Error":"Invalid credentials"}`))
		case "/hv-nohook":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"Code":9001,"Details":{"HumanVerificationToken":"t"}}`))
		case "/html":
			_, _ = w.Write([]byte("<html>captive portal</html>"))
		default:
			_, _ = w.Write([]byte(`{"Code":1000}`))
		}
	}))
	defer srv.Close()
	c := newProtonClient(0)
	c.base = srv.URL
	err := c.do(context.Background(), http.MethodPost, "/auth/v4", map[string]any{}, nil, "", nil)
	var api *protonAPIError
	if !errors.As(err, &api) || api.Code != protonCodeBadCredentials || api.Message != "Invalid credentials" {
		t.Fatalf("want 8002 api error, got %v", err)
	}
	prev := protonHVHook
	protonHVHook = nil
	defer func() { protonHVHook = prev }()
	err = c.do(context.Background(), http.MethodPost, "/hv-nohook", nil, nil, "", nil)
	if !errors.Is(err, protonHVUnavailable) {
		t.Fatalf("9001 without a hook must fail with protonHVUnavailable, got %v", err)
	}
	var probe protonEnvelope
	err = c.do(context.Background(), http.MethodGet, "/html", nil, nil, "", &probe)
	if err == nil || !strings.Contains(err.Error(), "HTTP 200") {
		t.Fatalf("non-JSON body must be an HTTP error, got %v", err)
	}
	if err := c.do(context.Background(), http.MethodGet, "/ok", nil, nil, "", nil); err != nil {
		t.Fatalf("1000 without out: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Signup: username availability → modulus → SRP verifier → create (with HV)
// → login. The server is a fake; the SRP verifier is real (go-srp).
// ---------------------------------------------------------------------------

// testSignedModulus is the clear-signed modulus the fake auth server hands
// out (go-srp's own test fixture); the client verifies its signature against
// the embedded Proton public key before using it.
const testSignedModulus = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\nW2z5HBi8RvsfYzZTS7qBaUxxPhsfHJFZpu3Kd6s1JafNrCCH9rfvPLrfuqocxWPgWDH2R8neK7PkNvjxto9TStuY5z7jAzWRvFWN9cQhAKkdWgy0JY6ywVn22+HFpF4cYesHrqFIKUPDMSSIlWjBVmEJZ/MusD44ZT29xcPrOqeZvwtCffKtGAIjLYPZIEbZKnDM1Dm3q2K/xS5h+xdhjnndhsrkwm9U9oyA2wxzSXFL+pdfj2fOdRwuR5nW0J2NFrq3kJjkRmpO/Genq1UW+TEknIWAb6VzJJJA244K/H8cnSx2+nSNZO3bbo6Ys228ruV9A8m6DhxmS+bihN3ttQ==\n-----BEGIN PGP SIGNATURE-----\nVersion: ProtonMail\nComment: https://protonmail.com\n\nwl4EARYIABAFAlwB1j0JEDUFhcTpUY8mAAD8CgEAnsFnF4cF0uSHKkXa1GIa\nGO86yMV4zDZEZcDSJo0fgr8A/AlupGN9EdHlsrZLmTA1vhIx+rOgxdEff28N\nkvNM7qIK\n=q6vu\n-----END PGP SIGNATURE-----"

// testServerEphemeral is an in-range fake server ephemeral (0 < B < N): the
// client only range-checks it and mixes it into its own proof.
var testServerEphemeral = func() []byte {
	b := make([]byte, 256)
	b[0], b[1] = 0x01, 0x02
	return b
}()

// jsonQuote encodes a string as a JSON string literal (for pasting the SRP
// modulus into a fake response body).
func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func timeNow() time.Time { return time.Now() }

func TestProtonRegisterFlow(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	var createBodies []map[string]any
	var loginBodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/core/v4/users/available"):
			_, _ = w.Write([]byte(`{"Code":1000}`))
		case r.URL.Path == "/auth/v4/modulus":
			_, _ = w.Write([]byte(`{"Code":1000,"ModulusID":"mod1","Modulus":` + jsonQuote(testSignedModulus) + `}`))
		case r.URL.Path == "/core/v4/users" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			createBodies = append(createBodies, body)
			if r.Header.Get("x-pm-human-verification-token") == "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte(`{"Code":9001,"Details":{"HumanVerificationMethods":["captcha"],"HumanVerificationToken":"hvt","WebUrl":"https://verify.proton.me/"}}`))
				return
			}
			_, _ = w.Write([]byte(`{"Code":1000,"User":{"ID":"id1","UID":"uid1"}}`))
		case r.URL.Path == "/auth/v4/info":
			_, _ = w.Write([]byte(`{"Code":1000,"Version":4,"Modulus":` + jsonQuote(testSignedModulus) + `,"ServerEphemeral":"` + base64.StdEncoding.EncodeToString(testServerEphemeral) + `","Salt":"` + base64.StdEncoding.EncodeToString([]byte("saltsalt10")) + `","SRPSession":"sess","2FA":{"Enabled":false}}`))
		case r.URL.Path == "/auth/v4" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			loginBodies = append(loginBodies, body)
			_, _ = w.Write([]byte(`{"Code":1000,"AccessToken":"at","RefreshToken":"rt","UID":"uid1","UserID":"id1","Scope":"vpn"}`))
		case r.URL.Path == "/vpn/v2":
			// The session probe: accept the stored access token.
			if r.Header.Get("Authorization") != "Bearer at" {
				t.Errorf("session probe not bearing the stored token: %q", r.Header.Get("Authorization"))
			}
			_, _ = w.Write([]byte(`{"Code":1000,"VPN":{"MaxTier":0,"PlanName":"free"}}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c := newProtonClient(0)
	c.base = srv.URL
	prev := protonHVHook
	protonHVHook = func(context.Context, string, string) (string, error) { return "captcha", nil }
	defer func() { protonHVHook = prev }()

	a, err := protonRegister(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if a.Username == "" || a.Password == "" || a.AccessToken != "at" || a.UID != "uid1" {
		t.Fatalf("account wrong: %+v", a)
	}
	if len(createBodies) != 2 {
		t.Fatalf("create called %d times, want 2 (9001 then retried with the captcha token)", len(createBodies))
	}
	b := createBodies[0]
	if b["Type"].(float64) != 2 || b["ModulusID"] != "mod1" || b["Version"].(float64) != 4 || b["Domain"] != "protonmail.com" {
		t.Fatalf("create body wrong: %+v", b)
	}
	ver, err := base64.StdEncoding.DecodeString(b["Verifier"].(string))
	if err != nil || len(ver) == 0 {
		t.Fatalf("verifier not base64: %v", err)
	}
	salt, err := base64.StdEncoding.DecodeString(b["Salt"].(string))
	if err != nil || len(salt) != 10 {
		t.Fatalf("salt wrong: %v %x", err, salt)
	}
	if len(loginBodies) != 1 || loginBodies[0]["SRPSession"] != "sess" || loginBodies[0]["Username"] != a.Username {
		t.Fatalf("login body wrong: %+v", loginBodies)
	}
	if len(loginBodies[0]["ClientEphemeral"].(string)) == 0 || len(loginBodies[0]["ClientProof"].(string)) == 0 {
		t.Fatalf("SRP proofs missing: %+v", loginBodies[0])
	}
	// Persisted for the next connect.
	stored, ok := loadProtonAccount()
	if !ok || stored.Username != a.Username || stored.AccessToken != "at" {
		t.Fatalf("account not persisted: %+v ok=%v", stored, ok)
	}
	// protonSession reuses the stored token while the API accepts it.
	if _, err := protonSession(context.Background(), c); err != nil {
		t.Fatalf("session: %v", err)
	}
}

func TestProtonRegisterLoginFailureKeepsCredentials(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/core/v4/users/available"):
			_, _ = w.Write([]byte(`{"Code":1000}`))
		case r.URL.Path == "/auth/v4/modulus":
			_, _ = w.Write([]byte(`{"Code":1000,"ModulusID":"mod1","Modulus":` + jsonQuote(testSignedModulus) + `}`))
		case r.URL.Path == "/core/v4/users":
			_, _ = w.Write([]byte(`{"Code":1000,"User":{"ID":"id1","UID":"uid1"}}`))
		default:
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"Code":8002,"Error":"nope"}`))
		}
	}))
	defer srv.Close()
	c := newProtonClient(0)
	c.base = srv.URL
	if _, err := protonRegister(context.Background(), c); err == nil {
		t.Fatal("login failure must surface")
	}
	stored, ok := loadProtonAccount()
	if !ok || stored.Username == "" || stored.Password == "" {
		t.Fatalf("credentials must survive a failed first login: %+v ok=%v", stored, ok)
	}
}

func TestProtonLogout(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	if err := saveProtonAccount(protonAccount{Username: "u", Password: "p"}); err != nil {
		t.Fatal(err)
	}
	saveProtonCache(protonServerCache{Servers: []protonServer{{ID: "a", PhysicalID: "b"}}, At: timeNow()})
	rememberLastGoodProton(protonServer{ID: "a", PhysicalID: "b", EntryIP: "1.2.3.4", PublicKey: "k"})
	if err := runProtonLogoutCmd(context.Background(), options{}); err != nil {
		t.Fatal(err)
	}
	if _, ok := loadProtonAccount(); ok {
		t.Fatal("account still present after logout")
	}
	if len(protonCachedServers()) != 0 {
		t.Fatal("server cache still present after logout")
	}
	if _, ok := loadLastGoodProton(); ok {
		t.Fatal("last-good still present after logout")
	}
	// Deleting twice is fine.
	if err := runProtonLogoutCmd(context.Background(), options{}); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Render: the exit is a wireguard outbound chained behind the base with
// dialer-proxy, in both the WARP and the subscription renderer.
// ---------------------------------------------------------------------------

func TestProtonKeyPairToOutbound(t *testing.T) {
	kp, err := newProtonKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	srv := protonServer{ID: "l", PhysicalID: "p", ExitCountry: "JP", EntryIP: "185.0.0.9", Port: 51820, PublicKey: "srvkey"}
	yaml := renderProxiesYAML([][]kv{protonWGOutbound(srv, base64.StdEncoding.EncodeToString(kp.X25519Priv), 1252)})
	for _, want := range []string{
		`name: "Proton Exit"`, `type: wireguard`, `private-key: ` + base64.StdEncoding.EncodeToString(kp.X25519Priv),
		`ip: 10.2.0.2`, `udp: true`, `mtu: 1252`, `remote-dns-resolve: true`, `dns: ['10.2.0.1']`,
		`server: 185.0.0.9`, `port: 51820`, `public-key: srvkey`, `allowed-ips: ['0.0.0.0/0']`,
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("outbound lacks %q:\n%s", want, yaml)
		}
	}
}

func TestRenderProtonExitWARPMode(t *testing.T) {
	prevKey := warpPrivateKey
	warpPrivateKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	defer func() { warpPrivateKey = prevKey }()
	srv := protonServer{ID: "l", PhysicalID: "p", ExitCountry: "JP", Name: "JP#1", EntryIP: "185.0.0.9", Port: 51820, PublicKey: "srvkey"}
	opts := options{
		mixedPort: 7890, apiPort: 9090, family: famV4, protonMode: true,
		protonServer: &srv, protonPrivKey: "ck==", proto: protoWG, confType: confTypeMihomo,
	}
	ce := cachedEndpoint{Endpoint: "162.159.192.1:2408"}
	run := protoRun{kind: kindWG, name: protoWG}
	cfg, err := renderClientConfig(opts, ce, run)
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{
		`name: "WG WARP"`, `name: "Proton Exit"`, `dialer-proxy: "WG WARP"`,
		`- name: PROTON`, `- Proton Exit`, `MATCH,PROTON`, `private-key: ck==`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q:\n%s", want, s)
		}
	}
	for _, notWant := range []string{"OPENVPN", "PSIPHON"} {
		if strings.Contains(s, notWant) {
			t.Errorf("config must not mention %s", notWant)
		}
	}
	// Missing server / key are refused rather than rendered half-empty.
	bad := opts
	bad.protonServer = nil
	if _, err := renderClientConfig(bad, ce, run); err == nil {
		t.Error("protonMode without a server must fail")
	}
	bad = opts
	bad.protonPrivKey = ""
	if _, err := renderClientConfig(bad, ce, run); err == nil {
		t.Error("protonMode without a key must fail")
	}
}

func TestRenderProtonExitSubscriptionMode(t *testing.T) {
	srv := protonServer{ID: "l", PhysicalID: "p", ExitCountry: "NL", EntryIP: "185.1.0.1", Port: 51820, PublicKey: "k"}
	opts := options{
		mixedPort: 7890, apiPort: 9090, family: famV4, connMode: "subscription",
		customProxies: []ProxySpec{{Name: "node", Type: "ss", Fields: map[string]any{
			"server": "1.2.3.4", "port": 8388, "cipher": "aes-128-gcm", "password": "pw",
		}}}, activeProxy: "node", proxyMode: modeCustom, dnsLeak: true,
		protonMode: true, protonServer: &srv, protonPrivKey: "ck==",
	}
	cfg, err := renderSubscriptionConfig(opts)
	if err != nil {
		t.Fatal(err)
	}
	s := string(cfg)
	for _, want := range []string{`name: "Proton Exit"`, `dialer-proxy: "node"`, `private-key: ck==`, `server: 185.1.0.1`} {
		if !strings.Contains(s, want) {
			t.Errorf("config lacks %q:\n%s", want, s)
		}
	}
}

// ---------------------------------------------------------------------------
// Settings + state plumbing
// ---------------------------------------------------------------------------

func TestSettingsProtonExclusivity(t *testing.T) {
	s := clientSettings{Psiphon: true, OpenVPN: true, Proton: true, IPFamily: famV6, ProtonRegion: " jp "}
	s.normalize()
	if !s.Proton || s.Psiphon || s.OpenVPN {
		t.Fatalf("proton must win and clear the others: %+v", s)
	}
	if s.IPFamily != famV4 {
		t.Fatalf("exit must clamp family to v4, got %q", s.IPFamily)
	}
	if s.ProtonRegion != "JP" {
		t.Fatalf("region not normalized: %q", s.ProtonRegion)
	}
	s2 := clientSettings{Proton: true, Psiphon: true, ProtonRegion: "J"}
	s2.normalize()
	if s2.Psiphon || s2.ProtonRegion != "" {
		t.Fatalf("bad region must clear, psiphon must clear: %+v", s2)
	}
	// apply() forwards the region.
	var o options
	s.apply(&o)
	if o.protonRegion != "JP" {
		t.Fatalf("apply dropped the region: %+v", o)
	}
	// JSON round-trip keeps the new fields.
	raw, _ := json.Marshal(s)
	var back clientSettings
	_ = json.Unmarshal(raw, &back)
	if !back.Proton || back.ProtonRegion != "JP" {
		t.Fatalf("json round-trip lost fields: %s", raw)
	}
}

func TestOptionsFromStateProton(t *testing.T) {
	srv := protonServer{ID: "l", PhysicalID: "p", ExitCountry: "JP", EntryIP: "185.0.0.9", Port: 51820, PublicKey: "k"}
	st := clientState{
		Proto: "awg", Connected: true, MixedPort: 7890, APIPort: 9090, Endpoint: "1.2.3.4:2408",
		ProtonMode: true, ProtonRegion: "JP", ProtonServer: &srv, ProtonPrivKey: "ck==",
	}
	o := optionsFromState(st)
	if !o.protonMode || o.protonRegion != "JP" || o.protonServer == nil || o.protonServer.id() != "l/p" || o.protonPrivKey != "ck==" {
		t.Fatalf("optionsFromState dropped proton fields: %+v", o)
	}
	if o.family != famV4 || o.ipv6 {
		t.Fatalf("proton repair must be v4: family=%q ipv6=%v", o.family, o.ipv6)
	}
	if o.openvpnMode || o.psiphonMode {
		t.Fatalf("other exits must stay off: %+v", o)
	}
	// The state file round-trips the server and the key.
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	if err := saveState(st); err != nil {
		t.Fatal(err)
	}
	back, err := loadState()
	if err != nil {
		t.Fatal(err)
	}
	if !back.ProtonMode || back.ProtonServer == nil || back.ProtonServer.EntryIP != "185.0.0.9" || back.ProtonPrivKey != "ck==" {
		t.Fatalf("state round-trip lost proton fields: %+v", back)
	}
	// Labels: session and status line name the exit.
	if got := back.sessionLabel(); !strings.Contains(got, "-Proton") {
		t.Fatalf("sessionLabel=%q", got)
	}
	if got := back.statusLine(); !strings.Contains(got, "proton=JP") {
		t.Fatalf("statusLine=%q", got)
	}
	_ = filepath.Join(dir, "unused")
}

func TestProtonLastGoodServer(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARP_CLIENT_HOME", dir)
	// No record yet.
	if _, ok := lastGoodProtonServer(); ok {
		t.Fatal("no last-good expected")
	}
	// A record whose cache entry is gone still dials from the record alone.
	rememberLastGoodProton(protonServer{ID: "lg", PhysicalID: "ph", Name: "FREE#1", ExitCountry: "JP", EntryIP: "185.9.9.9", Port: 51820, PublicKey: "pk"})
	s, ok := lastGoodProtonServer()
	if !ok || s.id() != "lg/ph" || s.EntryIP != "185.9.9.9" || s.PublicKey != "pk" || s.label() != "FREE#1" {
		t.Fatalf("last-good rebuild wrong: %+v ok=%v", s, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, protonLastName)); err != nil {
		t.Fatalf("last-good file not written: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Command line: --proton / --proton-region / proton-register / proton-logout
// ---------------------------------------------------------------------------

func TestProtonFlags(t *testing.T) {
	parse := func(setup func(*flag.FlagSet, *options), args ...string) *options {
		o := &options{}
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		setup(fs, o)
		if err := fs.Parse(args); err != nil {
			t.Fatalf("parse %v: %v", args, err)
		}
		return o
	}
	o := parse(setupConnectFlags, "-p", "awg", "--proton", "--proton-region", "jp")
	if !o.protonMode || o.protonRegion != "jp" {
		t.Fatalf("connect flags not applied: proton=%v region=%q", o.protonMode, o.protonRegion)
	}
	if o.psiphonMode || o.openvpnMode {
		t.Fatalf("other exits must stay off: %+v", o)
	}
	// All three exits on one line: the newest wins, exactly like the settings
	// file (runConnectInner checks proton first).
	o = parse(setupConnectFlags, "--psiphon", "--openvpn", "--proton")
	if !o.protonMode || !o.psiphonMode || !o.openvpnMode {
		t.Fatalf("flags should all parse; precedence is the runner's: %+v", o)
	}
	// proton-register takes the network flags (for the blocked-network
	// fallback that brings a base tunnel up first) but no --proton switch of
	// its own, and always registers over the awg base.
	o = parse(setupProtonRegisterFlags, "--core", "C:/x/mihomo.exe")
	if o.proto != protoAWG || o.protonMode || o.corePath != "C:/x/mihomo.exe" {
		t.Fatalf("proton-register flags wrong: %+v", o)
	}
	if o = parse(setupProtonRegisterFlags); o.proto != protoAWG {
		t.Fatalf("proton-register default proto = %q, want awg", o.proto)
	}
	// The commands exist and are wired to their runners.
	for _, name := range []string{"proton-register", "proton-logout"} {
		cmd := lookupCommand(name)
		if cmd == nil || cmd.run == nil {
			t.Fatalf("command %q missing", name)
		}
	}
}
