package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

// Proton VPN exit (V3): a guest account on Proton's free tier, its WireGuard
// certificate and the free server pool, exactly the flow the Android client
// implements in Vegsh_Android/core/proton.go. The desktop client renders the
// chosen server as mihomo's own wireguard outbound chained behind the base
// protocol (dialer-proxy), so the WG handshake itself rides the underlay —
// the same WARP → Proton double tunnel the phone builds in-process.
//
// The one piece that cannot run headless is Proton's human-verification
// challenge (API code 9001): Proton answers registration with a CAPTCHA that
// must be solved inside Proton's own verify.proton.me page. When that happens
// the flow surfaces the challenge through protonHVPrompt, which the GUI
// implements as an in-program WebView2 dialog; the solved token is fed back
// into the retried request via the x-pm-human-verification-* headers, and the
// flow continues on its own — exactly the Android dialog's contract.

const (
	// Proton identifies itself as the official Android client: these are the
	// values known to be accepted by the v4 API, and the desktop port keeps
	// them byte-identical rather than inventing an untested desktop identity.
	protonAppVersion    = "android-vpn@5.21.57.0+play"
	protonUserAgent     = "ProtonVPN/5.21.57.0 (Android 14; Pixel 8)"
	protonDefaultWGPort = 51820
	// protonTunnelIPv4 / protonTunnelDNS are the addresses Proton's WireGuard
	// server hands the client (10.2.0.2 behind 10.2.0.1), kept from the
	// Android core so the rendered mihomo outbound matches a real Proton
	// session.
	protonTunnelIPv4 = "10.2.0.2"
	protonTunnelDNS  = "10.2.0.1"
	// protonFile is the on-disk account/server cache next to settings.json.
	protonFile = "proton.json"
	// protonServersTTL is how long a fetched free-server pool stays fresh.
	// The pool rotates slowly (new servers, load shifts); re-fetching on
	// every connect would cost a full API round-trip through the underlay
	// for data that barely changes.
	protonServersTTL = 6 * time.Hour
	// protonCertRenewSkew re-issues the WireGuard certificate this long
	// before Proton expires it, mirroring the Android client's 2h margin.
	protonCertRenewSkew = 7200
	// protonMaxHVRounds caps how many times one ensure may prompt the user
	// for verification. Each round is one solved CAPTCHA; a loop here would
	// mean the token is not being accepted, and a third refusal is a real
	// error rather than something to keep asking about.
	protonMaxHVRounds = 4
)

// protonAPIBases is the failover list for every Proton API call. Any one of
// them answering is enough; on a blocked network the others usually do not.
var protonAPIBases = []string{
	"https://vpn-api.proton.me",
	"https://api.protonvpn.ch",
	"https://api.protonmail.ch",
}

// ProtonGuestAccount is the credentialless guest session plus the local
// device identity: an Ed25519 seed (Proton's API identity), the X25519 key
// derived from it for WireGuard, and the issued certificate serial.
type ProtonGuestAccount struct {
	UID                string `json:"uid"`
	UserID             string `json:"userId"`
	AccessToken        string `json:"accessToken"`
	RefreshToken       string `json:"refreshToken"`
	Ed25519SeedBase64  string `json:"ed25519SeedBase64"`
	WGPrivateKeyBase64 string `json:"wgPrivateKeyBase64"`
	CertSerial         string `json:"certSerial"`
	CertExpireAt       int64  `json:"certExpireAt"`
	CertRefreshAt      int64  `json:"certRefreshAt"`
	RegisteredAt       int64  `json:"registeredAt"`
}

// ProtonServerNode is one physical WireGuard entry point behind a logical
// server. Only free-tier (Tier 0) servers are kept.
type ProtonServerNode struct {
	Name            string  `json:"name"`
	ExitCountry     string  `json:"exitCountry"`
	City            string  `json:"city"`
	Load            int     `json:"load"`
	Score           float64 `json:"score"`
	EntryIP         string  `json:"entryIp"`
	ExitIP          string  `json:"exitIp"`
	Domain          string  `json:"domain"`
	X25519PublicKey string  `json:"x25519PublicKey"`
	Port            int     `json:"port"`
}

// key is the stable identity used by the pin/last-good memories. The logical
// name alone collides when a country hosts several entries; name+entry IP is
// unique the same way the Android client keys its selection.
func (n ProtonServerNode) key() string {
	return n.Name + "|" + n.EntryIP
}

// label is the human form used in stage logs: "US#12 (US)".
func (n ProtonServerNode) label() string {
	cc := strings.ToUpper(strings.TrimSpace(n.ExitCountry))
	if cc == "" {
		return n.Name
	}
	return n.Name + " (" + cc + ")"
}

// ProtonHumanVerificationChallenge is a code-9001 answer: the token Proton
// expects back in the verification headers, the methods it accepts, and the
// verify.proton.me URL (already embed-shaped) the dialog must load. PendingUID
// / PendingToken carry the session credentials of the step that was challenged
// so the retry can resume exactly there instead of restarting the flow.
type ProtonHumanVerificationChallenge struct {
	Token        string   `json:"token"`
	Methods      []string `json:"methods"`
	WebURL       string   `json:"webUrl,omitempty"`
	PendingUID   string   `json:"pendingUid,omitempty"`
	PendingToken string   `json:"pendingToken,omitempty"`
	ErrorMessage string   `json:"errorMessage,omitempty"`
	// ResumeStage is which step was challenged: 0 anonymous session,
	// 1 credentialless upgrade, 2 certificate issuance, 3 server list.
	ResumeStage int `json:"resumeStage,omitempty"`
}

// protonHVError is the error form of a challenge; every entry point that can
// hit 9001 returns it so the ensure loop can errors.As it out.
type protonHVError struct {
	Challenge ProtonHumanVerificationChallenge
}

func (e *protonHVError) Error() string {
	if e.Challenge.ErrorMessage != "" {
		return "Proton 需要人机验证: " + e.Challenge.ErrorMessage
	}
	return "Proton 需要完成人机验证 (Code 9001)"
}

// protonVerifyResult is what the in-program dialog hands back after the user
// solves the CAPTCHA.
type protonVerifyResult struct {
	Token string
	Type  string
}

// protonHVPrompt shows the human-verification UI and blocks until the user
// finishes or ctx is cancelled. proxyAddr is the HTTP proxy the dialog should
// route the verify page through ("" = direct), which the route picked when it
// opened: on the networks this client targets verify.proton.me is unreachable
// without it. The GUI installs a WebView2 implementation; nil (CLI) means the
// challenge can only be reported, never solved.
var protonHVPrompt func(ctx context.Context, ch ProtonHumanVerificationChallenge, proxyAddr string) (protonVerifyResult, error)

// ---------------------------------------------------------------------------
// Ed25519 → X25519 key derivation (RFC 8032 / Proton WireGuard spec)
// ---------------------------------------------------------------------------

// generateProtonKeyPair mints the device identity: a fresh Ed25519 seed for
// Proton's API plus the clamped-SHA512 X25519 private key WireGuard uses.
// Both come from one seed, which is what makes the pair a pair.
func generateProtonKeyPair() (seedB64 string, pubPEM string, wgPrivB64 string, err error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	seed := priv.Seed()
	pubPEM, wgPrivB64, err = deriveProtonKeysFromSeed(seed)
	if err != nil {
		return "", "", "", err
	}
	return base64.StdEncoding.EncodeToString(seed), pubPEM, wgPrivB64, nil
}

// deriveProtonKeysFromSeed recomputes both public halves from a stored seed,
// so a restored account does not need its original private key objects.
func deriveProtonKeysFromSeed(seed []byte) (pubPEM string, wgPrivB64 string, err error) {
	if len(seed) != ed25519.SeedSize {
		return "", "", fmt.Errorf("invalid ed25519 seed length: %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	pubPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	// WireGuard's X25519 private key is the SHA-512(seed) clamp, per Proton's
	// published derivation — not a second random key.
	h := sha512.Sum512(seed)
	var xPriv [32]byte
	copy(xPriv[:], h[:32])
	xPriv[0] &= 248
	xPriv[31] &= 127
	xPriv[31] |= 64
	wgPrivB64 = base64.StdEncoding.EncodeToString(xPriv[:])
	return pubPEM, wgPrivB64, nil
}

// ---------------------------------------------------------------------------
// Human-verification challenge parsing
// ---------------------------------------------------------------------------

// sanitizeHVMethod keeps only token-safe characters; the value ends up in a
// query string and later in a request header, so anything else is dropped
// rather than escaped.
func sanitizeHVMethod(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return ""
	}
	for _, r := range m {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return ""
		}
	}
	return m
}

// buildProtonVerifyURL shapes the official verify page for embedding: the
// challenge token and methods as query parameters, embed=true so the page
// posts its result back instead of navigating away. A WebUrl Proton itself
// supplied is preserved (it may carry extra state) but forced into the same
// embed contract, and only from the real verify.proton.me host — a challenge
// that names some other origin is not followed.
func buildProtonVerifyURL(token string, methods []string, rawWebURL string) string {
	cleanMethods := make([]string, 0, len(methods))
	for _, m := range methods {
		if cm := sanitizeHVMethod(m); cm != "" {
			cleanMethods = append(cleanMethods, cm)
		}
	}
	if len(cleanMethods) == 0 {
		cleanMethods = []string{"captcha"}
	}
	if rawWebURL != "" {
		if u, err := url.Parse(rawWebURL); err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, "verify.proton.me") {
			q := u.Query()
			if q.Get("token") == "" {
				q.Set("token", token)
			}
			if q.Get("methods") == "" {
				q.Set("methods", strings.Join(cleanMethods, ","))
			}
			q.Set("embed", "true")
			u.RawQuery = q.Encode()
			return u.String()
		}
	}
	q := url.Values{}
	q.Set("methods", strings.Join(cleanMethods, ","))
	q.Set("token", token)
	q.Set("embed", "true")
	return "https://verify.proton.me/?" + q.Encode()
}

// parseProtonHVChallenge recognises a 9001 body and builds the challenge with
// the resume point of the step that produced it: the pending credentials are
// the ones *this* request carried, so the retry replays only the failed step
// with the verification headers attached.
func parseProtonHVChallenge(raw []byte, pendingUID, pendingToken string, stage int) *protonHVError {
	var env struct {
		Code    int    `json:"Code"`
		Error   string `json:"Error"`
		Details struct {
			HumanVerificationToken   string   `json:"HumanVerificationToken"`
			HumanVerificationMethods []string `json:"HumanVerificationMethods"`
			WebUrl                   string   `json:"WebUrl"`
		} `json:"Details"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil
	}
	if env.Code != 9001 || strings.TrimSpace(env.Details.HumanVerificationToken) == "" {
		return nil
	}
	methods := make([]string, 0, len(env.Details.HumanVerificationMethods))
	for _, m := range env.Details.HumanVerificationMethods {
		if cm := sanitizeHVMethod(m); cm != "" {
			methods = append(methods, cm)
		}
	}
	if len(methods) == 0 {
		methods = []string{"captcha"}
	}
	token := strings.TrimSpace(env.Details.HumanVerificationToken)
	return &protonHVError{
		Challenge: ProtonHumanVerificationChallenge{
			Token:        token,
			Methods:      methods,
			WebURL:       buildProtonVerifyURL(token, methods, env.Details.WebUrl),
			PendingUID:   pendingUID,
			PendingToken: pendingToken,
			ErrorMessage: strings.TrimSpace(env.Error),
			ResumeStage:  stage,
		},
	}
}

// ---------------------------------------------------------------------------
// API client
// ---------------------------------------------------------------------------

// protonAPIClient speaks the Proton v4 API. Traffic leaves through whichever
// route opened it: a dialer (the WARP netstack), an HTTP proxy (the running
// core's mixed port), or the host directly. hvToken/hvType ride every request
// until the step that consumed them succeeds — the same window the Android
// client keeps them open for.
type protonAPIClient struct {
	httpClient *http.Client
	hvToken    string
	hvType     string
}

// makeNetstackDNSResolver resolves inside a netstack tunnel. Android's
// broken default resolver ([::1]:53) is exactly why the Android port pins
// PreferGo and dials 1.1.1.1 through the tunnel itself; the desktop keeps
// that behaviour for the same reason.
func makeNetstackDNSResolver(tnet *netstack.Net) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(c context.Context, network, address string) (net.Conn, error) {
			proto := "udp"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp"
			}
			if c1, e1 := tnet.DialContext(c, proto, "1.1.1.1:53"); e1 == nil {
				return c1, nil
			}
			return tnet.DialContext(c, proto, "8.8.8.8:53")
		},
	}
}

// makeDirectDNSResolver is the no-tunnel variant: the host resolver is
// skipped on purpose (a poisoned or blocked system resolver would fail the
// API lookups this client exists to perform).
func makeDirectDNSResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(c context.Context, network, address string) (net.Conn, error) {
			proto := "udp"
			if strings.HasPrefix(network, "tcp") {
				proto = "tcp"
			}
			d := &net.Dialer{Timeout: 4 * time.Second}
			if c1, e1 := d.DialContext(c, proto, "1.1.1.1:53"); e1 == nil {
				return c1, nil
			}
			return d.DialContext(c, proto, "8.8.8.8:53")
		},
	}
}

// newProtonAPIClient builds a client over an optional dialer/resolver pair.
// A nil dialer means "host sockets", a nil resolver means "1.1.1.1 via the
// same path". proxyURL, when set, wins over the dialer: an HTTP proxy
// (the core's mixed port) is the cheaper route whenever a session exists.
func newProtonAPIClient(
	proxyURL string,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
	resolver *net.Resolver,
) *protonAPIClient {
	baseDial := dialFn
	if baseDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		baseDial = d.DialContext
	}
	res := resolver
	if res == nil {
		res = makeDirectDNSResolver()
	}

	resolvedDial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return baseDial(ctx, network, address)
		}
		if net.ParseIP(host) == nil {
			rCtx, rCancel := context.WithTimeout(ctx, 8*time.Second)
			ips, rerr := res.LookupHost(rCtx, host)
			rCancel()
			if rerr == nil && len(ips) > 0 {
				// IPv4 first: the WARP netstack and most blocked networks
				// answer v4 far more reliably than v6.
				chosen := ips[0]
				for _, ipStr := range ips {
					if p := net.ParseIP(ipStr); p != nil && p.To4() != nil {
						chosen = p.To4().String()
						break
					}
				}
				return baseDial(ctx, network, net.JoinHostPort(chosen, port))
			}
			if dialFn == nil && rerr != nil {
				return nil, fmt.Errorf("DNS 解析 %s 失败: %w", host, rerr)
			}
		}
		return baseDial(ctx, network, address)
	}

	tr := &http.Transport{
		DialContext: resolvedDial,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   12 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	if proxyURL != "" {
		if pu, err := url.Parse(proxyURL); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &protonAPIClient{
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   25 * time.Second,
		},
	}
}

// doJSON performs one API call, failing over across the base list. The
// verification headers are attached exactly while an unsolved challenge is
// outstanding.
func (c *protonAPIClient) doJSON(
	ctx context.Context,
	method string,
	path string,
	body any,
	uid string,
	token string,
) (int, []byte, error) {
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
	}

	var lastErr error
	for _, base := range protonAPIBases {
		var r io.Reader
		if bodyBytes != nil {
			r = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, base+path, r)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", protonUserAgent)
		req.Header.Set("x-pm-appversion", protonAppVersion)
		req.Header.Set("x-pm-apiversion", "4")
		req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if uid != "" {
			req.Header.Set("x-pm-uid", uid)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if c.hvToken != "" && c.hvType != "" {
			req.Header.Set("x-pm-human-verification-token", c.hvToken)
			req.Header.Set("x-pm-human-verification-token-type", c.hvType)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		data, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr != nil {
			lastErr = rerr
			continue
		}
		return resp.StatusCode, data, nil
	}
	if lastErr == nil {
		lastErr = errors.New("all Proton API endpoints unreachable")
	}
	return 0, nil, lastErr
}

// clearHV drops consumed verification headers. Called after the challenged
// step succeeds: a spent token must not ride along to the next endpoint.
func (c *protonAPIClient) clearHV() {
	c.hvToken = ""
	c.hvType = ""
}

func (c *protonAPIClient) setHV(token, typ string) {
	c.hvToken = strings.TrimSpace(token)
	c.hvType = strings.TrimSpace(typ)
	if c.hvType == "" {
		c.hvType = "captcha"
	}
}

// protonResume marks where a (possibly interrupted) registration should pick
// up. Stage 0 = create the anonymous session, 1 = upgrade it to a
// credentialless guest session, 2 = issue the WireGuard certificate for an
// account already in hand, 3 = refresh the server list for an account already
// in hand.
type protonResume struct {
	Stage int
	UID   string
	Token string
}

// registerGuestFrom runs the registration state machine from a resume point
// below the certificate stage. Each step parses its own 9001 answer into a
// challenge carrying that step's credentials, so a CAPTCHA at the
// credentialless step resumes there instead of silently restarting the whole
// flow. Stage >= 2 (certificate renewal for an account already in hand) is
// handled by the caller with issueCertificate directly.
func (c *protonAPIClient) registerGuestFrom(ctx context.Context, res protonResume) (*ProtonGuestAccount, error) {
	if res.Stage >= 2 {
		return nil, errors.New("registerGuestFrom called past the session stage")
	}
	// Step 1: anonymous session (skipped when resuming past it).
	s1UID := strings.TrimSpace(res.UID)
	s1Token := strings.TrimSpace(res.Token)
	if res.Stage < 1 {
		st, b1, err := c.doJSON(ctx, "POST", "/auth/v4/sessions", map[string]any{}, "", "")
		if err != nil {
			return nil, fmt.Errorf("创建匿名会话失败: %w", err)
		}
		if hvErr := parseProtonHVChallenge(b1, "", "", 0); hvErr != nil {
			return nil, hvErr
		}
		var s1 struct {
			Code        int    `json:"Code"`
			UID         string `json:"UID"`
			AccessToken string `json:"AccessToken"`
			Error       string `json:"Error"`
		}
		_ = json.Unmarshal(b1, &s1)
		if st != 200 || s1.UID == "" || s1.AccessToken == "" {
			return nil, fmt.Errorf("匿名会话被拒 (HTTP %d, Code %d): %s", st, s1.Code, s1.Error)
		}
		s1UID = s1.UID
		s1Token = s1.AccessToken
	}
	if s1UID == "" || s1Token == "" {
		return nil, fmt.Errorf("Proton 注册缺少会话凭据")
	}

	// Step 2: upgrade to the credentialless guest VPN session.
	if res.Stage < 2 {
		st, b2, err := c.doJSON(ctx, "POST", "/auth/v4/credentialless", map[string]any{"Payload": map[string]any{}}, s1UID, s1Token)
		if err != nil {
			return nil, fmt.Errorf("升级游客会话失败: %w", err)
		}
		if hvErr := parseProtonHVChallenge(b2, s1UID, s1Token, 1); hvErr != nil {
			return nil, hvErr
		}
		var s2 struct {
			Code         int    `json:"Code"`
			UID          string `json:"UID"`
			UserID       string `json:"UserID"`
			AccessToken  string `json:"AccessToken"`
			RefreshToken string `json:"RefreshToken"`
			Error        string `json:"Error"`
		}
		_ = json.Unmarshal(b2, &s2)
		if st != 200 || s2.UID == "" || s2.AccessToken == "" {
			return nil, fmt.Errorf("注册游客账号失败 (HTTP %d, Code %d): %s", st, s2.Code, s2.Error)
		}
		// The consumed verification token (if any) stops here, exactly as in
		// the Android client: the certificate request below is a different
		// endpoint and must carry no stale challenge.
		c.clearHV()
		acc := &ProtonGuestAccount{
			UID:          s2.UID,
			UserID:       s2.UserID,
			AccessToken:  s2.AccessToken,
			RefreshToken: s2.RefreshToken,
			RegisteredAt: time.Now().Unix(),
		}
		seedB64, pubPEM, wgPrivB64, err := generateProtonKeyPair()
		if err != nil {
			return nil, fmt.Errorf("生成密钥失败: %w", err)
		}
		acc.Ed25519SeedBase64 = seedB64
		acc.WGPrivateKeyBase64 = wgPrivB64
		if err := c.issueCertificate(ctx, acc, pubPEM); err != nil {
			// The half-built account still matters: a challenge at this step
			// resumes here with its credentials and its keys, so hand it back
			// alongside the error instead of making the caller rebuild it.
			return acc, err
		}
		return acc, nil
	}
	return nil, errors.New("unreachable Proton resume stage")
}

// refreshSessionToken rotates a session whose access token expired. The
// certificate and server calls retry once through here on a 401.
func (c *protonAPIClient) refreshSessionToken(ctx context.Context, acc *ProtonGuestAccount) error {
	if acc.UID == "" || acc.RefreshToken == "" {
		return errors.New("missing refresh token")
	}
	body := map[string]any{
		"UID":          acc.UID,
		"RefreshToken": acc.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://protonvpn.com",
	}
	st, raw, err := c.doJSON(ctx, "POST", "/auth/v4/refresh", body, acc.UID, "")
	if err != nil {
		return err
	}
	var resp struct {
		Code         int    `json:"Code"`
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
		Error        string `json:"Error"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st != 200 || resp.AccessToken == "" {
		return fmt.Errorf("refresh token rejected (HTTP %d, Code %d): %s", st, resp.Code, resp.Error)
	}
	acc.AccessToken = resp.AccessToken
	if resp.RefreshToken != "" {
		acc.RefreshToken = resp.RefreshToken
	}
	return nil
}

// issueCertificate requests the WireGuard certificate for the account's
// public key. pubPEM may be empty for a restored account, whose seed
// re-derives it.
func (c *protonAPIClient) issueCertificate(ctx context.Context, acc *ProtonGuestAccount, pubPEM string) error {
	if pubPEM == "" {
		seed, err := base64.StdEncoding.DecodeString(acc.Ed25519SeedBase64)
		if err != nil || len(seed) != ed25519.SeedSize {
			seedB64, newPubPEM, wgPrivB64, genErr := generateProtonKeyPair()
			if genErr != nil {
				return genErr
			}
			acc.Ed25519SeedBase64 = seedB64
			acc.WGPrivateKeyBase64 = wgPrivB64
			pubPEM = newPubPEM
		} else {
			derivedPEM, wgPrivB64, derr := deriveProtonKeysFromSeed(seed)
			if derr != nil {
				return derr
			}
			pubPEM = derivedPEM
			acc.WGPrivateKeyBase64 = wgPrivB64
		}
	}

	certBody := map[string]any{
		"ClientPublicKey":     pubPEM,
		"ClientPublicKeyMode": "EC",
		"Mode":                "session",
		"DeviceName":          "vegsh-windows",
		"Features": map[string]any{
			"NetShieldLevel": 0,
			"SplitTCP":       true,
			"SafeMode":       false,
			"RandomNAT":      false,
		},
	}

	st, raw, err := c.doJSON(ctx, "POST", "/vpn/v1/certificate", certBody, acc.UID, acc.AccessToken)
	if err != nil {
		return fmt.Errorf("申请 WireGuard 证书失败: %w", err)
	}
	if st == 401 {
		if rerr := c.refreshSessionToken(ctx, acc); rerr == nil {
			st, raw, err = c.doJSON(ctx, "POST", "/vpn/v1/certificate", certBody, acc.UID, acc.AccessToken)
			if err != nil {
				return fmt.Errorf("续期后申请证书失败: %w", err)
			}
		}
	}
	if hvErr := parseProtonHVChallenge(raw, acc.UID, acc.AccessToken, 2); hvErr != nil {
		return hvErr
	}

	var resp struct {
		Code           int    `json:"Code"`
		SerialNumber   string `json:"SerialNumber"`
		ExpirationTime int64  `json:"ExpirationTime"`
		RefreshTime    int64  `json:"RefreshTime"`
		Error          string `json:"Error"`
	}
	_ = json.Unmarshal(raw, &resp)
	if st != 200 || resp.Code != 1000 {
		return fmt.Errorf("签发 WireGuard 证书被拒 (HTTP %d, Code %d): %s", st, resp.Code, resp.Error)
	}
	acc.CertSerial = resp.SerialNumber
	acc.CertExpireAt = resp.ExpirationTime
	acc.CertRefreshAt = resp.RefreshTime
	return nil
}

// fetchFreeServers pulls the free-tier (Tier 0) logical servers, one primary
// physical entry per logical, sorted by Proton's own score. A session that
// expired mid-flight refreshes once and retries.
func (c *protonAPIClient) fetchFreeServers(ctx context.Context, acc *ProtonGuestAccount) ([]ProtonServerNode, error) {
	st, raw, err := c.doJSON(ctx, "GET", "/vpn/v1/logicals", nil, acc.UID, acc.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("获取 Proton 节点列表失败: %w", err)
	}
	if st == 401 {
		if rerr := c.refreshSessionToken(ctx, acc); rerr == nil {
			st, raw, err = c.doJSON(ctx, "GET", "/vpn/v1/logicals", nil, acc.UID, acc.AccessToken)
			if err != nil {
				return nil, err
			}
		}
	}
	if hvErr := parseProtonHVChallenge(raw, acc.UID, acc.AccessToken, 3); hvErr != nil {
		return nil, hvErr
	}
	if st != 200 {
		return nil, fmt.Errorf("Proton 节点列表返回 HTTP %d", st)
	}

	var resp struct {
		Code           int `json:"Code"`
		LogicalServers []struct {
			Name        string  `json:"Name"`
			ExitCountry string  `json:"ExitCountry"`
			City        string  `json:"City"`
			Tier        int     `json:"Tier"`
			Status      int     `json:"Status"`
			Load        int     `json:"Load"`
			Score       float64 `json:"Score"`
			Servers     []struct {
				EntryIP         string `json:"EntryIP"`
				ExitIP          string `json:"ExitIP"`
				Domain          string `json:"Domain"`
				X25519PublicKey string `json:"X25519PublicKey"`
				Status          int    `json:"Status"`
			} `json:"Servers"`
		} `json:"LogicalServers"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("解析 Proton 节点列表失败: %w", err)
	}

	nodes := make([]ProtonServerNode, 0, 128)
	seen := make(map[string]struct{}, 128)
	for _, ls := range resp.LogicalServers {
		if ls.Tier != 0 || ls.Status != 1 {
			continue
		}
		for _, srv := range ls.Servers {
			if srv.Status != 1 || srv.EntryIP == "" || srv.X25519PublicKey == "" {
				continue
			}
			key := ls.Name + "|" + srv.EntryIP
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			nodes = append(nodes, ProtonServerNode{
				Name:            ls.Name,
				ExitCountry:     strings.ToUpper(strings.TrimSpace(ls.ExitCountry)),
				City:            strings.TrimSpace(ls.City),
				Load:            ls.Load,
				Score:           ls.Score,
				EntryIP:         strings.TrimSpace(srv.EntryIP),
				ExitIP:          strings.TrimSpace(srv.ExitIP),
				Domain:          strings.TrimSpace(srv.Domain),
				X25519PublicKey: strings.TrimSpace(srv.X25519PublicKey),
				Port:            protonDefaultWGPort,
			})
			break // one primary physical server per logical node
		}
	}

	// Least-loaded first: the pool's on-disk order is what every consumer
	// (the region popup's node rows, the connect candidates) ultimately
	// shows, and Proton's own Score is secondary to the load the user asked
	// to sort by.
	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Load != nodes[j].Load {
			return nodes[i].Load < nodes[j].Load
		}
		if nodes[i].Score != nodes[j].Score {
			return nodes[i].Score < nodes[j].Score
		}
		return nodes[i].Name < nodes[j].Name
	})
	return nodes, nil
}

// ---------------------------------------------------------------------------
// On-disk account / server cache
// ---------------------------------------------------------------------------

// protonStore is the persisted Proton state: the guest account, the last
// fetched free-server pool, and the two memories a reconnect needs (the
// node the user picked, the node that last carried traffic).
type protonStore struct {
	Account   *ProtonGuestAccount `json:"account,omitempty"`
	Servers   []ProtonServerNode  `json:"servers,omitempty"`
	Selected  string              `json:"selected,omitempty"`
	LastGood  string              `json:"lastGood,omitempty"`
	UpdatedAt int64               `json:"updatedAt,omitempty"`
}

var (
	protonStoreMu    sync.Mutex
	protonStoreCache *protonStore
	protonStorePath  string
)

func protonStoreFile() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonFile), nil
}

// loadProtonStore reads the cache, keeping the parsed copy in memory: the
// settings page paints account status every frame, and re-reading a small
// JSON per frame is waste. A save invalidates the copy.
func loadProtonStore() *protonStore {
	protonStoreMu.Lock()
	defer protonStoreMu.Unlock()
	if protonStoreCache != nil {
		return protonStoreCache
	}
	p, err := protonStoreFile()
	if err != nil {
		return &protonStore{}
	}
	protonStorePath = p
	raw, err := os.ReadFile(p)
	if err != nil {
		protonStoreCache = &protonStore{}
		return protonStoreCache
	}
	var s protonStore
	if err := json.Unmarshal(raw, &s); err != nil {
		protonStoreCache = &protonStore{}
		return protonStoreCache
	}
	protonStoreCache = &s
	return protonStoreCache
}

func saveProtonStore(s *protonStore) error {
	protonStoreMu.Lock()
	defer protonStoreMu.Unlock()
	p, err := protonStoreFile()
	if err != nil {
		return err
	}
	protonStorePath = p
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		return err
	}
	protonStoreCache = s
	return nil
}

// protonAccountFresh reports whether the stored account can still carry a
// session: present, with keys, and a certificate that has not just expired.
func protonAccountFresh(acc *ProtonGuestAccount) bool {
	if acc == nil || acc.UID == "" || acc.AccessToken == "" || acc.WGPrivateKeyBase64 == "" {
		return false
	}
	return acc.CertExpireAt > time.Now().Unix()+protonCertRenewSkew
}

// protonServersFresh reports whether the cached pool is usable as-is.
func protonServersFresh(s *protonStore) bool {
	return s != nil && len(s.Servers) > 0 &&
		(s.UpdatedAt == 0 || time.Since(time.Unix(s.UpdatedAt, 0)) < protonServersTTL)
}

// ---------------------------------------------------------------------------
// Route selection: how Proton API + verify traffic leaves this host
// ---------------------------------------------------------------------------

// protonRoute is one opened path to Proton: the API client, the proxy address
// the verification WebView should use ("" = direct), a description for stage
// logs, and a cleanup that tears down anything it borrowed (tunnel, local
// proxy).
type protonRoute struct {
	api       *protonAPIClient
	proxyAddr string
	desc      string
	cleanup   func()
}

func (r *protonRoute) close() {
	if r != nil && r.cleanup != nil {
		r.cleanup()
		r.cleanup = nil
	}
}

// openProtonRoute picks the cheapest route that can plausibly reach Proton:
//
//  1. a live session → the core's mixed port (the tunnel is already up and
//     verified; the Android client takes the same "active WARP" fast path);
//  2. cached scan endpoints → a throwaway WARP tunnel, the primary path on
//     the networks this client targets (Proton's API is blocked directly
//     there), with a local HTTP proxy riding it for the verify page;
//  3. nothing available → direct, which is right offshore and is the last
//     resort the Android client also falls back to.
func openProtonRoute(ctx context.Context, results []cachedEndpoint, run protoRun, logf func(string)) *protonRoute {
	// 1) Running session: reuse it. The core answers as an HTTP proxy on the
	// mixed port whether or not the host's system proxy points at it.
	if st, err := loadState(); err == nil && st.Connected && st.MixedPort > 0 {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", st.MixedPort)
		return &protonRoute{
			api:       newProtonAPIClient(proxyURL, nil, nil),
			proxyAddr: fmt.Sprintf("127.0.0.1:%d", st.MixedPort),
			desc:      "本地核心代理",
		}
	}

	// 2) Throwaway WARP tunnel over a cached working endpoint. The tunnel
	// doubles as the dialer for the API and as the upstream of the local
	// HTTP proxy the verification dialog points WebView2 at.
	if len(results) > 0 {
		if tn, ok := openProtonTunnel(ctx, results, run, logf); ok {
			tnet := tn.stack().tnet
			resolver := makeNetstackDNSResolver(tnet)
			proxyAddr, stopProxy := startProtonWebProxy(tnet)
			return &protonRoute{
				api:       newProtonAPIClient("", tnet.DialContext, resolver),
				proxyAddr: proxyAddr,
				desc:      "WARP 隧道",
				cleanup: func() {
					stopProxy()
					tn.Close()
				},
			}
		}
	}

	// 3) Direct.
	return &protonRoute{
		api:     newProtonAPIClient("", nil, nil),
		desc:    "直连",
		cleanup: func() {},
	}
}

// openProtonTunnel builds the throwaway WARP tunnel, trying a few cached
// working endpoints the same way the VPN Gate fetch does (the user's pinned
// endpoint first, then the last one that worked, then the scan order).
func openProtonTunnel(ctx context.Context, results []cachedEndpoint, run protoRun, logf func(string)) (tunnel, bool) {
	outer = nil
	t, err := newTunnel(run)
	if err != nil {
		if logf != nil {
			logf(fmt.Sprintf("Proton：无法建立 WARP 隧道（%v），尝试直连", err))
		}
		return nil, false
	}
	tried := 0
	for _, ce := range orderVPNGateEndpoints(results, "") {
		if !ce.Working || ce.Endpoint == "" {
			continue
		}
		if tried >= 3 {
			break
		}
		tried++
		hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		ok := t.handshake(hctx, ce.Endpoint, 6*time.Second)
		cancel()
		if ok {
			return t, true
		}
	}
	t.Close()
	if logf != nil {
		logf("Proton：缓存端点均未握手成功，尝试直连")
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// High-level ensure: account + certificate + server pool, with HV retry
// ---------------------------------------------------------------------------

// protonEnsureResult is what a successful ensure hands back: the account to
// render with, the pool to pick from, and which route carried it.
type protonEnsureResult struct {
	Account   *ProtonGuestAccount
	Servers   []ProtonServerNode
	RouteDesc string
}

// protonEnsure makes the stored account and server pool usable, registering
// or renewing whatever is missing. A human-verification challenge pauses the
// flow through protonHVPrompt (the GUI's in-program dialog), feeds the solved
// token back into the retried step, and continues automatically — the same
// contract as the Android dialog.
//
// forceNew discards the stored account, forceServers refetches the pool even
// while it is fresh (a retry after every node failed must not re-pick the
// same stale list).
func protonEnsure(ctx context.Context, results []cachedEndpoint, run protoRun, forceNew, forceServers bool, logf func(string)) (*protonEnsureResult, error) {
	if logf == nil {
		logf = stageMsg
	}
	store := loadProtonStore()
	acc := store.Account
	if forceNew {
		acc = nil
	}
	needCert := !protonAccountFresh(acc)
	needServers := forceServers || !protonServersFresh(store)

	if !needCert && !needServers {
		return &protonEnsureResult{Account: acc, Servers: store.Servers, RouteDesc: "缓存"}, nil
	}

	route := openProtonRoute(ctx, results, run, func(s string) { logf(s) })
	defer route.close()
	logf(fmt.Sprintf("Proton：经%s访问 API（%s）", route.desc, func() string {
		if needCert && acc == nil {
			return "注册账号"
		}
		if needCert {
			return "续签证书"
		}
		return "刷新节点列表"
	}()))

	api := route.api
	resume := protonResume{}
	if acc != nil && acc.UID != "" && acc.AccessToken != "" {
		// An existing account only ever needs its certificate refreshed.
		resume = protonResume{Stage: 2, UID: acc.UID, Token: acc.AccessToken}
	}

	var lastErr error
	for round := 0; round < protonMaxHVRounds; round++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch {
		case resume.Stage < 2:
			// Fresh registration (or a resume at the session steps): the
			// state machine returns a complete account — session, keys and
			// certificate. A challenge at the certificate step hands the
			// half-built account back with the error, so the retry resumes
			// with its keys instead of minting a second identity.
			newAcc, err := api.registerGuestFrom(ctx, resume)
			if newAcc != nil {
				acc = newAcc
			}
			if err != nil {
				var hv *protonHVError
				if errors.As(err, &hv) {
					solved, perr := promptProtonHV(ctx, hv.Challenge, route.proxyAddr, logf)
					if perr != nil {
						return nil, perr
					}
					api.setHV(solved.Token, solved.Type)
					resume = protonResume{Stage: hv.Challenge.ResumeStage, UID: hv.Challenge.PendingUID, Token: hv.Challenge.PendingToken}
					if resume.Stage >= 2 && acc != nil {
						resume = protonResume{Stage: 2, UID: acc.UID, Token: acc.AccessToken}
					}
					lastErr = err
					continue
				}
				return nil, err
			}
			resume = protonResume{Stage: 2, UID: acc.UID, Token: acc.AccessToken}
			needCert = false
		case needCert:
			// Existing account: renew the certificate if it is missing or
			// close to expiry; a revoked session falls back to a fresh guest.
			if acc == nil || acc.UID == "" {
				resume = protonResume{}
				continue
			}
			if err := api.issueCertificate(ctx, acc, ""); err != nil {
				var hv *protonHVError
				if errors.As(err, &hv) {
					solved, perr := promptProtonHV(ctx, hv.Challenge, route.proxyAddr, logf)
					if perr != nil {
						return nil, perr
					}
					api.setHV(solved.Token, solved.Type)
					lastErr = err
					continue
				}
				logf(fmt.Sprintf("Proton：证书续签失败（%v），重新注册游客账号", err))
				acc = nil
				resume = protonResume{}
				lastErr = err
				continue
			}
			needCert = false
		}

		if needServers {
			servers, err := api.fetchFreeServers(ctx, acc)
			if err != nil {
				var hv *protonHVError
				if errors.As(err, &hv) {
					solved, perr := promptProtonHV(ctx, hv.Challenge, route.proxyAddr, logf)
					if perr != nil {
						return nil, perr
					}
					api.setHV(solved.Token, solved.Type)
					lastErr = err
					continue
				}
				// A 401/403 after the certificate means the session was
				// revoked underneath us: one clean re-registration, the same
				// transparent rebuild the Android client performs.
				if acc != nil && resume.Stage >= 2 {
					logf(fmt.Sprintf("Proton：拉取节点失败（%v），重新注册游客账号", err))
					acc = nil
					resume = protonResume{}
					lastErr = err
					continue
				}
				return nil, err
			}
			api.clearHV()
			store.Account = acc
			store.Servers = servers
			store.UpdatedAt = time.Now().Unix()
			if err := saveProtonStore(store); err != nil {
				logf("Proton：账号缓存写入失败: " + err.Error())
			}
			logf(fmt.Sprintf("Proton：账号就绪，免费节点 %d 个", len(servers)))
			return &protonEnsureResult{Account: acc, Servers: servers, RouteDesc: route.desc}, nil
		}

		api.clearHV()
		store.Account = acc
		if err := saveProtonStore(store); err != nil {
			logf("Proton：账号缓存写入失败: " + err.Error())
		}
		return &protonEnsureResult{Account: acc, Servers: store.Servers, RouteDesc: route.desc}, nil
	}

	if lastErr == nil {
		lastErr = errors.New("Proton 人机验证未完成")
	}
	return nil, fmt.Errorf("Proton 注册未完成: %w", lastErr)
}

// promptProtonHV runs the verification UI for one challenge. With no UI
// installed (CLI) the challenge is reported as an error carrying the verify
// URL, which is the honest ceiling for a headless run.
func promptProtonHV(ctx context.Context, ch ProtonHumanVerificationChallenge, proxyAddr string, logf func(string)) (protonVerifyResult, error) {
	if protonHVPrompt == nil {
		return protonVerifyResult{}, fmt.Errorf(
			"Proton 需要人机验证，请在图形界面中完成（或稍后重试）: %s", ch.WebURL)
	}
	if logf != nil {
		logf("Proton：需要人机验证，正在打开程序内验证窗口…")
	}
	res, err := protonHVPrompt(ctx, ch, proxyAddr)
	if err != nil {
		return protonVerifyResult{}, err
	}
	if strings.TrimSpace(res.Token) == "" {
		return protonVerifyResult{}, errors.New("人机验证未返回令牌")
	}
	if logf != nil {
		logf("Proton：人机验证已通过，继续注册…")
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Candidate ordering for a connect
// ---------------------------------------------------------------------------

// protonCandidates orders the pool a connect will try: the pinned node first
// (when the settings carry one), then the chosen country, then everything
// else — with the node that last carried a session promoted inside its block
// so a reconnect lands where it left off. An empty region means "auto".
func protonCandidates(store *protonStore, region, pin string) []ProtonServerNode {
	if store == nil {
		return nil
	}
	region = strings.ToUpper(strings.TrimSpace(region))
	pin = strings.TrimSpace(pin)

	valid := make([]ProtonServerNode, 0, len(store.Servers))
	var pinned *ProtonServerNode
	for i := range store.Servers {
		n := store.Servers[i]
		if n.EntryIP == "" || n.X25519PublicKey == "" {
			continue
		}
		valid = append(valid, n)
		if pin != "" && n.key() == pin && pinned == nil {
			pn := n
			pinned = &pn
		}
	}
	if len(valid) == 0 {
		return nil
	}

	var inRegion, abroad []ProtonServerNode
	for _, n := range valid {
		if region != "" && n.ExitCountry == region {
			inRegion = append(inRegion, n)
		} else {
			abroad = append(abroad, n)
		}
	}

	ordered := make([]ProtonServerNode, 0, len(valid))
	seen := map[string]bool{}
	add := func(n ProtonServerNode) {
		k := n.key()
		if seen[k] {
			return
		}
		seen[k] = true
		ordered = append(ordered, n)
	}
	// Least-loaded first inside whichever block it belongs to — auto-select
	// must land on the emptiest server. The node that last carried a session
	// wins only as a tie-breaker between equal loads, so a reconnect still
	// prefers where it left off without ever beating a genuinely emptier
	// entry; the name breaks the remaining ties deterministically.
	byLoad := func(pool []ProtonServerNode) []ProtonServerNode {
		out := make([]ProtonServerNode, 0, len(pool))
		for _, n := range pool {
			out = append(out, n)
		}
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].Load != out[j].Load {
				return out[i].Load < out[j].Load
			}
			li, lj := out[i].key() == store.LastGood, out[j].key() == store.LastGood
			if li != lj {
				return li
			}
			return out[i].Name < out[j].Name
		})
		return out
	}
	if pinned != nil {
		add(*pinned)
	}
	for _, n := range byLoad(inRegion) {
		add(n)
	}
	for _, n := range byLoad(abroad) {
		add(n)
	}
	return ordered
}

// rememberProtonLastGood records the node a session landed on, so the next
// connect (and the region popup's ordering) starts there.
func rememberProtonLastGood(n ProtonServerNode) {
	store := loadProtonStore()
	if store.LastGood == n.key() {
		return
	}
	store.LastGood = n.key()
	if err := saveProtonStore(store); err != nil {
		return
	}
}

// protonStoreStatus is the one-line account state the settings page paints.
func protonStoreStatus() string {
	s := loadProtonStore()
	switch {
	case s.Account == nil || s.Account.UID == "":
		return tr("未注册 · 点击注册免费账号")
	case !protonAccountFresh(s.Account):
		return tr("证书待续签 · 点击刷新")
	case len(s.Servers) == 0:
		return tr("账号已注册 · 点击获取节点列表")
	default:
		return trf("账号已注册 · 免费节点 %d 个 · 点击刷新", len(s.Servers))
	}
}
