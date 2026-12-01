package main

// Proton VPN exit (V3). The final egress is a Proton WireGuard server, dialled
// from inside the base protocol (WG/AWG/MASQUE or a subscription node) through
// mihomo's wireguard outbound chained with dialer-proxy — the same two-axis
// shape as the VPN Gate exit, with a different exit pool.
//
// The pool is not public: it needs a Proton account. This file implements the
// account side — a guest signup the program performs itself (username and a
// random password, nothing else), the SRP login, the human-verification detour
// a signup can trigger, and the server list + WireGuard certificate the exit
// is rendered from. All of it speaks the official client's REST dialect
// (vpn-api.proton.me, the x-pm-appversion / x-pm-apiversion headers, the
// ProtonMail SRP-6a variant for the password proof).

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
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	srp "github.com/ProtonMail/go-srp"
	"golang.org/x/crypto/curve25519"
)

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const (
	// protonAPIBase is the API host the official Windows client ships with
	// (DefaultUrlsConfigurationFactory.ApiUrl). Every call below is relative.
	protonAPIBase = "https://vpn-api.proton.me"

	// protonClientID / protonUserAgent mirror the Windows client's
	// ApiAppVersion: "<ApiClientId>@<version>+<arch>" for x-pm-appversion and
	// "ProtonVPN/<version> (Windows; <arch>)" for the User-Agent. The API
	// answers 5001/5003 without them, so they are not cosmetic.
	protonClientID  = "WindowsVPN"
	protonArch      = "x86_64"
	protonAPIVer    = "3"
	protonAppLocale = "en_US"

	// Proton API response codes used below.
	protonCodeOK             = 1000
	protonCodeHVRequired     = 9001
	protonCodeBadCredentials = 8002
	protonCodeBadRefresh     = 10013
	protonCodeUsernameTaken  = 2001
	protonCodeUsernameSyntax = 2000

	// The WireGuard client address Proton assigns every session; the exit
	// server is the peer. Fixed by the service (DefaultWireGuardConfigurations
	// in the Windows client, wireguard.py in the Python one).
	protonWGClientIPv4 = "10.2.0.2"
	protonWGClientIPv6 = "2a07:b944::2:2"
	protonWGGatewayV4  = "10.2.0.1"
	protonWGGatewayV6  = "2a07:b944::2:1"
	protonWGDefaultUDP = 51820

	// The exit pool: free (Tier 0) servers only, this many candidates per
	// connect, ranked by the service's own Score.
	protonMaxServers = 4

	protonAccountName = "proton-account.json"
	protonCacheName   = "proton-servers.json"
	protonLastName    = "proton-last.json"

	protonHTTPTimeout = 25 * time.Second
)

// protonAccount is what the program keeps between runs: the generated guest
// credentials (the SRP login needs the password every time — Proton never
// stores it) plus the last session tokens so a reconnect does not re-login.
type protonAccount struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	UID          string `json:"uid,omitempty"`
	UserID       string `json:"user_id,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
}

// protonServer is one selectable exit: a logical server (what the user picks,
// "JP#1" / "FREE-JP") resolved to one physical server's WireGuard entry.
type protonServer struct {
	ID           string  `json:"id"`
	Name         string  `json:"name"`
	City         string  `json:"city,omitempty"`
	ExitCountry  string  `json:"exit_country"`
	EntryCountry string  `json:"entry_country,omitempty"`
	Tier         int     `json:"tier"`
	Score        float64 `json:"score"`
	Load         int     `json:"load,omitempty"`
	PhysicalID   string  `json:"physical_id"`
	EntryIP      string  `json:"entry_ip"`
	EntryDomain  string  `json:"entry_domain,omitempty"`
	Port         int     `json:"port"`
	PublicKey    string  `json:"public_key"`
}

func (s protonServer) id() string { return s.ID + "/" + s.PhysicalID }

func (s protonServer) label() string {
	if s.Name != "" {
		return s.Name
	}
	return s.ExitCountry
}

// ---------------------------------------------------------------------------
// Account / cache files
// ---------------------------------------------------------------------------

func protonAccountPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonAccountName), nil
}

func loadProtonAccount() (protonAccount, bool) {
	p, err := protonAccountPath()
	if err != nil {
		return protonAccount{}, false
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return protonAccount{}, false
	}
	var a protonAccount
	if json.Unmarshal(raw, &a) != nil || a.Username == "" || a.Password == "" {
		return protonAccount{}, false
	}
	return a, true
}

func saveProtonAccount(a protonAccount) error {
	p, err := protonAccountPath()
	if err != nil {
		return err
	}
	if a.CreatedAt == "" {
		a.CreatedAt = time.Now().Format(time.RFC3339)
	}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(p, raw)
}

func deleteProtonAccount() error {
	p, err := protonAccountPath()
	if err != nil {
		return err
	}
	err = os.Remove(p)
	if err != nil && os.IsNotExist(err) {
		return nil
	}
	return err
}

// writeFileAtomic writes via a temp file + rename so a crash mid-write never
// leaves a half-written file behind.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

type protonServerCache struct {
	Servers   []protonServer `json:"servers"`
	Countries []string       `json:"countries"`
	At        time.Time      `json:"at"`
}

func protonCachePath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonCacheName), nil
}

func loadProtonCache() protonServerCache {
	var c protonServerCache
	p, err := protonCachePath()
	if err != nil {
		return c
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return c
	}
	_ = json.Unmarshal(raw, &c)
	return c
}

func saveProtonCache(c protonServerCache) {
	p, err := protonCachePath()
	if err != nil {
		return
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return
	}
	_ = writeFileAtomic(p, raw)
}

// protonCachedServers answers the cached exit list when it is fresh enough
// for the picker to show, so opening the dropdown never hits the network.
func protonCachedServers() []protonServer {
	c := loadProtonCache()
	if time.Since(c.At) > 7*24*time.Hour {
		return nil
	}
	return c.Servers
}

// protonCountriesCached is the list of exit countries (upper-case ISO) the
// cached pool exposes, for the region picker.
func protonCountriesCached() []string {
	c := loadProtonCache()
	if len(c.Countries) > 0 {
		return c.Countries
	}
	seen := map[string]bool{}
	var out []string
	for _, s := range c.Servers {
		cc := strings.ToUpper(s.ExitCountry)
		if cc == "" || seen[cc] {
			continue
		}
		seen[cc] = true
		out = append(out, cc)
	}
	sort.Strings(out)
	return out
}

// protonLastGood remembers the exit that last carried a session, so a
// reconnect lands there first (the VPN Gate exit keeps the same kind of
// memory in vpngate-last.json).
type protonLastFile struct {
	ID      string    `json:"id"`
	Region  string    `json:"region,omitempty"`
	EntryIP string    `json:"entry_ip,omitempty"`
	Port    int       `json:"port,omitempty"`
	PubKey  string    `json:"public_key,omitempty"`
	Name    string    `json:"name,omitempty"`
	ExitCC  string    `json:"exit_country,omitempty"`
	PhysID  string    `json:"physical_id,omitempty"`
	Logical string    `json:"logical_id,omitempty"`
	At      time.Time `json:"at"`
}

func protonLastPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonLastName), nil
}

func rememberLastGoodProton(s protonServer) {
	p, err := protonLastPath()
	if err != nil {
		return
	}
	_ = writeFileAtomic(p, []byte(mustJSON(protonLastFile{
		ID: s.id(), Region: s.ExitCountry, EntryIP: s.EntryIP, Port: s.Port,
		PubKey: s.PublicKey, Name: s.Name, ExitCC: s.ExitCountry, PhysID: s.PhysicalID,
		Logical: s.ID, At: time.Now(),
	})))
}

func loadLastGoodProton() (protonLastFile, bool) {
	var l protonLastFile
	p, err := protonLastPath()
	if err != nil {
		return l, false
	}
	raw, err := os.ReadFile(p)
	if err != nil || json.Unmarshal(raw, &l) != nil || l.ID == "" {
		return l, false
	}
	return l, true
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// lastGoodProtonServer rebuilds a protonServer from the last-good record plus
// the cache entry when the cache still has it; otherwise from the record
// alone (enough to dial: IP, port, key).
func lastGoodProtonServer() (protonServer, bool) {
	l, ok := loadLastGoodProton()
	if !ok {
		return protonServer{}, false
	}
	if s, ok := protonServerForID(l.ID); ok {
		return s, true
	}
	if l.EntryIP == "" || l.PubKey == "" {
		return protonServer{}, false
	}
	return protonServer{
		ID: l.Logical, Name: l.Name, ExitCountry: l.ExitCC, PhysicalID: l.PhysID,
		EntryIP: l.EntryIP, Port: l.Port, PublicKey: l.PubKey,
	}, true
}

// ---------------------------------------------------------------------------
// HTTP client
// ---------------------------------------------------------------------------

// protonClient talks to the API. One client per "route": direct, or through
// the running core's mixed port when the direct route is blocked.
type protonClient struct {
	hc   *http.Client
	base string
}

func newProtonClient(proxyPort int) *protonClient {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
	}
	if proxyPort > 0 {
		tr.Proxy = http.ProxyURL(mustParseURL("http://127.0.0.1:" + strconv.Itoa(proxyPort)))
	}
	return &protonClient{
		hc:   &http.Client{Transport: tr, Timeout: protonHTTPTimeout},
		base: protonAPIBase,
	}
}

// protonAPIError is a non-1000 response. Details carries the human
// verification payload on 9001.
type protonAPIError struct {
	Code    int
	Message string
	Details json.RawMessage
}

func (e *protonAPIError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("Proton API 错误 %d", e.Code)
	}
	return fmt.Sprintf("Proton API 错误 %d: %s", e.Code, e.Message)
}

// protonHVDetails is the 9001 Details block: the methods allowed, the token
// the captcha page must be loaded with, and the web fallback URL.
type protonHVDetails struct {
	HumanVerificationMethods []string `json:"HumanVerificationMethods"`
	HumanVerificationToken   string   `json:"HumanVerificationToken"`
	WebUrl                   string   `json:"WebUrl"`
	ExpiresAt                string   `json:"ExpiresAt"`
}

func (e *protonAPIError) hv() (protonHVDetails, bool) {
	if e.Code != protonCodeHVRequired || len(e.Details) == 0 {
		return protonHVDetails{}, false
	}
	var d protonHVDetails
	if json.Unmarshal(e.Details, &d) != nil {
		return protonHVDetails{}, false
	}
	return d, d.HumanVerificationToken != ""
}

// protonEnvelope is the common shape of every response: Code 1000 is success,
// anything else is an error with the message in Error and optional Details.
type protonEnvelope struct {
	Code    int             `json:"Code"`
	Error   string          `json:"Error,omitempty"`
	Details json.RawMessage `json:"Details,omitempty"`
}

// protonHVHook is how a human-verification detour reaches the user. The
// Windows GUI/CLI build installs a WebView2 dialog here (proton_hv_windows.go);
// with nothing installed the detour fails with an explicit message rather
// than hanging. Called with the API base and the HV token; it returns the
// captcha token the API expects in x-pm-human-verification-token.
var protonHVHook func(ctx context.Context, apiBase, hvToken string) (string, error)

// protonHVUnavailable is the error a platform without the dialog answers.
var protonHVUnavailable = errors.New("人机验证需要 WebView2 运行时（Windows）：请安装 Microsoft Edge WebView2 Runtime 后重试，或在图形界面里完成注册")

// do performs one API call. acct (when non-nil) adds the session headers;
// hvToken (when non-empty) is sent as the human-verification proof. On 9001
// the request is retried once after the hook answered a captcha. out, when
// non-nil, receives the decoded response body.
func (c *protonClient) do(ctx context.Context, method, path string, body any, acct *protonAccount, hvToken string, out any) error {
	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if body != nil {
			raw, err := json.Marshal(body)
			if err != nil {
				return err
			}
			rdr = bytes.NewReader(raw)
		}
		reqCtx, cancel := context.WithTimeout(ctx, protonHTTPTimeout)
		req, err := http.NewRequestWithContext(reqCtx, method, c.base+path, rdr)
		if err != nil {
			cancel()
			return err
		}
		req.Header.Set("User-Agent", protonUserAgent())
		req.Header.Set("x-pm-appversion", protonAppVersion())
		req.Header.Set("x-pm-apiversion", protonAPIVer)
		req.Header.Set("x-pm-locale", protonAppLocale)
		req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if acct != nil && acct.UID != "" && acct.AccessToken != "" {
			req.Header.Set("x-pm-uid", acct.UID)
			req.Header.Set("Authorization", "Bearer "+acct.AccessToken)
		}
		if hvToken != "" {
			req.Header.Set("x-pm-human-verification-token", hvToken)
			req.Header.Set("x-pm-human-verification-token-type", "captcha")
		}
		resp, err := c.hc.Do(req)
		cancel()
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if err != nil {
			return err
		}
		// The envelope is returned on 200/422 alike; a non-JSON body (a
		// captive portal, a proxy error page) is reported as an HTTP error.
		var env protonEnvelope
		if uerr := json.Unmarshal(raw, &env); uerr != nil || env.Code == 0 {
			if resp.StatusCode == http.StatusOK && out == nil {
				return nil
			}
			return fmt.Errorf("Proton API %s: HTTP %d", path, resp.StatusCode)
		}
		if env.Code != protonCodeOK {
			apiErr := &protonAPIError{Code: env.Code, Message: env.Error, Details: env.Details}
			if d, ok := apiErr.hv(); ok && attempt == 0 {
				if protonHVHook == nil {
					return protonHVUnavailable
				}
				stageMsg(fmt.Sprintf("[Proton] 需要人机验证（%s）…", strings.Join(d.HumanVerificationMethods, ", ")))
				tok, herr := protonHVHook(ctx, c.base, d.HumanVerificationToken)
				if herr != nil {
					return herr
				}
				hvToken = tok
				continue
			}
			return apiErr
		}
		if out == nil {
			return nil
		}
		return json.Unmarshal(raw, out)
	}
}

func protonAppVersion() string {
	return protonClientID + "@" + shortVersion() + "+" + protonArch
}

func protonUserAgent() string {
	return "ProtonVPN/" + shortVersion() + " (Windows; " + protonArch + ")"
}

// reachable says whether the API answers on this route at all (any status
// below 500 counts: a 401 still proves the host was reached).
func (c *protonClient) reachable(ctx context.Context) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.base+"/vpn/v1/location", nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", protonUserAgent())
	req.Header.Set("x-pm-appversion", protonAppVersion())
	req.Header.Set("x-pm-apiversion", protonAPIVer)
	req.Header.Set("Accept", "application/vnd.protonmail.v1+json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode < 500
}

// ---------------------------------------------------------------------------
// Auth: SRP info → proofs → tokens
// ---------------------------------------------------------------------------

type protonModulusResp struct {
	ModulusID string `json:"ModulusID"`
	Modulus   string `json:"Modulus"`
}

type protonAuthInfo struct {
	Version         int    `json:"Version"`
	Modulus         string `json:"Modulus"`
	ServerEphemeral string `json:"ServerEphemeral"`
	Salt            string `json:"Salt"`
	SRPSession      string `json:"SRPSession"`
	TwoFA           struct {
		Enabled bool `json:"Enabled"`
	} `json:"2FA"`
}

type protonAuthResp struct {
	AccessToken  string `json:"AccessToken"`
	RefreshToken string `json:"RefreshToken"`
	UID          string `json:"UID"`
	UserID       string `json:"UserID"`
	Scope        string `json:"Scope"`
}

// protonLogin performs the SRP exchange and returns an account with tokens
// filled in. The password never leaves the machine in the clear: the API
// gets the SRP proof only.
func protonLogin(ctx context.Context, c *protonClient, username, password string) (protonAccount, error) {
	a := protonAccount{Username: username, Password: password}
	var info protonAuthInfo
	if err := c.do(ctx, http.MethodPost, "/auth/v4/info", map[string]any{"Username": username}, nil, "", &info); err != nil {
		return a, err
	}
	if info.Modulus == "" || info.ServerEphemeral == "" || info.SRPSession == "" {
		return a, errors.New("Proton 认证信息不完整")
	}
	if info.TwoFA.Enabled {
		return a, errors.New("Proton 账号开启了两步验证，本程序不支持")
	}
	auth, err := srp.NewAuth(info.Version, username, []byte(password), info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return a, fmt.Errorf("SRP: %w", err)
	}
	proofs, err := auth.GenerateProofs(2048)
	if err != nil {
		return a, fmt.Errorf("SRP proofs: %w", err)
	}
	body := map[string]any{
		"Username":        username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	}
	var resp protonAuthResp
	if err := c.do(ctx, http.MethodPost, "/auth/v4", body, nil, "", &resp); err != nil {
		return a, err
	}
	if resp.AccessToken == "" || resp.UID == "" {
		return a, errors.New("Proton 登录未返回会话")
	}
	// The server proof M2 is checked by the API side of the exchange; a
	// mismatched server cannot produce a session the API then honours, so
	// the token's presence is the proof the exchange completed.
	a.AccessToken = resp.AccessToken
	a.RefreshToken = resp.RefreshToken
	a.UID = resp.UID
	a.UserID = resp.UserID
	a.Scope = resp.Scope
	a.CreatedAt = time.Now().Format(time.RFC3339)
	return a, nil
}

// protonRefresh exchanges the refresh token for a new access token.
func protonRefresh(ctx context.Context, c *protonClient, a *protonAccount) error {
	if a.RefreshToken == "" || a.UID == "" {
		return errors.New("no refresh token")
	}
	body := map[string]any{
		"UID":          a.UID,
		"RefreshToken": a.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "https://protonmail.ch",
		"State":        protonRandomString(24, protonPasswordAlphabet),
	}
	var resp protonAuthResp
	if err := c.do(ctx, http.MethodPost, "/auth/v4/refresh", body, nil, "", &resp); err != nil {
		return err
	}
	if resp.AccessToken == "" {
		return errors.New("refresh returned no access token")
	}
	a.AccessToken = resp.AccessToken
	if resp.RefreshToken != "" {
		a.RefreshToken = resp.RefreshToken
	}
	return nil
}

// protonSession returns an account with a usable access token: the cached one
// when the API still accepts it, else refreshed, else a full SRP login. The
// password is stored alongside the tokens precisely so this can re-login.
func protonSession(ctx context.Context, c *protonClient) (protonAccount, error) {
	a, ok := loadProtonAccount()
	if !ok {
		return protonAccount{}, errors.New("no Proton account")
	}
	if a.AccessToken != "" {
		var me struct {
			Code int `json:"Code"`
		}
		if err := c.do(ctx, http.MethodGet, "/vpn/v2", nil, &a, "", &me); err == nil {
			return a, nil
		}
	}
	if a.RefreshToken != "" {
		if err := protonRefresh(ctx, c, &a); err == nil {
			_ = saveProtonAccount(a)
			return a, nil
		}
	}
	a2, err := protonLogin(ctx, c, a.Username, a.Password)
	if err != nil {
		return a, err
	}
	_ = saveProtonAccount(a2)
	return a2, nil
}

// ---------------------------------------------------------------------------
// Signup
// ---------------------------------------------------------------------------

const (
	protonUsernameAlphabet = "abcdefghijklmnopqrstuvwxyz"
	protonPasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*?"
	protonUsernameLen      = 12
	protonPasswordLen      = 16
	// CLIENT_TYPES.VPN from the web client: the account is created as a VPN
	// account, which is what the /vpn/* endpoints later expect.
	protonAccountTypeVPN = 2
	protonSignupDomain   = "protonmail.com"
)

func protonRandomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func protonRandomString(n int, alphabet string) string {
	b := make([]byte, n)
	raw := protonRandomBytes(n * 2)
	for i := range b {
		b[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(b)
}

func protonRandomUsername() string {
	return "vegsh" + protonRandomString(protonUsernameLen, protonUsernameAlphabet)
}

func protonRandomPassword() string {
	return protonRandomString(protonPasswordLen, protonPasswordAlphabet)
}

// protonUsernameAvailable checks the name is free before the SRP work.
func protonUsernameAvailable(ctx context.Context, c *protonClient, username string) (bool, error) {
	err := c.do(ctx, http.MethodGet, "/core/v4/users/available?Name="+username+"&ParseDomain=1", nil, nil, "", nil)
	if err == nil {
		return true, nil
	}
	var api *protonAPIError
	if errors.As(err, &api) {
		switch api.Code {
		case protonCodeUsernameTaken, protonCodeUsernameSyntax, 12101, 12102:
			return false, nil
		}
	}
	return false, err
}

type protonCreateUserResp struct {
	Code int `json:"Code"`
	User struct {
		ID  string `json:"ID"`
		UID string `json:"UID"`
	} `json:"User"`
}

// protonRegister creates the guest account. Every 9001 (captcha) is answered
// through protonHVHook — the program's own human-verification dialog — and
// the request is re-sent with the returned token.
func protonRegister(ctx context.Context, c *protonClient) (protonAccount, error) {
	stageMsg("[Proton] 正在注册免费账号…")
	var username string
	for i := 0; i < 5; i++ {
		cand := protonRandomUsername()
		ok, err := protonUsernameAvailable(ctx, c, cand)
		if err != nil {
			return protonAccount{}, err
		}
		if ok {
			username = cand
			break
		}
	}
	if username == "" {
		return protonAccount{}, errors.New("Proton: 找不到可用用户名")
	}
	password := protonRandomPassword()
	stageMsg("[Proton] 用户名 " + username)

	var mod protonModulusResp
	if err := c.do(ctx, http.MethodGet, "/auth/v4/modulus", nil, nil, "", &mod); err != nil {
		return protonAccount{}, err
	}
	if mod.Modulus == "" || mod.ModulusID == "" {
		return protonAccount{}, errors.New("Proton: SRP 模数缺失")
	}
	// The salt is what the server will hash against; version 4 is the only
	// auth version the service still accepts (PM_VERSION in the Python
	// client), and go-srp's NewAuthForVerifier hard-codes it.
	salt := protonRandomBytes(10)
	auth, err := srp.NewAuthForVerifier([]byte(password), mod.Modulus, salt)
	if err != nil {
		return protonAccount{}, fmt.Errorf("SRP verifier: %w", err)
	}
	verifier, err := auth.GenerateVerifier(2048)
	if err != nil {
		return protonAccount{}, fmt.Errorf("SRP verifier: %w", err)
	}
	body := map[string]any{
		"Type":      protonAccountTypeVPN,
		"Username":  username,
		"Domain":    protonSignupDomain,
		"ModulusID": mod.ModulusID,
		"Version":   4,
		"Salt":      base64.StdEncoding.EncodeToString(salt),
		"Verifier":  base64.StdEncoding.EncodeToString(verifier),
	}
	var created protonCreateUserResp
	if err := c.do(ctx, http.MethodPost, "/core/v4/users", body, nil, "", &created); err != nil {
		return protonAccount{}, err
	}
	stageMsg("[Proton] 账号已创建，登录中…")
	// Keep the credentials even if the immediate login fails: the account
	// exists now, and the next connect retries the login.
	_ = saveProtonAccount(protonAccount{Username: username, Password: password, CreatedAt: time.Now().Format(time.RFC3339)})
	a, err := protonLogin(ctx, c, username, password)
	if err != nil {
		return a, err
	}
	_ = saveProtonAccount(a)
	stageMsg("[Proton] 已登录 " + username)
	return a, nil
}

// protonEnsureSession is the connect's entry point: an account with a usable
// token, registering one when none exists.
func protonEnsureSession(ctx context.Context, c *protonClient) (protonAccount, error) {
	if a, ok := loadProtonAccount(); ok {
		if a2, err := protonSession(ctx, c); err == nil {
			return a2, nil
		} else {
			var api *protonAPIError
			if errors.As(err, &api) && (api.Code == protonCodeBadCredentials || api.Code == protonCodeBadRefresh) {
				// The stored credentials no longer work (password changed
				// elsewhere, or the account was deleted): start over.
				stageMsg("[Proton] 已保存的账号无法登录，重新注册…")
				_ = deleteProtonAccount()
				return protonRegister(ctx, c)
			}
			return a, err
		}
	}
	return protonRegister(ctx, c)
}

// ---------------------------------------------------------------------------
// Server list
// ---------------------------------------------------------------------------

type protonPhysical struct {
	ID               string `json:"ID"`
	EntryIP          string `json:"EntryIP"`
	Domain           string `json:"Domain"`
	Status           int    `json:"Status"`
	Label            string `json:"Label"`
	X25519PublicKey  string `json:"X25519PublicKey"`
	EntryPerProtocol map[string]struct {
		IPv4  string `json:"IPv4"`
		Ports []int  `json:"Ports"`
	} `json:"EntryPerProtocol"`
}

type protonLogical struct {
	ID           string           `json:"ID"`
	Name         string           `json:"Name"`
	City         string           `json:"City"`
	EntryCountry string           `json:"EntryCountry"`
	ExitCountry  string           `json:"ExitCountry"`
	Domain       string           `json:"Domain"`
	Tier         int              `json:"Tier"`
	Status       int              `json:"Status"`
	Load         int              `json:"Load"`
	Score        float64          `json:"Score"`
	Servers      []protonPhysical `json:"Servers"`
}

type protonLogicalsResp struct {
	LogicalServers []protonLogical `json:"LogicalServers"`
}

// protonFetchServers downloads the logical list, keeps the free (Tier 0)
// online servers, and caches them for the picker.
func protonFetchServers(ctx context.Context, c *protonClient, acct *protonAccount) ([]protonServer, error) {
	var resp protonLogicalsResp
	if err := c.do(ctx, http.MethodGet, "/vpn/v2/logicals", nil, acct, "", &resp); err != nil {
		return nil, err
	}
	var out []protonServer
	seen := map[string]bool{}
	for _, l := range resp.LogicalServers {
		if l.Tier != 0 || l.Status != 1 || l.ID == "" {
			continue
		}
		for _, p := range l.Servers {
			if p.Status != 1 || p.X25519PublicKey == "" {
				continue
			}
			s := protonServer{
				ID:           l.ID,
				Name:         l.Name,
				City:         l.City,
				ExitCountry:  strings.ToUpper(l.ExitCountry),
				EntryCountry: strings.ToUpper(l.EntryCountry),
				Tier:         l.Tier,
				Score:        l.Score,
				Load:         l.Load,
				PhysicalID:   p.ID,
				EntryIP:      p.EntryIP,
				EntryDomain:  p.Domain,
				PublicKey:    p.X25519PublicKey,
				Port:         protonWGDefaultUDP,
			}
			if e, ok := p.EntryPerProtocol["WireGuardUDP"]; ok {
				if e.IPv4 != "" {
					s.EntryIP = e.IPv4
				}
				if len(e.Ports) > 0 && e.Ports[0] > 0 {
					s.Port = e.Ports[0]
				}
			}
			if s.EntryIP == "" {
				continue
			}
			key := s.id()
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Proton: 没有可用的免费服务器")
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score < out[j].Score })
	cache := protonServerCache{Servers: out, At: time.Now()}
	cset := map[string]bool{}
	for _, s := range out {
		if s.ExitCountry != "" {
			cset[s.ExitCountry] = true
		}
	}
	for cc := range cset {
		cache.Countries = append(cache.Countries, cc)
	}
	sort.Strings(cache.Countries)
	saveProtonCache(cache)
	return out, nil
}

// protonCandidates picks the exits one connect may try: the last-good exit
// first (a reconnect lands where it last worked), then every free server in
// the saved region by score, then the rest of the world as fallback.
func protonCandidates(servers []protonServer, region, lastGood string) []protonServer {
	var ordered, pinned, inCC, rest []protonServer
	region = strings.ToUpper(strings.TrimSpace(region))
	for _, s := range servers {
		switch {
		case lastGood != "" && s.id() == lastGood:
			pinned = append(pinned, s)
		case region != "" && s.ExitCountry == region:
			inCC = append(inCC, s)
		default:
			rest = append(rest, s)
		}
	}
	ordered = append(ordered, pinned...)
	ordered = append(ordered, inCC...)
	ordered = append(ordered, rest...)
	if len(ordered) > protonMaxServers {
		ordered = ordered[:protonMaxServers]
	}
	return ordered
}

// protonServerForID finds a cached exit by id (health repair, state rebuild).
func protonServerForID(id string) (protonServer, bool) {
	for _, s := range loadProtonCache().Servers {
		if s.id() == id {
			return s, true
		}
	}
	return protonServer{}, false
}

// ---------------------------------------------------------------------------
// WireGuard key + certificate
// ---------------------------------------------------------------------------

// protonKeyPair is the ed25519 identity the certificate is issued for plus
// the x25519 private key WireGuard actually dials with (derived from the
// ed25519 seed the way the official clients do).
type protonKeyPair struct {
	X25519Priv   []byte
	X25519PubB64 string
	PublicPEM    string
}

// newProtonKeyPair generates a fresh identity. The x25519 conversion is the
// SHA-512 of the ed25519 seed, clamped — exactly what go-vpn-lib's ToX25519
// and the Windows client's X25519KeyGenerator do.
func newProtonKeyPair() (*protonKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	xpriv := protonX25519FromSeed(priv.Seed())
	xpub, err := curve25519.X25519(xpriv, curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	return &protonKeyPair{
		X25519Priv:   xpriv,
		X25519PubB64: base64.StdEncoding.EncodeToString(xpub),
		PublicPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

// protonX25519FromSeed is the WireGuard private key behind an ed25519 identity:
// the first 32 bytes of SHA-512(seed), RFC 7748-clamped.
func protonX25519FromSeed(seed []byte) []byte {
	h := sha512.Sum512(seed)
	x := h[:32]
	x[0] &= 0xF8
	x[31] = (x[31] & 0x7F) | 0x40
	return x
}

type protonCertReq struct {
	ClientPublicKey     string   `json:"ClientPublicKey"`
	ClientPublicKeyMode string   `json:"ClientPublicKeyMode"`
	DeviceName          string   `json:"DeviceName"`
	Mode                string   `json:"Mode"`
	Features            []string `json:"Features"`
}

type protonCertResp struct {
	Certificate     string `json:"Certificate"`
	ExpirationTime  string `json:"ExpirationTime"`
	RefreshTime     string `json:"RefreshTime"`
	ServerPublicKey string `json:"ServerPublicKey"`
}

// protonFetchCert asks the API for a WireGuard certificate for the key pair.
// Only the x25519 half is used by mihomo's wireguard outbound; the PEM is what
// the local agent would present. The body is the official clients' (Android
// sends "EC" with an ed25519 PEM; the key type is read from the PEM itself).
func protonFetchCert(ctx context.Context, c *protonClient, acct *protonAccount, kp *protonKeyPair, device string) (protonCertResp, error) {
	body := protonCertReq{
		ClientPublicKey:     kp.PublicPEM,
		ClientPublicKeyMode: "EC",
		DeviceName:          device,
		Mode:                "session",
		Features:            []string{},
	}
	var out protonCertResp
	if err := c.do(ctx, http.MethodPost, "/vpn/v1/certificate", body, acct, "", &out); err != nil {
		return out, err
	}
	return out, nil
}

// protonWGOutbound renders the exit as mihomo's wireguard outbound: the
// server's entry IP + UDP port, its x25519 public key, the fixed client
// address and gateway DNS, allowed-ips everything. mtu is the nested budget
// (the base tunnel's MTU minus encapsulation), the same rule the OpenVPN
// exit follows.
func protonWGOutbound(s protonServer, privKeyB64 string, mtu int) []kv {
	peer := []kv{
		{"server", s.EntryIP},
		{"port", s.Port},
		{"public-key", s.PublicKey},
		{"allowed-ips", []string{"0.0.0.0/0"}},
		{"persistent-keepalive", 25},
	}
	return []kv{
		{"name", quoted(mihomoProtonName)},
		{"type", "wireguard"},
		{"private-key", privKeyB64},
		{"ip", protonWGClientIPv4},
		{"udp", true},
		{"mtu", mtu},
		{"remote-dns-resolve", true},
		{"dns", []string{protonWGGatewayV4}},
		{"peers", [][]kv{peer}},
	}
}

// protonHVCaptchaMessage is what the captcha page posts. Two types exist:
// pm_height (the page asks for a taller host) and pm_captcha (the solved
// token). Anything else is ignored.
type protonHVCaptchaMessage struct {
	Type   string `json:"Type"`
	Token  string `json:"Token"`
	Height int    `json:"Height"`
}

// protonHVParseMessage decodes the WebMessageAsJson text: an object, or a
// string holding the JSON (the page posts both shapes depending on version).
func protonHVParseMessage(raw string) (protonHVCaptchaMessage, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return protonHVCaptchaMessage{}, false
	}
	var m protonHVCaptchaMessage
	if err := json.Unmarshal([]byte(raw), &m); err == nil && m.Type != "" {
		return m, true
	}
	var s string
	if err := json.Unmarshal([]byte(raw), &s); err == nil {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "{") {
			if err := json.Unmarshal([]byte(s), &m); err == nil && m.Type != "" {
				return m, true
			}
		}
	}
	return protonHVCaptchaMessage{}, false
}
