package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/curve25519"
)

// Proton VPN exit (V3): a free guest account is registered in-process (captcha
// completed in the window when Proton asks for it) and the chosen logical
// server is chained as a WireGuard outbound behind the base protocol, the same
// two-axis shape as VPN Gate / OpenVPN.

const (
	protonAPIBase        = "https://vpn-api.proton.me"
	protonAppVersion     = "android-vpn@5.3.50.0"
	protonAccountName    = "proton-account.json"
	protonCacheName      = "proton-nodes.json"
	protonFailName       = "proton-failed.json"
	protonLastName       = "proton-last.json"
	protonCacheTTL       = 6 * time.Hour
	protonFailTTL        = 10 * time.Minute
	protonLastTTL        = 6 * time.Hour
	protonConnectNodes   = 16
	protonFetchTimeout   = 12 * time.Second
	protonWGPort         = 51820
	protonClientIPv4     = "10.2.0.2"
	mihomoProtonName     = "Proton Exit"
	mihomoProtonGroup    = "PROTON"
)

// protonHumanVerify, when set by the native GUI, shows an in-app page for
// Proton's human verification and returns the token the page posts back.
// CLI / headless callers leave it nil; a captcha then fails with a message
// asking the user to finish it in the window.
var protonHumanVerify func(ctx context.Context, pageURL string) (token string, err error)

type protonAccount struct {
	Username     string    `json:"username"`
	Password     string    `json:"password"`
	UID          string    `json:"uid"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	VPNUser      string    `json:"vpn_user,omitempty"`
	VPNPass      string    `json:"vpn_pass,omitempty"`
	MaxTier      int       `json:"max_tier"`
	PrivateKey   string    `json:"private_key"`
	PublicKey    string    `json:"public_key"`
	CreatedAt    time.Time `json:"created_at"`
}

type protonNode struct {
	Name         string `json:"name"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	CountryShort string `json:"country_short"`
	CountryLong  string `json:"country_long"`
	City         string `json:"city"`
	Domain       string `json:"domain"`
	Load         int    `json:"load"`
	Tier         int    `json:"tier"`
	PublicKey    string `json:"public_key"`
	LatencyMS    int64  `json:"-"`
}

func (n protonNode) id() string {
	return strings.ToLower(n.CountryShort) + "-" + n.IP + "-" + strconv.Itoa(n.Port)
}

func (n protonNode) endpoint() string { return net.JoinHostPort(n.IP, strconv.Itoa(n.Port)) }

type protonCountry struct {
	CC    string
	Name  string
	Count int
}

func protonAccountPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonAccountName), nil
}

func loadProtonAccount() (protonAccount, error) {
	p, err := protonAccountPath()
	if err != nil {
		return protonAccount{}, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return protonAccount{}, err
	}
	var a protonAccount
	if err := json.Unmarshal(raw, &a); err != nil {
		return protonAccount{}, err
	}
	if a.Username == "" || a.Password == "" {
		return protonAccount{}, fmt.Errorf("proton account incomplete")
	}
	return a, nil
}

func saveProtonAccount(a protonAccount) error {
	p, err := protonAccountPath()
	if err != nil {
		return err
	}
	raw, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, raw, 0600)
}

func randomProtonUser() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		return "vg" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "vg" + string(b)
}

func randomProtonPass() string {
	const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "Vg" + strconv.FormatInt(time.Now().UnixNano(), 36) + "Aa1"
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	// Guarantee mixed classes so Proton's password policy accepts it.
	b[0], b[1], b[2] = 'V', 'g', '7'
	return string(b)
}

func generateWGKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub), nil
}

// ensureProtonAccount loads a saved guest account or registers a new one.
func ensureProtonAccount(ctx context.Context) (protonAccount, error) {
	a, err := loadProtonAccount()
	if err == nil {
		if a.PrivateKey == "" || a.PublicKey == "" {
			priv, pub, kerr := generateWGKeypair()
			if kerr != nil {
				return a, kerr
			}
			a.PrivateKey, a.PublicKey = priv, pub
			_ = saveProtonAccount(a)
		}
		if a.AccessToken != "" {
			if rerr := protonRefreshOrLogin(ctx, &a); rerr == nil {
				_ = saveProtonAccount(a)
				return a, nil
			}
		}
		if lerr := protonLogin(ctx, &a); lerr == nil {
			_ = saveProtonAccount(a)
			return a, nil
		}
	}
	stageMsg("Proton：正在注册免费游客账号…")
	a, err = protonRegisterGuest(ctx)
	if err != nil {
		return protonAccount{}, err
	}
	if err := saveProtonAccount(a); err != nil {
		return a, err
	}
	return a, nil
}

type protonAPIError struct {
	Code    int      `json:"Code"`
	Error   string   `json:"Error"`
	Details struct {
		HumanVerificationMethods []string `json:"HumanVerificationMethods"`
		HumanVerificationToken   string   `json:"HumanVerificationToken"`
	} `json:"Details"`
}

func (e protonAPIError) Error() string {
	if e.Error != "" {
		return e.Error
	}
	return fmt.Sprintf("proton api code %d", e.Code)
}

func protonNeedHV(e protonAPIError) bool {
	return e.Code == 9001 || strings.Contains(strings.ToLower(e.Error), "human verification")
}

type protonHTTP struct {
	uid, access string
	hvToken     string
	hvType      string
}

func (c protonHTTP) do(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, protonAPIBase+path, rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("x-pm-appversion", protonAppVersion)
	req.Header.Set("x-pm-locale", "en_US")
	req.Header.Set("Accept", "application/vnd.protonmail.ch+json; version=4")
	req.Header.Set("User-Agent", "okhttp/4.12.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.access != "" {
		req.Header.Set("Authorization", "Bearer "+c.access)
	}
	if c.uid != "" {
		req.Header.Set("x-pm-uid", c.uid)
	}
	if c.hvToken != "" {
		req.Header.Set("x-pm-human-verification-token", c.hvToken)
		typ := c.hvType
		if typ == "" {
			typ = "captcha"
		}
		req.Header.Set("x-pm-human-verification-token-type", typ)
	}
	client := &http.Client{Timeout: protonFetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	return raw, resp.StatusCode, nil
}

func decodeProtonErr(raw []byte) protonAPIError {
	var e protonAPIError
	_ = json.Unmarshal(raw, &e)
	return e
}

func protonCaptchaURL(token string) string {
	return protonAPIBase + "/core/v4/captcha?Token=" + token + "&ForceWebView=1"
}

func protonSolveHV(ctx context.Context, e protonAPIError) (token, typ string, err error) {
	methods := e.Details.HumanVerificationMethods
	hv := e.Details.HumanVerificationToken
	if hv == "" {
		return "", "", fmt.Errorf("Proton 要求人机验证，但未返回验证令牌")
	}
	useCaptcha := false
	for _, m := range methods {
		if strings.EqualFold(m, "captcha") {
			useCaptcha = true
			break
		}
	}
	if !useCaptcha && len(methods) > 0 {
		return "", "", fmt.Errorf("Proton 要求人机验证（%s），当前仅支持在软件内完成 captcha", strings.Join(methods, "/"))
	}
	if protonHumanVerify == nil {
		return "", "", fmt.Errorf("Proton 注册需要人机验证：请在图形界面中打开 Proton 出口并完成验证码")
	}
	stageMsg("Proton：请在窗口内完成人机验证…")
	tok, err := protonHumanVerify(ctx, protonCaptchaURL(hv))
	if err != nil {
		return "", "", err
	}
	if strings.TrimSpace(tok) == "" {
		return "", "", fmt.Errorf("人机验证未完成")
	}
	return tok, "captcha", nil
}

func protonRegisterGuest(ctx context.Context) (protonAccount, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		user := randomProtonUser()
		pass := randomProtonPass()
		a, err := protonCreateUser(ctx, user, pass, "", "")
		if err == nil {
			return a, nil
		}
		pe, ok := err.(protonAPIError)
		if !ok {
			pe = protonAPIError{Error: err.Error()}
		}
		if protonNeedHV(pe) {
			tok, typ, herr := protonSolveHV(ctx, pe)
			if herr != nil {
				return protonAccount{}, herr
			}
			a, err = protonCreateUser(ctx, user, pass, tok, typ)
			if err == nil {
				return a, nil
			}
			last = err
			continue
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("Proton 注册失败")
	}
	return protonAccount{}, last
}

func protonCreateUser(ctx context.Context, username, password, hvToken, hvType string) (protonAccount, error) {
	c := protonHTTP{hvToken: hvToken, hvType: hvType}
	modRaw, code, err := c.do(ctx, http.MethodGet, "/auth/v4/modulus", nil)
	if err != nil {
		return protonAccount{}, err
	}
	if code >= 400 {
		return protonAccount{}, decodeProtonErr(modRaw)
	}
	var mod struct {
		Modulus   string `json:"Modulus"`
		ModulusID string `json:"ModulusID"`
		Code      int    `json:"Code"`
	}
	if err := json.Unmarshal(modRaw, &mod); err != nil {
		return protonAccount{}, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return protonAccount{}, err
	}
	_, verifier, err := newProtonVerifier([]byte(password), mod.Modulus, salt)
	if err != nil {
		return protonAccount{}, err
	}
	payload := map[string]any{
		"Username": username,
		"Domain":   "proton.me",
		"Type":     2,
		"Auth": map[string]any{
			"Version":   4,
			"ModulusID": mod.ModulusID,
			"Salt":      base64.StdEncoding.EncodeToString(salt),
			"Verifier":  base64.StdEncoding.EncodeToString(verifier),
		},
	}
	raw, code, err := c.do(ctx, http.MethodPost, "/core/v4/users", payload)
	if err != nil {
		return protonAccount{}, err
	}
	if code >= 400 {
		return protonAccount{}, decodeProtonErr(raw)
	}
	if pe := decodeProtonErr(raw); pe.Code != 0 && pe.Code != 1000 {
		return protonAccount{}, pe
	}
	a := protonAccount{
		Username:  username,
		Password:  password,
		MaxTier:   0,
		CreatedAt: time.Now(),
	}
	priv, pub, err := generateWGKeypair()
	if err != nil {
		return protonAccount{}, err
	}
	a.PrivateKey, a.PublicKey = priv, pub
	if err := protonLogin(ctx, &a); err != nil {
		return protonAccount{}, fmt.Errorf("注册成功但登录失败: %w", err)
	}
	stageMsg("Proton：游客账号 " + username + " 已就绪")
	return a, nil
}

func protonLogin(ctx context.Context, a *protonAccount) error {
	c := protonHTTP{}
	infoRaw, code, err := c.do(ctx, http.MethodPost, "/auth/v4/info", map[string]any{
		"Username": a.Username,
	})
	if err != nil {
		return err
	}
	if code >= 400 {
		return decodeProtonErr(infoRaw)
	}
	var info struct {
		Version          int    `json:"Version"`
		Modulus          string `json:"Modulus"`
		ServerEphemeral  string `json:"ServerEphemeral"`
		Salt             string `json:"Salt"`
		SRPSession       string `json:"SRPSession"`
		Code             int    `json:"Code"`
	}
	if err := json.Unmarshal(infoRaw, &info); err != nil {
		return err
	}
	auth, err := newProtonAuth([]byte(a.Password), a.Username, info.Salt, info.Modulus, info.ServerEphemeral)
	if err != nil {
		return err
	}
	proofs, err := auth.generateProofs()
	if err != nil {
		return err
	}
	authRaw, code, err := c.do(ctx, http.MethodPost, "/auth/v4", map[string]any{
		"Username":        a.Username,
		"ClientEphemeral": base64.StdEncoding.EncodeToString(proofs.ClientEphemeral),
		"ClientProof":     base64.StdEncoding.EncodeToString(proofs.ClientProof),
		"SRPSession":      info.SRPSession,
	})
	if err != nil {
		return err
	}
	if code >= 400 {
		return decodeProtonErr(authRaw)
	}
	var ar struct {
		Code         int    `json:"Code"`
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
		UID          string `json:"UID"`
		ServerProof  string `json:"ServerProof"`
	}
	if err := json.Unmarshal(authRaw, &ar); err != nil {
		return err
	}
	if ar.AccessToken == "" || ar.UID == "" {
		return fmt.Errorf("proton login: missing token")
	}
	a.AccessToken = ar.AccessToken
	a.RefreshToken = ar.RefreshToken
	a.UID = ar.UID
	_ = protonLoadVPNInfo(ctx, a)
	_ = protonRegisterWGKey(ctx, *a)
	return nil
}

func protonRefreshOrLogin(ctx context.Context, a *protonAccount) error {
	if a.RefreshToken == "" {
		return protonLogin(ctx, a)
	}
	c := protonHTTP{uid: a.UID, access: a.AccessToken}
	raw, code, err := c.do(ctx, http.MethodPost, "/auth/v4/refresh", map[string]any{
		"RefreshToken": a.RefreshToken,
		"ResponseType": "token",
		"GrantType":    "refresh_token",
		"RedirectURI":  "http://protonmail.ch",
	})
	if err != nil {
		return protonLogin(ctx, a)
	}
	if code >= 400 {
		return protonLogin(ctx, a)
	}
	var ar struct {
		AccessToken  string `json:"AccessToken"`
		RefreshToken string `json:"RefreshToken"`
		UID          string `json:"UID"`
	}
	if err := json.Unmarshal(raw, &ar); err != nil || ar.AccessToken == "" {
		return protonLogin(ctx, a)
	}
	a.AccessToken = ar.AccessToken
	if ar.RefreshToken != "" {
		a.RefreshToken = ar.RefreshToken
	}
	if ar.UID != "" {
		a.UID = ar.UID
	}
	return nil
}

func protonLoadVPNInfo(ctx context.Context, a *protonAccount) error {
	c := protonHTTP{uid: a.UID, access: a.AccessToken}
	raw, code, err := c.do(ctx, http.MethodGet, "/vpn", nil)
	if err != nil {
		return err
	}
	if code >= 400 {
		return decodeProtonErr(raw)
	}
	var v struct {
		Code int `json:"Code"`
		VPN  struct {
			Name       string `json:"Name"`
			Password   string `json:"Password"`
			MaxTier    int    `json:"MaxTier"`
			MaxConnect int    `json:"MaxConnect"`
		} `json:"VPN"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return err
	}
	a.VPNUser = v.VPN.Name
	a.VPNPass = v.VPN.Password
	a.MaxTier = v.VPN.MaxTier
	return nil
}

func protonRegisterWGKey(ctx context.Context, a protonAccount) error {
	if a.PublicKey == "" {
		return nil
	}
	c := protonHTTP{uid: a.UID, access: a.AccessToken}
	_, _, err := c.do(ctx, http.MethodPost, "/vpn/v1/certificate", map[string]any{
		"ClientPublicKey":     a.PublicKey,
		"ClientPublicKeyMode": "EC",
		"Mode":                "session",
	})
	return err
}

type protonLogicals struct {
	LogicalServers []struct {
		Name         string `json:"Name"`
		EntryCountry string `json:"EntryCountry"`
		ExitCountry  string `json:"ExitCountry"`
		Domain       string `json:"Domain"`
		Load         int    `json:"Load"`
		Tier         int    `json:"Tier"`
		Status       int    `json:"Status"`
		City         string `json:"City"`
		Servers      []struct {
			EntryIP         string `json:"EntryIP"`
			ExitIP          string `json:"ExitIP"`
			Domain          string `json:"Domain"`
			Status          int    `json:"Status"`
			X25519PublicKey string `json:"X25519PublicKey"`
		} `json:"Servers"`
	} `json:"LogicalServers"`
}

func parseProtonLogicals(raw []byte, maxTier int) []protonNode {
	var body protonLogicals
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil
	}
	var out []protonNode
	for _, ls := range body.LogicalServers {
		if ls.Status != 1 || ls.Tier > maxTier {
			continue
		}
		cc := strings.ToUpper(strings.TrimSpace(ls.ExitCountry))
		if cc == "" {
			cc = strings.ToUpper(strings.TrimSpace(ls.EntryCountry))
		}
		for _, s := range ls.Servers {
			if s.Status != 1 || s.EntryIP == "" || s.X25519PublicKey == "" {
				continue
			}
			out = append(out, protonNode{
				Name:         ls.Name,
				IP:           s.EntryIP,
				Port:         protonWGPort,
				CountryShort: cc,
				CountryLong:  ls.Name,
				City:         ls.City,
				Domain:       firstNonEmpty(s.Domain, ls.Domain),
				Load:         ls.Load,
				Tier:         ls.Tier,
				PublicKey:    s.X25519PublicKey,
			})
			break // one physical server per logical is enough
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Load != out[j].Load {
			return out[i].Load < out[j].Load
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

type protonCacheFile struct {
	At    time.Time    `json:"at"`
	Nodes []protonNode `json:"nodes"`
}

func protonCachePath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonCacheName), nil
}

func loadProtonCache() ([]protonNode, time.Time) {
	p, err := protonCachePath()
	if err != nil {
		return nil, time.Time{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, time.Time{}
	}
	var f protonCacheFile
	if json.Unmarshal(raw, &f) != nil {
		return nil, time.Time{}
	}
	return f.Nodes, f.At
}

func saveProtonCache(nodes []protonNode) {
	p, err := protonCachePath()
	if err != nil {
		return
	}
	raw, err := json.MarshalIndent(protonCacheFile{At: time.Now(), Nodes: nodes}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, raw, 0600)
}

func fetchProtonLogicals(ctx context.Context, a protonAccount) ([]byte, error) {
	c := protonHTTP{uid: a.UID, access: a.AccessToken}
	raw, code, err := c.do(ctx, http.MethodGet, "/vpn/v1/logicals", nil)
	if err != nil {
		return nil, err
	}
	if code >= 400 {
		return nil, decodeProtonErr(raw)
	}
	return raw, nil
}

func protonNodesFor(ctx context.Context, results []cachedEndpoint, run protoRun, acct protonAccount, force bool) ([]protonNode, error) {
	nodes, at := loadProtonCache()
	if !force && len(nodes) > 0 && time.Since(at) < protonCacheTTL {
		return nodes, nil
	}
	raw, err := fetchProtonLogicals(ctx, acct)
	if err != nil {
		stageMsg("Proton 直连拉取节点失败，尝试经 WARP 底座…")
		wn, werr := fetchProtonViaWARP(ctx, results, run, acct)
		if werr != nil {
			if len(nodes) > 0 {
				stageMsg("Proton：使用缓存节点列表")
				return nodes, nil
			}
			if err != nil {
				return nil, err
			}
			return nil, werr
		}
		nodes = wn
	} else {
		nodes = parseProtonLogicals(raw, acct.MaxTier)
	}
	if len(nodes) == 0 {
		if cached, _ := loadProtonCache(); len(cached) > 0 {
			return cached, nil
		}
		return nil, fmt.Errorf("Proton 节点列表为空（免费账号通常只有 NL / JP / US）")
	}
	saveProtonCache(nodes)
	return nodes, nil
}

func fetchProtonViaWARP(ctx context.Context, results []cachedEndpoint, run protoRun, acct protonAccount) ([]protonNode, error) {
	outer = nil
	t, err := newTunnel(run)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	var last error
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
		if !ok {
			last = fmt.Errorf("endpoint %s handshake failed", ce.Endpoint)
			continue
		}
		stack := t.stack()
		if stack == nil || stack.tnet == nil {
			last = fmt.Errorf("no netstack")
			continue
		}
		client := newStackHTTPClient(stack, protonFetchTimeout)
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, protonAPIBase+"/vpn/v1/logicals", nil)
		if rerr != nil {
			last = rerr
			continue
		}
		req.Header.Set("x-pm-appversion", protonAppVersion)
		req.Header.Set("Authorization", "Bearer "+acct.AccessToken)
		req.Header.Set("x-pm-uid", acct.UID)
		resp, derr := client.Do(req)
		if derr != nil {
			last = derr
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		nodes := parseProtonLogicals(raw, acct.MaxTier)
		if len(nodes) == 0 {
			last = fmt.Errorf("Proton 节点列表为空")
			continue
		}
		return nodes, nil
	}
	if last == nil {
		last = fmt.Errorf("no working endpoint for Proton fetch")
	}
	return nil, last
}

func protonCountries(nodes []protonNode) []protonCountry {
	by := map[string]*protonCountry{}
	var order []string
	for _, n := range nodes {
		cc := strings.ToUpper(n.CountryShort)
		if cc == "" {
			continue
		}
		if _, ok := by[cc]; !ok {
			by[cc] = &protonCountry{CC: cc, Name: n.CountryLong}
			order = append(order, cc)
		}
		by[cc].Count++
	}
	out := make([]protonCountry, 0, len(order))
	for _, cc := range order {
		out = append(out, *by[cc])
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CC < out[j].CC })
	return out
}

func protonCandidates(ctx context.Context, nodes []protonNode, region, pin string, max int) []protonNode {
	region = strings.ToUpper(strings.TrimSpace(region))
	var in, rest []protonNode
	var pinNode *protonNode
	for i := range nodes {
		n := nodes[i]
		if pin != "" && n.id() == pin {
			nn := n
			pinNode = &nn
		}
		if region != "" && !strings.EqualFold(n.CountryShort, region) {
			rest = append(rest, n)
			continue
		}
		in = append(in, n)
	}
	ordered := append(in, rest...)
	ordered = freshProtonNodes(ordered)
	if pinNode != nil {
		found := false
		for _, n := range ordered {
			if n.id() == pinNode.id() {
				found = true
				break
			}
		}
		if !found {
			ordered = append([]protonNode{*pinNode}, ordered...)
		} else {
			out := []protonNode{*pinNode}
			for _, n := range ordered {
				if n.id() != pinNode.id() {
					out = append(out, n)
				}
			}
			ordered = out
		}
	}
	if max > 0 && len(ordered) > max {
		ordered = ordered[:max]
	}
	measureProtonLatency(ctx, ordered)
	sort.SliceStable(ordered, func(i, j int) bool {
		ai, aj := ordered[i].LatencyMS, ordered[j].LatencyMS
		if ai <= 0 && aj <= 0 {
			return ordered[i].Load < ordered[j].Load
		}
		if ai <= 0 {
			return false
		}
		if aj <= 0 {
			return true
		}
		return ai < aj
	})
	return ordered
}

func measureProtonLatency(ctx context.Context, nodes []protonNode) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i := range nodes {
		wg.Add(1)
		go func(n *protonNode) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			start := time.Now()
			c, err := (&net.Dialer{}).DialContext(dctx, "tcp", n.endpoint())
			if err != nil {
				return
			}
			_ = c.Close()
			n.LatencyMS = time.Since(start).Milliseconds()
		}(&nodes[i])
	}
	wg.Wait()
}

type protonFailFile struct {
	At map[string]time.Time `json:"at"`
}

var protonFailMu sync.Mutex

func protonFailPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, protonFailName), nil
}

func loadProtonFailuresLocked() map[string]time.Time {
	p, err := protonFailPath()
	if err != nil {
		return map[string]time.Time{}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return map[string]time.Time{}
	}
	var f protonFailFile
	if json.Unmarshal(raw, &f) != nil || f.At == nil {
		return map[string]time.Time{}
	}
	return f.At
}

func saveProtonFailuresLocked(m map[string]time.Time) {
	p, err := protonFailPath()
	if err != nil {
		return
	}
	raw, _ := json.MarshalIndent(protonFailFile{At: m}, "", "  ")
	_ = os.WriteFile(p, raw, 0600)
}

func markProtonFailed(id string) {
	if id == "" {
		return
	}
	protonFailMu.Lock()
	defer protonFailMu.Unlock()
	m := loadProtonFailuresLocked()
	now := time.Now()
	for k, at := range m {
		if now.Sub(at) >= protonFailTTL {
			delete(m, k)
		}
	}
	m[id] = now
	saveProtonFailuresLocked(m)
}

func clearProtonFailure(id string) {
	if id == "" {
		return
	}
	protonFailMu.Lock()
	defer protonFailMu.Unlock()
	m := loadProtonFailuresLocked()
	delete(m, id)
	saveProtonFailuresLocked(m)
}

func freshProtonNodes(nodes []protonNode) []protonNode {
	protonFailMu.Lock()
	defer protonFailMu.Unlock()
	failed := loadProtonFailuresLocked()
	now := time.Now()
	fresh := make([]protonNode, 0, len(nodes))
	for _, n := range nodes {
		if at, ok := failed[n.id()]; ok && now.Sub(at) < protonFailTTL {
			continue
		}
		fresh = append(fresh, n)
	}
	if len(fresh) == 0 && len(nodes) > 0 {
		saveProtonFailuresLocked(map[string]time.Time{})
		return nodes
	}
	return fresh
}

type protonLastFile struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

func rememberLastGoodProton(n protonNode) {
	p, err := func() (string, error) {
		d, err := appDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(d, protonLastName), nil
	}()
	if err != nil {
		return
	}
	raw, _ := json.Marshal(protonLastFile{ID: n.id(), At: time.Now()})
	_ = os.WriteFile(p, raw, 0600)
}

func preferLastGoodProton(relays []protonNode, pin, region string) []protonNode {
	if pin != "" {
		return relays
	}
	p, err := func() (string, error) {
		d, err := appDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(d, protonLastName), nil
	}()
	if err != nil {
		return relays
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return relays
	}
	var f protonLastFile
	if json.Unmarshal(raw, &f) != nil || f.ID == "" || time.Since(f.At) > protonLastTTL {
		return relays
	}
	idx := -1
	for i, n := range relays {
		if n.id() == f.ID {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return relays
	}
	if region != "" && !strings.EqualFold(relays[idx].CountryShort, region) {
		return relays
	}
	out := make([]protonNode, 0, len(relays))
	out = append(out, relays[idx])
	out = append(out, relays[:idx]...)
	out = append(out, relays[idx+1:]...)
	return out
}

func mihomoProtonProxy(n protonNode, privKey string, capMTU int) []kv {
	p := []kv{
		{k: "name", v: quoted(mihomoProtonName)},
		{k: "type", v: "wireguard"},
		{k: "private-key", v: quoted(privKey)},
		{k: "ip", v: protonClientIPv4},
		{k: "udp", v: true},
		{k: "peers", v: [][]kv{{
			{k: "server", v: n.IP},
			{k: "port", v: n.Port},
			{k: "public-key", v: quoted(n.PublicKey)},
			{k: "allowed-ips", v: []string{"0.0.0.0/0"}},
			{k: "persistent-keepalive", v: keepalive},
		}}},
	}
	if capMTU > 0 {
		p = append(p, kv{k: "mtu", v: capMTU})
	}
	return p
}
