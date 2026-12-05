package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// appDir returns the client's working directory (created on demand).
//
// It honours the WARP_CLIENT_HOME environment variable first, so the client can
// run portably (e.g. from a USB stick or alongside the binary) and so tests can
// point it at a sandbox-writable path. With it unset it falls back to the OS
// config dir: %APPDATA%\vegsh on Windows.
func appDir() (string, error) {
	if home := os.Getenv("WARP_CLIENT_HOME"); home != "" {
		if err := os.MkdirAll(home, 0o755); err != nil {
			return "", err
		}
		return home, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(dir, appName)
	if err := os.MkdirAll(d, 0o755); err != nil {
		return "", err
	}
	return d, nil
}

func accountPath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "warpscout-account.json"), nil
}

func coreDir() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, coreDirName), nil
}

func statePath() (string, error) {
	d, err := appDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, stateName), nil
}

// clientState is persisted between invocations so status can report the active
// endpoint and the disconnect can restore the exact prior system-proxy state.
type clientState struct {
	Proto     string `json:"proto"`
	Endpoint  string `json:"endpoint"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Country   string `json:"country,omitempty"`
	Colo      string `json:"colo,omitempty"`
	NodeCity  string `json:"node_city,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	TunLatMS  int64  `json:"tun_latency_ms,omitempty"`
	LossPct   string `json:"loss,omitempty"`
	Connected bool   `json:"connected"`
	MixedPort int    `json:"mixed_port"`
	APIPort   int    `json:"api_port"`
	CorePID   int    `json:"core_pid,omitempty"`
	TUN       bool   `json:"tun"`
	AllowLan  bool   `json:"allow_lan,omitempty"`
	Family    string `json:"family,omitempty"`
	StartedAt string `json:"started_at,omitempty"`
	ProxySnap []byte `json:"proxy_snapshot,omitempty"`
	// ProxyWarn records why the WinINET proxy edit failed while the tunnel
	// itself is verified working (e.g. antivirus proxy-hijack heuristics
	// blocking the registry write). Empty means the proxy was set normally.
	ProxyWarn string `json:"proxy_warn,omitempty"`
	// NoProxy records that -no-proxy deliberately left the host's own proxy
	// alone. The health guard must not read "the system proxy is not ours" as
	// "the session was taken over" for such a session — it never was ours.
	NoProxy bool `json:"no_proxy,omitempty"`
	// Routing and DNS belong to the session, not to the process that started
	// it: the health guard rebuilds a session from state.json alone, and
	// without these a repair quietly fell back to "everything proxied" and
	// dropped DNS leak protection — the browser kept working, the split
	// tunnelling and the tunnelled resolver did not.
	ProxyMode    string `json:"proxy_mode,omitempty"`
	DNS          string `json:"dns,omitempty"`
	DNSLeak      bool   `json:"dns_leak,omitempty"`
	DomainDirect string `json:"domain_direct,omitempty"`
	DomainProxy  string `json:"domain_proxy,omitempty"`
	// Psiphon exit mode (V1): recorded so disconnect can stop the external
	// Psiphon process and the status loop can surface its state.
	PsiphonMode      bool `json:"psiphon_mode,omitempty"`
	PsiphonPID       int  `json:"psiphon_pid,omitempty"`
	PsiphonSocksPort int  `json:"psiphon_socks_port,omitempty"`
	// PsiphonRegion is the egress region this session's Psiphon was launched
	// with ("" = automatic), so a guard restart rebuilds the same exit.
	PsiphonRegion string `json:"psiphon_region,omitempty"`
	// OpenVPN exit (V2): the relay this session exits through. The node carries
	// its whole profile, so a guard repair can re-render the same tunnel even
	// if the VPN Gate cache has rotated since the connect.
	OpenVPNMode   bool         `json:"openvpn_mode,omitempty"`
	OpenVPNRegion string       `json:"openvpn_region,omitempty"`
	OpenVPNNode   *vpnGateNode `json:"openvpn_node,omitempty"`
	// Proton exit (V3): the Proton free server this session exits through.
	// The node is self-contained (entry IP + X25519 key), and the guest
	// account lives in proton.json, so a guard repair re-renders the tunnel
	// from state alone.
	ProtonMode   bool              `json:"proton_mode,omitempty"`
	ProtonRegion string            `json:"proton_region,omitempty"`
	ProtonNode   *ProtonServerNode `json:"proton_node,omitempty"`
	// SubMode marks a subscription (mode B) session. A repair rebuilds the
	// session from state.json alone, and without this flag it would render a
	// WARP config for a session whose whole point is not using WARP.
	SubMode bool `json:"sub_mode,omitempty"`
	// MeasuredBps is the connect-time throughput of this session's exit. It is
	// runtime-only: state.json must not carry a stale speed into a later status
	// read, and the cross-connect speed memory lives in vpngate-speeds.json.
	MeasuredBps int64 `json:"-"`
}

func loadState() (clientState, error) {
	var s clientState
	p, err := statePath()
	if err != nil {
		return s, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil {
		return s, err
	}
	return s, nil
}

func saveState(s clientState) error {
	p, err := statePath()
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	// Write-then-rename: the GUI reads this file every two seconds, and a
	// truncate-then-write briefly exposes an empty/partial file. A parse error
	// there used to blank the connected state for a whole poll (tile fell back
	// to the LAN address, flag to the local region).
	tmp, err := os.CreateTemp(filepath.Dir(p), ".state-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, p)
}

// ensureAccount loads the cached account, or registers a fresh one when none
// exists or the caller asks to rotate. Loading means applying: the connect
// pipeline renders configs from the package globals (warpPrivateKey and
// friends), so an account that is merely validated but never applied leaves the
// process with no device identity at all — this build ships none, so every
// "warm" connect would otherwise render an empty key.
func ensureAccount(ctx context.Context, opts options) error {
	path, err := accountPath()
	if err != nil {
		return err
	}
	opts.accountPath = path
	if opts.freshAccount {
		if err := runRegisterCmd(ctx, opts); err != nil {
			return err
		}
		return validateAccountFor(opts)
	}
	if a, err := loadAccount(path); err == nil {
		applyAccount(a)
		return validateAccountFor(opts)
	}
	if err := runRegisterCmd(ctx, opts); err != nil {
		return err
	}
	return validateAccountFor(opts)
}

// validateAccountFor refuses to continue without a real device identity.
//
// There is no built-in fallback identity on purpose: an empty private key
// renders a tunnel that can never handshake, and a bundled one belongs to
// whoever built the binary. Either way the failure is silent — a config that
// looks valid and passes nothing — so it is caught here, before any core starts.
// IPv6 is per device too: asking for it without an address must not fall back to
// someone else's.
func validateAccountFor(opts options) error {
	// Subscription mode renders only the imported proxies plus an OpenVPN exit
	// chained to one of them; no WARP device is involved, so an account is not
	// required there (a user who only ever uses subscriptions never needs one).
	if opts.connMode == "subscription" {
		return nil
	}
	if warpPrivateKey == "" {
		return fmt.Errorf("尚未注册 WARP 账号：首次连接会自动注册；若一直失败请检查网络后重试，或运行 vegsh register")
	}
	if opts.ipFamily() != famV4 && warpAddressV6 == "" {
		return fmt.Errorf("当前账号没有 IPv6 地址：请在设置里改用 IPv4，或运行 vegsh register 重新注册")
	}
	return nil
}
