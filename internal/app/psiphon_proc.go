package app

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// resolvePsiphonExe locates the Psiphon executable without inventing a second
// binary directory: it reuses the same core dir mihomo lives in. Resolution
// order: explicit --psiphon-exe > PSIPHON_EXE env > <coreDir>/psiphon.exe.
func resolvePsiphonExe(opts options, cDir string) (string, error) {
	if opts.psiphonExe != "" {
		if isExecutableFile(opts.psiphonExe) {
			return opts.psiphonExe, nil
		}
		return "", fmt.Errorf("psiphon: --psiphon-exe %s is not an executable", opts.psiphonExe)
	}
	if e := os.Getenv("PSIPHON_EXE"); e != "" {
		if isExecutableFile(e) {
			return e, nil
		}
		return "", fmt.Errorf("psiphon: PSIPHON_EXE %s is not an executable", e)
	}
	cand := filepath.Join(cDir, "psiphon.exe")
	if isExecutableFile(cand) {
		return cand, nil
	}
	return "", fmt.Errorf("psiphon executable not found: place psiphon.exe in %s, set --psiphon-exe, or set PSIPHON_EXE", cDir)
}

func isExecutableFile(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}

func isReadableFile(p string) bool { return isExecutableFile(p) }

// resolvePsiphonClientConfig locates the official client config Psiphon needs
// (SponsorId, PropagationChannelId, the server-list URLs and their signature
// keys). V1 has no flag for it. Resolution order: PSIPHON_CONFIG env >
// <coreDir>/client.config > <coreDir>/psiphon.config. A missing file is a hard
// error, not a silent fallback: a Psiphon started without these credentials
// discovers zero servers and can never establish a tunnel.
func resolvePsiphonClientConfig(cDir string) (string, error) {
	if p := os.Getenv("PSIPHON_CONFIG"); p != "" {
		if isReadableFile(p) {
			return p, nil
		}
		return "", fmt.Errorf("psiphon: PSIPHON_CONFIG %s 不可读", p)
	}
	for _, n := range []string{"client.config", "psiphon.config"} {
		p := filepath.Join(cDir, n)
		if isReadableFile(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("psiphon: 未找到官方 client.config（应放在 %s/client.config，或设置 PSIPHON_CONFIG）；它是 Psiphon 的官方凭据，必须随包提供", cDir)
}

// psiphonLaunch is everything Start needs to render a config that can actually
// establish a tunnel. The V1 exit is NOT self-contained: it carries the official
// client credentials (BaseConfigPath) and it rides on an underlay (Upstream).
// A bare config with only a SOCKS port has no SponsorId / PropagationChannelId /
// server-list URLs and can never discover a single server. SocksPort is fixed so
// mihomo's config — which names the Psiphon SOCKS port — can be rendered before
// Psiphon starts: the two are mutually dependent and a fixed port breaks the tie.
type psiphonLaunch struct {
	ExePath        string
	DataDir        string
	BaseConfigPath string
	Upstream       string
	SocksPort      int
	// EgressRegion is the ISO alpha-2 country the exit should be in; empty
	// lets Psiphon pick automatically. It is a preference, not a guarantee —
	// Psiphon falls back to any region when the requested one has no servers.
	EgressRegion string
}

// psiphonV1Protocols is the TCP-only tunnel-protocol set V1 limits Psiphon to.
// It mirrors the proven-working extracted client.config; the QUIC/UDP protocols
// are deliberately absent because they are the first to be blocked on hostile
// networks (and V1's underlay is a TCP SOCKS anyway).
var psiphonV1Protocols = []string{
	"OSSH",
	"TLS-OSSH",
	"SHADOWSOCKS-OSSH",
	"UNFRONTED-MEEK-OSSH",
	"UNFRONTED-MEEK-HTTPS-OSSH",
	"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
	"FRONTED-MEEK-OSSH",
	"FRONTED-MEEK-HTTP-OSSH",
}

// buildPsiphonConfig starts from the official client config and overlays only the
// runtime fields. The credentials — SponsorId, PropagationChannelId, the
// RemoteServerListURLs / ObfuscatedServerListRootURLs and their signature keys —
// come entirely from that file: without them Psiphon reports zero capable servers.
// The Migrate* pointers at the machine's other Psiphon install are dropped so we
// never adopt (and lock) a foreign datastore.
func buildPsiphonConfig(l psiphonLaunch) (map[string]any, error) {
	if strings.TrimSpace(l.BaseConfigPath) == "" {
		return nil, fmt.Errorf("psiphon: 缺少官方 client.config（需 SponsorId/PropagationChannelId/服务器源 URL）；请放到 core 目录或设置 PSIPHON_CONFIG")
	}
	raw, err := os.ReadFile(l.BaseConfigPath)
	if err != nil {
		return nil, fmt.Errorf("psiphon: 读取 client.config %s: %w", l.BaseConfigPath, err)
	}
	cfg := map[string]any{}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("psiphon: 解析 client.config %s: %w", l.BaseConfigPath, err)
	}
	cfg["LocalSocksProxyPort"] = l.SocksPort
	cfg["LocalHttpProxyPort"] = 0
	cfg["DataRootDirectory"] = l.DataDir
	for _, k := range []string{
		"MigrateDataStoreDirectory",
		"MigrateObfuscatedServerListDownloadDirectory",
		"MigrateRemoteServerListDownloadFilename",
		"MigrateUpgradeDownloadFilename",
	} {
		delete(cfg, k)
	}
	// The underlay. Psiphon dials its own servers through the base protocol's
	// local SOCKS; empty means direct, which is blocked on the networks V1 targets.
	cfg["UpstreamProxyUrl"] = l.Upstream
	cfg["EmitDiagnosticNotices"] = true
	// Exit region preference: empty means automatic (Psiphon's own default).
	// Set unconditionally so a region chosen in the UI also overrides anything
	// the base config happens to carry.
	cfg["EgressRegion"] = strings.ToUpper(strings.TrimSpace(l.EgressRegion))
	// Respect the base config's own protocol list when it has one; only fall back
	// to the V1 TCP set when it does not. Overwriting a list the config already
	// chose would silently overrule it — and can make Psiphon skip the faster
	// protocols its own tactics prefer.
	if _, ok := cfg["LimitTunnelProtocols"]; !ok {
		cfg["LimitTunnelProtocols"] = append([]string(nil), psiphonV1Protocols...)
	}
	return cfg, nil
}

// pickFreePort asks the OS for an unused localhost TCP port and hands it back.
// There is a benign race (the port is free now, not at bind time), but it only
// needs to be free long enough for Psiphon to bind it milliseconds later.
func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("psiphon: 选本地端口: %w", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}
