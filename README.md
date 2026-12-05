# VEGSH

Windows VPN client (GUI + CLI) built on the mihomo/Clash core. Originally
published as `VEGSH`/`XEHN` by xiaohang666999. This is a full rewrite for
readability and maintainability — every function is kept, nothing is added or
removed.

## The problem this rewrite solves

When AI tools (or humans) built this project, they ran `go build` by itself
and shipped a `vegsh.exe` of a few tens of megabytes. That is **not** a
complete program. A complete VEGSH program is:

```
VEGSH/
├── vegsh.exe                  # the client (built from this source)
├── core/
│   ├── mihomo.exe             # the Clash/mihomo core (~61 MB, downloaded)
│   ├── geosite.dat            # site database (~4 MB, downloaded)
│   └── geoip.metadb           # IP database (~8 MB, downloaded)
├── licenses/GPL-3.0.txt
├── THIRD_PARTY_NOTICES.md
└── README.txt
```

`vegsh.exe` without `core/mihomo.exe` reports *“Clash 核心不可用”* (the mihomo
core is unavailable) and cannot connect. That missing-core failure is exactly
what users mean when they say the build is “incomplete”.

**This rewrite fixes it structurally:** the build scripts
(`scripts/build.ps1` on Windows, `scripts/build.sh` on Linux CI) do not stop at
the exe. They download/verify `core/mihomo.exe`, `core/geosite.dat` and
`core/geoip.metadb`, assemble the full `VEGSH/` layout, refuse to continue if
any piece is missing or corrupt, and zip the whole thing. Run the build script
— never bare `go build` — to get a runnable release.

## Architecture map

The package is `package main` at the repo root; the app logic lives in
`internal/app` (package `app`), driven by a tiny `cmd/vegsh/main.go` entry
point. Files are grouped by domain so a reader can jump to the right place:

| Domain | Files (representative) | What it owns |
|--------|------------------------|--------------|
| Entry / CLI | `cmd/vegsh/main.go`, `internal/app/cli.go`, `flags.go*` | `main()`, subcommand table, flag registry |
| Tunnel engines | `tunnel.go`, `masque.go`, `quic.go`, `warp.go`, `bind.go`, `pools.go`, `workers.go` | proxy tunnels, binding, connection pools |
| WARP registration | `register.go`, `i1gen.go`, `baseprobe.go` | WARP account registration / probing |
| Scanning / discovery | `discovery.go`, `client.go` (scan part) | endpoint scanning, caching, ranking |
| Config rendering | `wgconf.go`→`config_render_*.go`, `config_yaml.go` | WireGuard + mihomo config generation |
| Connect lifecycle | `connect.go`→`connect_*.go`, `socks.go`, `portpick.go` | connect / disconnect / status / OpenVPN / Psiphon |
| Health / watchdog | `health.go`→`health_*.go`, `watchdog.go`, `guard_*.go` | health judging, auto-repair, guard |
| Settings / state | `settings.go`→`settings_*.go`, `subconfig.go`, `tuning.go` | persistent settings, lists, tuning |
| Subscriptions | `subscribe.go`→`subscription_*.go` | URI/subscription parsing & fetching |
| Endpoints / report | `report.go`, `vpngate.go`→`vpngate_*.go`, `probe_openvpn.go` | VPN Gate nodes, OpenVPN profiles, reports |
| Psiphon | `psiphon.go`→`psiphon_*.go` | Psiphon sidecar exit |
| GUI (Windows) | `gui_*_windows.go` (~20 files) | native walk UI: home, nodes, settings, about, popups |
| i18n | `i18n_tables.go`, `gui_i18n_windows.go` | Chinese source strings + English table |
| Core lifecycle | `internal/core/core.go`, `download.go`, `geodata.go`, `proxy_windows.go`… | mihomo core download, start/stop, proxy |
| Cache | `internal/cache/store.go` | on-disk JSON store |

Files marked `*` were split out of oversized originals (e.g. a 4,000-line
`gui_native_windows.go` is now `gui_model.go`, `gui_loops.go`, `gui_endpoints.go`,
`gui_connect_flow.go`, `gui_mouse.go`, `gui_netutil.go`, …). Logic is
byte-for-byte identical — only declarations were reordered and files renamed.

## Build instructions

### Windows (native) — `scripts/build.ps1`
```powershell
# install rsrc once (embeds manifest + icon)
go install github.com/akavel/rsrc@latest

.\scripts\build.ps1
# -> dist/VEGSH.1.0.2611.01.zip  (the complete program)
```

### Linux CI cross-compile — `scripts/build.sh`
```bash
go install github.com/akavel/rsrc@latest
chmod +x scripts/build.sh
./scripts/build.sh
# -> dist/VEGSH.1.0.2611.01.zip
```

Both scripts:
1. Verify `core/geosite.dat` and `core/geoip.metadb` (committed to `internal/app/core/`).
2. Download `core/mihomo.exe` and refuse it if it is under 1 MB.
3. Embed `logo.ico` + `app.manifest` via `rsrc` (without the manifest the GUI
   fails with `TTM_ADDTOOL failed`).
4. Build `vegsh.exe` with `-H windowsgui` and
   `-ldflags "-s -w -X app.version=… -X app.windowsGUIBuild=1 -X app.buildStamp=…"`.
5. Assemble `dist/VEGSH/` with exactly one top-level exe and no leaked
   credentials/state files.
6. Zip it as `VEGSH.<version>.zip`.

**Do not ship bare `go build` output.** `go build` alone yields only the exe;
the release ZIP needs the core + geodata assembled by the build script.

## Running

Double-click `vegsh.exe` → native Windows GUI.  
Or use the CLI from a terminal:

```
vegsh.exe scan            # scan endpoints
vegsh.exe register        # register a WARP account
vegsh.exe connect <node>  # connect to a node
vegsh.exe disconnect
vegsh.exe status
vegsh.exe version
```

Runtime files (accounts, cache, state, logs, `core/config.yaml`) are created
next to the exe — keep the `core/` folder alongside `vegsh.exe`.

## License

Third-party code (notably the patched `lxn/walk` in `third_party/walk`) is
covered by its own licenses — see `THIRD_PARTY_NOTICES.md` and
`licenses/GPL-3.0.txt`.
