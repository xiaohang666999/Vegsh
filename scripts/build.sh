#!/usr/bin/env bash
#
# build.sh — cross-compile VEGSH for Windows x64 from Linux (CI-friendly).
#
# Produces the same complete VEGSH/ layout as scripts/build.ps1:
#   VEGSH/vegsh.exe          (built with -H windowsgui, -ldflags "-s -w ...")
#   VEGSH/core/mihomo.exe    (downloaded, >=1MB enforced)
#   VEGSH/core/geosite.dat   (downloaded, >=512KB enforced)
#   VEGSH/core/geoip.metadb  (downloaded, >=512KB enforced)
#   VEGSH/README.txt, licenses/, THIRD_PARTY_NOTICES.md
#
# Fails loudly (set -e + explicit checks) if any piece is missing or corrupt,
# so a "few-MB exe" can never be mistaken for the full program.
#
set -euo pipefail

VERSION="${VERSION:-1.0.2612.01}"
BUILD_STAMP="${BUILD_STAMP:-$(date +%Y%m%d-%H%M)}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${OUT_DIR:-"$REPO_ROOT/dist"}"
CORE_DIR="$REPO_ROOT/internal/app/core"
STAGING="$REPO_ROOT/dist/VEGSH"
EXE_OUT="$REPO_ROOT/dist/build/vegsh.exe"
ZIP_OUT="$OUT_DIR/VEGSH.${VERSION}.zip"
SYSO_FILE="$REPO_ROOT/internal/app/rsrc_windows_amd64.syso"

MIHOMO_URL="https://github.com/MetaCubeX/mihomo/releases/download/v${VERSION}/mihomo-windows-amd64-v${VERSION}.zip"
META_RULES="https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
GEOSITE_URL="$META_RULES/geosite.dat"
GEOIP_URL="$META_RULES/geoip.metadb"

MIHOMO_DEST="$CORE_DIR/mihomo.exe"
# local vendor cache used when the network download fails (offline CI)
MIHOMO_VENDOR="$REPO_ROOT/vendor/windows/amd64/mihomo.exe"

die() { echo "FATAL: $*" >&2; exit 1; }
require_file() { # path label minBytes
  local path="$1" label="$2" min="$3"
  [[ -f "$path" ]] || die "$label not found at '$path'. The complete program cannot be assembled without it."
  local size; size=$(stat -c%s "$path" 2>/dev/null || stat -f%z "$path")
  (( size >= min )) || die "$label at '$path' is $size bytes (expected >= $min bytes). Download corrupt — delete and re-run."
  echo "  OK $label : $size bytes"
}
download() { # url dest
  local url="$1" dest="$2"
  mkdir -p "$(dirname "$dest")"
  echo "  downloading $url"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 30 -o "$dest" "$url" || die "failed to download $url"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$dest" "$url" || die "failed to download $url"
  else
    die "neither curl nor wget is available"
  fi
}

echo "============================================================"
echo "VEGSH complete-program build (Windows x64, cross-compiled)"
echo "============================================================"

# 0. toolchain
echo "[1/6] checking toolchain..."
command -v go >/dev/null || die "go is not on PATH"
command -v rsrc >/dev/null || die "rsrc is not on PATH (go install github.com/akavel/rsrc@latest)"
command -v zip >/dev/null || die "zip is not on PATH"

# 2. committed geodata
echo "[2/6] verifying committed geodata..."
require_file "$CORE_DIR/geosite.dat"   "core/geosite.dat"   524288
require_file "$CORE_DIR/geoip.metadb"  "core/geoip.metadb"  524288

# 3. mihomo core
echo "[3/6] ensuring core/mihomo.exe..."
if [[ ! -f "$MIHOMO_DEST" ]]; then
  if [[ -f "$MIHOMO_VENDOR" ]]; then
    echo "  core/mihomo.exe missing — using local vendor copy ($MIHOMO_VENDOR)"
    cp "$MIHOMO_VENDOR" "$MIHOMO_DEST"
  else
    echo "  core/mihomo.exe missing — downloading $MIHOMO_URL"
    MIHOMO_ZIP="$REPO_ROOT/dist/mihomo.zip"
    download "$MIHOMO_URL" "$MIHOMO_ZIP"
    mkdir -p "$REPO_ROOT/dist/mihomo-extract"
    unzip -o -j "$MIHOMO_ZIP" "mihomo-windows-amd64.exe" -d "$REPO_ROOT/dist/mihomo-extract" \
      || die "failed to extract mihomo-windows-amd64.exe from $MIHOMO_URL"
    cp "$REPO_ROOT/dist/mihomo-extract/mihomo-windows-amd64.exe" "$MIHOMO_DEST"
    rm -rf "$REPO_ROOT/dist/mihomo-extract" "$MIHOMO_ZIP"
  fi
fi
require_file "$MIHOMO_DEST" "core/mihomo.exe" 1048576

# 4. embed manifest + icon
echo "[4/6] embedding resources (manifest + icon)..."
rsrc -ico "$REPO_ROOT/logo.ico" -manifest "$REPO_ROOT/app.manifest" -o "$SYSO_FILE" \
  || die "rsrc failed"
[[ -f "$SYSO_FILE" ]] || die "rsrc did not produce $SYSO_FILE"

# 5. build the exe
echo "[5/6] building vegsh.exe ($VERSION / $BUILD_STAMP)..."
mkdir -p "$(dirname "$EXE_OUT")"
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X vegsh/internal/app.version=$VERSION -X vegsh/internal/app.windowsGUIBuild=1 -X vegsh/internal/app.buildStamp=$BUILD_STAMP" \
  -o "$EXE_OUT" ./cmd/vegsh || die "go build failed"
require_file "$EXE_OUT" "vegsh.exe" 1048576

# 6. assemble VEGSH/ layout
echo "[6/6] assembling VEGSH/ layout..."
rm -rf "$STAGING"
mkdir -p "$STAGING/core" "$STAGING/licenses"
cp "$EXE_OUT" "$STAGING/vegsh.exe"
cp "$MIHOMO_DEST" "$STAGING/core/mihomo.exe"
cp "$CORE_DIR/geosite.dat" "$STAGING/core/geosite.dat"
cp "$CORE_DIR/geoip.metadb" "$STAGING/core/geoip.metadb"
cp "$REPO_ROOT/third_party/GPL-3.0.txt" "$STAGING/licenses/GPL-3.0.txt"
cp "$REPO_ROOT/THIRD_PARTY_NOTICES.md" "$STAGING/"
[[ -f "$REPO_ROOT/README.txt" ]] && cp "$REPO_ROOT/README.txt" "$STAGING/"

# sanity: exactly one top-level exe; no leaked state/credentials
shopt -s nullglob
exes=("$STAGING"/*.exe)
(( ${#exes[@]} == 1 )) || die "expected exactly one top-level exe, found ${#exes[@]}"
state_files=("$STAGING/warpscout-account.json" "$STAGING/cache.json" "$STAGING/state.json" "$STAGING/core/config.yaml" "$STAGING/vegsh.log")
for f in "${state_files[@]}"; do [[ -e "$f" ]] && die "state/credential file leaked into release: $f"; done
shopt -u nullglob

# zip
mkdir -p "$OUT_DIR"
[[ -f "$ZIP_OUT" ]] && rm -f "$ZIP_OUT"
(cd "$REPO_ROOT/dist" && zip -r "$ZIP_OUT" VEGSH)

echo ""
echo "============================================================"
echo "BUILD COMPLETE"
echo "  exe   : $EXE_OUT"
echo "  stage : $STAGING"
echo "  zip   : $ZIP_OUT"
echo "============================================================"
