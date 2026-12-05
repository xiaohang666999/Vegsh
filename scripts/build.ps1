#requires -Version 5.1
<#
.SYNOPSIS
    Builds the complete, releasable VEGSH Windows program.

.DESCRIPTION
    This is THE build script for VEGSH. Running `go build` by itself only
    produces vegsh.exe (~23 MB) — that is NOT a complete program. A complete
    program also needs:

        VEGSH/vegsh.exe                (the client, built here)
        VEGSH/core/mihomo.exe          (the Clash/mihomo core, 61 MB — downloaded)
        VEGSH/core/geosite.dat         (site database, downloaded)
        VEGSH/core/geoip.metadb        (IP database, downloaded)
        VEGSH/README.txt, licenses/, THIRD_PARTY_NOTICES.md

    This script builds the exe, fetches/verifies the core + geodata, assembles
    the full VEGSH/ layout, and zips it. It fails LOUDLY if any piece is
    missing or corrupt — so an AI (or a human) can never ship a "few-MB exe"
    and mistake it for the full program.

.PARAMETER Version
    Version string embedded in the exe (default: 1.0.2612.01).
.PARAMETER BuildStamp
    Build timestamp embedded in the exe (default: today's date).
.PARAMETER OutDir
    Directory where the final VEGSH.<version>.zip is written (default: ./dist).
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.2612.01",
    [string]$BuildStamp = (Get-Date -Format "yyyyMMdd-HHmm"),
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RepoRoot  = Resolve-Path (Join-Path $PSScriptRoot "..")
$CoreDir   = Join-Path $RepoRoot "internal/app/core"      # committed geodata + mihomo.exe placeholder
$Staging   = Join-Path $RepoRoot "dist/VEGSH"             # assembled layout
$ExeOut    = Join-Path $RepoRoot "dist/build/vegsh.exe"
$ZipOut    = Join-Path $OutDir "VEGSH.$Version.zip"
$SysoFile  = Join-Path $RepoRoot "internal/app/rsrc_windows_amd64.syso"

# --- URLs (pinned versions; the build downloads them so the source tree stays small) ---
$MihomoUrl   = "https://github.com/MetaCubeX/mihomo/releases/download/v$Version/mihomo-windows-amd64-v$Version.zip"
$MetaRules   = "https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest"
$GeositeUrl  = "$MetaRules/geosite.dat"
$GeoipUrl    = "$MetaRules/geoip.metadb"
$MihomoVendor = Join-Path $RepoRoot "vendor/windows/amd64/mihomo.exe"  # local offline cache

# --- helpers ---------------------------------------------------------------

function Write-Header($text) {
    Write-Host ""
    Write-Host ("=" * 74)
    Write-Host $text
    Write-Host ("=" * 74)
}

function Require-File($path, $label, $minBytes) {
    if (-not (Test-Path $path)) {
        throw "FATAL: $label not found at '$path'. The complete program cannot be assembled without it."
    }
    $info = Get-Item $path
    if ($info.Length -lt $minBytes) {
        throw "FATAL: $label at '$path' is only $($info.Length) bytes (expected >= $minBytes bytes). " +
              "The download is corrupt or incomplete — delete it and re-run this script."
    }
    Write-Host "  OK $label : $($info.Length) bytes"
}

function Download-File($url, $dest) {
    $dir = Split-Path $dest -Parent
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Write-Host "  downloading $url"
    $wc = New-Object System.Net.WebClient
    try {
        $wc.DownloadFile($url, $dest)
    }
    catch {
        throw "FATAL: failed to download $url : $_"
    }
}

# --- 0. sanity: we are on Windows (this project is Windows-only by design) ---
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "FATAL: this build script targets Windows only. Run it on Windows (or use scripts/build.sh for cross-compilation)."
}
Write-Header "VEGSH complete-program build (Windows x64)"

# --- 1. toolchain checks ---------------------------------------------------
Write-Host "[1/6] checking toolchain..."
Get-Command go -ErrorAction SilentlyContinue | Select-Object Version, Source | Format-List
if (-not (Get-Command rsrc -ErrorAction SilentlyContinue)) {
    throw "FATAL: rsrc (github.com/akavel/rsrc) is not on PATH. Install it:  go install github.com/akavel/rsrc@latest"
}

# --- 2. geodata (committed to source; verify thresholds) -------------------
Write-Host "[2/6] verifying committed geodata..."
Require-File (Join-Path $CoreDir "geosite.dat")   "core/geosite.dat"   512KB
Require-File (Join-Path $CoreDir "geoip.metadb")  "core/geoip.metadb"  512KB

# --- 3. mihomo core (download if missing; refuse if corrupt) ---------------
Write-Host "[3/6] ensuring core/mihomo.exe..."
$MihomoDest = Join-Path $CoreDir "mihomo.exe"
if (-not (Test-Path $MihomoDest)) {
    if (Test-Path $MihomoVendor) {
        Write-Host "  core/mihomo.exe missing — using local vendor copy ($MihomoVendor)"
        Copy-Item $MihomoVendor $MihomoDest
    }
    else {
        Write-Host "  core/mihomo.exe missing — downloading $MihomoUrl"
        $MihomoZip = Join-Path $RepoRoot "dist/mihomo.zip"
        Download-File $MihomoUrl $MihomoZip
        $ExtractDir = Join-Path $RepoRoot "dist/mihomo-extract"
        New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
        Expand-Archive -Path $MihomoZip -DestinationPath $ExtractDir -Force
        $inner = Get-ChildItem $ExtractDir -Filter "mihomo-windows-amd64.exe" -Recurse | Select-Object -First 1
        if (-not $inner) { throw "FATAL: mihomo-windows-amd64.exe not found inside $MihomoUrl" }
        Copy-Item $inner.FullName $MihomoDest
        Remove-Item $ExtractDir -Recurse -Force
        Remove-Item $MihomoZip -Force
    }
}
Require-File $MihomoDest "core/mihomo.exe" 1MB

# --- 4. embed manifest + icon into a Windows .syso -------------------------
Write-Host "[4/6] embedding resources (manifest + icon)..."
& rsrc -ico (Join-Path $RepoRoot "logo.ico") -manifest (Join-Path $RepoRoot "app.manifest") -o $SysoFile
if ($LASTEXITCODE -ne 0) { throw "FATAL: rsrc failed (exit $LASTEXITCODE)." }
if (-not (Test-Path $SysoFile)) { throw "FATAL: rsrc did not produce $SysoFile" }

# --- 5. build the exe ------------------------------------------------------
Write-Host "[5/6] building vegsh.exe ($Version / $BuildStamp)..."
if (-not (Test-Path (Split-Path $ExeOut -Parent))) { New-Item -ItemType Directory -Path (Split-Path $ExeOut -Parent) -Force | Out-Null }
$ldflags = "-s -w -H windowsgui -X vegsh/internal/app.version=$Version -X vegsh/internal/app.windowsGUIBuild=1 -X vegsh/internal/app.buildStamp=$BuildStamp"
& go build -trimpath -ldflags $ldflags -o $ExeOut ./cmd/vegsh
if ($LASTEXITCODE -ne 0) { throw "FATAL: go build failed (exit $LASTEXITCODE)." }
Require-File $ExeOut "vegsh.exe" 1MB

# --- 6. assemble the full VEGSH/ layout ------------------------------------
Write-Host "[6/6] assembling VEGSH/ layout..."
if (Test-Path $Staging) { Remove-Item $Staging -Recurse -Force }
New-Item -ItemType Directory -Path $Staging -Force | Out-Null

Copy-Item $ExeOut (Join-Path $Staging "vegsh.exe")
$CoreOut = Join-Path $Staging "core"
New-Item -ItemType Directory -Path $CoreOut -Force | Out-Null
Copy-Item $MihomoDest (Join-Path $CoreOut "mihomo.exe")
Copy-Item (Join-Path $CoreDir "geosite.dat") (Join-Path $CoreOut "geosite.dat")
Copy-Item (Join-Path $CoreDir "geoip.metadb") (Join-Path $CoreOut "geoip.metadb")

# licenses / notices
$LicensesOut = Join-Path $Staging "licenses"
New-Item -ItemType Directory -Path $LicensesOut -Force | Out-Null
Copy-Item (Join-Path $RepoRoot "third_party/GPL-3.0.txt") (Join-Path $LicensesOut "GPL-3.0.txt")
Copy-Item (Join-Path $RepoRoot "THIRD_PARTY_NOTICES.md") $Staging

# readme
Copy-Item (Join-Path $RepoRoot "README.txt") $Staging -ErrorAction SilentlyContinue

# sanity: exactly one top-level exe, no WARP state/credential files
$exes = Get-ChildItem $Staging -Filter *.exe | Where-Object { $_.PSIsContainer -eq $false }
if ($exes.Count -ne 1) { throw "FATAL: expected exactly one top-level exe, found $($exes.Count)." }
$stateFiles = Get-ChildItem $Staging -Include @("warpscout-account.json","cache.json","state.json","core/config.yaml","vegsh.log") -Recurse -ErrorAction SilentlyContinue
if ($stateFiles) { throw "FATAL: state/credential files leaked into the release: $($stateFiles.FullName -join ', ')" }

# --- zip -------------------------------------------------------------------
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
if (Test-Path $ZipOut) { Remove-Item $ZipOut -Force }
Compress-Archive -Path $Staging -DestinationPath $ZipOut

Write-Host ""
Write-Host ("=" * 74)
Write-Host "BUILD COMPLETE"
Write-Host "  exe       : $ExeOut"
Write-Host "  staging   : $Staging"
Write-Host "  zip       : $ZipOut"
Write-Host ("=" * 74)
