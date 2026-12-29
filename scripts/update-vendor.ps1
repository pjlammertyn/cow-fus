<#
.SYNOPSIS
    Updates web\vendor\lit-signals.js with the latest versions of lit and @lit-labs/signals.

.DESCRIPTION
    Installs the latest versions of lit, @lit-labs/signals, and esbuild into a temporary
    directory, bundles them into a single minified ESM file at web\vendor\lit-signals.js
    (with no CDN dependency), prints the resolved package versions, and cleans up the
    temporary directory.

.EXAMPLE
    .\scripts\update-vendor.ps1
#>
[CmdletBinding()]
param(
    [string]$OutFile = "",
    [string]$LitVersion = "3.3.1",
    [string]$SignalsVersion = "0.1.3",
    [string]$EsbuildVersion = "0.25.5"
)

$ErrorActionPreference = "Stop"

if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    throw "npm is required to update the vendor bundle (install Node.js first)."
}

$RepoRoot = Split-Path -Path $PSScriptRoot -Parent
if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $OutPath = Join-Path $RepoRoot "web\vendor\lit-signals.js"
} elseif ([System.IO.Path]::IsPathRooted($OutFile)) {
    $OutPath = $OutFile
} else {
    $OutPath = [System.IO.Path]::GetFullPath((Join-Path (Get-Location).Path $OutFile))
}
$OutDir  = Split-Path -Path $OutPath -Parent
if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("cow-fus-lit-bundle-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $PkgJson = @{
        name         = "cow-fus-vendor-bundler"
        private      = $true
        dependencies = @{
            "lit"               = $LitVersion
            "@lit-labs/signals" = $SignalsVersion
            "esbuild"           = $EsbuildVersion
        }
    } | ConvertTo-Json -Depth 4

    $EntryJs = @"
export { LitElement, nothing } from 'lit';
export { SignalWatcher, signal, computed, html, watch } from '@lit-labs/signals';
"@

    [System.IO.File]::WriteAllText((Join-Path $TempDir "package.json"), $PkgJson, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $TempDir "entry.js"), $EntryJs, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "Installing pinned lit@$LitVersion, @lit-labs/signals@$SignalsVersion, and esbuild@$EsbuildVersion..." -ForegroundColor Cyan
    & npm install --prefix $TempDir --no-fund
    if ($LASTEXITCODE -ne 0) {
        throw "npm install failed with exit code $LASTEXITCODE"
    }
    & npm audit --prefix $TempDir --audit-level=high
    if ($LASTEXITCODE -ne 0) {
        throw "npm audit reported high/critical vulnerabilities (exit code $LASTEXITCODE)"
    }

    $LitVer = (Get-Content (Join-Path $TempDir "node_modules\lit\package.json") -Raw | ConvertFrom-Json).version
    $SigVer = (Get-Content (Join-Path $TempDir "node_modules\@lit-labs\signals\package.json") -Raw | ConvertFrom-Json).version
    Write-Host "Resolved versions: lit@$LitVer, @lit-labs/signals@$SigVer" -ForegroundColor Green

    # Locate esbuild binary directly (works even if npm postinstall scripts are disabled)
    $EsbuildCandidates = @(
        (Join-Path $TempDir "node_modules\@esbuild\win32-x64\esbuild.exe"),
        (Join-Path $TempDir "node_modules\@esbuild\win32-arm64\esbuild.exe"),
        (Join-Path $TempDir "node_modules\.bin\esbuild.cmd")
    )
    $EsbuildExe = $EsbuildCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $EsbuildExe) {
        throw "Could not locate esbuild executable in $TempDir\node_modules"
    }

    Write-Host "Bundling to $OutPath ..." -ForegroundColor Cyan
    & $EsbuildExe (Join-Path $TempDir "entry.js") `
        --bundle `
        --format=esm `
        --minify `
        "--banner:js=/* lit@$LitVer + @lit-labs/signals@$SigVer (bundled by scripts/update-vendor.ps1) */" `
        "--outfile=$OutPath"
    if ($LASTEXITCODE -ne 0) {
        throw "esbuild failed with exit code $LASTEXITCODE"
    }

    $SizeKB = [Math]::Round((Get-Item $OutPath).Length / 1KB, 1)
    Write-Host "Updated $OutPath ($SizeKB KB) successfully." -ForegroundColor Green
} finally {
    if (Test-Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
