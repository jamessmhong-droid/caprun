# caprun 1-line installer for Windows 10/11 (PowerShell, no Admin or git required)
# Usage:
#   irm https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.ps1 | iex
# Kept 100% pure 7-bit ASCII (no UTF-8 BOM) and scoped inside `& { ... }` so both `irm ... | iex`
# and local `.\install.ps1` parse cleanly on PowerShell 5.1 & 7 without polluting caller scope.

& {
    $ErrorActionPreference = "Stop"
    $RepoUrl = if ($env:CAPRUN_REPO_URL) { $env:CAPRUN_REPO_URL.TrimEnd("/") } else { "https://github.com/jamessmhong-droid/caprun" }

    function ConvertFrom-Utf8B64([string]$B64) {
        return [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($B64))
    }

    Write-Host ""
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host (ConvertFrom-Utf8B64 "ICBjYXBydW4g4oCUIEFJIFdvcmtzcGFjZSBPcmdhbml6ZXIgJiBQQyBTcGVlZCBHdWFyZA==") -ForegroundColor Cyan
    Write-Host (ConvertFrom-Utf8B64 "ICBBSSDrj4Tqtawg7KCV66as7ZWoIMK3IOy7tO2TqO2EsCDsho3rj4Qg7KeA7YK07J20IOyekOuPmSDshKTsuZjrpbwg7Iuc7J6R7ZWp64uI64uk") -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host ""

    function Add-ToPathIfMissing($Dir) {
        if ($Dir -and (Test-Path $Dir) -and -not ($env:Path -split ";" | Where-Object { $_ -eq $Dir })) {
            $env:Path = "$Dir;$env:Path"
        }
    }

    Add-ToPathIfMissing (Join-Path $HOME ".local\bin")
    Add-ToPathIfMissing (Join-Path $HOME ".cargo\bin")

    # 1. Install uv if missing in an isolated child shell (never kills caller's PowerShell window on Restricted policy!)
    $uvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if (-not $uvCmd) {
        Write-Host "[1/4] Installing uv (fast Python runtime manager, no Admin required)..." -ForegroundColor Yellow
        Write-Host (ConvertFrom-Utf8B64 "ICAgICAgdXYo7YyM7J207I2sIOyekOuPmSDqtIDrpqwg64+E6rWsKeulvCDshKTsuZjtlanri4jri6QuLi4=")
        $prevEapUv = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex"
        $uvRc = $LASTEXITCODE
        $ErrorActionPreference = $prevEapUv
        if ($uvRc -ne 0) {
            throw "uv installation failed (exit code $uvRc). Check your internet connection and retry."
        }
        Add-ToPathIfMissing (Join-Path $HOME ".local\bin")
        Add-ToPathIfMissing (Join-Path $HOME ".cargo\bin")
        $uvCmd = Get-Command uv -ErrorAction SilentlyContinue
        if (-not $uvCmd) {
            throw "uv was installed, but could not be found on PATH. Reopen PowerShell and run this command again."
        }
    } else {
        Write-Host "[1/4] uv found: $($uvCmd.Source)" -ForegroundColor Green
    }

    # 2. Pick install source (fallback to GitHub zip if git is not installed!)
    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    $PkgSpec = if ($gitCmd) { "git+$RepoUrl" } else { "$RepoUrl/archive/refs/heads/main.zip" }

    # Refuse overwriting a live running caprun.exe on Windows (prevents half-deleted tool env)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $toolRoot = (& $uvCmd.Source tool dir 2>$null | Select-Object -First 1)
    if ($toolRoot) {
        $envDir = Join-Path $toolRoot.Trim() "caprun"
        $liveCaprun = Get-Process -ErrorAction SilentlyContinue | Where-Object {
            $_.Path -and $_.Path.StartsWith($envDir, [StringComparison]::OrdinalIgnoreCase)
        }
        if ($liveCaprun) {
            $ErrorActionPreference = $prevEap
            throw "caprun is currently running (PID $($liveCaprun.Id -join ', ')). Please close it first, then re-run this installer."
        }
    }

    Write-Host ""
    Write-Host "[2/4] Installing caprun (pure Python stdlib, zero external packages)..." -ForegroundColor Yellow
    Write-Host (ConvertFrom-Utf8B64 "ICAgICAgY2FwcnVu7J2EIOyEpOy5mO2VqeuLiOuLpCAo7Jm467aAIO2MqO2CpOyngCAw6rCcKS4uLg==")
    & $uvCmd.Source tool install --python ">=3.11" --force $PkgSpec
    $installRc = $LASTEXITCODE
    & $uvCmd.Source tool update-shell 2>$null | Out-Null
    $toolBinDir = (& $uvCmd.Source tool dir --bin 2>$null | Select-Object -First 1)
    $ErrorActionPreference = $prevEap

    if ($installRc -ne 0) {
        throw "caprun installation failed (exit code $installRc)."
    }

    if ($toolBinDir) { Add-ToPathIfMissing $toolBinDir.Trim() }
    Add-ToPathIfMissing (Join-Path $HOME ".local\bin")

    $caprunCmd = Get-Command caprun -ErrorAction SilentlyContinue
    $caprunExe = if ($caprunCmd) {
        $caprunCmd.Source
    } elseif ($toolBinDir -and (Test-Path (Join-Path $toolBinDir.Trim() "caprun.exe"))) {
        Join-Path $toolBinDir.Trim() "caprun.exe"
    } else {
        Join-Path $HOME ".local\bin\caprun.exe"
    }
    if (-not (Test-Path $caprunExe)) {
        throw "caprun installed but executable not found at $caprunExe"
    }

    # 3. Install Start Menu & Desktop 1-click icon (no black console window flash)
    Write-Host ""
    Write-Host "[3/4] Installing Start Menu & Desktop icon..." -ForegroundColor Yellow
    Write-Host (ConvertFrom-Utf8B64 "ICAgICAg7Iuc7J6RIOuplOuJtOyZgCDrsJTtg5XtmZTrqbTsl5Ag67CU66Gc6rCA6riwIOyVhOydtOy9mOydhCDshKTsuZjtlanri4jri6QuLi4=")
    $ErrorActionPreference = "Continue"
    & $caprunExe install-app --desktop
    $appRc = $LASTEXITCODE
    $ErrorActionPreference = $prevEap
    if ($appRc -ne 0) {
        Write-Host "Note: Shortcut install skipped (you can run 'caprun install-app --desktop' later)." -ForegroundColor DarkYellow
    }

    # 4. Launch caprun in the browser immediately
    Write-Host ""
    Write-Host (ConvertFrom-Utf8B64 "WzQvNF0gRG9uZSEgLyDshKTsuZjqsIAg7JmE66OM65CY7JeI7Iq164uI64ukLg==") -ForegroundColor Green
    Write-Host "  - Open from Desktop/Start Menu icon or run 'caprun' anytime."
    Write-Host ""

    if ($env:CAPRUN_NO_OPEN -ne "1") {
        Write-Host "Opening caprun in your browser..."
        $ErrorActionPreference = "Continue"
        & $caprunExe launch
        $launchRc = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($launchRc -ne 0) {
            Write-Host "Note: Run 'caprun' manually if Windows security delayed the first launch." -ForegroundColor DarkYellow
        }
    }
}
