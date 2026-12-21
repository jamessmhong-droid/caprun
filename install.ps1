# caprun 1-line installer for Windows 10/11 (PowerShell, no Admin or git required)
# Usage:
#   irm https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.ps1 | iex

$ErrorActionPreference = "Stop"
$RepoUrl = if ($env:CAPRUN_REPO_URL) { $env:CAPRUN_REPO_URL.TrimEnd("/") } else { "https://github.com/jamessmhong-droid/caprun" }

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  caprun — AI Workspace Organizer & PC Speed Guard" -ForegroundColor Cyan
Write-Host "  AI 도구 정리함 · 컴퓨터 속도 지킴이 자동 설치를 시작합니다" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

function Add-ToPathIfMissing($Dir) {
    if ($Dir -and (Test-Path $Dir) -and -not ($env:Path -split ";" | Where-Object { $_ -eq $Dir })) {
        $env:Path = "$Dir;$env:Path"
    }
}

Add-ToPathIfMissing (Join-Path $HOME ".local\bin")
Add-ToPathIfMissing (Join-Path $HOME ".cargo\bin")

# 1. Install uv if missing (automatically provides Python 3.11+ with no Admin prompt)
$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if (-not $uvCmd) {
    Write-Host "[1/4] Installing uv (fast Python runtime manager, no Admin required)..." -ForegroundColor Yellow
    Write-Host "      uv(파이썬 자동 관리 도구)를 설치합니다..."
    irm https://astral.sh/uv/install.ps1 | iex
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

Write-Host ""
Write-Host "[2/4] Installing caprun (pure Python stdlib, zero external packages)..." -ForegroundColor Yellow
Write-Host "      caprun을 설치합니다 (외부 패키지 0개)..."
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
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
Write-Host "      시작 메뉴와 바탕화면에 바로가기 아이콘을 설치합니다..."
$ErrorActionPreference = "Continue"
& $caprunExe install-app --desktop
$appRc = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($appRc -ne 0) {
    Write-Host "Note: Shortcut install skipped (you can run 'caprun install-app --desktop' later)." -ForegroundColor DarkYellow
}

# 4. Launch caprun in the browser immediately
Write-Host ""
Write-Host "[4/4] Done! / 설치가 완료되었습니다." -ForegroundColor Green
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
