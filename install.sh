#!/bin/sh
# caprun 1-line installer for macOS & Linux (no sudo or git required)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.sh | sh
set -eu

REPO_URL="${CAPRUN_REPO_URL:-https://github.com/jamessmhong-droid/caprun}"
REPO_URL="${REPO_URL%/}"

echo ""
echo "=========================================================="
echo "  caprun — AI Workspace Organizer & PC Speed Guard"
echo "  AI 도구 정리함 · 컴퓨터 속도 지킴이 자동 설치를 시작합니다"
echo "=========================================================="
echo ""

# Make sure standard user tool directories are on PATH
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"

# 1. Install uv if missing (bundles Python 3.11+ automatically — zero manual setup)
if ! command -v uv >/dev/null 2>&1; then
  echo "[1/4] Installing uv (fast Python runtime manager, no sudo)..."
  echo "      uv(파이썬 자동 관리 도구)를 설치합니다..."
  if command -v curl >/dev/null 2>&1; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- https://astral.sh/uv/install.sh | sh
  else
    echo "Error: curl or wget is required to install uv." >&2
    exit 1
  fi
  export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
else
  echo "[1/4] uv found: $(command -v uv)"
fi

# 2. Pick install source (use GitHub tarball if git/Xcode CLT is missing so beginners never hit prompts!)
HAS_GIT=0
if command -v git >/dev/null 2>&1; then
  if [ "$(uname -s)" = "Darwin" ]; then
    if xcode-select -p >/dev/null 2>&1; then
      HAS_GIT=1
    fi
  else
    HAS_GIT=1
  fi
fi

if [ "$HAS_GIT" -eq 1 ]; then
  PKG_SPEC="git+${REPO_URL}"
else
  PKG_SPEC="${REPO_URL}/archive/refs/heads/main.tar.gz"
fi

echo ""
echo "[2/4] Installing caprun (pure Python stdlib, zero external packages)..."
echo "      caprun을 설치합니다 (외부 패키지 0개)..."
uv tool install --python ">=3.11" --force "$PKG_SPEC"

# Ensure tool bin dir is persisted on shell PATH even when uv was pre-installed
uv tool update-shell >/dev/null 2>&1 || true

TOOL_BIN_DIR="$(uv tool dir --bin 2>/dev/null || echo "$HOME/.local/bin")"
export PATH="${TOOL_BIN_DIR}:$HOME/.local/bin:$PATH"

CAPRUN_BIN="${TOOL_BIN_DIR}/caprun"
if [ ! -x "$CAPRUN_BIN" ]; then
  CAPRUN_BIN="$(command -v caprun || true)"
fi
if [ -z "$CAPRUN_BIN" ] || [ ! -x "$CAPRUN_BIN" ]; then
  echo "Error: caprun installed but was not found on PATH (${TOOL_BIN_DIR})." >&2
  exit 1
fi

# 3. Install 1-click desktop app icon (macOS ~/Applications/caprun.app or Linux .desktop)
echo ""
echo "[3/4] Installing 1-click desktop app icon..."
echo "      터미널 없이 여는 앱 아이콘을 설치합니다..."
if "$CAPRUN_BIN" install-app; then
  :
else
  echo "Note: Desktop app icon step skipped (you can run 'caprun install-app' later)."
fi

# 4. Launch caprun in the browser immediately (set CAPRUN_NO_OPEN=1 to skip)
echo ""
echo "[4/4] Done! / 설치가 완료되었습니다."
echo "  - Run anytime / 다시 열기: caprun"
if [ "$(uname -s)" = "Darwin" ]; then
  echo "  - macOS App / 맥 앱:       ~/Applications/caprun.app (Dock에 고정: caprun install-app --dock)"
fi
echo ""

if [ "${CAPRUN_NO_OPEN:-0}" != "1" ]; then
  echo "Opening caprun in your browser..."
  "$CAPRUN_BIN" launch || true
fi
