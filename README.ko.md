# caprun

> 🌐 [English README](README.md) · **한국어**

**AI 코딩 에이전트를 위한 실시간 작업 관리자 + 자동 폭주 안전벨트.**

Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, OpenClaw, Pi, Grok, Hermes, Aider 같은 코딩 에이전트를 동시에 3~6개 띄워 두고 작업하시나요?

- **겪게 되는 문제**: 어떤 에이전트가 일하는 중인지, 대기 중인지, 멈춰 있는지 보려면 터미널 창을 6개씩 클릭해야 합니다. 그러다 두 에이전트가 동시에 `pytest`, 빌드, 백테스트를 돌리는 순간 CPU·RAM·GPU를 서로 빼앗아 PC가 멈추거나(로컬 LLM과 충돌), 3시간 돌던 다른 에이전트 작업이 OOM으로 날아가 버립니다.
- **`caprun`이 5초 만에 해결해 주는 것**:
  1. **`caprun` 한 번 입력** (설정 0) → 로컬 브라우저(`127.0.0.1`)에 실시간 제어판이 열리며, 맥·윈도우·원격 리눅스 서버에 떠 있는 **모든 AI 코딩 에이전트와 로컬 LLM 서버**(`Ollama`, `LM Studio`, `llama.cpp`, `vLLM`, `SGLang`, `oMLX`/`MLX-LM`, `Basalt`, `ComfyUI`)를 자동 감지합니다. 프로젝트 폴더, **실행 경과 시간(오래 방치된 세션 식별)**, 상태/RAM/오래된 순 필터·정렬, **1클릭 정확한 터미널 탭·앱 점프(`↗ 창으로 이동`)**, **`📁 폴더 열기`**, **`+ 새 에이전트` 네이티브 터미널 런처**, CPU·RAM·GPU 스택 그래프, **완료·차단 데스크톱 알림(`🔔 알림`)**, **브라우저 원클릭 설정(`⚙️ 설정`)**, **초보자 명령어 조립기**, **기기 진단(`🩺 진단`) / 완료 기록 정리(`🧹`)**, 그리고 **직접 제어**(`에이전트 일시정지/재개`, `하위 작업만 중지`, `큐 일시정지`, `예산 조정`, `RAM 늘려 재실행`)까지 바로 쓸 수 있습니다.
  2. **`▶ 5초 OOM 방어 체험` 클릭** (또는 `caprun demo`) → 메모리 폭주 작업이 상한선에서 즉시 차단되는 동안, 옆에서 돌던 정상 에이전트는 끝까지 안전하게 완주하는 모습을 눈으로 확인할 수 있습니다.
  3. **브라우저 `⚙️ 설정` 버튼 클릭** (또는 `caprun setup`) → 버튼 한 번으로 Claude Code 자동 안전벨트 훅을 켜고 끌 수 있고, `~/.ssh/config`의 원격 리눅스 서버를 **재시작 없이 즉시 추가/제거**할 수 있습니다. 한 번 연결해 두면 복잡한 CLI 옵션을 외울 필요가 없습니다.

외부 패키지 의존성 0개. 순수 Python 표준 라이브러리만 사용합니다. **macOS, Windows 10/11, Linux** 모두 네이티브로 동작합니다.

---

## 30초 만에 시작하기

```bash
git clone https://github.com/jamessmhong-droid/caprun.git
cd caprun
uv tool install --python 3.12 .
# 또는: pip install -e .
```

### 1. 실시간 AI 에이전트 작업 관리자 열기 (설정 없음)
```bash
caprun
```
내 PC와 저장된 원격 리눅스 서버에서 돌아가는 모든 AI 코딩 에이전트·로컬 LLM, CPU·RAM·GPU 현황 그래프, 보호 작업 목록을 실시간으로 보여줍니다. **한국어 / English** 자동 감지 및 1클릭 전환을 지원합니다.

### 2. 5초 OOM 폭주 차단 체험하기
```bash
caprun demo
```
실제 작업 2개(`codex` 64M 제한에서 150M 할당 시도 vs `claude` 128M 정상 작업)를 동시에 띄워, 폭주 작업만 깔끔하게 차단되고 정상 에이전트는 `exit=0`으로 끝나는 것을 5초 안에 확인합니다.

### 3. 브라우저에서 버튼 한 번으로 자동 안전벨트 연결
웹 화면 우측 상단 **`⚙️ 설정`** 버튼을 누르거나 터미널에서 `caprun setup`을 실행하세요:
- **1클릭 연결**: Claude Code `PreToolUse` 안전벨트 훅 ON/OFF (기존 `~/.claude/settings.json`은 `.bak` 백업 후 안전하게 병합, 언제든 원클릭 해제 가능).
- **기기 관리**: `~/.ssh/config`에 등록된 원격 서버를 클릭 한 번으로 즉시 추가/제거 (서버 재시작 불필요).
- **명령어 조립기**: 기기·프리셋(`테스트`/`백테스트`/`GPU`)·명령어만 고르면 바로 복사해 쓸 수 있는 `caprun run` 명령어를 만들어 줍니다.

---

## OS별 보호 강도 (있는 그대로의 보장 범위)

| 플랫폼 | 격리 메커니즘 | 강제 수준 | CPU 제어 | 메모리(RAM) 상한 |
|---|---|---|---|---|
| **Linux** (user systemd + cgroup v2) | 루트 권한 불필요 `systemd-run --user` | **하드 제한 (커널 cgroup v2)** | `sched_setaffinity` + 스레드 환경변수 | 하드 `MemoryMax` + `MemorySwapMax=0` (`linger` 켜면 SSH 끊겨도 유지) |
| **Windows 10/11** (관리자 권한 불필요) | Win32 Job Objects (`ctypes`) | **하드 제한 (Win32 Job Object)** | `JOB_OBJECT_LIMIT_AFFINITY` + 환경변수 | 하드 `JOB_OBJECT_LIMIT_JOB_MEMORY` + 종료 시 하위 프로세스 트리 일괄 정리 |
| **macOS** / 비-systemd Linux | 프로세스 그룹 큐 + RSS 감시기 | **소프트 제한 (동시 실행 큐 + 감시기)** | 워커 수 환경변수 | 소프트 RSS 감시기 (macOS는 커널 cgroup 미제공) |
| **NVIDIA GPU** (Linux / Windows) | `nvidia-smi` 실시간 여유 VRAM 검사 | **실시간 진입 게이트 + GPU별 감시기** | — | 상주 로컬 LLM VRAM 존중; 초과 작업만 차단 |

---

## 자주 쓰는 명령어

| 명령어 | 설명 |
|---|---|
| `caprun` | 브라우저 실시간 AI 에이전트 작업 관리자 열기 (`127.0.0.1:7421`) |
| `caprun demo [-t 기기]` | 5초 OOM 폭주 차단 체험 실행 |
| `caprun setup` | Claude Code 자동 안전벨트 훅 연결 및 원격 SSH 기기 등록 마법사 |
| `caprun install-app` | 터미널 없이 바로 여는 데스크톱 앱 아이콘 설치 (macOS `~/Applications/caprun.app` + `--dock` 자동 고정, Windows 시작 메뉴, Linux `.desktop`) |
| `caprun status [-w]` | 터미널에서 감지된 에이전트·로컬 LLM·리소스·보호 작업 확인 |
| `caprun run -- <명령어>` | 격리된 스냅샷 복사본에서 CPU/RAM/GPU 제한을 걸어 명령 실행 |
| `caprun doctor [-t 기기]` | OS 보호 강도(cgroup v2 / Win32 Job Object / soft), RAM, GPU 상태 진단 |

---

## 고급 기능: 원격 리눅스 오프로드, 웜 슬롯, MCP

### 무거운 테스트·백테스트를 리눅스 서버로 보내기 (원격 설치 불필요)
원격 리눅스 서버에 패키지를 미리 깔거나 데몬을 띄울 필요가 없습니다. 첫 실행 시 `caprun`이 단일 stdlib 워커(`Python >= 3.9`)를 SSH로 원자적 업로드하고, 내 로컬 저장소(`.git`은 절대 건드리지 않음)를 재사용 가능한 웜 슬롯에 동기화하므로 `.venv`, `target/`, `.pytest_cache/` 캐시가 그대로 살아 있습니다.

```bash
# 리눅스 워크스테이션에서 백테스트 실행 (--detach로 즉시 반환)
caprun run -t ssh://my-linux-box --preset backtest --detach \
  --artifacts "reports/*.csv" -- python backtest.py

# -t를 다시 치지 않아도 job_id의 대상 기기를 자동 기억합니다
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id> -o ./pulled-reports
```
*(원격 리눅스에서 SSH 연결이 끊겨도 작업이 유지되게 하려면 한 번만 실행: `loginctl enable-linger $(whoami)`)*

### MCP 서버 (`run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)
```bash
# Claude Code
claude mcp add caprun -- caprun mcp

# Codex / Gemini CLI / Cursor 등 모든 MCP 클라이언트
# command: caprun   args: ["mcp"]
```
- `cancel_job`은 세션 소유권을 검증하며 에이전트에게 `--force`를 노출하지 않습니다.

### 프로젝트별 설정 (`caprun.toml`)
`caprun init`으로 프로젝트 전용 프리셋, 환경 셋업, 공유 데이터셋, 커스텀 에이전트 감지를 설정할 수 있습니다:

```toml
default_target = "local"

[targets.box]
ssh = "ssh://my-linux-box"

[preset.test]
cpu = 4
mem = "8G"
timeout = "15m"

[preset.backtest]
cpu = 16
mem = "48G"
timeout = "2h"

[env]
setup = "uv sync --frozen"
verify_import = "my_pkg"        # 웜 슬롯 외부로 editable 패키지 경로가 새는지 검사
passthrough = ["API_KEY"]       # stdin으로만 전달; SQLite·로그·UI에 절대 기록 안 함

[shared.data]
path = "data"                   # POSIX 심볼릭 링크 / Windows 정션으로 대용량 데이터 공유
local = "~/quant-data"
box = "/data/quant"
mode = "ro"                     # "ro" 또는 "exclusive" (공유 락으로 직렬화)

# 선택: 나만의 커스텀 코딩 에이전트 자동 감지 추가
# [agents.myagent]
# match = "my-cli-agent"
# label = "My Agent"
```

### 웹 UI 보안 설계
- `127.0.0.1` 루프백에만 바인딩하며, 엄격한 `Host`, `Origin`, `Sec-Fetch-Site` 검사 및 요청별 CSP nonce(`default-src 'self'`, `frame-ancestors 'none'`)를 강제합니다.
- 모든 제어 API는 엄격한 화이트리스트(관리 작업 중지/재실행, 큐 일시정지, 예산 조정, 동일 사용자 검증 코딩 에이전트 제어, Claude 훅 토글, 검증된 SSH 기기 추가/제거, 완료 기록 정리, 고정 5초 데모)만 허용하며 임의 셸 명령 실행을 제공하지 않습니다. 또한 세션별 256비트 `X-Caprun-Token`을 필수로 요구합니다.
- `caprun ui --read-only`를 사용하면 모든 `POST` 요청을 `405`로 차단합니다.

### 종료 코드 (Exit Codes)
| 코드 | 의미 |
|---|---|
| `0` | 작업 성공, 또는 `--detach` 접수 완료 |
| `1..N` | 명령 비정상 종료 (`137`: OOM/VRAM 차단, `124`: 시간 초과) |
| `2` | CLI 옵션, 설정, 프리셋 또는 스냅샷 검증 오류 |
| `69` | SSH 전송 또는 원격 호스트 연결 실패 |
| `75` | `--wait` 시간 초과 후에도 작업 실행 중 (`caprun wait <id>`로 이어서 대기) |

---

## 라이선스

MIT
