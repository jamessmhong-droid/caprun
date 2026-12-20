# caprun

> 🌐 [English README](README.md) · **한국어**

**AI 코딩 에이전트를 위한 실시간 작업 관리자 + 자동 폭주 안전벨트.**

Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, OpenClaw, Pi, Grok, Hermes, Aider 같은 코딩 에이전트를 동시에 3~6개 띄워 두고 작업하시나요?

- **겪게 되는 문제**: 어떤 에이전트가 일하는 중인지, 대기 중인지, 멈춰 있는지 보려면 터미널 창을 6개씩 클릭해야 합니다. 그러다 두 에이전트가 동시에 `pytest`, 빌드, 백테스트를 돌리는 순간 CPU·RAM·GPU를 서로 빼앗아 PC가 멈추거나(로컬 LLM과 충돌), 3시간 돌던 다른 에이전트 작업이 OOM으로 날아가 버립니다.
- **`caprun`이 5초 만에 해결해 주는 것**:
  1. **`caprun` 한 번 입력** (설정 0) → 로컬 브라우저(`127.0.0.1`)에 실시간 제어판이 열리며, 맥·윈도우·원격 리눅스 서버에 떠 있는 **모든 AI 코딩 에이전트와 로컬 LLM 서버**(`Ollama`, `LM Studio`, `llama.cpp`, `vLLM`, `SGLang`, `oMLX`/`MLX-LM`, `Basalt`, `ComfyUI`)를 자동 감지합니다. 프로젝트 폴더, **실행 경과 시간(오래 방치된 세션 식별)**, 상태/RAM/오래된 순 필터·정렬, **1클릭 정확한 터미널 탭·앱 점프(`↗ 창으로 이동`)**, **`📁 폴더 열기`**, **`+ 새 에이전트` 네이티브 터미널 런처**, CPU·RAM·GPU 스택 그래프, **완료·차단 데스크톱 알림(`🔔 알림`)**, **브라우저 원클릭 설정(`⚙️ 설정`)**, **초보자 명령어 조립기**, **기기 진단(`🩺 진단`) / 완료 기록 정리(`🧹`)**, 그리고 **직접 제어**(`에이전트 일시정지/재개`, `하위 작업만 중지`, `큐 일시정지`, `예산 조정`, `RAM 늘려 재실행`)까지 바로 쓸 수 있습니다.
  2. **`▶ 5초 OOM 방어 체험` · `🛡️ 5초 보안 방어 체험` 클릭** (또는 `caprun demo` / `caprun shield demo`) → 메모리 폭주 작업만 상한에서 차단되는 장면과, 가짜 악성 패키지의 `~/.ssh` 읽기·API 키 유출·우회 소켓 시도가 차단되고 **시도 주체(프로세스·PID·대상)** 가 기록되는 장면을 바로 확인할 수 있습니다.
  3. **브라우저 `⚙️ 설정` 버튼 클릭** (또는 `caprun setup`) → 버튼 한 번으로 Claude Code 안전벨트+탈취 차단 훅을 켜고 끌 수 있고, `~/.ssh/config`의 원격 Linux/Windows 서버를 **재시작 없이 즉시 추가/제거**하며, 3기기 `+ 새 에이전트` 런처와 오픈소스 사전 스캐너(`caprun scan`)까지 바로 쓸 수 있습니다.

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

## 데이터·API 탈취 방어 & 컨테이너 격리 (정직한 보안 범위)

출처가 불분명한 깃허브 오픈소스, `npm`/`pip` 패키지, 또는 프롬프트 인젝션에 노출된 코딩 에이전트를 실행할 때를 위해 **4중 방어 + 선택형 강력 격리(`--isolate docker|podman|bwrap`)** 를 제공합니다. 차단·감지된 모든 시도는 대시보드 **🛡️ 데이터·API 탈취 방어 & 추적** 카드에 **에이전트·프로세스명·PID·마스킹된 명령어·대상 경로/도메인**까지 기록됩니다.

| 계층 | 기본값 | 실제 차단·추적 내용 |
|---|---|---|
| **1. 커널 자격증명 금고** | **기본 ON** (`--no-shield`로 해제) | **macOS Seatbelt** · **Linux Landlock LSM**(순수 `ctypes`, 실패 시 fail-closed, 루트 불필요)으로 `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `caprun` 상태·토큰, 컨테이너 소켓, macOS Keychain DB + `/usr/bin/security`, 브라우저 쿠키·로그인 DB의 **읽기·쓰기**를 커널 차단 + 호스트 API 키 환경변수 기본 미전달(외부 레포 `env.passthrough`도 로컬/원격 모두 무시). *(참고: `~/.docker`·`~/.kube`·`~/.npmrc`가 보호되므로 해당 CLI를 의도적으로 쓸 때는 `--no-shield` 사용)* |
| **2. Egress 프록시 + 키 유출 DLP** | `monitor` (옵션: `--net allowlist` / `--net off`) | 기본 `monitor`는 악성 유출 싱크(`webhook.site`, `pastebin`, `ngrok`, 평문 HTTP Discord 웹훅, Telegram 봇), 호스트 loopback/클라우드 메타데이터 SSRF(`127.0.0.1`, `169.254.169.254`), 평문 HTTP(chunked 포함)의 타 서비스 유출 API 키·개인키를 차단(정상 클라우드 AI API는 허용). `--net allowlist`는 허용 도메인만 통과(기본 목록에 주요 패키지/AI API 포함; 아래 한계 참고) + macOS Seatbelt·Linux Landlock v4+(`bwrap` 포함) raw TCP 우회 커널 차단. `--net off`는 외부 IP 차단(`--isolate` 시 `--network none`/`--unshare-net` 에어갭). |
| **3. 상시 유출 감시기 & Claude 훅** | **기본 ON** | macOS(`lsof`)·Linux(`/proc/net/tcp`)·Windows(`GetExtendedTcpTable`)로 실행 중인 에이전트 하위 프로세스의 이상 접속·탈취 명령을 추적(정상 클라우드 AI API 오탐 억제). Claude Code `PreToolUse` Bash 훅은 `~/.ssh` 읽기·`env \| curl`·`curl \| bash` 등을 **실행 전에 차단**(heredoc 포함)하고 민감 값을 마스킹해 대시보드에 기록. |
| **4. 사전 스캐너 & 컨테이너/네임스페이스 격리** | 선택 실행 (`caprun scan`, `--isolate`) | `caprun scan <폴더>`가 `package.json` 자동실행 훅, `.vscode/tasks.json` `folderOpen`, `.git/hooks`·`.git/config` 실행 옵션, `.claude/settings.json` 훅, `.mcp.json`, `setup.py` 코드 실행, 숨김 유니코드·HTML 프롬프트 인젝션을 사전 탐지. 완전 비신뢰 레포는 **`--isolate docker`**(또는 `podman` / Linux 무권한 **`bwrap`** / `auto`)로 호스트 `$HOME` 미마운트·읽기 전용·`--cap-drop ALL`·`--pull never`·`--network none` 격리 실행 + 웜 슬롯 `.git` 외부 격리. |

```bash
# 출처가 불확실한 깃허브 레포를 실행 전에 스캔
caprun scan ./some-github-repo

# 비신뢰 레포를 완전 격리 에어갭 컨테이너(Docker 기본 --net off) 또는 무권한 Linux Bubblewrap에서 실행
caprun run --isolate docker -- python3 untrusted.py
caprun run --isolate bwrap -- python3 untrusted.py

# Linux: bwrap 네임스페이스 격리 + Landlock v4+ 커널 TCP 화이트리스트 결합
caprun run --isolate bwrap --net allowlist -- pytest -q

# 5초 보안 방어 체험 / 기본 네트워크 정책을 엄격 화이트리스트로 변경
caprun shield demo
caprun shield policy --net allowlist
```

### `caprun`이 막지 못하는 것 (명확한 한계)
`caprun`은 **만능 백신/EDR이나 OS 전체 방화벽이 아닙니다**:
- **호스트 실드 vs `--isolate` 격리 차이**: 호스트 모드의 macOS Seatbelt·Linux Landlock은 자격증명 읽기/변조와 직접 TCP 우회를 막는 실용 방어막이지만, 호스트 IPC(macOS Mach/XPC, Linux D-Bus, `unshare --net` 미지원 시 UDP/DNS 등)까지 전부 차단하지는 않습니다. **완전 비신뢰 코드·바이너리에는 `--isolate docker`(기본 `--net off` = `--network none` 에어갭), `--isolate bwrap`, 또는 전용 VM(Firecracker · Lima · OrbStack)을 사용하세요.**
- **Docker `--net allowlist|monitor`의 기본 브리지 특성**: `--isolate docker`의 기본 에어갭(`--net off`) 대신 `--net allowlist`나 `--net monitor`를 지정하면 프록시 인식 HTTP/HTTPS 클라이언트는 DLP 프록시로 검사되지만, Docker 브리지 내부의 raw 소켓 우회까지 호스트 iptables로 차단하지는 않습니다. Docker 완전 네트워크 차단은 기본 `--net off`(`--network none`)를, 커널 레벨 화이트리스트는 Linux `--isolate bwrap --net allowlist`(Landlock v4+)를 사용하세요.
- **허용 도메인으로의 암호화(HTTPS) 본문 유출**: `--net allowlist` 기본 목록에는 `github.com`·`pypi.org`·`huggingface.co`·클라우드 AI API가 포함됩니다. 악성코드가 허용 도메인으로 TLS 암호화 본문에 데이터를 실어 보내거나(`monitor` 모드에서 HTTPS `CONNECT discord.com:443`의 웹훅 경로 포함) 유출하는 것은 TLS MITM 인증서가 없으므로 복호화하지 못합니다. 인터넷이 불필요한 비신뢰 코드는 **`--net off`** 를 사용하세요.
- **포렌식 추적 범위**: 프록시 차단과 `PreToolUse` 훅 차단은 직접 기록되며, 1계층 커널 `EPERM`/`EACCES` 거부는 작업 출력(stdout/stderr)에서 귀속합니다(에러를 삼키는 조용한 탐색은 커널 로그에 남지 않을 수 있음).
- **`caprun` 외부 침입 · OS/커널 취약점**: 이미 감염된 호스트 악성코드, 커널·컨테이너 탈출, `caprun` 밖에서 직접 실행한 명령, 감시 주기(1~2초) 사이에 끝나는 비관리 0.1초 스크립트는 범위 밖입니다.
- **Windows 비관리자 raw 소켓 우회**: Windows는 Seatbelt·Landlock 같은 비관리자 커널 샌드박스가 없어 호스트 모드에서는 프록시 환경변수 + Win32 TCP 감시 수준입니다(강력 격리 시 Docker Desktop + `--isolate docker` 권장).

---

## 자주 쓰는 명령어

| 명령어 | 설명 |
|---|---|
| `caprun` | 브라우저 실시간 AI 에이전트 작업 관리자 열기 (`127.0.0.1:7421`) |
| `caprun demo [-t 기기]` | 5초 OOM 폭주 차단 체험 실행 |
| `caprun shield [status\|demo\|policy]` | 보안 차단/감지 감사 로그 조회, 5초 보안 방어 체험, 네트워크 정책(`monitor`/`allowlist`/`off`) 전환 |
| `caprun scan [폴더]` | 오픈소스 레포의 자동실행 훅·키 탈취·숨김 프롬프트 인젝션 사전 스캔 |
| `caprun setup` | Claude Code 자동 안전벨트+탈취 차단 훅 연결 및 원격 SSH 기기 등록 마법사 |
| `caprun install-app` | 터미널 없이 바로 여는 데스크톱 앱 아이콘 설치 (macOS `~/Applications/caprun.app` + `--dock` 자동 고정, Windows 시작 메뉴, Linux `.desktop`) |
| `caprun status [-w]` | 터미널에서 감지된 에이전트·로컬 LLM·리소스·보호 작업 확인 |
| `caprun run [--isolate docker\|bwrap] [--net allowlist\|off] -- <명령어>` | CPU/RAM/GPU 상한 + 자격증명 금고(또는 Docker/bwrap 컨테이너 격리)로 명령 실행 |
| `caprun doctor [-t 기기]` | OS 보호 강도(cgroup v2 / Win32 Job Object / Seatbelt / Landlock / Docker / bwrap), RAM, GPU 진단 |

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
- `127.0.0.1` 루프백에만 바인딩하며, 엄격한 `Host`, `Origin`, `Sec-Fetch-Site` 검사, 요청별 CSP nonce(`default-src 'self'`, `frame-ancestors 'none'`), 그리고 **모든 경로(`GET /`·`/api/*`·SSE·`POST`)에 256비트 `HttpOnly; SameSite=Strict` 세션 쿠키·`X-Caprun-Token` 인증**을 강제합니다(공유 호스트의 타 OS 사용자 차단; Dock 아이콘과 `caprun ui`는 `?token=` 1회 자동 교환 후 즉시 `/`로 이동).
- 비신뢰 저장소의 `caprun.toml`은 `CAPRUN_TRUST_REPO=1` 없이 `[targets]`·`[agents]`·`[shield]`를 주입하거나 원격 SSH로 `env.passthrough` 비밀키를 보낼 수 없습니다.
- 모든 제어 API는 엄격한 화이트리스트(관리 작업 중지/재실행, 큐 일시정지, 예산 조정, 동일 사용자 검증 코딩 에이전트 제어, 보안 방패 정책/체험/레포 스캔, Claude 훅 토글, 검증된 SSH 기기 추가/제거, 완료 기록 정리, 고정 5초 데모)만 허용하며 임의 셸 명령 실행을 제공하지 않습니다.
- `caprun ui --read-only`를 사용하면 모든 변경 API·폴더 조회·`POST` 요청을 `405`로 차단합니다.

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
