<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/caprun-lockup-dark.svg">
    <img src="assets/caprun-lockup-light.svg" alt="caprun — AI 작업 정리함 &amp; 컴퓨터 속도 지킴이" width="460">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3b82f6?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-zero%20(stdlib)-10b981?style=flat-square" alt="외부 의존성 0개">
  <img src="https://img.shields.io/badge/platforms-macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-6366f1?style=flat-square" alt="macOS Windows Linux">
  <img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License">
</p>

<p align="center">
  <a href="README.md">English README</a> &nbsp;&middot;&nbsp; <b>한국어</b>
</p>

<p align="center">
  <b>AI 도구 이거저거 깔다 컴퓨터 느려지고, 작업이 중구난방 꼬일 때 켜는 무료 AI 정리함 · 속도·보안 지킴이.</b><br>
  내 PC에 깔려 있고 돌아가는 모든 AI(Claude Code · Cursor · Codex · Gemini · Windsurf · Trae · Ollama · ComfyUI 등)를 한 화면에 정리하고,<br>
  느려진 원인 진단 · 방치된 AI 잠재우기 · AI 모델·IDE 확장팩 악성코드 검사 · 무한반복 요금 브레이크 · 컨테이너 격리까지 한 번에 해결합니다.
</p>

<p align="center">
  <img src="docs/img/dashboard.png" alt="caprun 실시간 AI 작업 정리함 및 관제 대시보드" width="860">
</p>

---

## 복붙 1줄로 바로 시작하기 (초보자 추천 · 무료)

터미널(또는 Windows PowerShell)에 아래 한 줄만 붙여 넣으면 **설치 → 바탕화면/앱 아이콘 생성 → 브라우저 실행**까지 한 번에 끝납니다. (`uv`나 파이썬이 없어도 자동 설치되며, 관리자 권한이나 외부 패키지 없이 내 컴퓨터 안에서만 동작합니다.)

### Mac · Linux (터미널에 복붙)
```bash
curl -fsSL https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.sh | sh
```

### Windows 10/11 (PowerShell에 복붙)
```powershell
irm https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.ps1 | iex
```

<details>
<summary><b>개발자용: 설치 없이 10초 체험 (<code>uvx</code>) · 로컬 클론 설치</b></summary>

```bash
# uvx가 있다면 설치 없이 바로 실행
uvx --from git+https://github.com/jamessmhong-droid/caprun caprun

# 영구 설치 + macOS Dock 고정
uv tool install --python 3.12 git+https://github.com/jamessmhong-droid/caprun
caprun install-app --dock

# 로컬 클론 설치
git clone https://github.com/jamessmhong-droid/caprun.git && cd caprun && pip install -e .
```

</details>

---

## 이런 고민을 겪고 있다면 바로 도움이 됩니다

AI를 처음 쓰기 시작하면 **Claude Code, Cursor, Windsurf, Codex, Gemini, Antigravity, Ollama, LM Studio, ComfyUI** 등을 이것저것 깔아 쓰게 되는데, 며칠만 지나도 똑같은 문제가 찾아옵니다.

1. **"이거 깔고 저거 깔았는데 컴퓨터가 왜 이렇게 느려졌지?"**
   - 창을 닫은 줄 알았던 AI와 로컬 모델이 백그라운드에서 메모리(RAM)와 SSD 용량을 수십 GB씩 차지하고 있습니다.
   - `caprun`을 열면 맨 위에서 **"지금 내 PC가 느린 이유"**를 쉬운 말로 진단해 주고, 오래 안 쓴 AI를 **대화 내용 그대로 유지한 채 잠깐 잠재우거나(일시정지) 한 번에 정리**할 수 있습니다.
   - 오른쪽 **📦 깔아둔 AI 도구 & 용량** 카드에서 내 PC에 뭘 깔아뒀는지, Ollama·HuggingFace·ComfyUI 모델이 디스크를 몇 GB 쓰고 있는지 확인하고 폴더를 바로 열어 정리할 수 있습니다.
2. **"창을 5개 띄워놨더니 어디서 뭘 하던 건지 중구난방!"**
   - **📂 내 AI 작업 정리함**이 켜져 있는 AI들을 **프로젝트 폴더별**로 묶어 보여줍니다.
   - 각 폴더에 **`"블로그 메인 수정"`, `"엑셀 자동화"` 같은 짧은 메모(이름표)**를 붙여 두고, `일하는 중 / 내 답변 기다림 / 방치됨` 상태를 한눈에 본 뒤 클릭 한 번으로 그 창(`↗ 창으로 이동`)이나 `📁 폴더`로 바로 갈 수 있습니다.
3. **"AI가 혼자 버벅대다 내 PC가 멈추거나, 자다가 API 요금 폭탄 맞으면 어떡하지?"**
   - **🛡️ 자동 안전 스위치**로 3가지 보호 장치를 버튼 하나로 켤 수 있습니다:
     - **컴퓨터 멈춤 방지**: 무거운 테스트·빌드가 메모리를 폭주시키면 그 작업만 차단해 내 PC를 지킵니다.
     - **무한 반복 · 요금 브레이크**: 같은 명령 반복, `A↔B` 핑퐁, 파일 수정 되돌림(Edit Thrash), 동일 에러 반복이나 비용 급증 시 **강제 종료 대신 자동 일시정지**로 대화 내용을 살린 채 요금만 멈춥니다.
     - **수상한 코드 · 모델 · 확장팩 안전 검사**: 인터넷·깃허브 레포(`caprun scan`), 로컬 AI 모델 파일(GGUF/Ollama/HF/Pickle, `--models`), 설치된 IDE 확장팩 스파이웨어·지갑 스틸러(`--extensions`), AI 생성 코드 취약점(`--audit`)까지 실행 전에 정적으로 검사합니다.

---

## 🆕 최근 업데이트 ([전체 변경 이력: CHANGELOG.md](CHANGELOG.md))

- **2026-12-29 · 선택형 관리자 호스트 방화벽 (`caprun firewall`) & macOS LuLu 연동**:
  - **투명한 권한 승인 가이드 (`--dry-run` · 웹 UI)**: 관리자 권한을 요청하기 전에 변경 목적·OS 권한 범위·수정 파일·규칙 미리보기·1줄 원복(`caprun firewall disable`)을 먼저 안내합니다(웹 UI는 비밀번호나 `sudo`/UAC를 직접 실행하지 않음).
  - **OS별 격리 방화벽 적용**: macOS(`/etc/hosts` 싱크홀 + 격리 `com.caprun.shield` PF 앵커 + `LuLu`/`Little Snitch` 자동 감지), Linux(`nftables` 격리 테이블 + Docker 브리지 우회 차단 `docker-lock`), Windows(`CaprunShield` 방화벽 + 개별 `.exe` 차단 `block-app`).
  - **macOS 개별 GUI 앱 차단 병행 안내**: macOS `pfctl`은 구조상 GUI 앱 바이너리 단위 필터링을 지원하지 않으므로, `Trae.app` 같은 개별 GUI 앱 아웃바운드 차단까지 원하면 무료 오픈소스 **LuLu**(`brew install --cask lulu`)를 함께 설치하면 `caprun firewall status`가 자동으로 감지합니다.
- **2026-12-29 · 반스파이웨어 · 사보타주 방지 · 샌드박스 강화**:
  - **IDE 확장팩 정적 스캐너 (`caprun scan --extensions` · 웹 UI `🧩 IDE 확장팩 검사`)**: VS Code·Cursor·Windsurf·Trae·Antigravity 확장팩 번들 JS(최대 4 MiB)에서 파일 열람 즉시 탈취(`onDidOpenTextDocument`+Base64), 0px 숨김 iframe·트래커 SDK, 지갑 스틸러·알려진 악성 ID/C2 탐지 + `Trae` 앱 감지.
  - **`ssh -R`/`-D`/`-W` 리버스 터널 & 채굴기 차단**: Claude `PreToolUse` 훅과 상시 감시기에서 리버스 SSH 터널(`ssh -R`/`RemoteForward`/`autossh`/`chisel`/`frpc`)과 암호화폐 채굴기(`xmrig`/Stratum) 차단·탐지(일반 `ssh host "grep -R ..."` 오탐 없음).
  - **엄격 화이트리스트 (`--strict-allowlist`) & 호스트 GPU 은닉 (`--no-gpu`)**: `github.com`·`pypi.org` 등 기본 허용 도메인까지 차단해 명시 호스트만 허용(DB 정책 하한선 강제), GPU 미할당 작업의 `CUDA`/`ROCm`/`HIP` 은닉, 암호화폐 지갑 경로(`~/.solana`, `~/.ethereum`, `~/.electrum`, Exodus/Ledger/MetaMask/Phantom) 커널 금고 추가.
  - **정적 코드 보안 감사 (`caprun scan --audit`) & 사보타주 방지 교차 검수 Flow**: 하드코딩 시크릿·인증 우회·TLS 비활성화·SQLi/명령어 인젝션 정적 감사 및 `caprun Flow` 내장 **로컬 코딩 모델 → 타 계열 모델 보안 교차 감사 → 정적 감사** 템플릿 추가.
- **2026-12-23 · 로컬 AI 모델 보안 스캐너 (`caprun scan --models`)**: GGUF `chat_template` 독성 페이로드·텐서 후미 실행파일(PE/ELF/Mach-O), Ollama 매니페스트/블롭, HF `auto_map`, Pickle opcode 정적 검사.

```bash
# 로컬 AI 모델(GGUF/Ollama/HF/Pickle) · 설치된 IDE 확장팩 · 코드 취약점 정적 검사
caprun scan --models
caprun scan --extensions
caprun scan --audit ./my-project

# 완전 에어갭 컨테이너 격리 또는 기본 도메인까지 차단한 엄격 화이트리스트 + GPU 은닉 실행
caprun run --isolate docker --net off -- pytest
caprun run --strict-allowlist --allow-host api.openai.com --no-gpu -- python agent.py

# (선택 · 관리자 권한) 스파이웨어 C2·트래커·채굴 포트 OS 전체 방화벽 차단 — 먼저 --dry-run으로 권한·규칙 미리보기
caprun firewall status
caprun firewall enable --dry-run
caprun firewall enable
caprun firewall disable
```

---

## 🌿 쉬운 모드(기본) ↔ 🛠️ 고급 모드

- **🌿 쉬운 모드 (처음 열 때 기본)**: 복잡한 개발자 용어 대신 **① 내 PC 속도 진단 ② 폴더별 AI 작업 정리함·메모 ③ 자동 안전 스위치 3개 ④ AI 파이프라인 · 모델 자동 스왑(Flow: 스텝 카드 뷰 ↔ Comfy식 노드 그래프 뷰 · 작업 중인 LLM 보호 잠금) ⑤ 깔아둔 AI 도구 & 디스크 용량**만 깔끔하게 보여줍니다.
- **🛠️ 고급 모드 (상단 버튼 1클릭 전환)**: 멀티 머신 SSH 원격 GPU 서버 모니터링, 보호 작업 로그·예산 조정, 6중 무한루프/비용 분석, 4계층 보안 포렌식 로그, Docker/bwrap 에어갭 격리, 명령어 조립기까지 전부 펼쳐집니다.
- 한국어 / English 1클릭 전환을 지원합니다.

---

## 자주 쓰는 명령어

| 명령어 | 설명 |
|---|---|
| `caprun` | 브라우저에서 AI 작업 정리함 · 속도 지킴이 열기 (`http://127.0.0.1:7421`) |
| `caprun install-app` | 터미널 없이 클릭 한 번으로 여는 앱 아이콘 설치 (macOS `~/Applications/caprun.app` + `--dock`, Windows 시작 메뉴/`--desktop`, Linux `.desktop`) |
| `caprun scan [폴더] [--models\|--extensions\|--audit]` | 깃허브 폴더·로컬 AI 모델(GGUF/Ollama/HF/Pickle)·설치된 IDE 확장팩(VS Code/Cursor/Trae) 스파이웨어 및 정적 코드 취약점(`--audit`) 검사 |
| `caprun setup` | Claude Code 자동 안전벨트 훅 연결 및 원격 SSH 기기 등록 마법사 |
| `caprun demo` | 5초 컴퓨터 멈춤(OOM) 방어 체험 |
| `caprun guard [status\|demo\|policy]` | 추정 API 비용·무한루프 위험 조회, 3초 무한루프 방어 체험, 자동 일시정지 설정 |
| `caprun firewall [status\|enable\|disable\|block-app\|docker-lock]` | **(선택 · 관리자 권한)** 스파이웨어 C2·트래커·채굴 포트 OS 전체 차단. 실행 전 **무엇을 위해·어떤 권한·규칙 미리보기·원복 명령**을 먼저 안내(`--dry-run` 지원) |
| `caprun status [-w]` | 터미널에서 감지된 AI·로컬 LLM·리소스·보호 작업 확인 |
| `caprun run [--isolate docker\|bwrap] [--net allowlist\|off] [--strict-allowlist] [--no-gpu] -- <명령어>` | CPU/RAM/GPU 상한 + 자격증명 금고(또는 Docker/bwrap 컨테이너 격리 · 기본 도메인 차단 · 호스트 GPU 은닉)로 명령 실행 |
| `caprun doctor [-t 기기]` | OS 보호 강도(cgroup v2 / Win32 Job Object / Seatbelt / Landlock / Docker / bwrap), RAM, GPU 진단 |

---

## 개발자 · 고급 사용자 기술 상세

### 1. 6중 무한루프 · API 비용 브레이크 & 4중 데이터·API 탈취 방어

<p align="center">
  <img src="docs/img/security-shield.png" alt="caprun 무한루프·API 비용 브레이크(자동 일시정지), 보안 실드 포렌식 차단 로그, 로컬 LLM 서버 현황" width="860">
</p>

```bash
# 오늘 추정 API 비용 · 활성 세션 루프 위험 확인 및 3초 무한루프 방어 체험
caprun guard
caprun guard demo

# 자동 일시정지(Auto-Pause) 켜기 — 강제 종료(kill) 없이 세션 컨텍스트를 살린 채 요금만 멈춤
caprun guard policy --auto-pause --session-usd 15 --hourly-usd 25 --max-repeat 6 --max-rpm 45
```

- **무한루프 6중 감지**: ① `PreToolUse` 동일 명령 반복 차단, ② `A↔B` · `A→B→C` 핑퐁 주기 탐지, ③ 파일 수정 진동(Edit Thrash, `A→B→A` 되돌림 반복) 탐지, ④ 동일 에러 시그니처 반복 탐지(명령이 달라도 에러가 같으면 감지), ⑤ Egress 프록시 LLM API 분당 폭주 제한(`HTTP 429`, 기본 45회/분), ⑥ 관리 작업 반복 출력 폭주 자동 정지(`loop_stopped`, exit `138`) + 로컬 Claude/Codex JSONL 숫자 토큰 기반 추정 API 비용 추적(프롬프트 본문 미저장·미전송).

| 보안 계층 | 기본값 | 실제 차단·추적 내용 |
|---|---|---|
| **1. 커널 자격증명 금고** | **기본 ON** (`--no-shield`로 해제) | **macOS Seatbelt** · **Linux Landlock LSM**(순수 `ctypes`, 실패 시 fail-closed, 루트 불필요)으로 `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, 암호화폐 지갑(`~/.solana`, `~/.ethereum`, `~/.electrum`, `~/.bitcoin`, Exodus/Ledger/MetaMask/Phantom), `caprun` 상태·토큰, 컨테이너 소켓, macOS Keychain DB + `/usr/bin/security`, 브라우저 쿠키·로그인 DB 읽기·쓰기 차단 + 호스트 API 키 환경변수 기본 미전달 + `--no-gpu` 시 호스트 GPU(CUDA/ROCm/HIP) 은닉. *(`~/.docker`·`~/.kube`·`~/.npmrc` CLI를 의도적으로 쓸 때는 `--no-shield` 사용)* |
| **2. Egress 프록시 + 키 유출 DLP** | `monitor` (`--net allowlist` / `--strict-allowlist` / `--net off`) | 기본 `monitor`는 악성 유출 싱크(`webhook.site`, `pastebin`, `ngrok`, 평문 HTTP Discord 웹훅, Telegram 봇), 호스트 loopback/클라우드 메타데이터 SSRF(`127.0.0.1`, `169.254.169.254`), 평문 HTTP(chunked 포함)의 타 서비스 유출 API 키·개인키 차단(정상 클라우드 AI API 허용). `--net allowlist`는 허용 도메인만 통과 + macOS Seatbelt·Linux Landlock v4+(`bwrap` 포함) raw TCP 우회 커널 차단(`--strict-allowlist` 추가 시 `github.com`·`pypi.org` 등 기본 허용 목록까지 차단하고 명시 호스트만 허용). `--net off`는 외부 IP 차단(`--isolate` 시 `--network none`/`--unshare-net`). |
| **3. 상시 유출 감시기 & Claude 훅** | **기본 ON** | macOS(`lsof`)·Linux(`/proc/net/tcp`)·Windows(`GetExtendedTcpTable`)로 에이전트 하위 프로세스의 이상 접속·탈취 명령·`ssh -R`/`-D`/`-W` 리버스 터널·암호화폐 채굴기(`xmrig`/Stratum) 추적. Claude Code `PreToolUse` Bash 훅은 `~/.ssh`·지갑 읽기·`env \| curl`·`curl \| bash`·`ssh -R`/`-D`/`RemoteForward`·채굴기를 **실행 전에 차단**(heredoc 포함)하고 민감 값을 마스킹해 대시보드에 기록. |
| **4. 사전 스캐너 & 컨테이너 격리** | 선택 (`caprun scan`, `--isolate`) | `caprun scan <폴더>`가 `package.json` 설치 훅, `.vscode/tasks.json` `folderOpen`, `.git/hooks`·`.git/config` 실행 옵션, `.claude/settings.json` 훅, `.mcp.json`, `setup.py` 실행, 숨김 유니코드·HTML 프롬프트 인젝션을 사전 탐지. `--models`로 로컬 GGUF/Ollama/HF/Pickle 모델 악성코드 검사, `--extensions`로 VS Code/Cursor/Windsurf/Trae 확장팩 스파이웨어·지갑 스틸러 검사, `--audit`로 정적 코드 보안 감사(인증 우회·하드코딩 시크릿·TLS 비활성화·SQLi/CMDi) 지원(`caprun Flow`에 타 계열 모델 교차 보안 검수 템플릿 포함). 완전 비신뢰 레포는 `--isolate docker\|podman\|bwrap\|auto`로 호스트 `$HOME` 미마운트·읽기 전용·`--cap-drop ALL`·`--pull never`·`--network none` 격리 실행. |

### 2. `caprun`이 막지 못하는 것 (명확한 한계)

`caprun`의 기본 실행은 **관리자 권한 없는 샌드박스·실드**이며 만능 백신/EDR이 아닙니다(호스트 전체 C2·트래커·채굴 포트 차단은 선택형 관리자 명령 `caprun firewall enable`로 별도 활성화 가능):
- **macOS 개별 GUI 앱 아웃바운드 필터링**: macOS `pfctl`은 구조상 특정 GUI 앱(`.app`) 바이너리 경로 단위 차단을 지원하지 않습니다. 도메인·C2 IP·채굴 포트는 `caprun firewall enable`로 호스트 전체를 막고, 개별 GUI 앱(예: `Trae.app`) 차단은 Apple 공증 Network Extension인 무료 **LuLu**(`brew install --cask lulu`) 또는 **Little Snitch**와 병행하세요.
- **호스트 실드 vs `--isolate` 격리 차이**: 호스트 모드의 macOS Seatbelt·Linux Landlock은 자격증명 읽기/변조와 직접 TCP 우회를 막는 실용 방어막이지만, 호스트 IPC(macOS Mach/XPC, Linux D-Bus, `unshare --net` 미지원 시 UDP/DNS 등)까지 전부 차단하지는 않습니다. **완전 비신뢰 코드·바이너리에는 `--isolate docker`(기본 `--net off` = `--network none` 에어갭), `--isolate bwrap`, 또는 전용 VM(Firecracker · Lima · OrbStack)을 사용하세요.**
- **Docker `--net allowlist|monitor`의 기본 브리지 특성**: `--isolate docker`의 기본 에어갭(`--net off`) 대신 `--net allowlist`나 `--net monitor`를 지정하면 프록시 인식 클라이언트는 DLP 프록시로 검사되지만, Docker 브리지 내부의 raw 소켓 우회까지 호스트 iptables로 차단하지는 않습니다.
- **허용 도메인으로의 암호화(HTTPS) 본문 유출**: TLS MITM 인증서를 설치하지 않으므로 허용 도메인(`github.com` 등)으로의 암호화 HTTPS 본문 내부 유출은 복호화하지 못합니다. 인터넷이 불필요한 비신뢰 코드는 **`--net off`** 를 사용하세요.
- **포렌식 추적 범위**: 프록시 차단과 `PreToolUse` 훅 차단은 직접 기록되며, 1계층 커널 `EPERM`/`EACCES` 거부는 작업 출력(stdout/stderr)에서 귀속합니다.
- **`caprun` 외부 침입 · OS/커널 취약점**: 이미 감염된 호스트 악성코드, 커널·컨테이너 탈출, `caprun` 밖에서 직접 실행한 명령, 감시 주기(1~2초) 사이에 끝나는 비관리 0.1초 스크립트는 범위 밖입니다.
- **Windows 비관리자 raw 소켓 우회**: Windows는 Seatbelt·Landlock 같은 비관리자 커널 샌드박스가 없어 호스트 모드에서는 프록시 환경변수 + Win32 TCP 감시 수준입니다(강력 격리 시 Docker Desktop + `--isolate docker` 권장).

### 3. OS별 보호 강도

| 플랫폼 | 격리 메커니즘 | 강제 수준 | CPU 제어 | 메모리(RAM) 상한 |
|---|---|---|---|---|
| **Linux** (user systemd + cgroup v2) | 루트 권한 불필요 `systemd-run --user` | **하드 제한 (커널 cgroup v2)** | `sched_setaffinity` + 스레드 환경변수 | 하드 `MemoryMax` + `MemorySwapMax=0` (`linger` 켜면 SSH 끊겨도 유지) |
| **Windows 10/11** (관리자 권한 불필요) | Win32 Job Objects (`ctypes`) | **하드 제한 (Win32 Job Object)** | `JOB_OBJECT_LIMIT_AFFINITY` + 환경변수 | 하드 `JOB_OBJECT_LIMIT_JOB_MEMORY` + 종료 시 하위 프로세스 트리 일괄 정리 |
| **macOS** / 비-systemd Linux | 프로세스 그룹 큐 + RSS 감시기 | **소프트 제한 (동시 실행 큐 + 감시기)** | 워커 수 환경변수 | 소프트 RSS 감시기 (macOS는 커널 cgroup 미제공) |
| **NVIDIA GPU** (Linux / Windows) | `nvidia-smi` 실시간 여유 VRAM 검사 | **실시간 진입 게이트 + GPU별 감시기** | — | 상주 로컬 LLM VRAM 존중; 초과 작업만 차단 |

### 4. 원격 리눅스 오프로드, MCP, `caprun.toml`

<details>
<summary><b>원격 SSH 오프로드 · MCP 서버 · <code>caprun.toml</code> · 웹 UI 보안 설계 · 종료 코드 보기</b></summary>

#### 원격 리눅스 오프로드 (원격 설치 불필요)
첫 실행 시 단일 stdlib 워커(`Python >= 3.9`)를 SSH로 원자적 업로드하고 로컬 `.git`을 건드리지 않는 웜 슬롯(`.venv`, `target/`, `.pytest_cache/` 유지)에서 무거운 테스트·백테스트를 실행합니다.

```bash
caprun run -t ssh://my-linux-box --preset backtest --detach \
  --artifacts "reports/*.csv" -- python backtest.py
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id> -o ./pulled-reports
```
*(SSH 연결이 끊겨도 작업을 유지하려면 원격 리눅스에서 1회 실행: `loginctl enable-linger $(whoami)`)*

#### MCP 서버 (`run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)
```bash
claude mcp add caprun -- caprun mcp
# Codex / Gemini CLI / Cursor: command: caprun, args: ["mcp"]
```

#### 프로젝트별 설정 (`caprun.toml`)
```toml
default_target = "local"

[targets.box]
ssh = "ssh://my-linux-box"

[preset.test]
cpu = 4
mem = "8G"
timeout = "15m"

[env]
setup = "uv sync --frozen"
verify_import = "my_pkg"
passthrough = ["API_KEY"]

[shared.data]
path = "data"
local = "~/quant-data"
box = "/data/quant"
mode = "ro"
```

#### 웹 UI 보안 설계
- `127.0.0.1` 루프백 전용, 엄격한 `Host` / `Origin` / `Sec-Fetch-Site` 검증, 요청별 CSP nonce(인라인 스타일·스크립트 금지), `Referrer-Policy: no-referrer`, 포트별 256비트 `HttpOnly; SameSite=Strict` 세션 쿠키 + `X-Caprun-Token` 인증 강제.
- 비신뢰 레포 `caprun.toml`은 `CAPRUN_TRUST_REPO=1` 없이 `[targets]`·`[agents]`·`[shield]`·`env.passthrough`를 주입할 수 없습니다.
- 모든 제어 API는 엄격한 화이트리스트(동일 사용자 검증 코딩 에이전트 제어, allowlist 저장소 폴더 열기, Flow HTTP 어댑터 등)만 허용하며 기본값으로는 임의 셸 명령이나 OS/LLM 프로세스 종료를 제공하지 않습니다(`shell_caprun` Flow 노드는 `CAPRUN_ALLOW_FLOW_SHELL=1` 명시 옵트인 시에만 활성화되며, 상위 출력은 셸 치환 없이 `CAPRUN_PREV_OUTPUT` 환경변수로만 전달). `--read-only` 시 모든 변경 요청을 `405`로 차단합니다.

#### 종료 코드 (Exit Codes)
| 코드 | 의미 |
|---|---|
| `0` | 작업 성공, 또는 `--detach` 접수 완료 |
| `1..N` | 명령 비정상 종료 (`137`: OOM/VRAM 차단, `138`: 무한루프 차단, `124`: 시간 초과) |
| `2` | CLI 옵션, 설정, 프리셋 또는 스냅샷 검증 오류 |
| `69` | SSH 전송 또는 원격 호스트 연결 실패 |
| `75` | `--wait` 시간 초과 후에도 작업 실행 중 (`caprun wait <id>`로 이어서 대기) |

</details>

---

## 라이선스

MIT
