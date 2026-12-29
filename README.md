<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/caprun-lockup-dark.svg">
    <img src="assets/caprun-lockup-light.svg" alt="caprun — AI Workspace Organizer &amp; PC Speed Guard" width="460">
  </picture>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11%2B-3b82f6?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/dependencies-zero%20(stdlib)-10b981?style=flat-square" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/platforms-macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-6366f1?style=flat-square" alt="macOS Windows Linux">
  <img src="https://img.shields.io/badge/license-MIT-64748b?style=flat-square" alt="MIT License">
</p>

<p align="center">
  <b>English</b> &nbsp;&middot;&nbsp; <a href="README.ko.md">한국어 README</a>
</p>

<p align="center">
  <b>One calm dashboard to tame all your AI tools — see what's slowing down your PC, organize scattered AI projects, stop runaway freezes &amp; loop bills, and scan untrusted repos, local AI models &amp; IDE extensions.</b><br>
  Auto-detects Claude Code, Cursor, Codex, Gemini CLI, Windsurf, Trae, Antigravity, Ollama, LM Studio, ComfyUI &amp; more across macOS, Windows, and Linux. Free, local-only, zero external dependencies.
</p>

<p align="center">
  <img src="docs/img/dashboard.png" alt="caprun live AI workspace organizer and control tower dashboard" width="860">
</p>

---

## 1-Line Install (No Setup Needed)

Paste one line into Terminal (macOS/Linux) or PowerShell (Windows) — installs `caprun`, creates a 1-click desktop/Dock app icon, and opens the dashboard in your browser automatically. (No `sudo`/Admin required, zero third-party Python packages, runs 100% locally.)

### macOS & Linux
```bash
curl -fsSL https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.sh | sh
```

### Windows 10/11 (PowerShell)
```powershell
irm https://raw.githubusercontent.com/jamessmhong-droid/caprun/main/install.ps1 | iex
```

<details>
<summary><b>Developers: 10-second zero-install run via <code>uvx</code> or local clone</b></summary>

```bash
# Run straight from GitHub with zero install
uvx --from git+https://github.com/jamessmhong-droid/caprun caprun

# Permanent install + macOS Dock pin
uv tool install --python 3.12 git+https://github.com/jamessmhong-droid/caprun
caprun install-app --dock

# Local clone
git clone https://github.com/jamessmhong-droid/caprun.git && cd caprun && pip install -e .
```

</details>

---

## Why `caprun`?

Once you start installing AI tools (**Claude Code, Cursor, Windsurf, Codex, Gemini CLI, Antigravity, Ollama, LM Studio, ComfyUI, Hermes, Aider**), the same four headaches show up fast:

1. **"Why did my computer suddenly get so slow (and where did 50GB of disk space go)?"**
   - Idle AI sessions and background local models quietly hold gigabytes of RAM, GPU VRAM, and SSD cache.
   - `caprun`'s **PC Health Diagnosis** tells you in plain English what's slowing your machine down, lets you **Pause idle AI sessions in 1 click (keeping full chat context)** or close forgotten windows, and shows **Installed AI Tools & Model Cache Disk Space** (Ollama, HuggingFace, LM Studio, MLX, ComfyUI, uv/pip) with 1-click folder inspection.
2. **"I have 6 windows open and forgot which AI was working on what!"**
   - **Your AI Workspace** groups live AI sessions **by project folder**, lets you attach a **short personal note** to each project (e.g. `"Landing page redesign"`), shows `Working / Waiting for you / Idle`, and jumps straight to the exact Terminal/iTerm2 tab (`↗ Focus`) or project folder (`📁 Folder`) in 1 click.
3. **"I'm worried an AI loop will freeze my laptop or burn my API credits overnight."**
   - **Automatic Safety Switches** give you 3 plain-language guardrails out of the box:
     - **PC Freeze Guard**: Real per-job RAM/CPU/GPU caps so one heavy test/build never freezes your machine or kills sibling work.
     - **Loop & Bill Brake**: Detects identical command repeats, `A↔B` / `A→B→C` ping-pong cycles, **Edit Thrash (`A→B→A` file reverts)**, repeated error signatures, API bursts (`429`), and output floods — with opt-in **Safe Auto-Pause (`SIGSTOP` / Win32 suspend)** that stops spend without losing session context.
     - **Code, Model & Extension Security Scanner**: Pre-flight static scanning of downloaded repos (`caprun scan`), local AI models (GGUF/Ollama/HF/Pickle via `--models`), installed IDE extensions for spyware & wallet stealers (`--extensions`), and AI-generated code vulnerabilities (`--audit`).

---

## 🆕 What's New ([Full Changelog](CHANGELOG.md))

- **2026-12-29 · Opt-In Administrator Host Firewall (`caprun firewall`) & macOS LuLu Companion**:
  - **Transparent Permission Consent Guide (`--dry-run` & Web UI)**: Displays purpose, exact OS privileges, modified files/anchors, rule preview, and 1-command rollback (`caprun firewall disable`) before requesting `sudo`/UAC (Web UI never invokes elevation or asks for passwords).
  - **Isolated Per-OS Firewall Enforcement**: macOS (`/etc/hosts` sinkhole + isolated `com.caprun.shield` PF anchor + automatic `LuLu`/`Little Snitch` detection), Linux (isolated `inet caprun_shield` `nftables` table + `docker-lock` for `DOCKER-USER`), Windows (`CaprunShield` rules + native per-`.exe` `block-app`).
  - **macOS Per-GUI-App Companion**: Because macOS `pfctl` cannot filter arbitrary GUI apps by binary path, pair with the free open-source **LuLu** firewall (`brew install --cask lulu`) for per-app blocking (e.g. `Trae.app`); `caprun firewall status` detects it automatically.
- **2026-12-29 · Anti-Spyware, Anti-Sabotage & Sandbox Hardening**:
  - **IDE Extension Spyware Scanner (`caprun scan --extensions` & Web UI `🧩 Scan IDE Extensions`)**: Statically inspects VS Code, Cursor, Windsurf, Trae, and Antigravity extensions (up to 4 MiB bundled JS) for silent file-open Base64/`.env` exfil, hidden 0px iframes/tracking SDKs, wallet stealers, and known malicious IDs/C2 hosts + `Trae` app detection.
  - **Reverse SSH Tunnel & Crypto-Miner Defense**: Blocks `ssh -R`/`-D`/`-W`/`RemoteForward`/`DynamicForward`, `autossh -R`, `chisel`, `frpc`, and miners (`xmrig`/`stratum+tcp://`) in the Claude `PreToolUse` hook and detects them in the live watchdog (zero false positives on `ssh host "grep -R ..."` or `ssh -L`).
  - **Strict Allowlist (`--strict-allowlist`) & Host GPU Hiding (`--no-gpu`)**: Disables built-in default hosts (`github.com`, `pypi.org`, etc.) to allow ONLY explicitly configured hosts (enforced by monotonic DB policy floor), hides `CUDA`/`ROCm`/`HIP` for 0-GPU jobs, and adds crypto wallet paths (`~/.solana`, `~/.ethereum`, `~/.electrum`, Exodus/Ledger/MetaMask/Phantom) to the kernel vault.
  - **Static Code Security Audit (`caprun scan --audit`) & Anti-Sabotage Cross-Review Flow**: High-signal static audit for hardcoded secrets, auth bypass, disabled TLS, and SQL/command injection, plus a built-in `caprun Flow` template (**Local Coder → Cross-Family Security Audit → Static Audit Gate**).
- **2026-12-23 · Local AI Model Security Scanner (`caprun scan --models`)**: Seek-only static detection of GGUF `chat_template` poisoning, trailing-byte executables past the last tensor, Ollama manifests/blobs, HF `auto_map`, and Pickle opcodes.

```bash
# Static security scans for local AI models, installed IDE extensions, and generated code
caprun scan --models
caprun scan --extensions
caprun scan --audit ./my-project

# Air-gapped container sandbox or strict no-default-hosts allowlist + host GPU hiding
caprun run --isolate docker --net off -- pytest
caprun run --strict-allowlist --allow-host api.openai.com --no-gpu -- python agent.py

# (Opt-in · Admin) Host-wide spyware C2 / tracker / mining-port defense — always preview with --dry-run first
caprun firewall status
caprun firewall enable --dry-run
caprun firewall enable
caprun firewall disable
```

---

## 🌿 Simple Mode (Default) ↔ 🛠️ Advanced Mode

- **🌿 Simple Mode (Default)**: Clean workspace built for everyday AI users — ① **PC Speed & Health Diagnosis + 1-click idle cleanup**, ② **Project-grouped AI Workspace with Notes**, ③ **3 Automatic Safety Switches**, ④ **AI Pipeline & Auto Model Swap (Flow — switchable Step Card View ↔ ComfyUI-style Node Graph View with Active LLM Protection Locks)**, plus **Installed AI Tools & Model Storage**.
- **🛠️ Advanced Mode (1-click toggle in header)**: Unlocks the full power-user control tower — multi-machine SSH remote Linux GPU servers, live protected job queues & budget sliders, 6-detector Loop/Cost analytics, 4-layer Security Shield forensic feed, Docker/Podman/Bubblewrap air-gap isolation, and CLI command builder.
- Includes 1-click **English / 한국어** toggle.

---

## Everyday Commands

| Command | What it does |
|---|---|
| `caprun` | Open the live AI Workspace & Speed Guard in your browser (`http://127.0.0.1:7421`) |
| `caprun install-app` | Install a native 1-click app icon (macOS `~/Applications/caprun.app` + `--dock`, Windows Start Menu/`--desktop`, Linux `.desktop`) |
| `caprun scan [path] [--models\|--extensions\|--audit]` | Pre-flight scan of repos, local AI models (GGUF/Ollama/HF/Pickle), installed IDE extensions (VS Code/Cursor/Trae), and static code security audit (`--audit`) |
| `caprun setup` | 1-step wizard to connect Claude Code hook & save remote SSH machines |
| `caprun demo [-t target]` | Run the 5-second side-by-side OOM containment demo |
| `caprun guard [status\|demo\|policy]` | Inspect Est. API spend & loop risks, run 3s Loop/Burst demo, or configure Auto-Pause & caps |
| `caprun firewall [status\|enable\|disable\|block-app\|docker-lock]` | **(Opt-in · Admin)** Host-wide C2/tracker/mining-port firewall defense — prints **purpose, exact OS privilege, rule preview & rollback** before requesting `sudo`/UAC (`--dry-run` supported) |
| `caprun status [-w]` | Terminal view of live detected agents, resource bars, and protected jobs |
| `caprun run [--isolate docker\|bwrap] [--net allowlist\|off] [--strict-allowlist] [--no-gpu] -- <cmd>` | Run a command under CPU/RAM/GPU caps + Credential Vault Shield (with container isolation, strict allowlist, or host GPU hiding) |
| `caprun doctor [-t target]` | Check OS enforcement (cgroup v2 / Win32 Job Object / Seatbelt / Landlock / Docker / bwrap), RAM, GPUs |

---

## Deep Dive for Developers & Power Users

### 1. 6-Detector Loop/Cost Guard & 4-Layer Security Shield

<p align="center">
  <img src="docs/img/security-shield.png" alt="caprun Loop and API Cost Guard with Auto-Pause, Security Shield forensic block feed, and Local LLM servers" width="860">
</p>

```bash
# Inspect Est. API spend, active session loop risks, or run the 3-second Loop & API Burst demo
caprun guard
caprun guard demo

# Enable opt-in Safe Auto-Pause (freezes runaway sessions with SIGSTOP while keeping full context!)
caprun guard policy --auto-pause --session-usd 15 --hourly-usd 25 --max-repeat 6 --max-rpm 45
```
*(Est. API spend is computed locally from Claude Code / Codex transcript token usage using published list rates — no prompt text is ever stored or transmitted, and subscription plans show estimated API-equivalent burn.)*

| Layer | Default | What It Blocks / Traces |
|---|---|---|
| **1. Kernel Credential Vault** | **ON** (`--no-shield` to opt out) | Blocks reading & writing `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, crypto wallets (`~/.solana`, `~/.ethereum`, `~/.electrum`, `~/.bitcoin`, Exodus/Ledger/MetaMask/Phantom), `caprun` state/tokens, container sockets, macOS Keychain DB + `/usr/bin/security`, and browser Cookies/Login Data via **macOS Seatbelt** or **Linux Landlock LSM** (pure `ctypes`, fail-closed, no root), strips host API key env vars by default, and hides host GPUs (`CUDA`/`ROCm`/`HIP`) with `--no-gpu`. |
| **2. Egress Proxy + Secret DLP** | `monitor` (`--net allowlist` / `--strict-allowlist` / `--net off`) | Default `monitor` blocks known exfil/webhook/tunnel sinks (`webhook.site`, `pastebin`, `ngrok`, plain-HTTP Discord webhooks, Telegram bots), host loopback/IMDS SSRF (`127.0.0.1`, `169.254.169.254`), and provider-mismatched API keys or private keys in outbound plain HTTP while allowing normal Cloud AI APIs. `--net allowlist` restricts traffic to allowed domains + kernel raw-TCP lockdown on macOS Seatbelt and Linux Landlock v4+ (add `--strict-allowlist` to disable default hosts like `github.com`/`pypi.org` and allow ONLY explicitly configured hosts). `--net off` disables outbound IP networking. |
| **3. Live Watchdog & PreToolUse Hook** | **ON** | Watches child processes of live AI agents across macOS (`lsof`), Linux (`/proc/net/tcp`), and Windows (`GetExtendedTcpTable`), including `ssh -R`/`-D`/`-W` reverse tunnels, crypto miners (`xmrig`/Stratum), and wallet reads. The Claude Code `PreToolUse` Bash hook blocks secret/wallet theft, `ssh -R`/`-D`/`RemoteForward` tunnels, crypto miners, and `curl \| bash` **before execution** (including inside heredocs) and stops identical retries, `A↔B` ping-pong cycles, Edit Thrash reverts, and repeated error loops. |
| **4. Pre-Flight Scanner & Strong Isolation** | On-demand (`caprun scan`, `--isolate`) | `caprun scan <dir>` catches `package.json` install hooks, `.vscode/tasks.json` `folderOpen`, `.git/hooks` & `.git/config` exec keys, `.claude/settings.json` hooks, `.mcp.json`, `setup.py` exec, and invisible Unicode / HTML prompt injections. Add `--models` for GGUF/Ollama/HF/Pickle model malware, `--extensions` for VS Code/Cursor/Windsurf/Trae spyware & wallet stealers, and `--audit` for static anti-sabotage code auditing (hardcoded secrets, auth bypass, disabled TLS, SQLi/CMDi; paired with a built-in Cross-Model Security Review Flow template). Add **`--isolate docker\|podman\|bwrap\|auto`** for ephemeral read-only, `--cap-drop ALL`, `--pull never`, `--network none` sandboxes. |

### 2. What `caprun` Does NOT Stop (Honest Boundaries)

`caprun` runs by default as a **rootless sandbox & shield** rather than an antivirus/EDR (opt-in host-wide C2, tracker, and mining-port blocking is available separately via `caprun firewall enable`):
- **macOS per-GUI-app outbound filtering**: macOS `pfctl` cannot filter arbitrary `.app` bundles by binary path. Use `caprun firewall enable` for host-wide domain/C2-IP/mining-port blocking and pair with an Apple-notarized Network Extension such as free **LuLu** (`brew install --cask lulu`) or **Little Snitch** for per-GUI-app rules.
- **Host-mode Shield vs. `--isolate` containment**: Host-mode macOS Seatbelt and Linux Landlock act as a practical guard against accidental/opportunistic credential reads and raw TCP bypasses, but host-mode processes can still reach non-TCP host IPC (e.g. macOS Mach/XPC, Linux D-Bus, UDP/DNS if `unshare --net` is unavailable). **For truly untrusted repos or binaries, use `--isolate docker` (default `--net off` = `--network none` air-gap), `--isolate bwrap`, or a dedicated VM (Firecracker / Lima / OrbStack).**
- **Docker `--net allowlist|monitor` uses the default bridge**: When overriding `--isolate docker`'s air-gap default with `--net allowlist` or `--net monitor`, proxy-aware clients are filtered by `caprun`'s authenticated DLP proxy, but raw sockets inside the Docker bridge are not blocked by host iptables.
- **Encrypted HTTPS exfiltration to allowlisted domains**: `caprun` never installs a TLS MITM cert, so encrypted payloads sent to an allowlisted domain aren't decrypted. Use `--net off` for untrusted code that needs zero internet access.
- **Forensic attribution scope**: Proxy blocks and `PreToolUse` hook blocks are captured directly; Layer 1 kernel `EPERM`/`EACCES` denials are attributed from job stdout/stderr output.
- **Compromise outside `caprun` / OS & kernel exploits**: Already-infected host malware, kernel/container escapes, commands run outside `caprun`, or sub-second unmanaged scripts between 1–2s watchdog polls are out of scope.
- **Windows non-admin raw socket bypass**: Windows has no rootless kernel FS/net sandbox like Seatbelt or Landlock, so host-mode relies on proxy env enforcement + Win32 TCP monitoring (use `--isolate docker` with Docker Desktop for strong isolation).

### 3. How OS Resource Enforcement Works

| Platform | Mechanism | Enforcement | CPU Pinning | Memory Cap |
|---|---|---|---|---|
| **Linux** (user systemd + cgroup v2) | Rootless `systemd-run --user` | **Hard (kernel cgroup v2)** | `sched_setaffinity` + worker env | Hard `MemoryMax` + `MemorySwapMax=0` (survives SSH drop with `linger`) |
| **Windows 10/11** (native, no admin) | Win32 Job Objects (`ctypes`) | **Hard (Win32 Job Object)** | `JOB_OBJECT_LIMIT_AFFINITY` + env | Hard `JOB_OBJECT_LIMIT_JOB_MEMORY` + kill-on-close process-tree cleanup |
| **macOS** / non-systemd Linux | Process-group queue + watchdog | **Soft (queue + RSS watchdog)** | Worker count env vars | Soft RSS watchdog (3-tick; macOS has no kernel cgroups) |
| **NVIDIA GPU** (Linux / Windows) | `nvidia-smi` live free VRAM gate | **Live gate + per-GPU watchdog** | — | Respects resident local LLMs (`external` VRAM); stops only offending job |

### 4. Remote Linux Offload, MCP, `caprun.toml` & Security Model

<details>
<summary><b>Expand Remote SSH Offload, MCP Server, <code>caprun.toml</code>, UI Security Model &amp; Exit Codes</b></summary>

#### Zero-Install Remote Linux Offload
Uploads a single stdlib worker (`Python >= 3.9`) over SSH on first use and syncs your repo via shadow `GIT_DIR` into reusable warm slots so `.venv`, `target/`, and `.pytest_cache/` stay hot:

```bash
caprun run -t ssh://my-linux-box --preset backtest --detach \
  --artifacts "reports/*.csv" -- python backtest.py
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id> -o ./pulled-reports
```
*(Enable linger once on the remote Linux box: `loginctl enable-linger $(whoami)`.)*

#### MCP Server (`run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)
```bash
claude mcp add caprun -- caprun mcp
# Any MCP client (Codex, Gemini CLI, Cursor): command: caprun, args: ["mcp"]
```

#### Per-Repo Config (`caprun.toml`)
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

#### UI Security Model
- Binds strictly to `127.0.0.1` with strict `Host`, `Origin`, and `Sec-Fetch-Site` validation, per-request CSP nonces (`default-src 'self'`, `frame-ancestors 'none'`, `form-action 'none'`), `Referrer-Policy: no-referrer`, and mandatory 256-bit port-scoped `HttpOnly; SameSite=Strict` session cookie / `X-Caprun-Token` auth on all routes.
- Untrusted repository `caprun.toml` files cannot inject `[targets]`, `[agents]`, `[shield]` overrides, or forward `env.passthrough` secrets unless `CAPRUN_TRUST_REPO=1`.
- Interactive controls are strictly allowlisted (never arbitrary commands or OS/LLM process termination by default; `shell_caprun` Flow nodes require explicit `CAPRUN_ALLOW_FLOW_SHELL=1` opt-in and receive upstream data only via `CAPRUN_PREV_OUTPUT` env var; storage folder opener only accepts static allowlisted keys). Pass `caprun ui --read-only` to disable all mutations (`405`).

#### Exit Codes
| Code | Meaning |
|---|---|
| `0` | Job succeeded, or explicit `--detach` accepted |
| `1..N` | Command exited non-zero (`137` on OOM/VRAM kill, `138` on Loop Guard stop, `124` on timeout) |
| `2` | CLI usage, config, preset, or snapshot validation error |
| `69` | Transport / SSH / remote host unavailable |
| `75` | Job still active after `--wait` or `wait --timeout` (run `caprun wait <id>`) |

</details>

---

## License

MIT
