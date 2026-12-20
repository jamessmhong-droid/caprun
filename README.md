<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/caprun-lockup-dark.svg">
    <img src="assets/caprun-lockup-light.svg" alt="caprun — AI Agent Control Tower &amp; Seatbelt" width="460">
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
  <b>Activity Monitor, OOM Seatbelt, Security Shield &amp; Loop/Cost Guard for AI Coding Agents.</b><br>
  Auto-detects every coding agent &amp; local LLM across your Mac, Windows PC, and remote Linux GPUs — stops runaway memory spikes, blocks credential/API key theft, and catches infinite retry loops &amp; API cost spikes with safe context-preserving Pause. Zero external dependencies.
</p>

<p align="center">
  <img src="docs/img/dashboard.png" alt="caprun live AI agent control tower dashboard showing protected Docker/bwrap jobs, auto-detected agents, and multi-machine CPU/RAM/GPU bars" width="860">
</p>

---

## Quick Start (10 Seconds)

Run straight from GitHub with [`uvx`](https://docs.astral.sh/uv/) (zero setup, zero third-party packages):

```bash
uvx --from git+https://github.com/jamessmhong-droid/caprun caprun
```

Or install permanently (`caprun` + optional 1-click desktop/Dock app):

```bash
uv tool install --python 3.12 git+https://github.com/jamessmhong-droid/caprun
# or from a local clone:
# git clone https://github.com/jamessmhong-droid/caprun.git && cd caprun && pip install -e .

caprun                # Open live local control tower (http://127.0.0.1:7421, EN / 한국어)
caprun demo           # Watch a 5-second runaway OOM blocked while sibling agent finishes
caprun guard demo     # Watch a 3-second infinite retry loop & LLM API burst (429) stopped
caprun shield demo    # Watch simulated ~/.ssh read & API key exfil blocked with PID trace
caprun setup          # 1-step wizard: wire Claude Code hook & save remote SSH machines
caprun install-app    # Install native macOS app (--dock), Windows Start Menu, or Linux .desktop
```

---

## Why `caprun`?

Running 3–6 coding agents at once (**Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, OpenCode, OpenClaw, Pi, Grok, Hermes, Aider**) breaks down in three predictable ways:

1. **Tab blindness** — Clicking through 6 terminal windows to see which agent is working, idle for 2 hours, or stuck on a child process.
2. **Resource collisions & OOM freezes** — Two agents run `pytest`, a build, or a backtest simultaneously and fight over CPU/RAM/GPU (or collide with local **Ollama / vLLM / llama.cpp / SGLang / LM Studio / MLX / Basalt / ComfyUI** servers), freezing your laptop or killing another agent's 3-hour job.
3. **Supply-chain & prompt-injection leaks** — An untrusted GitHub repo, `setup.py` / `postinstall` script, or prompt-injected tool tries to read `~/.ssh` / `~/.aws` / `.env` or exfiltrate your API keys.

`caprun` fixes all three from a single loopback web board (`127.0.0.1`) and CLI:

| Area | What you get out of the box |
|---|---|
| **Live Control Tower** | Zero-config detection of coding agents & local LLM servers across **macOS, Windows 10/11, and SSH Linux boxes** — project folder, session uptime, filter/sort, 1-click native Terminal/iTerm2 tab jump (`↗ Focus`), `📁 Folder` opener, `+ New Agent` launcher, desktop alerts, and direct controls (`Pause/Resume`, `Stop Child`, `Queue Pause`, `Budget`, `Retry +RAM`). |
| **OOM & GPU Seatbelt** | Real per-job CPU/RAM/GPU caps (**Linux rootless cgroup v2**, **Windows Win32 Job Objects**, **macOS POSIX watchdog**, **NVIDIA VRAM gate**). When one job spikes memory, only that job stops — sibling agents and resident local LLMs stay untouched. |
| **Security Shield & Isolation** | 4-layer defense (**macOS Seatbelt / Linux Landlock credential vault**, **Egress Proxy + Secret DLP**, **Live Watchdog + Claude `PreToolUse` hook**, **pre-flight `caprun scan`**) plus 1-flag **`--isolate docker\|podman\|bwrap`** air-gapped sandboxes. |
| **Loop & API Cost Guard** | Catches overnight infinite retry loops & model ping-pong across 6 detectors: **`PreToolUse` identical-command & `A↔B` / `A→B→C` cycle brake**, **Edit Thrash (`A→B→A` file revert oscillation)**, **repeated error signature detector** (even across different commands), **Egress Proxy LLM API burst limiter** (`429`, default 45 req/min), **managed-job output-flood killer** (`loop_stopped`, exit 138), and **local session Est. API spend tracking** with opt-in **Safe Auto-Pause (`SIGSTOP` / Win32 suspend)** that freezes burn without losing session context. |
| **Zero-Install Linux Offload** | Offload heavy tests/backtests over SSH with zero remote install — uploads a single stdlib worker (`Python >= 3.9`) and syncs your repo via shadow `GIT_DIR` into warm slots so `.venv`, `target/`, and `.pytest_cache/` stay hot. |

---

## Loop/Cost Guard, Security Shield & OOM Containment

Every runaway retry loop, LLM API burst (`429`), blocked credential read, webhook sink, API key leak, and OOM kill is traced with exact attribution (**agent, process name, PID, redacted command, target path/host**) inside the live board:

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
| **1. Kernel Credential Vault** | **ON** (`--no-shield` to opt out) | Blocks reading & writing `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.claude`, `~/.codex`, `~/.gemini`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, `caprun` state/tokens, container sockets, macOS Keychain DB + `/usr/bin/security`, and browser Cookies/Login Data via **macOS Seatbelt** or **Linux Landlock LSM** (pure `ctypes`, fail-closed, no root), plus strips host API key env vars by default (including ignoring untrusted repo `env.passthrough`). *(Blocking `~/.docker`/`~/.kube`/`~/.npmrc` disables those CLIs inside shielded jobs; pass `--no-shield` when intentionally running them.)* |
| **2. Egress Proxy + Secret DLP** | `monitor` (options: `--net allowlist` / `--net off`) | Default `monitor` blocks known exfil/webhook/tunnel sinks (`webhook.site`, `pastebin`, `ngrok`, plain-HTTP Discord webhooks, Telegram bots), host loopback/IMDS SSRF (`127.0.0.1`, `169.254.169.254`), and provider-mismatched API keys or private keys in outbound plain HTTP (including chunked bodies) while allowing normal Cloud AI APIs. `--net allowlist` restricts proxy traffic to allowed domains + kernel raw-TCP lockdown on macOS Seatbelt and Linux Landlock v4+ (including `bwrap`). `--net off` disables outbound IP networking (or `--network none` / `--unshare-net` under `--isolate`). |
| **3. Live Watchdog & PreToolUse Hook** | **ON** | Watches child processes of live AI agents across macOS (`lsof`), Linux (`/proc/net/tcp`), and Windows (`GetExtendedTcpTable`) without spamming alerts for normal Cloud LLM APIs. The Claude Code `PreToolUse` Bash hook blocks secret-theft & `curl \| bash` commands **before execution** (including inside heredocs) and logs redacted attempts to the dashboard. |
| **4. Pre-Flight Scanner & Strong Isolation** | On-demand (`caprun scan`, `--isolate`) | `caprun scan <dir>` catches `package.json` install hooks, `.vscode/tasks.json` `folderOpen`, `.git/hooks` & `.git/config` exec keys, `.claude/settings.json` hooks, `.mcp.json`, `setup.py` exec, and invisible Unicode / HTML prompt injections before you run anything. For untrusted repos, add **`--isolate docker`** (or `podman` / Linux rootless **`bwrap`** / `auto`) to run inside an ephemeral read-only, `--cap-drop ALL`, `--pull never`, `--network none` sandbox with zero host `$HOME` mounted and warm-slot `.git` stored outside the workspace. |

```bash
# Scan an untrusted cloned GitHub repo BEFORE running it
caprun scan ./some-github-repo

# Run an untrusted repo in an air-gapped Docker container (default --net off) or rootless Linux bwrap
caprun run --isolate docker -- python3 untrusted.py
caprun run --isolate bwrap -- python3 untrusted.py

# Linux: bwrap namespace isolation + Landlock v4+ kernel TCP allowlist
caprun run --isolate bwrap --net allowlist -- pytest -q

# Toggle default network shield policy or watch the 5-second live Shield Demo
caprun shield demo
caprun shield policy --net allowlist
```

### What `caprun` Does NOT Stop (Honest Boundaries)

`caprun` is **not an antivirus, EDR, or full host firewall**:
- **Host-mode Shield vs. `--isolate` containment**: Host-mode macOS Seatbelt and Linux Landlock act as a practical guard against accidental/opportunistic credential reads and raw TCP bypasses, but host-mode processes can still reach non-TCP host IPC (e.g. macOS Mach/XPC, Linux D-Bus, UDP/DNS if `unshare --net` is unavailable). **For truly untrusted repos or binaries, use `--isolate docker` (default `--net off` = `--network none` air-gap), `--isolate bwrap`, or a dedicated VM (Firecracker / Lima / OrbStack).**
- **Docker `--net allowlist|monitor` uses the default bridge**: When you explicitly override `--isolate docker`'s air-gap default with `--net allowlist` or `--net monitor`, proxy-aware clients are filtered by `caprun`'s authenticated DLP proxy, but raw sockets inside the Docker bridge are not blocked by host iptables. Use default `--net off` (`--network none`) for true Docker network air-gap, or `--isolate bwrap --net allowlist` on Linux (Landlock v4+).
- **Encrypted HTTPS exfiltration to allowlisted domains**: Under `--net allowlist`, the default allowlist includes developer services (`github.com`, `pypi.org`, `huggingface.co`, Cloud AI APIs). Malicious code could still hide data inside encrypted TLS requests to an attacker's account on an allowlisted host (and in `monitor` mode, HTTPS `CONNECT discord.com:443` only exposes hostname, not webhook path — `caprun` never installs a TLS MITM cert). Use `--net off` for untrusted code that needs zero internet access.
- **Forensic attribution scope**: Proxy blocks and `PreToolUse` hook blocks are captured directly; Layer 1 kernel `EPERM`/`EACCES` denials are attributed from job stdout/stderr output (silent probes that swallow errors leave no kernel log row).
- **Compromise outside `caprun` / OS & kernel exploits**: Already-infected host malware, kernel/container escapes, commands run outside `caprun`, or sub-second unmanaged scripts between 1–2s watchdog polls are out of scope.
- **Windows non-admin raw socket bypass**: Windows has no rootless kernel FS/net sandbox like Seatbelt or Landlock, so host-mode relies on proxy env enforcement + Win32 TCP monitoring (use `--isolate docker` with Docker Desktop for strong isolation).

---

## How OS Resource Enforcement Works

| Platform | Mechanism | Enforcement | CPU Pinning | Memory Cap |
|---|---|---|---|---|
| **Linux** (user systemd + cgroup v2) | Rootless `systemd-run --user` | **Hard (kernel cgroup v2)** | `sched_setaffinity` + worker env | Hard `MemoryMax` + `MemorySwapMax=0` (survives SSH drop with `linger`) |
| **Windows 10/11** (native, no admin) | Win32 Job Objects (`ctypes`) | **Hard (Win32 Job Object)** | `JOB_OBJECT_LIMIT_AFFINITY` + env | Hard `JOB_OBJECT_LIMIT_JOB_MEMORY` + kill-on-close process-tree cleanup |
| **macOS** / non-systemd Linux | Process-group queue + watchdog | **Soft (queue + RSS watchdog)** | Worker count env vars | Soft RSS watchdog (3-tick; macOS has no kernel cgroups) |
| **NVIDIA GPU** (Linux / Windows) | `nvidia-smi` live free VRAM gate | **Live gate + per-GPU watchdog** | — | Respects resident local LLMs (`external` VRAM); stops only offending job |

---

## Everyday Commands

| Command | What it does |
|---|---|
| `caprun` | Open the live AI Agent Control Tower in your browser (`127.0.0.1:7421`) |
| `caprun demo [-t target]` | Run the 5-second side-by-side OOM containment demo |
| `caprun guard [status\|demo\|policy]` | Inspect Est. API spend & loop risks, run 3s Loop/Burst demo, or configure Auto-Pause & caps |
| `caprun shield [status\|demo\|policy]` | Inspect forensic security audit log, run 5s Shield Demo, or switch `monitor`/`allowlist`/`off` |
| `caprun scan [path]` | Pre-flight scan of a folder/repo for install hooks, secret theft, & hidden prompt injections |
| `caprun setup` | 1-step wizard to connect Claude Code hook & save remote SSH machines |
| `caprun install-app` | Install a native 1-click app icon (macOS `~/Applications/caprun.app` + optional `--dock`, Windows Start Menu shortcut, Linux `.desktop`) |
| `caprun status [-w]` | Terminal view of live detected agents, resource bars, and protected jobs |
| `caprun run [--isolate docker\|bwrap] [--net allowlist\|off] -- <cmd>` | Run a command under CPU/RAM/GPU caps + Credential Vault Shield (or container sandbox) |
| `caprun doctor [-t target]` | Check OS enforcement (cgroup v2 / Win32 Job Object / Seatbelt / Landlock / Docker / bwrap), RAM, GPUs |

---

## Advanced: Remote Linux Offload, Warm Slots & MCP

### Offload Heavy Tests/Backtests to a Linux Box (Zero Remote Install)

No daemon or package installation is needed on the remote Linux server — `caprun` atomically uploads its single-file stdlib worker (`>=3.9`) over SSH on first use and syncs your repo non-destructively (via a shadow `GIT_DIR`, never mutating `.git`) into reusable warm slots so `.venv`, `target/`, and `.pytest_cache/` stay hot.

```bash
# Run a heavy backtest on your Linux workstation (returns immediately with --detach)
caprun run -t ssh://my-linux-box --preset backtest --detach \
  --artifacts "reports/*.csv" -- python backtest.py

# Follow up without repeating -t (caprun remembers each job_id's target!)
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id> -o ./pulled-reports
```
*(Enable linger once on the remote Linux box so detached jobs survive SSH disconnects: `loginctl enable-linger $(whoami)`.)*

### MCP Server (`run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)

```bash
# Claude Code
claude mcp add caprun -- caprun mcp

# Any MCP client (Codex, Gemini CLI, Cursor)
# command: caprun   args: ["mcp"]
```
- `cancel_job` enforces session ownership and never exposes `--force` to agents.
- Matches both `Content-Length` and newline-delimited JSON-RPC stdio framing.

### Per-Repo Config (`caprun.toml`)

Run `caprun init` to customize presets, environment setup, or shared read-only datasets:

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
verify_import = "my_pkg"        # fails if editable install leaks outside warm slot
passthrough = ["API_KEY"]       # forwarded via stdin only; never written to SQLite/logs/UI

[shared.data]
path = "data"                   # symlink (POSIX) or junction (Windows) inside each slot
local = "~/quant-data"
box = "/data/quant"
mode = "ro"                     # "ro" or "exclusive"

# Optional: register any custom coding agent for live auto-detection
# [agents.myagent]
# match = "my-cli-agent"
# label = "My Agent"
```

### UI Security Model

- Binds strictly to `127.0.0.1` with strict `Host`, `Origin`, and `Sec-Fetch-Site` validation, per-request CSP nonces (`default-src 'self'`, `frame-ancestors 'none'`, `form-action 'none'`), `Referrer-Policy: no-referrer`, and **mandatory 256-bit port-scoped `HttpOnly; SameSite=Strict` session cookie / `X-Caprun-Token` authentication on all routes** (blocking other local users on shared hosts; the Dock icon and `caprun ui` exchange `?token=...` once automatically).
- Untrusted repository `caprun.toml` files cannot inject `[targets]`, `[agents]`, `[shield]` overrides, or forward `env.passthrough` secrets (locally or over SSH) unless `CAPRUN_TRUST_REPO=1`.
- Interactive controls are strictly allowlisted (Stop/Retry managed job, Queue Pause, Budget ceiling, Pause/Resume/Stop-Child/End verified same-user coding agents, Shield policy/demo/repo scan, Claude hook toggle, validated SSH target add/remove, finished-log cleanup, and fixed demos — never arbitrary commands or OS/LLM processes).
- Pass `caprun ui --read-only` to disable all mutations, directory browsing, and `POST` endpoints (`405`).

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Job succeeded, or explicit `--detach` accepted |
| `1..N` | Command exited non-zero (`137` on OOM/VRAM kill, `138` on Loop Guard stop, `124` on timeout) |
| `2` | CLI usage, config, preset, or snapshot validation error |
| `69` | Transport / SSH / remote host unavailable |
| `75` | Job still active after `--wait` or `wait --timeout` (run `caprun wait <id>`) |

---

## License

MIT
