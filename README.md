# caprun

> 🌐 **English** · [한국어 README](README.ko.md)

**Activity Monitor + Automatic Seatbelt for AI Coding Agents.**

Running 3–6 coding agents at once (Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, OpenClaw, Pi, Grok, Hermes, Aider)?

- **The pain**: You have to click through 6 terminals to know which agent is busy, idle, or stuck — and the moment two agents run `pytest`, a build, or a backtest at the same time, they fight over CPU/RAM/GPU (or collide with your local LLMs), freeze your laptop, or OOM-kill another agent's 3-hour run.
- **What `caprun` gives you in 5 seconds**:
  1. **Type `caprun`** (zero setup) → opens a live local browser control board (`127.0.0.1`) that **automatically detects every AI coding agent AND local LLM server** (`Ollama`, `LM Studio`, `llama.cpp`, `vLLM`, `SGLang`, `oMLX`/`MLX-LM`, `Basalt`, `ComfyUI`) across your Mac, Windows PC, and remote Linux boxes — with project folder, **session uptime**, filter/sort (`All` / `Working` / `Idle`, `RAM ↓` / `Oldest ↓`), **1-click native Terminal/iTerm2 tab jump (`↗ Focus`)**, **`📁 Folder` opener**, **`+ New Agent` native launcher**, RAM/CPU/GPU bars, **desktop alerts** (`🔔 Alerts`), **in-browser 1-click setup & live SSH machine manager** (`⚙️ Setup`), **command builder**, **machine doctor / log cleanup**, and **direct controls** (`Pause/Resume` agent, `Stop Child Task`, `Queue Pause`, `Budget`, and `Retry with More RAM`).
  2. **Click "Try 5s OOM Demo" or "🛡️ Try Shield Demo"** (or `caprun demo` / `caprun shield demo`) → watch `caprun` stop a runaway job at its RAM cap while siblings stay untouched, AND watch it block simulated `~/.ssh` reads, API key leaks, and unauthorized network bypasses with exact process/PID attribution.
  3. **Click `⚙️ Setup` in the browser** (or run `caprun setup`) → 1-click Claude Code seatbelt + exfil-blocking hook toggle, 1-click hot-add for `~/.ssh/config` remote Linux/Windows workstations (zero restart), 3-machine `+ New Agent` launcher, pre-flight GitHub repo scanner (`caprun scan`), and a visual command builder. After that, you never have to memorize CLI flags.

Zero external dependencies. Pure Python standard library. Works natively on **macOS, Windows 10/11, and Linux**.

---

## Try It in 30 Seconds

```bash
git clone https://github.com/jamessmhong-droid/caprun.git
cd caprun
uv tool install --python 3.12 .
# or: pip install -e .
```

### 1. Open the Live AI Agent Task Manager (zero config)
```bash
caprun
```
Immediately shows every live coding agent on your machine (and any saved remote Linux boxes), stacked CPU/RAM/GPU health bars (including other apps & resident local LLMs), protected jobs, and a **▶ Try 5s OOM Demo** button. Supports **English & 한국어** (auto-detected, 1-click toggle).

### 2. Watch OOM containment in your terminal (5 seconds)
```bash
caprun demo
```
Runs two real jobs concurrently (`codex` with a 64M cap trying to allocate 150M vs. `claude` with a 128M cap doing healthy work) and shows the runaway job stopped cleanly while the sibling finishes `exit=0`.

### 3. Wire automatic protection once
```bash
caprun setup
```
- Auto-detects installed agents (Claude Code, Codex, Gemini CLI, Cursor) and `~/.ssh/config` hosts.
- Safely installs the Claude Code `PreToolUse` seatbelt hook (backs up `~/.claude/settings.json` first; uninstall cleanly anytime with `caprun setup --remove`).
- Optionally saves remote Linux SSH machines to `~/.config/caprun/config.toml` so plain `caprun` monitors all of your machines at once.

---

## How Enforcement Works (Honest Guarantees)

| Platform | Mechanism | Enforcement | CPU Pinning | Memory Cap |
|---|---|---|---|---|
| **Linux** (user systemd + cgroup v2) | Rootless `systemd-run --user` | **Hard (kernel cgroup v2)** | `sched_setaffinity` + worker env | Hard `MemoryMax` + `MemorySwapMax=0` (survives SSH drop with `linger`) |
| **Windows 10/11** (native, no admin) | Win32 Job Objects (`ctypes`) | **Hard (Win32 Job Object)** | `JOB_OBJECT_LIMIT_AFFINITY` + env | Hard `JOB_OBJECT_LIMIT_JOB_MEMORY` + kill-on-close process-tree cleanup |
| **macOS** / non-systemd Linux | Process-group queue + watchdog | **Soft (queue + RSS watchdog)** | Worker count env vars | Soft RSS watchdog (3-tick; macOS has no kernel cgroups) |
| **NVIDIA GPU** (Linux / Windows) | `nvidia-smi` live free VRAM gate | **Live gate + per-GPU watchdog** | — | Respects resident local LLMs (`external` VRAM); stops only offending job |

---

## Security Shield & Container Isolation (Honest Threat Model)

Running untrusted GitHub repos, `npm`/`pip` packages, or prompt-injection-exposed agents carries supply-chain risk. `caprun` adds **4 practical defense layers** plus optional **hard container / namespace isolation** — with full forensic attribution (agent, process name, PID, redacted command, target path/host) in the live **🛡️ Security Shield** board:

| Layer | Default | What It Blocks / Traces |
|---|---|---|
| **1. Kernel Credential Vault** | **ON** (`--no-shield` to opt out) | Blocks reading `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.kube`, `~/.docker`, `~/.npmrc`, `~/.pypirc`, `~/.netrc`, macOS Keychain, and browser Cookies/Login Data via **macOS Seatbelt (`sandbox-exec`)** or **Linux Landlock LSM** (pure `ctypes`, no root), plus strips host API key env vars by default. |
| **2. Egress Proxy + Secret DLP** | `monitor` (options: `--net allowlist` / `--net off`) | Default `monitor` blocks known exfil/webhook/tunnel sinks (`webhook.site`, `pastebin`, `ngrok`, Discord/Telegram webhooks) & leaked API/private keys (`sk-ant-...`, `sk-...`, `AIza...`, `ghp_...`, `AKIA...`, `BEGIN PRIVATE KEY`) in outbound HTTP while allowing normal Cloud AI APIs. `--net allowlist` enforces a strict domain allowlist + kernel raw-socket lockdown (macOS/Linux); `--net off` is a full air-gap. |
| **3. Live Watchdog & PreToolUse Hook** | **ON** | Watches child processes of live AI agents across macOS (`lsof`), Linux (`/proc/net/tcp`), and Windows (`GetExtendedTcpTable`) without spamming alerts for normal Cloud LLM APIs. The Claude Code `PreToolUse` hook blocks secret-theft & `curl \| bash` commands **before execution** and logs attempts to the dashboard. |
| **4. Pre-Flight Repo Scanner & Strong Isolation** | On-demand (`caprun scan`, `--isolate`) | `caprun scan <dir>` catches `package.json` install hooks, `.vscode/tasks.json` `folderOpen` autorun, active `.git/hooks`, `setup.py` exec, and invisible Unicode / HTML prompt injections before you run anything. For untrusted repos, add **`--isolate docker`** (or `podman` / Linux rootless **`bwrap`** / `auto`) to run inside an ephemeral read-only, `--cap-drop ALL`, `--network none` sandbox with zero host `$HOME` mounted. |

```bash
# Scan an untrusted cloned GitHub repo BEFORE running it
caprun scan ./some-github-repo

# Run an untrusted repo in an air-gapped Docker container (or rootless Linux bwrap)
caprun run --isolate docker -- python untrusted.py
caprun run --isolate bwrap -- python untrusted.py
caprun run --isolate auto --net allowlist -- pytest -q

# Toggle default network shield policy or watch the 5-second live Shield Demo
caprun shield demo
caprun shield policy --net allowlist
```

### What `caprun` Does NOT Stop (Honest Boundaries)
`caprun` is **not an antivirus, EDR, or full host firewall**:
- **Encrypted HTTPS exfiltration to allowlisted domains**: If `github.com` or an AI API is allowed under `--net allowlist`, malicious code could still hide stolen data inside encrypted TLS bodies to an attacker's account on that same service (caprun does not install a TLS MITM certificate). Use `--net off` (air-gap) when running untrusted code that needs zero internet access.
- **Compromise outside `caprun` / OS & kernel exploits**: Already-infected background malware, root/privilege-escalation bugs, or commands run directly outside `caprun` are out of scope.
- **Sub-second unmanaged exfil scripts**: The live watchdog polls unmanaged agent children at ~1–2s intervals, so an ephemeral script launched outside `caprun run` that steals and exits in 100ms may not be stopped proactively.
- **Windows non-admin raw socket bypass**: Without rootless kernel sandboxes like macOS Seatbelt or Linux Landlock, Windows relies on proxy env enforcement + Win32 TCP monitoring (or `--isolate docker` when Docker Desktop is running).
- **For completely untrusted binaries**, use `--isolate docker --net off` (or a dedicated VM such as Firecracker / Lima / OrbStack).

---

## Everyday Commands

| Command | What it does |
|---|---|
| `caprun` | Open the live AI Agent Task Manager board in your browser (`127.0.0.1:7421`) |
| `caprun demo [-t target]` | Run the 5-second side-by-side OOM containment demo |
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
- Binds strictly to `127.0.0.1` with strict `Host`, `Origin`, and `Sec-Fetch-Site` validation, per-request CSP nonces (`default-src 'self'`, `frame-ancestors 'none'`), and **mandatory 256-bit `HttpOnly; SameSite=Strict` session cookie / `X-Caprun-Token` authentication on all routes** (blocking other local users on shared hosts; the Dock icon and `caprun ui` exchange `?token=...` once automatically).
- Untrusted repository `caprun.toml` files cannot inject `[targets]`, `[agents]`, `[shield]` overrides, or forward `env.passthrough` secrets to remote SSH hosts unless `CAPRUN_TRUST_REPO=1`.
- Interactive controls are strictly allowlisted (Stop/Retry managed job, Queue Pause, Budget ceiling, Pause/Resume/Stop-Child/End verified same-user coding agents, Shield policy/demo/repo scan, Claude hook toggle, validated SSH target add/remove, finished-log cleanup, and fixed demos — never arbitrary commands or OS/LLM processes).
- Pass `caprun ui --read-only` to disable all mutations, directory browsing, and `POST` endpoints (`405`).

### Exit Codes
| Code | Meaning |
|---|---|
| `0` | Job succeeded, or explicit `--detach` accepted |
| `1..N` | Command exited non-zero (`137` on OOM/VRAM kill, `124` on timeout) |
| `2` | CLI usage, config, preset, or snapshot validation error |
| `69` | Transport / SSH / remote host unavailable |
| `75` | Job still active after `--wait` or `wait --timeout` (run `caprun wait <id>`) |

---

## License

MIT
