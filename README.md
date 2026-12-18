# caprun

> 🌐 **English** · [한국어 README](README.ko.md)

**Activity Monitor + Automatic Seatbelt for AI Coding Agents.**

Running 3–6 coding agents at once (Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Antigravity, OpenClaw, Pi, Grok, Hermes, Aider)?

- **The pain**: You have to click through 6 terminals to know which agent is busy, idle, or stuck — and the moment two agents run `pytest`, a build, or a backtest at the same time, they fight over CPU/RAM/GPU (or collide with your local LLMs), freeze your laptop, or OOM-kill another agent's 3-hour run.
- **What `caprun` gives you in 5 seconds**:
  1. **Type `caprun`** (zero setup) → opens a live local browser control board (`127.0.0.1`) that **automatically detects every AI coding agent AND local LLM server** (`Ollama`, `LM Studio`, `llama.cpp`, `vLLM`, `SGLang`, `oMLX`/`MLX-LM`, `Basalt`, `ComfyUI`) across your Mac, Windows PC, and remote Linux boxes — with project folder, **session uptime**, filter/sort (`All` / `Working` / `Idle`, `RAM ↓` / `Oldest ↓`), **1-click native Terminal/iTerm2 tab jump (`↗ Focus`)**, **`📁 Folder` opener**, **`+ New Agent` native launcher**, RAM/CPU/GPU bars, **desktop alerts** (`🔔 Alerts`), **in-browser 1-click setup & live SSH machine manager** (`⚙️ Setup`), **command builder**, **machine doctor / log cleanup**, and **direct controls** (`Pause/Resume` agent, `Stop Child Task`, `Queue Pause`, `Budget`, and `Retry with More RAM`).
  2. **Click "Try 5s OOM Demo"** (or run `caprun demo`) → watch `caprun` block a runaway agent at its RAM cap while a sibling agent finishes completely untouched.
  3. **Click `⚙️ Setup` in the browser** (or run `caprun setup`) → 1-click Claude Code seatbelt hook toggle, 1-click hot-add for `~/.ssh/config` remote workstations (zero restart), copyable MCP / `AGENTS.md` snippets, and a visual command builder. After that, you never have to memorize CLI flags.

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

## Everyday Commands

| Command | What it does |
|---|---|
| `caprun` | Open the live AI Agent Task Manager board in your browser (`127.0.0.1:7421`) |
| `caprun demo [-t target]` | Run the 5-second side-by-side OOM containment demo |
| `caprun setup` | 1-step wizard to connect Claude Code hook & save remote SSH machines |
| `caprun install-app` | Install a native 1-click app icon (macOS `~/Applications/caprun.app` + optional `--dock`, Windows Start Menu shortcut, Linux `.desktop`) |
| `caprun status [-w]` | Terminal view of live detected agents, resource bars, and protected jobs |
| `caprun run -- <cmd>` | Run a command under CPU/RAM/GPU caps in an isolated snapshot copy |
| `caprun doctor [-t target]` | Check OS enforcement (cgroup v2 / Win32 Job Object / soft), RAM, GPUs |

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
- Binds strictly to `127.0.0.1` with strict `Host`, `Origin`, and `Sec-Fetch-Site` validation plus per-request CSP nonces (`default-src 'self'`, `frame-ancestors 'none'`).
- Interactive controls are strictly allowlisted (Stop/Retry managed job, Queue Pause, Budget ceiling, Pause/Resume/Stop-Child/End verified same-user coding agents, Claude hook toggle, validated SSH target add/remove, finished-log cleanup, and the fixed 5s OOM Demo — never arbitrary commands or OS/LLM processes) and require a cryptographic per-session `X-Caprun-Token`.
- Pass `caprun ui --read-only` to disable all `POST` endpoints (`405`).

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
