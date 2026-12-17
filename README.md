# caprun

**Coding agents don't know they share a machine.**

`caprun` is a zero-dependency resource-capped job queue, warm-slot runner, and live visibility board for parallel coding agents (Claude Code, Gemini CLI, Codex, Antigravity, Cursor, and humans).

Run 4–8 agents concurrently on your laptop or a shared Linux workstation without `pytest -n auto` or heavy backtests oversubscribing CPU/RAM/GPU, corrupting each other's working trees, or triggering an OOM killer that wipes out a sibling agent's 3-hour run.

---

## Why `caprun`?

Systems measurements of autonomous coding agents (e.g., *AgentCgroup*, 2026) show that tool execution (`pytest`, builds, simulations) takes **56–74%** of end-to-end latency and produces sub-second memory spikes up to **15.4×** average usage. When multiple agents share one machine:

- Every agent assumes it owns all cores and RAM (`make -j$(nproc)`, `pytest -n auto`).
- One runaway job triggers a host OOM kill that destroys sibling agents' work.
- Another agent's file edits land inside your working tree mid-test.
- GPU jobs silently collide with resident local LLMs already holding VRAM.
- Humans cannot easily see **which agent is running what** right now.

`caprun` sits cleanly between your agents and your hardware:

1. **Declare = Cap**: `caprun run --cpu 8 --mem 32G -- pytest` both schedules against available headroom and enforces the cap.
2. **Real-Time `min(ledger, measured)` Admission**: Checks both active leases *and* real host `MemAvailable` / `nvidia-smi` free VRAM, so jobs wait cleanly instead of crashing resident LLMs or external processes.
3. **Reusable Warm Slot Pool**: Snapshots your repo non-destructively (via a shadow `GIT_DIR` — never mutating `.git`) into reusable warm slots (`slots/0..N-1`) so `target/`, `.pytest_cache/`, and per-slot `.venv` stay hot with zero cross-agent cache collisions.
4. **Survives SSH Drops (Linux)**: Runs each Linux job in a rootless `systemd-run --user` transient service (`MemoryMax`, `MemorySwapMax=0`, `OOMPolicy=stop`, `CPUQuota`, plus `sched_setaffinity` pinning and worker-count env vars).
5. **Live Visibility Board (`caprun ui`)**: Read-only `127.0.0.1` web board showing each agent's live jobs (with project, branch, plain-English wait reasons), agent-colored stacked CPU/RAM/GPU bars (including gray `"external"` usage), and a factual event feed.
6. **Zero Dependencies & Zero Remote Setup**: Pure Python stdlib (`>=3.11` client, `>=3.9` single-file worker auto-bootstrapped over SSH).

---

## Why Not X?

| Feature | `caprun` | `pueue` | `Offload` | `agent-task-queue` (`tq`) | `AgentCgroup` |
|---|---|---|---|---|---|
| Multi-agent CPU/RAM/GPU admission (`min(ledger, measured)`) | Yes | No | No | Concurrency only | Kernel eBPF throttling |
| Hard kernel cgroup v2 caps without root/eBPF | Yes (`systemd-run --user`) | Manual wrapper | No | No | Requires eBPF (`sched_ext`) |
| Non-destructive git snapshot + warm slot pool | Yes | No | Yes (warm remote) | No | No |
| Zero-install remote Linux SSH offload | Yes | Local daemon | Yes | No | Local kernel |
| Live read-only multi-agent Web UI + wait reasons | Yes | No | No | No | No |
| MCP server + PreToolUse steering hook | Yes | No | No | CLI | No |

**When NOT to use `caprun`**:
- You need a multi-node cluster scheduler across dozens of cloud VMs (use Slurm, Nomad, Ray, or SkyPilot).
- You need adversarial multi-tenant OS sandboxing against untrusted third-party code (use containers or microVMs). `caprun` prevents *accidental* oversubscription and cross-agent interference among your own sessions.

---

## Enforcement Matrix (Honest Guarantees)

| Target OS | Launcher | Enforcement | Survives SSH Drop | CPU Pinning | Hard RAM Cap |
|---|---|---|---|---|---|
| Linux (user systemd + cgroup v2 + linger) | `systemd` | **Hard (kernel cgroup v2)** | Yes | Yes (`sched_setaffinity` + env) | Yes (`MemoryMax` + `MemorySwapMax=0`) |
| Windows 10/11 (native, no admin required) | `windows` | **Hard (Win32 Job Object)** | Local session (SSH client to Linux supported) | Yes (`JOB_OBJECT_LIMIT_AFFINITY` + env) | Yes (`JOB_OBJECT_LIMIT_JOB_MEMORY` + kill-on-close tree cleanup) |
| macOS / non-systemd Linux | `posix` | **Soft (queue + RSS watchdog)** | Local session only | Worker env vars | Soft RSS watchdog (3-tick; no kernel cgroup) |
| NVIDIA GPU (Linux / Windows) | Same as host launcher | **Live free VRAM gate + watchdog** | Depends on host launcher | — | Per-GPU VRAM watchdog stops only the offending job |

---

## Quickstart

### 1. Install
```bash
git clone https://github.com/jamessmhong-droid/caprun.git
cd caprun
uv tool install --python 3.12 .
# or: pip install -e .
```

### 2. Inspect your local machine or remote Linux box
```bash
caprun doctor
caprun doctor --target ssh://my-linux-box
```
*(For detached remote Linux jobs, make sure linger is enabled once on the Linux box: `loginctl enable-linger $(whoami)`.)*

### 3. Run resource-capped jobs (local or remote SSH)
Jobs run inside an isolated **snapshot copy** of your repository (they do not mutate your working tree). Write files to `$CAPRUN_ARTIFACTS` or pass `--artifacts` to pull outputs back afterward.

```bash
# Local laptop queue (macOS, Windows, or Linux — stops parallel agents from melting your machine)
caprun run --cpu 4 --mem 8G -- pytest -q

# Offload heavy backtest to a Linux workstation with zero remote setup
caprun run -t ssh://my-linux-box --preset backtest --detach \
  --artifacts "reports/*.csv" -- python backtest.py

# Follow up (caprun remembers the target for each job_id automatically!)
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id> -o ./pulled-reports
```

### 4. Watch every agent live in your browser
```bash
caprun ui -t local -t ssh://my-linux-box
```
Or stream in the terminal:
```bash
caprun status --watch -t ssh://my-linux-box
```

### Exit Codes

| Code | Meaning |
|---|---|
| `0` | Job succeeded, or explicit `--detach` accepted |
| `1..N` | Command exited with non-zero status (or `137` on OOM/VRAM kill, `124` on timeout) |
| `2` | CLI usage, config (`caprun.toml`), preset, or snapshot validation error |
| `69` | Transport / SSH / remote host unavailable |
| `75` | Job is **still running** after `--wait` or `wait --timeout` (do not assume failure or re-submit) |

---

## Configuration (`caprun.toml`)

Built-in presets (`test`, `backtest`, `gpu`) work out of the box. Run `caprun init` to customize per repo:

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
verify_import = "my_pkg"        # fails if editable install leaks outside the slot
passthrough = ["API_KEY"]       # forwarded via stdin only; never written to SQLite/logs/UI

[shared.data]
path = "data"                   # symlink path inside each warm slot
local = "~/quant-data"
box = "/data/quant"
mode = "ro"                     # "ro" or "exclusive" (acquires named lock)
```

---

## Agent Integration (MCP + PreToolUse Hook)

### MCP Server (`run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)
```json
{
  "mcpServers": {
    "caprun": {
      "command": "caprun",
      "args": ["mcp", "--target", "local"]
    }
  }
}
```

### Claude Code PreToolUse Hook
Save `caprun hook script > ~/.local/bin/caprun-pretool.py` and add to `~/.claude/settings.json`:
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 ~/.local/bin/caprun-pretool.py"
          }
        ]
      }
    ]
  }
}
```
Set `CAPRUN_HOOK=off` to bypass temporarily. Print copy-paste rules for `CLAUDE.md`/`AGENTS.md` with `caprun hook snippet`.

---

## Safety & Hygiene Boundaries

- **Accident prevention, not adversarial isolation**: Each job records the submitting session/agent `owner_key` (inspect with `caprun whoami`). `cancel_job` in MCP never exposes `--force`; CLI `--force` is refused inside detected agent sessions unless `CAPRUN_ALLOW_FORCE=1`.
- **Read-only Web UI**: `caprun ui` binds strictly to `127.0.0.1`, validates `Host` and `Sec-Fetch-Site`, uses per-request CSP nonces, accepts only `GET`, and renders logs with `textContent`. No remote ports are opened on SSH hosts.
- **Secret & disk hygiene**: Untracked `.env*` files are excluded from snapshots; `env.passthrough` secrets are written `0600` only after DB commit and unlinked by the shim, on job cancellation/failure, and on dispatcher startup sweep. One-time snapshot bundles are removed after slot checkout; use `caprun gc --days 7` to prune old logs/artifacts.

## License

MIT
