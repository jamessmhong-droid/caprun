# caprun

**Coding agents don't know they share a machine.**

`caprun` is a zero-dependency resource-capped job queue, warm-slot runner, and live visibility board for parallel coding agents (Claude Code, Gemini CLI, Codex, Antigravity, Cursor, and humans).

Run 4–8 agents at once without `pytest -n auto` or heavy backtests oversubscribing CPU/RAM/GPU, trampling each other's working trees, or triggering an OOM killer that wipes out a sibling agent's 3-hour run.

---

## Why `caprun`?

When multiple AI coding agents work concurrently on a laptop or shared Linux workstation:
- Every agent assumes it owns 100% of the machine (`make -j$(nproc)`, `pytest -n auto`, loading multi-GB datasets into RAM).
- Memory spikes hit up to **15× average** during test/build bursts, causing OOM kills that terminate innocent sibling runs.
- Shared working directories get mutated mid-test by another agent's edits.
- Background jobs die when an SSH session drops, or silently collide with resident local LLMs occupying GPU VRAM.
- Nobody can easily see **which agent is running what** right now.

`caprun` sits cleanly between your agents and your hardware:

1. **Declare = Cap**: `caprun run --cpu 8 --mem 32G -- pytest` both schedules against available headroom and enforces the cap.
2. **Real-Time `min(ledger, measured)` Admission**: Checks both queued leases *and* real host `MemAvailable` / `nvidia-smi` free VRAM, so jobs never slam into resident LLMs or external processes.
3. **Reusable Warm Slot Pool**: Snapshots your repo non-destructively (via a shadow `GIT_DIR` — never mutating `.git`) into reusable warm slots (`slots/0..N-1`) so `target/`, `.pytest_cache/`, and per-slot `.venv` stay hot with zero cross-agent cache collisions.
4. **Survives SSH Drops (Linux)**: Runs each Linux job in a rootless `systemd-run --user` transient service (`MemoryMax`, `MemorySwapMax=0`, `OOMPolicy=stop`, `CPUQuota`, plus CPU affinity pinning and worker-count env vars).
5. **Live Visibility Board (`caprun ui`)**: A read-only `127.0.0.1` web board showing agent-colored stacked CPU/RAM/GPU bars (plus gray `"external"` usage), agent lanes with plain-English wait reasons, and a factual containment event feed.
6. **Zero Dependencies & Zero Remote Setup**: Pure Python stdlib (`>=3.10` client, `>=3.9` single-file worker auto-bootstrapped over SSH).

---

## Enforcement Matrix (Honest Guarantees)

| Target OS | Launcher | Enforcement | Survives SSH Drop | CPU Pinning | Hard RAM Cap |
|---|---|---|---|---|---|
| Linux (user systemd + cgroup v2) | `systemd` | **Hard (kernel cgroup v2)** | Yes (with `linger`) | Yes (`sched_setaffinity` + env) | Yes (`MemoryMax` + `MemorySwapMax=0`) |
| macOS / non-systemd Linux | `posix` | **Soft (queue + RSS watchdog)** | Local session | Worker env vars | Soft RSS watchdog (no kernel cgroup) |
| NVIDIA GPU (Linux) | `systemd` / `posix` | **Live free VRAM gate + watchdog** | Yes | — | Watchdog stops only the offending job |

---

## Quickstart

### 1. Install
```bash
# With uv (recommended)
uv tool install .

# Or pipx / pip
pip install -e .
```

### 2. Inspect your local machine or remote Linux box
```bash
caprun doctor
caprun doctor --target ssh://my-linux-box
```

### 3. Run resource-capped jobs (local or remote SSH)
```bash
# Local laptop queue (prevents 6 parallel agents from melting your MacBook)
caprun run --cpu 4 --mem 8G -- pytest -q

# Offload heavy backtest / build to a Linux workstation with zero remote install
caprun run --target ssh://my-linux-box --cpu 16 --mem 48G --timeout 2h -- python backtest.py

# Detached long-running job (agent-friendly)
caprun run --target ssh://my-linux-box --preset backtest --detach -- python sweep.py
caprun wait <job_id>
caprun logs -f <job_id>
caprun pull <job_id>
```

### 4. Watch every agent live in your browser
```bash
# Monitor both your laptop and your Linux workstation side by side (read-only 127.0.0.1)
caprun ui --target local --target ssh://my-linux-box
```

Or watch from the terminal:
```bash
caprun status --watch --target ssh://my-linux-box
```

---

## Configuration (`caprun.toml`)

Generate a starter config with `caprun init`:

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
verify_import = "my_pkg"        # verifies imports come from inside the slot
passthrough = ["API_KEY"]       # forwarded via stdin only; never persisted in SQLite/UI

[shared.data]
path = "data"                   # symlink path inside each warm slot
local = "~/quant-data"
box = "/data/quant"
mode = "ro"                     # "ro" or "exclusive" (auto-acquires named lock)
```

---

## Agent Integration (MCP + PreToolUse Hooks)

### MCP Server (5 tools: `run_job`, `wait_job`, `get_logs`, `get_status`, `cancel_job`)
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

### PreToolUse Hook & Agent Instructions
Agents forget to use queues unless nudged. Print the ready-to-use hook or `AGENTS.md`/`CLAUDE.md` snippet:
```bash
caprun hook script   # Claude Code PreToolUse Bash hook
caprun hook snippet  # Copy-paste rules for CLAUDE.md / AGENTS.md
```

---

## Safety & Ownership Boundaries

- **Accident prevention, not multi-tenant security**: Each job records the submitting agent's session or nearest agent ancestor `(pid, start_time)`. Agents can only cancel their own jobs; `cancel --force` exists only in the human CLI and is never exposed via MCP.
- **Read-only Web UI**: `caprun ui` binds strictly to `127.0.0.1`, validates `Host` headers against DNS rebinding, accepts only `GET` requests, and renders logs strictly with `textContent`. No remote ports are opened on SSH targets.
- **Secret hygiene**: `.env` files are excluded from snapshots by default; `env.passthrough` secrets travel over stdin to a `0600` file that the job shim reads and immediately unlinks.

## License

MIT
