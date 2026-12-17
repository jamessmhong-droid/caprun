#!/usr/bin/env python3
"""Self-contained caprun target worker (Python 3.9+ stdlib only, zero external imports).

This file runs both locally (imported or invoked directly) and on remote Linux hosts
(uploaded atomically by content hash over SSH into ~/.local/share/caprun/).
All persistent job state lives on the target machine in SQLite WAL.
"""

from __future__ import annotations

import argparse
import base64
import errno
import fcntl
import glob
import hashlib
import io
import json
import os
import platform
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

WORKER_PROTOCOL_VERSION = 1
DISPATCH_IDLE_GRACE_S = 20.0
DEFAULT_RAM_RESERVE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety headroom
TERMINAL_STATES = frozenset(
    {"succeeded", "failed", "oom_killed", "vram_killed", "timed_out", "canceled"}
)
ACTIVE_STATES = frozenset({"queued", "running"})


# ---------------------------------------------------------------------------
# Formatting & Parsing Helpers
# ---------------------------------------------------------------------------


def parse_bytes(val: Any) -> int:
    """Parse human memory string like '32G', '512M', '1.5GiB', or integer bytes."""
    if val is None or val == "":
        return 0
    if isinstance(val, (int, float)):
        return max(0, int(val))
    s = str(val).strip().upper()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(B|K|KB|KIB|M|MB|MIB|G|GB|GIB|T|TB|TIB)?", s)
    if not m:
        raise ValueError(f"Invalid byte size: {val!r}")
    num = float(m.group(1))
    unit = m.group(2) or "B"
    mult = {
        "B": 1,
        "K": 1024,
        "KB": 1000,
        "KIB": 1024,
        "M": 1024**2,
        "MB": 1000**2,
        "MIB": 1024**2,
        "G": 1024**3,
        "GB": 1000**3,
        "GIB": 1024**3,
        "T": 1024**4,
        "TB": 1000**4,
        "TIB": 1024**4,
    }[unit]
    return max(0, int(num * mult))


def format_bytes(n: Optional[int]) -> str:
    if n is None:
        return "-"
    val = float(max(0, int(n)))
    for unit in ("B", "K", "M", "G", "T"):
        if val < 1024.0 or unit == "T":
            if unit == "B":
                return f"{int(val)}B"
            return f"{val:.1f}{unit}"
        val /= 1024.0
    return f"{val:.1f}T"


def parse_duration(val: Any) -> int:
    """Parse duration like '30m', '2h', '90s', or integer seconds."""
    if val is None or val == "":
        return 3600
    if isinstance(val, (int, float)):
        return max(1, int(val))
    s = str(val).strip().lower()
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(s|m|h|d)?", s)
    if not m:
        raise ValueError(f"Invalid duration: {val!r}")
    num = float(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
    return max(1, int(num * mult))


def now_ts() -> float:
    return time.time()


def state_root(override: Optional[str] = None) -> Path:
    if override:
        p = Path(override).expanduser()
    elif os.environ.get("CAPRUN_STATE_DIR"):
        p = Path(os.environ["CAPRUN_STATE_DIR"]).expanduser()
    else:
        xdg = os.environ.get("XDG_STATE_HOME")
        if xdg:
            p = Path(xdg).expanduser() / "caprun"
        else:
            p = Path.home() / ".local" / "state" / "caprun"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _atomic_write_json(path: Path, data: Any, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        if mode is not None:
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# System & Hardware Telemetry (Linux cgroup v2 + macOS/POSIX + NVIDIA)
# ---------------------------------------------------------------------------


def _run_cmd(
    cmd: Sequence[str],
    *,
    timeout: float = 5.0,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    input_bytes: Optional[bytes] = None,
) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            list(cmd),
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            timeout=timeout,
            check=False,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
        )
    except FileNotFoundError:
        return (127, "", f"command not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return (124, "", f"timeout after {timeout}s")
    except Exception as exc:
        return (1, "", str(exc))


def detect_cpu_groups() -> List[List[int]]:
    """Group logical CPU IDs by physical core (SMT siblings together) on Linux."""
    ncpu = os.cpu_count() or 1
    if sys.platform != "linux":
        return [[i] for i in range(ncpu)]
    groups: List[List[int]] = []
    seen = set()
    for cpu_id in range(ncpu):
        if cpu_id in seen:
            continue
        sib_file = Path(f"/sys/devices/system/cpu/cpu{cpu_id}/topology/thread_siblings_list")
        siblings: List[int] = []
        if sib_file.exists():
            try:
                raw = sib_file.read_text(encoding="utf-8").strip()
                for part in raw.split(","):
                    part = part.strip()
                    if "-" in part:
                        a, b = part.split("-", 1)
                        siblings.extend(range(int(a), int(b) + 1))
                    elif part.isdigit():
                        siblings.append(int(part))
            except Exception:
                siblings = [cpu_id]
        if not siblings:
            siblings = [cpu_id]
        siblings = sorted(set(siblings))
        for s in siblings:
            seen.add(s)
        groups.append(siblings)
    return groups or [[i] for i in range(ncpu)]


def read_host_memory() -> Tuple[int, int]:
    """Return (total_bytes, available_bytes) for Linux or macOS."""
    if sys.platform == "linux":
        total = 0
        avail = 0
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemTotal:"):
                        total = int(line.split()[1]) * 1024
                    elif line.startswith("MemAvailable:"):
                        avail = int(line.split()[1]) * 1024
        except OSError:
            pass
        return (total, avail)

    if sys.platform == "darwin":
        total = 0
        rc, out, _ = _run_cmd(["sysctl", "-n", "hw.memsize"])
        if rc == 0 and out.strip().isdigit():
            total = int(out.strip())
        avail = 0
        rc2, vm_out, _ = _run_cmd(["vm_stat"])
        if rc2 == 0:
            page_size = 4096
            m_ps = re.search(r"page size of (\d+) bytes", vm_out)
            if m_ps:
                page_size = int(m_ps.group(1))
            pages = {}
            for line in vm_out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    v_clean = v.strip().rstrip(".")
                    if v_clean.isdigit():
                        pages[k.strip()] = int(v_clean)
            # Free + inactive + speculative + purgeable approximates immediately reclaimable RAM
            free_pages = (
                pages.get("Pages free", 0)
                + pages.get("Pages inactive", 0)
                + pages.get("Pages speculative", 0)
                + pages.get("Pages purgeable", 0)
            )
            avail = min(total, free_pages * page_size) if total else free_pages * page_size
        return (total, avail)

    return (0, 0)


def read_host_loadavg() -> Tuple[float, float, float]:
    try:
        return os.getloadavg()
    except (AttributeError, OSError):
        return (0.0, 0.0, 0.0)


def read_nvidia_gpus() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (gpus, compute_procs) from nvidia-smi, or ([], []) if unavailable."""
    if not shutil.which("nvidia-smi"):
        return ([], [])
    rc, out, _ = _run_cmd(
        [
            "nvidia-smi",
            "--query-gpu=index,uuid,name,memory.total,memory.used,memory.free,utilization.gpu",
            "--format=csv,noheader,nounits",
        ],
        timeout=4.0,
    )
    if rc != 0 or not out.strip():
        return ([], [])
    gpus: List[Dict[str, Any]] = []
    uuid_to_idx: Dict[str, int] = {}
    for line in out.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 7:
            continue
        try:
            idx = int(parts[0])
            gpu_uuid = parts[1]
            name = parts[2]
            tot_b = int(float(parts[3])) * 1024 * 1024
            used_b = int(float(parts[4])) * 1024 * 1024
            free_b = int(float(parts[5])) * 1024 * 1024
            util = float(parts[6]) if parts[6] not in ("N/A", "[N/A]", "") else 0.0
            uuid_to_idx[gpu_uuid] = idx
            gpus.append(
                {
                    "index": idx,
                    "uuid": gpu_uuid,
                    "name": name,
                    "total_bytes": tot_b,
                    "used_bytes": used_b,
                    "free_bytes": free_b,
                    "util_pct": util,
                }
            )
        except ValueError:
            continue

    procs: List[Dict[str, Any]] = []
    rc2, out2, _ = _run_cmd(
        [
            "nvidia-smi",
            "--query-compute-apps=pid,gpu_uuid,used_gpu_memory",
            "--format=csv,noheader,nounits",
        ],
        timeout=4.0,
    )
    if rc2 == 0 and out2.strip():
        for line in out2.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) < 3:
                continue
            try:
                pid = int(parts[0])
                gidx = uuid_to_idx.get(parts[1])
                if gidx is None:
                    continue
                mem_b = int(float(parts[2])) * 1024 * 1024
                procs.append({"pid": pid, "gpu_index": gidx, "used_bytes": mem_b})
            except ValueError:
                continue
    return (gpus, procs)


def detect_systemd_capabilities() -> Dict[str, Any]:
    """Check whether rootless systemd user transient service + cgroup v2 cpu/memory work."""
    info: Dict[str, Any] = {
        "available": False,
        "controllers": [],
        "linger": "unknown",
        "reason": "",
    }
    if sys.platform != "linux":
        info["reason"] = f"non-linux ({sys.platform})"
        return info
    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        info["reason"] = "systemd-run or systemctl not found"
        return info
    rc, out, err = _run_cmd(["systemctl", "--user", "is-system-running"], timeout=4.0)
    state = (out or err).strip()
    if state not in ("running", "degraded"):
        info["reason"] = f"systemd user manager state={state!r}"
        return info
    uid = os.getuid()
    ctrl_path = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers")
    controllers: List[str] = []
    if ctrl_path.exists():
        try:
            controllers = ctrl_path.read_text(encoding="utf-8").strip().split()
        except OSError:
            pass
    info["controllers"] = controllers
    if "memory" not in controllers or "cpu" not in controllers:
        info["reason"] = f"cgroup v2 controllers missing cpu/memory: {controllers}"
        return info
    rc_l, out_l, _ = _run_cmd(["loginctl", "show-user", str(uid), "-p", "Linger"], timeout=3.0)
    if rc_l == 0 and "=" in out_l:
        info["linger"] = out_l.strip().split("=", 1)[1].strip()
    info["available"] = True
    return info


def read_self_cgroup_path() -> Optional[Path]:
    """Return /sys/fs/cgroup/<rel> for the current process on Linux cgroup v2."""
    if sys.platform != "linux":
        return None
    try:
        text = Path("/proc/self/cgroup").read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("0::"):
                rel = line[3:].strip().lstrip("/")
                p = Path("/sys/fs/cgroup") / rel
                if p.exists():
                    return p
    except OSError:
        pass
    return None


def read_unit_cgroup_path(unit_name: str) -> Optional[Path]:
    """Return /sys/fs/cgroup/<rel> for a systemd user service unit."""
    if sys.platform != "linux":
        return None
    uid = os.getuid()
    direct = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit_name}")
    if direct.exists():
        return direct
    rc, out, _ = _run_cmd(
        ["systemctl", "--user", "show", unit_name, "-p", "ControlGroup", "--value"],
        timeout=3.0,
    )
    if rc == 0 and out.strip():
        p = Path("/sys/fs/cgroup") / out.strip().lstrip("/")
        if p.exists():
            return p
    return None


def read_cgroup_mem(cg_path: Optional[Path]) -> Tuple[int, int]:
    """Return (current_bytes, peak_bytes) from a Linux cgroup v2 directory."""
    if not cg_path or not cg_path.exists():
        return (0, 0)
    cur = 0
    peak = 0
    try:
        cur_f = cg_path / "memory.current"
        if cur_f.exists():
            cur = int(cur_f.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    try:
        peak_f = cg_path / "memory.peak"
        if peak_f.exists():
            peak = int(peak_f.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        pass
    return (cur, max(cur, peak))


def read_cgroup_oom_kills(cg_path: Optional[Path]) -> int:
    """Return count of kernel cgroup v2 OOM kills from memory.events."""
    if not cg_path or not cg_path.exists():
        return 0
    total = 0
    try:
        ev_f = cg_path / "memory.events"
        if ev_f.exists():
            for line in ev_f.read_text(encoding="utf-8").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[0] in ("oom_kill", "oom_group_kill") and parts[1].isdigit():
                    total += int(parts[1])
    except OSError:
        pass
    return total


def read_cgroup_pids(cg_path: Optional[Path]) -> set:
    if not cg_path or not cg_path.exists():
        return set()
    pids = set()
    try:
        pfile = cg_path / "cgroup.procs"
        if pfile.exists():
            for line in pfile.read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if s.isdigit():
                    pids.add(int(s))
    except OSError:
        pass
    return pids


def read_proc_start_time(pid: int) -> str:
    """Read OS process start timestamp string for PID-reuse-safe verification."""
    rc, out, _ = _run_cmd(["ps", "-o", "lstart=", "-p", str(pid)], timeout=3.0)
    if rc == 0:
        return " ".join(out.strip().split())
    return ""


def read_pgid_stats(pgid: int) -> Tuple[bool, int, float, set]:
    """Return (alive, total_rss_bytes, total_cpu_pct, pids) for a POSIX process group."""
    rc, out, _ = _run_cmd(["ps", "-ax", "-o", "pid=,pgid=,rss=,%cpu="], timeout=4.0)
    if rc != 0:
        return (False, 0, 0.0, set())
    alive = False
    rss_kb = 0
    cpu_pct = 0.0
    pids = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            pid_i = int(parts[0])
            pg_i = int(parts[1])
            if pg_i != pgid:
                continue
            alive = True
            pids.add(pid_i)
            rss_kb += int(parts[2])
            cpu_pct += float(parts[3])
        except ValueError:
            continue
    return (alive, rss_kb * 1024, cpu_pct, pids)


# ---------------------------------------------------------------------------
# SQLite WAL Ledger (Target-Local Single Source of Truth)
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    agent_name TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    owner_key TEXT NOT NULL,
    preset TEXT NOT NULL DEFAULT '',
    command_json TEXT NOT NULL,
    command_display TEXT NOT NULL,
    cwd TEXT NOT NULL,
    subdir TEXT NOT NULL DEFAULT '',
    project_id TEXT NOT NULL DEFAULT '',
    git_branch TEXT NOT NULL DEFAULT '',
    git_commit TEXT NOT NULL DEFAULT '',
    use_slot INTEGER NOT NULL DEFAULT 0,
    slot_id INTEGER,
    clean_slot INTEGER NOT NULL DEFAULT 0,
    snapshot_path TEXT NOT NULL DEFAULT '',
    shared_links_json TEXT NOT NULL DEFAULT '{}',
    locks_json TEXT NOT NULL DEFAULT '[]',
    setup_cmd TEXT NOT NULL DEFAULT '',
    verify_import TEXT NOT NULL DEFAULT '',
    artifacts_globs_json TEXT NOT NULL DEFAULT '[]',
    req_cpu INTEGER NOT NULL DEFAULT 1,
    req_mem_bytes INTEGER NOT NULL DEFAULT 0,
    req_gpu_count INTEGER NOT NULL DEFAULT 0,
    req_gpu_mem_bytes INTEGER NOT NULL DEFAULT 0,
    req_gpu_indices_json TEXT NOT NULL DEFAULT '[]',
    timeout_s INTEGER NOT NULL DEFAULT 3600,
    launcher TEXT NOT NULL DEFAULT 'posix',
    state TEXT NOT NULL DEFAULT 'queued',
    wait_reason TEXT NOT NULL DEFAULT '',
    unit_name TEXT NOT NULL DEFAULT '',
    pid INTEGER,
    pgid INTEGER,
    proc_start_time TEXT NOT NULL DEFAULT '',
    pinned_cpus_json TEXT NOT NULL DEFAULT '[]',
    assigned_gpus_json TEXT NOT NULL DEFAULT '[]',
    cur_mem_bytes INTEGER NOT NULL DEFAULT 0,
    peak_mem_bytes INTEGER NOT NULL DEFAULT 0,
    cur_cpu_pct REAL NOT NULL DEFAULT 0.0,
    cur_vram_bytes INTEGER NOT NULL DEFAULT 0,
    peak_vram_bytes INTEGER NOT NULL DEFAULT 0,
    vram_over_ticks INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER,
    error_detail TEXT NOT NULL DEFAULT '',
    retry_hint TEXT NOT NULL DEFAULT '',
    log_path TEXT NOT NULL DEFAULT '',
    artifacts_dir TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    started_at REAL,
    finished_at REAL
);

CREATE INDEX IF NOT EXISTS idx_jobs_state_created ON jobs(state, created_at);

CREATE TABLE IF NOT EXISTS slots (
    project_id TEXT NOT NULL,
    slot_id INTEGER NOT NULL,
    path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'idle',
    job_id TEXT NOT NULL DEFAULT '',
    last_used_at REAL NOT NULL DEFAULT 0,
    last_failed_at REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (project_id, slot_id)
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    kind TEXT NOT NULL,
    agent_name TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS host_budget (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_cpu INTEGER,
    max_mem_bytes INTEGER,
    ram_reserve_bytes INTEGER,
    max_slots_per_project INTEGER
);
"""


def open_db(root: Path) -> sqlite3.Connection:
    root.mkdir(parents=True, exist_ok=True)
    db_path = root / "state.db"
    conn = sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.executescript(SCHEMA_SQL)
    return conn


def log_event(conn: sqlite3.Connection, kind: str, message: str, agent_name: str = "", job_id: str = "") -> None:
    conn.execute(
        "INSERT INTO events (ts, kind, agent_name, job_id, message) VALUES (?, ?, ?, ?, ?)",
        (now_ts(), kind, agent_name, job_id, message),
    )
    # Keep event log bounded
    conn.execute(
        "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 400)"
    )


def get_host_budget(conn: sqlite3.Connection, total_cpu: int, total_ram: int) -> Dict[str, int]:
    row = conn.execute("SELECT * FROM host_budget WHERE id = 1").fetchone()
    reserve = DEFAULT_RAM_RESERVE_BYTES
    if total_ram and total_ram < 8 * 1024**3:
        reserve = max(256 * 1024**2, int(total_ram * 0.15))
    max_cpu = total_cpu
    max_mem = max(0, total_ram - reserve) if total_ram else 0
    max_slots = max(2, min(8, total_cpu))
    if row:
        if row["max_cpu"]:
            max_cpu = min(total_cpu, int(row["max_cpu"]))
        if row["max_mem_bytes"]:
            max_mem = min(total_ram, int(row["max_mem_bytes"])) if total_ram else int(row["max_mem_bytes"])
        if row["ram_reserve_bytes"] is not None:
            reserve = int(row["ram_reserve_bytes"])
        if row["max_slots_per_project"]:
            max_slots = int(row["max_slots_per_project"])
    return {
        "max_cpu": max(1, max_cpu),
        "max_mem_bytes": max(0, max_mem),
        "ram_reserve_bytes": max(0, reserve),
        "max_slots_per_project": max(1, max_slots),
    }


# ---------------------------------------------------------------------------
# Admission Control Math (min(ledger, measured) across CPU, RAM, GPU, Locks)
# ---------------------------------------------------------------------------


def select_pinned_cpus(
    cpu_groups: List[List[int]],
    used_cpus: set,
    requested_cpus: int,
) -> Optional[List[int]]:
    """Allocate `requested_cpus` logical CPUs, keeping SMT siblings grouped together."""
    if requested_cpus <= 0:
        return []
    free_groups: List[List[int]] = []
    for grp in cpu_groups:
        free_in_grp = [c for c in grp if c not in used_cpus]
        if free_in_grp:
            free_groups.append(free_in_grp)
    total_free = sum(len(g) for g in free_groups)
    if total_free < requested_cpus:
        return None
    # Prefer intact physical cores first (largest free sibling group first)
    free_groups.sort(key=lambda g: (-len(g), g[0]))
    picked: List[int] = []
    for grp in free_groups:
        need = requested_cpus - len(picked)
        if need <= 0:
            break
        picked.extend(grp[:need])
    return sorted(picked) if len(picked) == requested_cpus else None


def evaluate_admission(
    job: Dict[str, Any],
    running_jobs: List[Dict[str, Any]],
    *,
    host_total_cpu: int,
    host_total_ram: int,
    host_avail_ram: int,
    budget: Dict[str, int],
    cpu_groups: List[List[int]],
    gpus: List[Dict[str, Any]],
    has_idle_or_creatable_slot: bool,
) -> Tuple[bool, str, List[int], List[int]]:
    """Pure admission decision using min(ledger, measured).

    Returns (admitted, wait_reason, pinned_cpus, assigned_gpus).
    """
    req_cpu = max(1, int(job["req_cpu"]))
    req_mem = max(0, int(job["req_mem_bytes"]))
    req_gpu_count = max(0, int(job["req_gpu_count"]))
    req_gpu_mem = max(0, int(job["req_gpu_mem_bytes"]))
    req_gpu_indices = list(job.get("req_gpu_indices") or [])
    req_locks = set(job.get("locks") or [])

    # 1. Named locks (exclusive shared links, ports, custom locks)
    held_locks: Dict[str, Dict[str, Any]] = {}
    for rj in running_jobs:
        for lk in rj.get("locks") or []:
            held_locks[lk] = rj
    for lk in sorted(req_locks):
        if lk in held_locks:
            holder = held_locks[lk]
            return (
                False,
                f"Waiting for lock '{lk}' (held by {holder['agent_name']} job {holder['job_id'][:8]})",
                [],
                [],
            )

    # 2. Warm slot availability
    if job.get("use_slot") and not has_idle_or_creatable_slot:
        return (False, "Waiting for a warm project slot to free up", [], [])

    # 3. CPU budget + core pinning
    used_cpu_count = sum(max(1, int(rj["req_cpu"])) for rj in running_jobs)
    used_cpus = set()
    for rj in running_jobs:
        for c in rj.get("pinned_cpus") or []:
            used_cpus.add(int(c))
    avail_cpu_budget = budget["max_cpu"] - used_cpu_count
    if req_cpu > avail_cpu_budget:
        return (
            False,
            f"Waiting for CPU: needs {req_cpu}c, {max(0, avail_cpu_budget)}c free in budget ({used_cpu_count}c used)",
            [],
            [],
        )
    pinned = select_pinned_cpus(cpu_groups, used_cpus, req_cpu)
    if pinned is None:
        return (
            False,
            f"Waiting for CPU cores: needs {req_cpu}c, {max(0, host_total_cpu - len(used_cpus))}c unpinned",
            [],
            [],
        )

    # 4. RAM: min(budget - sum(req_mem), measured_avail - reserve)
    if req_mem > 0:
        ledger_used_ram = sum(max(0, int(rj["req_mem_bytes"])) for rj in running_jobs)
        ledger_free_ram = budget["max_mem_bytes"] - ledger_used_ram
        measured_free_ram = host_avail_ram - budget["ram_reserve_bytes"]
        # External RAM estimate for human-friendly wait reason
        active_actual_ram = sum(max(0, int(rj.get("cur_mem_bytes", 0))) for rj in running_jobs)
        used_total_ram = max(0, host_total_ram - host_avail_ram)
        ext_ram = max(0, used_total_ram - active_actual_ram)
        eff_free_ram = min(ledger_free_ram, measured_free_ram)
        if req_mem > eff_free_ram:
            reason = (
                f"Waiting for RAM: needs {format_bytes(req_mem)}, "
                f"{format_bytes(max(0, eff_free_ram))} free"
            )
            if ext_ram > 512 * 1024 * 1024:
                reason += f" ({format_bytes(ext_ram)} external)"
            return (False, reason, [], [])

    # 5. GPU: measured_free - sum(max(0, req_i - cur_usage_i))
    assigned_gpus: List[int] = []
    if req_gpu_count > 0 or req_gpu_mem > 0:
        needed_gpus = max(1, req_gpu_count)
        if not gpus:
            return (False, "Waiting for GPU: no NVIDIA GPUs detected on target", [], [])
        candidates = []
        best_eff_free = 0
        best_ext = 0
        for g in gpus:
            gidx = int(g["index"])
            if req_gpu_indices and gidx not in req_gpu_indices:
                continue
            unallocated_reserved = 0
            managed_cur = 0
            for rj in running_jobs:
                ag = [int(x) for x in (rj.get("assigned_gpus") or [])]
                if gidx in ag:
                    per_gpu_req = int(rj["req_gpu_mem_bytes"])
                    per_gpu_cur = int(rj.get("cur_vram_bytes", 0)) // max(1, len(ag))
                    managed_cur += per_gpu_cur
                    unallocated_reserved += max(0, per_gpu_req - per_gpu_cur)
            eff_free = int(g["free_bytes"]) - unallocated_reserved
            ext_vram = max(0, int(g["used_bytes"]) - managed_cur)
            if eff_free > best_eff_free:
                best_eff_free = eff_free
                best_ext = ext_vram
            elif best_eff_free == 0 and ext_vram > best_ext:
                best_ext = ext_vram
            # Also honor exclusive GPU request when req_gpu_mem == 0 (whole GPU)
            if req_gpu_mem == 0:
                if any(gidx in [int(x) for x in (rj.get("assigned_gpus") or [])] for rj in running_jobs):
                    continue
                if int(g["free_bytes"]) < int(g["total_bytes"] * 0.5):
                    continue
                candidates.append((eff_free, gidx))
            else:
                if eff_free >= req_gpu_mem:
                    candidates.append((eff_free, gidx))
        candidates.sort(key=lambda x: (-x[0], x[1]))
        if len(candidates) < needed_gpus:
            need_str = format_bytes(req_gpu_mem) if req_gpu_mem > 0 else f"{needed_gpus} GPU"
            reason = (
                f"Waiting for GPU VRAM: needs {need_str}, "
                f"max {format_bytes(max(0, best_eff_free))} free"
            )
            if best_ext > 256 * 1024 * 1024:
                reason += f" ({format_bytes(best_ext)} external)"
            return (False, reason, [], [])
        assigned_gpus = [c[1] for c in candidates[:needed_gpus]]

    return (True, "", pinned, assigned_gpus)


# ---------------------------------------------------------------------------
# Warm Slot Pool & Snapshot Extraction
# ---------------------------------------------------------------------------


def prepare_warm_slot(
    conn: sqlite3.Connection,
    root: Path,
    job_row: sqlite3.Row,
    budget: Dict[str, int],
) -> Tuple[int, Path]:
    """Claim an idle warm slot (preferring non-failed slots) and unpack snapshot into it."""
    project_id = job_row["project_id"]
    job_id = job_row["job_id"]
    clean_slot = bool(job_row["clean_slot"])
    snapshot_path = job_row["snapshot_path"]
    shared_links = json.loads(job_row["shared_links_json"] or "{}")

    # Prefer idle slots that have never failed (last_failed_at = 0), then most recently used
    row = conn.execute(
        """
        SELECT slot_id, path FROM slots
        WHERE project_id = ? AND status = 'idle'
        ORDER BY (CASE WHEN last_failed_at > 0 THEN 1 ELSE 0 END) ASC,
                 last_failed_at ASC,
                 last_used_at DESC
        LIMIT 1
        """,
        (project_id,),
    ).fetchone()

    if row:
        slot_id = int(row["slot_id"])
        slot_path = Path(row["path"])
        conn.execute(
            "UPDATE slots SET status = 'busy', job_id = ?, last_used_at = ? WHERE project_id = ? AND slot_id = ?",
            (job_id, now_ts(), project_id, slot_id),
        )
    else:
        existing = conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(MAX(slot_id), -1) AS mx FROM slots WHERE project_id = ?",
            (project_id,),
        ).fetchone()
        cnt = int(existing["cnt"])
        if cnt >= budget["max_slots_per_project"]:
            raise RuntimeError("No idle slot available")
        slot_id = int(existing["mx"]) + 1
        slot_path = root / "projects" / project_id / "slots" / str(slot_id)
        slot_path.mkdir(parents=True, exist_ok=True)
        conn.execute(
            """
            INSERT INTO slots (project_id, slot_id, path, status, job_id, last_used_at, last_failed_at)
            VALUES (?, ?, ?, 'busy', ?, ?, 0)
            """,
            (project_id, slot_id, str(slot_path), job_id, now_ts()),
        )

    slot_path.mkdir(parents=True, exist_ok=True)
    # Apply git bundle snapshot into slot while preserving ignored caches (.venv, target/, .pytest_cache)
    if snapshot_path and Path(snapshot_path).exists():
        snap = Path(snapshot_path)
        if snap.suffix == ".bundle":
            _apply_git_bundle_to_slot(slot_path, snap, clean_all=clean_slot)
        elif snap.name.endswith(".tar.gz") or snap.suffix == ".tar":
            _apply_tar_to_slot(slot_path, snap, clean_all=clean_slot)

    # Refresh shared_links symlinks inside slot
    for _name, spec in shared_links.items():
        rel_dest = spec.get("path")
        src_target = spec.get("target_path")
        if not rel_dest or not src_target:
            continue
        dest = slot_path / rel_dest
        src = Path(src_target).expanduser()
        if not src.exists():
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.is_symlink():
            if dest.resolve() != src.resolve():
                dest.unlink()
                dest.symlink_to(src)
        elif not dest.exists():
            dest.symlink_to(src)

    return (slot_id, slot_path)


def _apply_git_bundle_to_slot(slot_path: Path, bundle_path: Path, *, clean_all: bool) -> None:
    git_dir = slot_path / ".git"
    if not git_dir.exists():
        rc, _, err = _run_cmd(["git", "init", "-q"], cwd=str(slot_path), timeout=30.0)
        if rc != 0:
            raise RuntimeError(f"git init failed in slot: {err}")
    rc, _, err = _run_cmd(
        ["git", "fetch", "-q", "--force", str(bundle_path), "refs/caprun/snapshot:refs/caprun/snapshot"],
        cwd=str(slot_path),
        timeout=120.0,
    )
    if rc != 0:
        raise RuntimeError(f"git fetch bundle failed: {err}")
    rc, _, err = _run_cmd(
        ["git", "checkout", "-q", "--force", "--detach", "refs/caprun/snapshot"],
        cwd=str(slot_path),
        timeout=60.0,
    )
    if rc != 0:
        raise RuntimeError(f"git checkout snapshot failed: {err}")
    clean_flags = ["-fdx"] if clean_all else ["-fd"]
    rc, _, err = _run_cmd(["git", "clean", "-q"] + clean_flags, cwd=str(slot_path), timeout=60.0)
    if rc != 0:
        raise RuntimeError(f"git clean failed: {err}")


def _apply_tar_to_slot(slot_path: Path, tar_path: Path, *, clean_all: bool) -> None:
    if clean_all and slot_path.exists():
        for child in list(slot_path.iterdir()):
            if child.is_symlink() or child.is_file():
                child.unlink()
            else:
                shutil.rmtree(child, ignore_errors=True)
    with tarfile.open(str(tar_path), "r:*") as tf:
        for member in tf.getmembers():
            # Prevent path traversal
            member_path = (slot_path / member.name).resolve()
            if not str(member_path).startswith(str(slot_path.resolve())):
                continue
            tf.extract(member, path=str(slot_path))


# ---------------------------------------------------------------------------
# Artifact Harvester
# ---------------------------------------------------------------------------


def harvest_artifacts(work_dir: Path, artifacts_dir: Path, globs_list: List[str]) -> List[str]:
    """Copy matched glob patterns into artifacts_dir (outside the warm slot)."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    collected: List[str] = []
    for pat in globs_list:
        if not pat:
            continue
        full_pat = str(work_dir / pat) if not os.path.isabs(pat) else pat
        for match in sorted(glob.glob(full_pat, recursive=True)):
            src = Path(match)
            if not src.exists():
                continue
            try:
                rel = src.resolve().relative_to(work_dir.resolve())
            except ValueError:
                rel = Path(src.name)
            dst = artifacts_dir / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if src.is_dir():
                if dst.exists():
                    shutil.rmtree(dst, ignore_errors=True)
                shutil.copytree(src, dst, symlinks=True)
            else:
                shutil.copy2(src, dst)
            collected.append(str(rel))
    return collected


# ---------------------------------------------------------------------------
# Shim (Runs INSIDE the systemd transient unit or POSIX session)
# ---------------------------------------------------------------------------


def run_shim(job_dir: Path) -> int:
    spec_path = job_dir / "shim_spec.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    secrets_path = job_dir / "secrets_env.json"
    secret_env: Dict[str, str] = {}
    if secrets_path.exists():
        try:
            secret_env = json.loads(secrets_path.read_text(encoding="utf-8"))
        finally:
            try:
                secrets_path.unlink()
            except OSError:
                pass

    pinned_cpus: List[int] = [int(c) for c in (spec.get("pinned_cpus") or [])]
    req_cpu = max(1, int(spec.get("req_cpu", 1)))
    if sys.platform == "linux" and pinned_cpus and hasattr(os, "sched_setaffinity"):
        try:
            os.sched_setaffinity(0, set(pinned_cpus))
        except OSError:
            pass

    slot_root = Path(spec["slot_root"])
    exec_cwd = Path(spec["exec_cwd"])
    artifacts_dir = Path(spec["artifacts_dir"])
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    log_path = Path(spec["log_path"])

    env = os.environ.copy()
    env.update(
        {
            "CAPRUN_JOB_ID": spec["job_id"],
            "CAPRUN_ARTIFACTS": str(artifacts_dir),
            "CAPRUN_SLOT_DIR": str(slot_root),
            "PYTEST_XDIST_AUTO_NUM_WORKERS": str(req_cpu),
            "MAKEFLAGS": f"-j{req_cpu}",
            "CARGO_BUILD_JOBS": str(req_cpu),
            "OMP_NUM_THREADS": str(req_cpu),
            "OPENBLAS_NUM_THREADS": str(req_cpu),
            "MKL_NUM_THREADS": str(req_cpu),
            "RAYON_NUM_THREADS": str(req_cpu),
            "NUMEXPR_NUM_THREADS": str(req_cpu),
            "PYTHONUNBUFFERED": "1",
        }
    )
    assigned_gpus = [int(g) for g in (spec.get("assigned_gpus") or [])]
    if assigned_gpus:
        env["CUDA_VISIBLE_DEVICES"] = ",".join(str(g) for g in assigned_gpus)
    elif int(spec.get("req_gpu_count", 0)) == 0 and int(spec.get("req_gpu_mem_bytes", 0)) == 0:
        # Prevent CPU-only jobs from accidentally initializing CUDA contexts on GPUs
        if spec.get("isolate_no_gpu", False):
            env["CUDA_VISIBLE_DEVICES"] = ""
    for k, v in secret_env.items():
        env[str(k)] = str(v)

    exit_code = 0
    error_detail = ""
    started = now_ts()
    redirect_to_file = bool(spec.get("shim_manages_log", False))

    def _exec_step(cmd_arg: Any, cwd_p: Path, shell: bool = False) -> int:
        if redirect_to_file:
            with open(log_path, "ab") as lf:
                proc = subprocess.Popen(
                    cmd_arg,
                    cwd=str(cwd_p),
                    env=env,
                    shell=shell,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                )
                return proc.wait()
        else:
            proc = subprocess.Popen(
                cmd_arg,
                cwd=str(cwd_p),
                env=env,
                shell=shell,
            )
            return proc.wait()

    try:
        setup_cmd = spec.get("setup_cmd", "").strip()
        if setup_cmd:
            rc_s = _exec_step(setup_cmd, slot_root, shell=True)
            if rc_s != 0:
                exit_code = rc_s
                error_detail = f"env.setup failed with exit code {rc_s}"

        verify_pkg = spec.get("verify_import", "").strip()
        if exit_code == 0 and verify_pkg:
            py_exe = str(slot_root / ".venv" / "bin" / "python")
            if not Path(py_exe).exists():
                py_exe = sys.executable
            check_code = (
                f"import importlib, pathlib, sys; "
                f"m = importlib.import_module({verify_pkg!r}); "
                f"p = pathlib.Path(getattr(m, '__file__', '') or '').resolve(); "
                f"root = pathlib.Path({str(slot_root)!r}).resolve(); "
                f"ok = str(p).startswith(str(root)); "
                f"print(f'verify_import {verify_pkg}: {{p}} (in_slot={{ok}})'); "
                f"sys.exit(0 if ok else 77)"
            )
            rc_v = _exec_step([py_exe, "-c", check_code], exec_cwd, shell=False)
            if rc_v != 0:
                exit_code = rc_v
                error_detail = (
                    f"verify_import failed: '{verify_pkg}' imported outside slot "
                    f"(editable install leak)"
                )

        if exit_code == 0:
            cmd = spec["command"]
            if isinstance(cmd, str):
                exit_code = _exec_step(cmd, exec_cwd, shell=True)
            else:
                exit_code = _exec_step([str(c) for c in cmd], exec_cwd, shell=False)
    except Exception as exc:
        exit_code = 1
        error_detail = f"shim exception: {exc}"

    # Read cgroup v2 memory.peak & memory.events BEFORE shim exits (systemd GCs cgroup on exit!)
    cg_path = read_self_cgroup_path()
    _, peak_mem = read_cgroup_mem(cg_path)
    oom_kills = read_cgroup_oom_kills(cg_path)

    # Harvest glob artifacts outside slot even on failure
    globs_list = spec.get("artifacts_globs") or []
    try:
        harvest_artifacts(exec_cwd, artifacts_dir, globs_list)
    except Exception:
        pass

    result = {
        "exit_code": int(exit_code),
        "peak_mem_bytes": int(peak_mem),
        "cgroup_oom_kills": int(oom_kills),
        "started_at": started,
        "finished_at": now_ts(),
        "error_detail": error_detail,
    }
    _atomic_write_json(job_dir / "result.json", result)
    return int(exit_code)


# ---------------------------------------------------------------------------
# Launchers (systemd transient service vs POSIX setsid/pgid)
# ---------------------------------------------------------------------------


def launch_job(
    root: Path,
    job_row: sqlite3.Row,
    *,
    launcher: str,
    slot_root: Path,
    exec_cwd: Path,
    pinned_cpus: List[int],
    assigned_gpus: List[int],
) -> Dict[str, Any]:
    job_id = job_row["job_id"]
    job_dir = root / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    log_path = job_dir / "job.log"
    log_path.touch(exist_ok=True)
    artifacts_dir = job_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    shim_spec = {
        "job_id": job_id,
        "command": json.loads(job_row["command_json"]),
        "slot_root": str(slot_root),
        "exec_cwd": str(exec_cwd),
        "artifacts_dir": str(artifacts_dir),
        "log_path": str(log_path),
        "pinned_cpus": pinned_cpus,
        "assigned_gpus": assigned_gpus,
        "req_cpu": int(job_row["req_cpu"]),
        "req_gpu_count": int(job_row["req_gpu_count"]),
        "req_gpu_mem_bytes": int(job_row["req_gpu_mem_bytes"]),
        "setup_cmd": job_row["setup_cmd"],
        "verify_import": job_row["verify_import"],
        "artifacts_globs": json.loads(job_row["artifacts_globs_json"] or "[]"),
        "shim_manages_log": (launcher != "systemd"),
    }
    _atomic_write_json(job_dir / "shim_spec.json", shim_spec)

    worker_script = str(Path(__file__).resolve())
    python_exe = sys.executable

    if launcher == "systemd":
        unit_name = f"caprun-{job_id}.service"
        cmd = [
            "systemd-run",
            "--user",
            f"--unit={unit_name}",
            "--property=Type=exec",
            "--property=MemoryAccounting=yes",
            "--property=OOMPolicy=stop",
            f"--property=StandardOutput=file:{log_path}",
            f"--property=StandardError=file:{log_path}",
        ]
        req_mem = int(job_row["req_mem_bytes"])
        if req_mem > 0:
            cmd.append(f"--property=MemoryMax={req_mem}")
            cmd.append("--property=MemorySwapMax=0")
        req_cpu = max(1, int(job_row["req_cpu"]))
        cmd.append(f"--property=CPUQuota={req_cpu * 100}%")
        cmd.extend(["--", python_exe, worker_script, "--state-dir", str(root), "_shim", str(job_dir)])
        rc, _, err = _run_cmd(cmd, timeout=15.0)
        if rc != 0:
            raise RuntimeError(f"systemd-run failed: {err.strip()}")
        return {
            "launcher": "systemd",
            "unit_name": unit_name,
            "pid": None,
            "pgid": None,
            "proc_start_time": "",
            "log_path": str(log_path),
            "artifacts_dir": str(artifacts_dir),
        }

    # POSIX launcher (macOS & Linux without delegated user systemd)
    with open(os.devnull, "rb") as devnull_in, open(log_path, "ab") as log_out:
        proc = subprocess.Popen(
            [python_exe, worker_script, "--state-dir", str(root), "_shim", str(job_dir)],
            stdin=devnull_in,
            stdout=log_out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )
    start_str = read_proc_start_time(proc.pid)
    return {
        "launcher": "posix",
        "unit_name": "",
        "pid": proc.pid,
        "pgid": proc.pid,
        "proc_start_time": start_str,
        "log_path": str(log_path),
        "artifacts_dir": str(artifacts_dir),
    }


def stop_running_job(job_row: sqlite3.Row) -> None:
    """Safely terminate a running job (systemd unit stop OR pgid+start_time verified kill)."""
    launcher = job_row["launcher"]
    if launcher == "systemd":
        unit = job_row["unit_name"]
        if unit:
            _run_cmd(["systemctl", "--user", "stop", unit], timeout=10.0)
        return

    pid = job_row["pid"]
    pgid = job_row["pgid"]
    expected_start = job_row["proc_start_time"] or ""
    if not pgid:
        return
    # Verify PID start time before signaling to avoid PID-reuse accidents
    if pid and expected_start:
        cur_start = read_proc_start_time(int(pid))
        if cur_start and cur_start != expected_start:
            # Original session leader already exited and PID was reused!
            return
    try:
        os.killpg(int(pgid), signal.SIGTERM)
    except ProcessLookupError:
        return
    except PermissionError:
        return
    # Brief grace period, then SIGKILL process group
    deadline = time.time() + 2.0
    while time.time() < deadline:
        alive, _, _, _ = read_pgid_stats(int(pgid))
        if not alive:
            return
        time.sleep(0.1)
    try:
        os.killpg(int(pgid), signal.SIGKILL)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Disposable Stateless Dispatcher Loop (flock-guarded)
# ---------------------------------------------------------------------------


def ensure_dispatcher_running(root: Path) -> None:
    """Auto-start disposable dispatcher if no live instance holds dispatcher.lock."""
    lock_path = root / "dispatcher.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return
    # Lock acquired => no dispatcher is running; release and spawn detached
    fcntl.flock(fd, fcntl.LOCK_UN)
    os.close(fd)

    worker_script = str(Path(__file__).resolve())
    disp_log = root / "dispatcher.log"
    with open(os.devnull, "rb") as dn, open(disp_log, "ab") as lf:
        subprocess.Popen(
            [sys.executable, worker_script, "--state-dir", str(root), "_dispatch"],
            stdin=dn,
            stdout=lf,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
        )


def _suggest_mem_retry(peak_bytes: int, req_bytes: int) -> str:
    base = max(peak_bytes, req_bytes)
    if base <= 0:
        return ""
    # Suggest 1.5x rounded up to nearest 128M (or 1G if >= 2G)
    target = int(base * 1.5)
    if target >= 2 * 1024**3:
        gigs = (target + 1024**3 - 1) // (1024**3)
        return f"Retry with --mem {gigs}G"
    megs = max(128, ((target + 128 * 1024**2 - 1) // (128 * 1024**2)) * 128)
    return f"Retry with --mem {megs}M"


def _row_to_job_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "job_id": row["job_id"],
        "agent_name": row["agent_name"],
        "agent_id": row["agent_id"],
        "owner_key": row["owner_key"],
        "preset": row["preset"],
        "command": json.loads(row["command_json"]),
        "command_display": row["command_display"],
        "cwd": row["cwd"],
        "subdir": row["subdir"],
        "project_id": row["project_id"],
        "git_branch": row["git_branch"],
        "git_commit": row["git_commit"],
        "use_slot": bool(row["use_slot"]),
        "slot_id": row["slot_id"],
        "clean_slot": bool(row["clean_slot"]),
        "locks": json.loads(row["locks_json"] or "[]"),
        "req_cpu": int(row["req_cpu"]),
        "req_mem_bytes": int(row["req_mem_bytes"]),
        "req_gpu_count": int(row["req_gpu_count"]),
        "req_gpu_mem_bytes": int(row["req_gpu_mem_bytes"]),
        "req_gpu_indices": json.loads(row["req_gpu_indices_json"] or "[]"),
        "timeout_s": int(row["timeout_s"]),
        "launcher": row["launcher"],
        "state": row["state"],
        "wait_reason": row["wait_reason"],
        "unit_name": row["unit_name"],
        "pid": row["pid"],
        "pgid": row["pgid"],
        "pinned_cpus": json.loads(row["pinned_cpus_json"] or "[]"),
        "assigned_gpus": json.loads(row["assigned_gpus_json"] or "[]"),
        "cur_mem_bytes": int(row["cur_mem_bytes"]),
        "peak_mem_bytes": int(row["peak_mem_bytes"]),
        "cur_cpu_pct": float(row["cur_cpu_pct"]),
        "cur_vram_bytes": int(row["cur_vram_bytes"]),
        "peak_vram_bytes": int(row["peak_vram_bytes"]),
        "exit_code": row["exit_code"],
        "error_detail": row["error_detail"],
        "retry_hint": row["retry_hint"],
        "log_path": row["log_path"],
        "artifacts_dir": row["artifacts_dir"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }


def _finalize_job(
    conn: sqlite3.Connection,
    root: Path,
    row: sqlite3.Row,
    *,
    final_state: str,
    exit_code: Optional[int],
    peak_mem_bytes: int,
    error_detail: str = "",
    retry_hint: str = "",
    event_msg: str = "",
) -> None:
    job_id = row["job_id"]
    finished_at = now_ts()
    # Best-effort artifact harvest before releasing slot (important for OOM/cancel/timeout)
    if row["slot_id"] is not None and row["project_id"]:
        srow = conn.execute(
            "SELECT path FROM slots WHERE project_id = ? AND slot_id = ?",
            (row["project_id"], row["slot_id"]),
        ).fetchone()
        if srow:
            work_dir = Path(srow["path"])
            if row["subdir"]:
                work_dir = work_dir / row["subdir"]
            globs_list = json.loads(row["artifacts_globs_json"] or "[]")
            if globs_list and row["artifacts_dir"]:
                try:
                    harvest_artifacts(work_dir, Path(row["artifacts_dir"]), globs_list)
                except Exception:
                    pass

    conn.execute("BEGIN IMMEDIATE")
    try:
        cur = conn.execute("SELECT state, peak_mem_bytes FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not cur or cur["state"] in TERMINAL_STATES:
            conn.execute("COMMIT")
            return
        best_peak = max(int(cur["peak_mem_bytes"] or 0), int(peak_mem_bytes or 0))
        conn.execute(
            """
            UPDATE jobs
            SET state = ?, exit_code = ?, peak_mem_bytes = ?, cur_mem_bytes = 0,
                cur_cpu_pct = 0.0, cur_vram_bytes = 0, error_detail = ?,
                retry_hint = ?, wait_reason = '', finished_at = ?
            WHERE job_id = ?
            """,
            (final_state, exit_code, best_peak, error_detail, retry_hint, finished_at, job_id),
        )
        if row["slot_id"] is not None and row["project_id"]:
            failed_ts = finished_at if final_state != "succeeded" else 0.0
            if failed_ts > 0:
                conn.execute(
                    """
                    UPDATE slots SET status = 'idle', job_id = '', last_failed_at = ?
                    WHERE project_id = ? AND slot_id = ? AND job_id = ?
                    """,
                    (failed_ts, row["project_id"], row["slot_id"], job_id),
                )
            else:
                conn.execute(
                    """
                    UPDATE slots SET status = 'idle', job_id = '', last_failed_at = 0
                    WHERE project_id = ? AND slot_id = ? AND job_id = ?
                    """,
                    (row["project_id"], row["slot_id"], job_id),
                )
        if event_msg:
            log_event(conn, final_state, event_msg, agent_name=row["agent_name"], job_id=job_id)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    # Reset failed systemd unit state cleanly (do not collect before reading Result)
    if row["launcher"] == "systemd" and row["unit_name"]:
        _run_cmd(["systemctl", "--user", "reset-failed", row["unit_name"]], timeout=3.0)


def dispatch_tick(
    conn: sqlite3.Connection,
    root: Path,
    *,
    systemd_info: Dict[str, Any],
    cpu_groups: List[List[int]],
) -> bool:
    """Run one 1Hz reconciliation + admission tick. Returns True if any active jobs remain."""
    total_cpu = os.cpu_count() or 1
    total_ram, avail_ram = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    gpus, gpu_procs = read_nvidia_gpus()

    running_rows = conn.execute("SELECT * FROM jobs WHERE state = 'running' ORDER BY started_at ASC").fetchall()
    running_count = len(running_rows)

    # 1. Sample & Reap running jobs
    for row in running_rows:
        job_id = row["job_id"]
        job_dir = root / "jobs" / job_id
        res_file = job_dir / "result.json"
        launcher = row["launcher"]
        cur_mem = int(row["cur_mem_bytes"] or 0)
        peak_mem = int(row["peak_mem_bytes"] or 0)
        cur_cpu = 0.0
        cur_vram = 0
        job_pids: set = set()

        if launcher == "systemd":
            cg = read_unit_cgroup_path(row["unit_name"])
            c_m, p_m = read_cgroup_mem(cg)
            if c_m > 0:
                cur_mem = c_m
            peak_mem = max(peak_mem, p_m, cur_mem)
            job_pids = read_cgroup_pids(cg)
        else:
            pgid = row["pgid"]
            alive, rss_b, cpu_p, pg_pids = read_pgid_stats(int(pgid)) if pgid else (False, 0, 0.0, set())
            cur_mem = rss_b
            peak_mem = max(peak_mem, cur_mem)
            cur_cpu = cpu_p
            job_pids = pg_pids

        # Match GPU compute PIDs to this job's PIDs
        if job_pids and gpu_procs:
            cur_vram = sum(int(p["used_bytes"]) for p in gpu_procs if int(p["pid"]) in job_pids)
        peak_vram = max(int(row["peak_vram_bytes"] or 0), cur_vram)

        # Persist latest live telemetry
        vram_over_ticks = int(row["vram_over_ticks"] or 0)
        req_gpu_mem = int(row["req_gpu_mem_bytes"] or 0)
        if req_gpu_mem > 0 and cur_vram > int(req_gpu_mem * 1.05):
            vram_over_ticks += 1
        else:
            vram_over_ticks = 0

        conn.execute(
            """
            UPDATE jobs
            SET cur_mem_bytes = ?, peak_mem_bytes = ?, cur_cpu_pct = ?,
                cur_vram_bytes = ?, peak_vram_bytes = ?, vram_over_ticks = ?
            WHERE job_id = ? AND state = 'running'
            """,
            (cur_mem, peak_mem, cur_cpu, cur_vram, peak_vram, vram_over_ticks, job_id),
        )

        # Check shim result.json first (normal exit path)
        if res_file.exists():
            try:
                res = json.loads(res_file.read_text(encoding="utf-8"))
                ec = int(res.get("exit_code", 1))
                pm = max(peak_mem, int(res.get("peak_mem_bytes", 0)))
                err_d = str(res.get("error_detail", ""))
                oom_k = int(res.get("cgroup_oom_kills", 0))
                if oom_k > 0:
                    others = max(0, running_count - 1)
                    req_m = int(row["req_mem_bytes"] or 0)
                    cap_s = format_bytes(req_m) if req_m > 0 else format_bytes(pm)
                    _finalize_job(
                        conn,
                        root,
                        row,
                        final_state="oom_killed",
                        exit_code=137,
                        peak_mem_bytes=max(pm, req_m),
                        error_detail=f"OOM-killed by cgroup at {cap_s} RAM cap",
                        retry_hint=_suggest_mem_retry(pm, req_m),
                        event_msg=(
                            f"{row['agent_name']} job {job_id[:8]} hit {cap_s} RAM cap "
                            f"and stopped — {others} other job(s) kept running"
                        ),
                    )
                    continue
                fstate = "succeeded" if ec == 0 else "failed"
                dur = max(0.0, now_ts() - float(row["started_at"] or row["created_at"]))
                ev = (
                    f"{row['agent_name']} job {job_id[:8]} "
                    f"{'finished' if ec == 0 else f'failed (exit {ec})'} "
                    f"in {dur:.1f}s (peak {format_bytes(pm)})"
                )
                _finalize_job(
                    conn,
                    root,
                    row,
                    final_state=fstate,
                    exit_code=ec,
                    peak_mem_bytes=pm,
                    error_detail=err_d,
                    event_msg=ev,
                )
                continue
            except (OSError, ValueError):
                pass

        # Check timeout watchdog
        elapsed = now_ts() - float(row["started_at"] or row["created_at"])
        if elapsed > int(row["timeout_s"]):
            stop_running_job(row)
            others = max(0, running_count - 1)
            _finalize_job(
                conn,
                root,
                row,
                final_state="timed_out",
                exit_code=124,
                peak_mem_bytes=peak_mem,
                error_detail=f"Exceeded timeout {row['timeout_s']}s",
                event_msg=f"{row['agent_name']} job {job_id[:8]} timed out after {int(elapsed)}s",
            )
            continue

        # Check GPU VRAM watchdog (cgroup cannot cap VRAM)
        if vram_over_ticks >= 2 and req_gpu_mem > 0:
            stop_running_job(row)
            others = max(0, running_count - 1)
            _finalize_job(
                conn,
                root,
                row,
                final_state="vram_killed",
                exit_code=137,
                peak_mem_bytes=peak_mem,
                error_detail=(
                    f"VRAM watchdog stopped job: used {format_bytes(cur_vram)} "
                    f"> cap {format_bytes(req_gpu_mem)}"
                ),
                retry_hint=f"Retry with --gpu-mem {format_bytes(int(cur_vram * 1.3))}",
                event_msg=(
                    f"{row['agent_name']} job {job_id[:8]} hit {format_bytes(req_gpu_mem)} VRAM cap "
                    f"and stopped — {others} other job(s) kept running"
                ),
            )
            continue

        # Launcher-specific liveness & OOM checks
        if launcher == "systemd":
            rc_s, out_s, _ = _run_cmd(
                [
                    "systemctl",
                    "--user",
                    "show",
                    row["unit_name"],
                    "-p",
                    "ActiveState",
                    "-p",
                    "Result",
                    "-p",
                    "ExecMainStatus",
                ],
                timeout=4.0,
            )
            if rc_s == 0:
                kv = {}
                for line in out_s.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()
                astate = kv.get("ActiveState", "")
                ures = kv.get("Result", "")
                em_status = kv.get("ExecMainStatus", "")
                if astate in ("inactive", "failed"):
                    # Re-check result.json in case shim just wrote it
                    if res_file.exists():
                        continue
                    others = max(0, running_count - 1)
                    if ures == "oom-kill":
                        cap_s = format_bytes(int(row["req_mem_bytes"]))
                        _finalize_job(
                            conn,
                            root,
                            row,
                            final_state="oom_killed",
                            exit_code=137,
                            peak_mem_bytes=max(peak_mem, int(row["req_mem_bytes"])),
                            error_detail=f"OOM-killed by cgroup at {cap_s} RAM cap",
                            retry_hint=_suggest_mem_retry(peak_mem, int(row["req_mem_bytes"])),
                            event_msg=(
                                f"{row['agent_name']} job {job_id[:8]} hit {cap_s} RAM cap "
                                f"and stopped — {others} other job(s) kept running"
                            ),
                        )
                    else:
                        ec_i = int(em_status) if em_status.lstrip("-").isdigit() else 1
                        fstate = "succeeded" if ec_i == 0 and ures == "success" else "failed"
                        _finalize_job(
                            conn,
                            root,
                            row,
                            final_state=fstate,
                            exit_code=ec_i,
                            peak_mem_bytes=peak_mem,
                            error_detail=f"systemd unit ended with Result={ures}",
                            event_msg=f"{row['agent_name']} job {job_id[:8]} ended ({ures}, exit {ec_i})",
                        )
        else:
            # POSIX soft RAM watchdog + liveness check
            req_mem = int(row["req_mem_bytes"] or 0)
            if req_mem > 0 and cur_mem > req_mem:
                stop_running_job(row)
                others = max(0, running_count - 1)
                cap_s = format_bytes(req_mem)
                _finalize_job(
                    conn,
                    root,
                    row,
                    final_state="oom_killed",
                    exit_code=137,
                    peak_mem_bytes=peak_mem,
                    error_detail=f"Soft RAM watchdog stopped job ({format_bytes(cur_mem)} > {cap_s})",
                    retry_hint=_suggest_mem_retry(peak_mem, req_mem),
                    event_msg=(
                        f"{row['agent_name']} job {job_id[:8]} hit {cap_s} soft RAM cap "
                        f"and stopped — {others} other job(s) kept running"
                    ),
                )
                continue
            pgid = row["pgid"]
            alive, _, _, _ = read_pgid_stats(int(pgid)) if pgid else (False, 0, 0.0, set())
            if not alive and not res_file.exists():
                _finalize_job(
                    conn,
                    root,
                    row,
                    final_state="failed",
                    exit_code=1,
                    peak_mem_bytes=peak_mem,
                    error_detail="Process group exited without writing result.json",
                    event_msg=f"{row['agent_name']} job {job_id[:8]} exited unexpectedly",
                )

    # 2. Admit queued jobs
    running_rows = conn.execute("SELECT * FROM jobs WHERE state = 'running'").fetchall()
    running_dicts = [_row_to_job_dict(r) for r in running_rows]
    queued_rows = conn.execute("SELECT * FROM jobs WHERE state = 'queued' ORDER BY created_at ASC").fetchall()
    default_launcher = "systemd" if systemd_info["available"] else "posix"

    for qrow in queued_rows:
        qdict = _row_to_job_dict(qrow)
        has_slot = True
        if qdict["use_slot"] and qdict["project_id"]:
            idle_cnt = conn.execute(
                "SELECT COUNT(*) FROM slots WHERE project_id = ? AND status = 'idle'",
                (qdict["project_id"],),
            ).fetchone()[0]
            total_cnt = conn.execute(
                "SELECT COUNT(*) FROM slots WHERE project_id = ?",
                (qdict["project_id"],),
            ).fetchone()[0]
            has_slot = (idle_cnt > 0) or (total_cnt < budget["max_slots_per_project"])

        admitted, wait_reason, pinned_cpus, assigned_gpus = evaluate_admission(
            qdict,
            running_dicts,
            host_total_cpu=total_cpu,
            host_total_ram=total_ram,
            host_avail_ram=avail_ram,
            budget=budget,
            cpu_groups=cpu_groups,
            gpus=gpus,
            has_idle_or_creatable_slot=has_slot,
        )
        if not admitted:
            if wait_reason != qrow["wait_reason"]:
                conn.execute(
                    "UPDATE jobs SET wait_reason = ? WHERE job_id = ? AND state = 'queued'",
                    (wait_reason, qrow["job_id"]),
                )
            continue

        # Admit and launch!
        slot_id: Optional[int] = None
        slot_root = Path(qrow["cwd"])
        exec_cwd = slot_root / qrow["subdir"] if qrow["subdir"] else slot_root
        try:
            conn.execute("BEGIN IMMEDIATE")
            fresh = conn.execute("SELECT state FROM jobs WHERE job_id = ?", (qrow["job_id"],)).fetchone()
            if not fresh or fresh["state"] != "queued":
                conn.execute("COMMIT")
                continue
            if qdict["use_slot"] and qdict["project_id"]:
                slot_id, slot_root = prepare_warm_slot(conn, root, qrow, budget)
                exec_cwd = slot_root / qrow["subdir"] if qrow["subdir"] else slot_root
            conn.execute("COMMIT")

            launch_meta = launch_job(
                root,
                qrow,
                launcher=default_launcher,
                slot_root=slot_root,
                exec_cwd=exec_cwd,
                pinned_cpus=pinned_cpus,
                assigned_gpus=assigned_gpus,
            )
            started_ts = now_ts()
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE jobs
                SET state = 'running', wait_reason = '', launcher = ?, unit_name = ?,
                    pid = ?, pgid = ?, proc_start_time = ?, slot_id = ?,
                    pinned_cpus_json = ?, assigned_gpus_json = ?,
                    log_path = ?, artifacts_dir = ?, started_at = ?
                WHERE job_id = ?
                """,
                (
                    launch_meta["launcher"],
                    launch_meta["unit_name"],
                    launch_meta["pid"],
                    launch_meta["pgid"],
                    launch_meta["proc_start_time"],
                    slot_id,
                    json.dumps(pinned_cpus),
                    json.dumps(assigned_gpus),
                    launch_meta["log_path"],
                    launch_meta["artifacts_dir"],
                    started_ts,
                    qrow["job_id"],
                ),
            )
            gpu_tag = f", gpu={assigned_gpus}" if assigned_gpus else ""
            log_event(
                conn,
                "started",
                f"{qrow['agent_name']} started {qrow['command_display'][:60]} "
                f"({qrow['req_cpu']}c, {format_bytes(int(qrow['req_mem_bytes']))}{gpu_tag})",
                agent_name=qrow["agent_name"],
                job_id=qrow["job_id"],
            )
            conn.execute("COMMIT")
            # Update in-memory running_dicts so subsequent queued jobs in same tick see this lease
            updated_row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (qrow["job_id"],)).fetchone()
            if updated_row:
                running_dicts.append(_row_to_job_dict(updated_row))
        except Exception as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            _finalize_job(
                conn,
                root,
                qrow,
                final_state="failed",
                exit_code=1,
                peak_mem_bytes=0,
                error_detail=f"Launch failed: {exc}",
                event_msg=f"{qrow['agent_name']} job {qrow['job_id'][:8]} failed to launch: {exc}",
            )

    active_cnt = conn.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'running')").fetchone()[0]
    return active_cnt > 0


def run_dispatcher(root: Path) -> int:
    lock_path = root / "dispatcher.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return 0

    conn = open_db(root)
    systemd_info = detect_systemd_capabilities()
    cpu_groups = detect_cpu_groups()
    last_active = now_ts()

    stop_flag = [False]

    def _handle_term(_signum: int, _frame: Any) -> None:
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    try:
        while not stop_flag[0]:
            t0 = time.monotonic()
            has_active = dispatch_tick(conn, root, systemd_info=systemd_info, cpu_groups=cpu_groups)
            if has_active:
                last_active = now_ts()
            elif (now_ts() - last_active) >= DISPATCH_IDLE_GRACE_S:
                break
            dt = time.monotonic() - t0
            sleep_for = max(0.15, 1.0 - dt)
            time.sleep(sleep_for)
    finally:
        conn.close()
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)
    return 0


# ---------------------------------------------------------------------------
# RPC Action Handlers (invoked via CLI stdin JSON or imported locally)
# ---------------------------------------------------------------------------


def read_tail_lines(path_str: str, max_lines: int = 30) -> List[str]:
    if not path_str:
        return []
    p = Path(path_str)
    if not p.exists():
        return []
    try:
        size = p.stat().st_size
        read_sz = min(size, 65536)
        with open(p, "rb") as f:
            if size > read_sz:
                f.seek(size - read_sz)
            data = f.read().decode("utf-8", errors="replace")
        lines = data.splitlines()
        return lines[-max_lines:]
    except OSError:
        return []


def build_job_summary(row: sqlite3.Row, *, tail_lines: int = 25) -> Dict[str, Any]:
    d = _row_to_job_dict(row)
    dur = None
    if d["started_at"]:
        end = d["finished_at"] or now_ts()
        dur = round(max(0.0, end - d["started_at"]), 2)
    return {
        "job_id": d["job_id"],
        "state": d["state"],
        "agent_name": d["agent_name"],
        "agent_id": d["agent_id"],
        "preset": d["preset"],
        "command_display": d["command_display"],
        "launcher": d["launcher"],
        "slot_id": d["slot_id"],
        "req_cpu": d["req_cpu"],
        "req_mem_bytes": d["req_mem_bytes"],
        "req_gpu_count": d["req_gpu_count"],
        "req_gpu_mem_bytes": d["req_gpu_mem_bytes"],
        "assigned_gpus": d["assigned_gpus"],
        "exit_code": d["exit_code"],
        "duration_s": dur,
        "peak_mem_bytes": d["peak_mem_bytes"],
        "peak_vram_bytes": d["peak_vram_bytes"],
        "wait_reason": d["wait_reason"],
        "error_detail": d["error_detail"],
        "retry_hint": d["retry_hint"],
        "artifacts_dir": d["artifacts_dir"],
        "tail": read_tail_lines(d["log_path"], max_lines=tail_lines),
    }


def action_doctor(root: Path, _req: Dict[str, Any]) -> Dict[str, Any]:
    sd = detect_systemd_capabilities()
    total_cpu = os.cpu_count() or 1
    cpu_groups = detect_cpu_groups()
    total_ram, avail_ram = read_host_memory()
    gpus, _ = read_nvidia_gpus()
    conn = open_db(root)
    budget = get_host_budget(conn, total_cpu, total_ram)
    conn.close()
    warnings: List[str] = []
    if sys.platform == "linux":
        if not sd["available"]:
            warnings.append(
                f"User systemd cgroup v2 unavailable ({sd['reason']}); "
                "falling back to soft POSIX launcher."
            )
        elif sd["linger"] != "yes":
            warnings.append(
                "loginctl linger is not enabled; SSH disconnect may stop running jobs. "
                "Run: loginctl enable-linger $(whoami)"
            )
    elif sys.platform == "darwin":
        warnings.append(
            "macOS has no cgroups: concurrency queue + soft RSS watchdog enabled (no hard kernel RAM cap)."
        )
    return {
        "ok": True,
        "protocol_version": WORKER_PROTOCOL_VERSION,
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "os": sys.platform,
        "python": platform.python_version(),
        "launcher": "systemd" if sd["available"] else "posix",
        "enforcement": "hard (cgroup v2)" if sd["available"] else "soft (posix watchdog)",
        "systemd": sd,
        "cpu_logical": total_cpu,
        "cpu_physical_groups": len(cpu_groups),
        "ram_total_bytes": total_ram,
        "ram_available_bytes": avail_ram,
        "budget": budget,
        "gpus": gpus,
        "git_available": bool(shutil.which("git")),
        "uv_available": bool(shutil.which("uv")),
        "state_dir": str(root),
        "warnings": warnings,
    }


def action_submit(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    total_cpu = os.cpu_count() or 1
    total_ram, _ = read_host_memory()
    gpus, _ = read_nvidia_gpus()
    conn = open_db(root)
    budget = get_host_budget(conn, total_cpu, total_ram)

    req_cpu = max(1, int(req.get("cpu") or 1))
    req_mem = parse_bytes(req.get("mem"))
    req_gpu_count = max(0, int(req.get("gpu") or 0))
    req_gpu_mem = parse_bytes(req.get("gpu_mem"))
    req_gpu_indices = [int(x) for x in (req.get("gpu_indices") or [])]
    timeout_s = parse_duration(req.get("timeout", "1h"))

    # Fail fast if request exceeds total target capacity
    if req_cpu > budget["max_cpu"]:
        conn.close()
        return {
            "ok": False,
            "error": f"Requested {req_cpu} CPUs exceeds target budget ({budget['max_cpu']} CPUs).",
        }
    if req_mem > 0 and budget["max_mem_bytes"] > 0 and req_mem > budget["max_mem_bytes"]:
        conn.close()
        return {
            "ok": False,
            "error": (
                f"Requested RAM {format_bytes(req_mem)} exceeds target budget "
                f"({format_bytes(budget['max_mem_bytes'])})."
            ),
        }
    if (req_gpu_count > 0 or req_gpu_mem > 0) and not gpus:
        conn.close()
        return {"ok": False, "error": "GPU requested, but target has no NVIDIA GPUs detected."}
    if req_gpu_count > len(gpus):
        conn.close()
        return {"ok": False, "error": f"Requested {req_gpu_count} GPUs, target only has {len(gpus)}."}
    if req_gpu_mem > 0 and gpus:
        max_single_vram = max(int(g["total_bytes"]) for g in gpus)
        if req_gpu_mem > max_single_vram:
            conn.close()
            return {
                "ok": False,
                "error": (
                    f"Requested GPU VRAM {format_bytes(req_gpu_mem)} exceeds largest GPU "
                    f"({format_bytes(max_single_vram)})."
                ),
            }

    job_id = uuid.uuid4().hex[:12]
    job_dir = root / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)

    # Store ephemeral secret env passthrough with 0600 (shim unlinks immediately)
    env_secrets = req.get("env_secrets") or {}
    if env_secrets:
        _atomic_write_json(job_dir / "secrets_env.json", env_secrets, mode=0o600)

    # Store uploaded snapshot bundle/archive if provided inline via base64
    snapshot_path = str(req.get("snapshot_path") or "")
    if req.get("snapshot_b64"):
        ext = str(req.get("snapshot_ext") or ".bundle")
        snap_file = job_dir / f"snapshot{ext}"
        snap_file.write_bytes(base64.b64decode(req["snapshot_b64"]))
        snapshot_path = str(snap_file)

    cmd_val = req["command"]
    if isinstance(cmd_val, list):
        cmd_display = " ".join(shlex.quote(str(x)) for x in cmd_val)
    else:
        cmd_display = str(cmd_val)

    sd = detect_systemd_capabilities()
    launcher = "systemd" if sd["available"] else "posix"
    agent_name = str(req.get("agent_name") or "human")
    agent_id = str(req.get("agent_id") or agent_name)
    owner_key = str(req.get("owner_key") or agent_id)
    locks = list(req.get("locks") or [])
    shared_links = req.get("shared_links") or {}
    # Exclusive shared links automatically acquire named locks
    for sname, sspec in shared_links.items():
        if str(sspec.get("mode", "ro")).lower() == "exclusive":
            lk = f"shared:{sname}"
            if lk not in locks:
                locks.append(lk)

    conn.execute("BEGIN IMMEDIATE")
    try:
        conn.execute(
            """
            INSERT INTO jobs (
                job_id, agent_name, agent_id, owner_key, preset,
                command_json, command_display, cwd, subdir, project_id,
                git_branch, git_commit, use_slot, clean_slot, snapshot_path,
                shared_links_json, locks_json, setup_cmd, verify_import,
                artifacts_globs_json, req_cpu, req_mem_bytes, req_gpu_count,
                req_gpu_mem_bytes, req_gpu_indices_json, timeout_s, launcher,
                state, created_at
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?, ?,
                'queued', ?
            )
            """,
            (
                job_id,
                agent_name,
                agent_id,
                owner_key,
                str(req.get("preset") or ""),
                json.dumps(cmd_val),
                cmd_display,
                str(req.get("cwd") or os.getcwd()),
                str(req.get("subdir") or ""),
                str(req.get("project_id") or ""),
                str(req.get("git_branch") or ""),
                str(req.get("git_commit") or ""),
                1 if req.get("use_slot") else 0,
                1 if req.get("clean_slot") else 0,
                snapshot_path,
                json.dumps(shared_links),
                json.dumps(locks),
                str(req.get("setup_cmd") or ""),
                str(req.get("verify_import") or ""),
                json.dumps(list(req.get("artifacts_globs") or [])),
                req_cpu,
                req_mem,
                req_gpu_count,
                req_gpu_mem,
                json.dumps(req_gpu_indices),
                timeout_s,
                launcher,
                now_ts(),
            ),
        )
        log_event(
            conn,
            "queued",
            f"{agent_name} queued {cmd_display[:60]} ({req_cpu}c, {format_bytes(req_mem)})",
            agent_name=agent_name,
            job_id=job_id,
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        conn.close()
        raise

    ensure_dispatcher_running(root)

    wait_s = float(req.get("wait_s", 0.0))
    if wait_s > 0:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row and row["state"] in TERMINAL_STATES:
                summary = build_job_summary(row)
                conn.close()
                return {"ok": True, "detached": False, **summary}
            time.sleep(0.25)

    row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    summary = build_job_summary(row)
    conn.close()
    return {"ok": True, "detached": summary["state"] not in TERMINAL_STATES, **summary}


def action_wait(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    job_id = str(req["job_id"])
    timeout_s = float(req.get("timeout_s", 120.0))
    conn = open_db(root)
    row = conn.execute("SELECT * FROM jobs WHERE job_id LIKE ? ORDER BY created_at DESC LIMIT 1", (f"{job_id}%",)).fetchone()
    if not row:
        conn.close()
        return {"ok": False, "error": f"Job not found: {job_id}"}
    exact_id = row["job_id"]
    if row["state"] in ACTIVE_STATES:
        ensure_dispatcher_running(root)
    deadline = time.monotonic() + timeout_s
    while True:
        row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (exact_id,)).fetchone()
        if not row or row["state"] in TERMINAL_STATES or time.monotonic() >= deadline:
            break
        time.sleep(0.3)
    summary = build_job_summary(row)
    conn.close()
    return {"ok": True, "completed": summary["state"] in TERMINAL_STATES, **summary}


def action_logs(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    job_id = str(req["job_id"])
    offset = int(req.get("offset", 0))
    tail_lines = req.get("tail")
    conn = open_db(root)
    row = conn.execute("SELECT * FROM jobs WHERE job_id LIKE ? ORDER BY created_at DESC LIMIT 1", (f"{job_id}%",)).fetchone()
    conn.close()
    if not row:
        return {"ok": False, "error": f"Job not found: {job_id}"}
    log_path = Path(row["log_path"]) if row["log_path"] else None
    chunk = ""
    next_offset = offset
    if log_path and log_path.exists():
        size = log_path.stat().st_size
        if tail_lines is not None and offset == 0:
            lines = read_tail_lines(str(log_path), max_lines=int(tail_lines))
            chunk = "\n".join(lines) + ("\n" if lines else "")
            next_offset = size
        else:
            start = min(offset, size)
            with open(log_path, "rb") as f:
                f.seek(start)
                data = f.read(262144)
            chunk = data.decode("utf-8", errors="replace")
            next_offset = start + len(data)
    return {
        "ok": True,
        "job_id": row["job_id"],
        "state": row["state"],
        "chunk": chunk,
        "next_offset": next_offset,
    }


def action_cancel(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    job_id = str(req["job_id"])
    requester_owner = str(req.get("owner_key") or "")
    requester_name = str(req.get("agent_name") or "human")
    force = bool(req.get("force", False))

    conn = open_db(root)
    row = conn.execute("SELECT * FROM jobs WHERE job_id LIKE ? ORDER BY created_at DESC LIMIT 1", (f"{job_id}%",)).fetchone()
    if not row:
        conn.close()
        return {"ok": False, "error": f"Job not found: {job_id}"}
    if row["state"] in TERMINAL_STATES:
        conn.close()
        return {"ok": True, "job_id": row["job_id"], "state": row["state"], "message": "Job already finished."}

    if not force and requester_owner and row["owner_key"] != requester_owner:
        conn.close()
        return {
            "ok": False,
            "error": (
                f"Ownership mismatch: job {row['job_id'][:8]} belongs to {row['agent_name']} "
                f"({row['owner_key']}), not {requester_owner}. "
                f"Humans may override from CLI with: caprun cancel --force {row['job_id'][:8]}"
            ),
        }

    if row["state"] == "running":
        stop_running_job(row)

    _finalize_job(
        conn,
        root,
        row,
        final_state="canceled",
        exit_code=130,
        peak_mem_bytes=int(row["peak_mem_bytes"] or 0),
        error_detail=f"Canceled by {requester_name}",
        event_msg=f"{row['agent_name']} job {row['job_id'][:8]} canceled by {requester_name}",
    )
    conn.close()
    return {"ok": True, "job_id": row["job_id"], "state": "canceled"}


def build_status_snapshot(root: Path, *, limit: int = 30, include_log_job: str = "") -> Dict[str, Any]:
    conn = open_db(root)
    total_cpu = os.cpu_count() or 1
    total_ram, avail_ram = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    gpus, gpu_procs = read_nvidia_gpus()
    sd = detect_systemd_capabilities()
    load1, load5, load15 = read_host_loadavg()

    active_rows = conn.execute(
        "SELECT * FROM jobs WHERE state IN ('running', 'queued') ORDER BY CASE state WHEN 'running' THEN 0 ELSE 1 END, created_at ASC"
    ).fetchall()
    recent_rows = conn.execute(
        "SELECT * FROM jobs WHERE state NOT IN ('running', 'queued') ORDER BY finished_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    event_rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40").fetchall()

    running_jobs = [_row_to_job_dict(r) for r in active_rows if r["state"] == "running"]
    queued_jobs = [_row_to_job_dict(r) for r in active_rows if r["state"] == "queued"]
    recent_jobs = [_row_to_job_dict(r) for r in recent_rows]

    # Compute stacked per-agent & external resource breakdowns for UI
    ram_by_agent: Dict[str, int] = {}
    cpu_by_agent: Dict[str, int] = {}
    for j in running_jobs:
        ag = j["agent_name"]
        used_m = max(int(j["cur_mem_bytes"]), 0)
        ram_by_agent[ag] = ram_by_agent.get(ag, 0) + used_m
        cpu_by_agent[ag] = cpu_by_agent.get(ag, 0) + max(1, int(j["req_cpu"]))

    managed_ram = sum(ram_by_agent.values())
    used_ram = max(0, total_ram - avail_ram)
    external_ram = max(0, used_ram - managed_ram)

    # GPU per-agent & external breakdown
    gpu_views: List[Dict[str, Any]] = []
    for g in gpus:
        gidx = int(g["index"])
        by_agent: Dict[str, int] = {}
        managed_v = 0
        for j in running_jobs:
            if gidx in (j["assigned_gpus"] or []):
                v = int(j["cur_vram_bytes"]) // max(1, len(j["assigned_gpus"]))
                by_agent[j["agent_name"]] = by_agent.get(j["agent_name"], 0) + v
                managed_v += v
        ext_v = max(0, int(g["used_bytes"]) - managed_v)
        gpu_views.append(
            {
                **g,
                "by_agent_bytes": by_agent,
                "external_bytes": ext_v,
            }
        )

    log_tail: Optional[Dict[str, Any]] = None
    if include_log_job:
        lrow = conn.execute(
            "SELECT job_id, state, log_path FROM jobs WHERE job_id LIKE ? ORDER BY created_at DESC LIMIT 1",
            (f"{include_log_job}%",),
        ).fetchone()
        if lrow:
            log_tail = {
                "job_id": lrow["job_id"],
                "state": lrow["state"],
                "lines": read_tail_lines(lrow["log_path"], max_lines=80),
            }

    events = [
        {
            "id": int(e["id"]),
            "ts": float(e["ts"]),
            "kind": e["kind"],
            "agent_name": e["agent_name"],
            "job_id": e["job_id"],
            "message": e["message"],
        }
        for e in event_rows
    ]
    conn.close()

    return {
        "ok": True,
        "ts": now_ts(),
        "host": {
            "hostname": socket.gethostname(),
            "os": sys.platform,
            "launcher": "systemd" if sd["available"] else "posix",
            "enforcement": "hard (cgroup v2)" if sd["available"] else "soft (posix)",
            "cpu_total": total_cpu,
            "cpu_budget": budget["max_cpu"],
            "cpu_by_agent": cpu_by_agent,
            "loadavg": [round(load1, 2), round(load5, 2), round(load15, 2)],
            "ram_total_bytes": total_ram,
            "ram_available_bytes": avail_ram,
            "ram_budget_bytes": budget["max_mem_bytes"],
            "ram_by_agent_bytes": ram_by_agent,
            "ram_external_bytes": external_ram,
            "gpus": gpu_views,
        },
        "running": running_jobs,
        "queued": queued_jobs,
        "recent": recent_jobs,
        "events": events,
        "log_tail": log_tail,
    }


def action_status(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    if req.get("ensure_dispatch"):
        conn = open_db(root)
        active = conn.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'running')").fetchone()[0]
        conn.close()
        if active > 0:
            ensure_dispatcher_running(root)
    return build_status_snapshot(
        root,
        limit=int(req.get("limit", 25)),
        include_log_job=str(req.get("log_job") or ""),
    )


def action_stream(root: Path, req: Dict[str, Any]) -> None:
    interval = max(0.5, float(req.get("interval_s", 1.0)))
    limit = int(req.get("limit", 25))
    try:
        while True:
            t0 = time.monotonic()
            snap = build_status_snapshot(root, limit=limit)
            sys.stdout.write(json.dumps(snap, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            dt = time.monotonic() - t0
            time.sleep(max(0.2, interval - dt))
    except (BrokenPipeError, KeyboardInterrupt):
        return


def action_tar_artifacts(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    job_id = str(req["job_id"])
    conn = open_db(root)
    row = conn.execute("SELECT job_id, artifacts_dir FROM jobs WHERE job_id LIKE ? ORDER BY created_at DESC LIMIT 1", (f"{job_id}%",)).fetchone()
    conn.close()
    if not row:
        return {"ok": False, "error": f"Job not found: {job_id}"}
    adir = Path(row["artifacts_dir"]) if row["artifacts_dir"] else None
    if not adir or not adir.exists():
        return {"ok": True, "job_id": row["job_id"], "files": [], "tar_b64": ""}
    files = [str(p.relative_to(adir)) for p in sorted(adir.rglob("*")) if p.is_file()]
    if not files:
        return {"ok": True, "job_id": row["job_id"], "files": [], "tar_b64": ""}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel in files:
            tf.add(str(adir / rel), arcname=rel)
    return {
        "ok": True,
        "job_id": row["job_id"],
        "files": files,
        "tar_b64": base64.b64encode(buf.getvalue()).decode("ascii"),
    }


def action_set_budget(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    max_cpu = int(req["max_cpu"]) if req.get("max_cpu") is not None else None
    max_mem = parse_bytes(req["max_mem"]) if req.get("max_mem") is not None else None
    reserve = parse_bytes(req["ram_reserve"]) if req.get("ram_reserve") is not None else None
    max_slots = int(req["max_slots"]) if req.get("max_slots") is not None else None
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        """
        INSERT INTO host_budget (id, max_cpu, max_mem_bytes, ram_reserve_bytes, max_slots_per_project)
        VALUES (1, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
            max_cpu = COALESCE(excluded.max_cpu, host_budget.max_cpu),
            max_mem_bytes = COALESCE(excluded.max_mem_bytes, host_budget.max_mem_bytes),
            ram_reserve_bytes = COALESCE(excluded.ram_reserve_bytes, host_budget.ram_reserve_bytes),
            max_slots_per_project = COALESCE(excluded.max_slots_per_project, host_budget.max_slots_per_project)
        """,
        (max_cpu, max_mem, reserve, max_slots),
    )
    conn.execute("COMMIT")
    total_cpu = os.cpu_count() or 1
    total_ram, _ = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    conn.close()
    return {"ok": True, "budget": budget}


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------


def handle_rpc(action: str, req: Dict[str, Any], root: Path) -> Dict[str, Any]:
    handlers = {
        "doctor": action_doctor,
        "submit": action_submit,
        "wait": action_wait,
        "logs": action_logs,
        "cancel": action_cancel,
        "status": action_status,
        "tar_artifacts": action_tar_artifacts,
        "set_budget": action_set_budget,
    }
    fn = handlers.get(action)
    if not fn:
        return {"ok": False, "error": f"Unknown worker action: {action}"}
    return fn(root, req)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="caprun-worker")
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("action")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args(argv)
    root = state_root(args.state_dir)

    if args.action == "_dispatch":
        return run_dispatcher(root)
    if args.action == "_shim":
        if not args.extra:
            sys.stderr.write("_shim requires job_dir\n")
            return 2
        return run_shim(Path(args.extra[0]))

    raw_in = sys.stdin.read().strip()
    req = json.loads(raw_in) if raw_in else {}
    if args.action == "stream":
        action_stream(root, req)
        return 0
    resp = handle_rpc(args.action, req, root)
    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
