#!/usr/bin/env python3
"""Self-contained caprun target worker (Python 3.9+ stdlib only, zero external imports).

Runs both locally and on remote Linux hosts (uploaded atomically by content hash over SSH).
All persistent state lives on the target machine in SQLite WAL; the dispatcher is the
sole state-transition writer for launching/running/stopping jobs and reconciles on startup.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import fnmatch
import hashlib
import hmac
import io
import ipaddress
import json
import os
import platform
import re
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unicodedata
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

IS_WINDOWS = sys.platform == "win32"
if IS_WINDOWS:
    from ctypes import wintypes
    import msvcrt
else:
    import fcntl

WORKER_PROTOCOL_VERSION = 4
SCHEMA_VERSION = 5
DISPATCH_IDLE_GRACE_S = 20.0
STARVATION_HEAD_WAIT_S = 30.0
DEFAULT_RAM_RESERVE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety headroom
DEFAULT_MEM_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB fallback cap
MAX_PULL_TAR_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap for inline pull
TERMINAL_STATES = frozenset(
    {"succeeded", "failed", "oom_killed", "vram_killed", "timed_out", "canceled", "loop_stopped"}
)
LIVE_STATES = frozenset({"launching", "running", "stopping"})
ACTIVE_STATES = frozenset({"queued", "launching", "running", "stopping"})
JOB_ID_RE = re.compile(r"^[0-9a-f]{6,12}$")
PROJECT_ID_RE = re.compile(r"^[0-9a-f]{16}$")
SAFE_BASE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "SHELL",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "APPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "OS",
    "SYSTEMDRIVE",
)


# ---------------------------------------------------------------------------
# Formatting, Parsing & Path Helpers
# ---------------------------------------------------------------------------


def parse_bytes(val: Any) -> int:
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


def is_within(child: Path, parent: Path) -> bool:
    """Safe path containment check (avoids prefix collision like slots/1 vs slots/10)."""
    try:
        c = os.path.realpath(str(child))
        p = os.path.realpath(str(parent))
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def validate_rel_subpath(rel: str) -> str:
    if not rel:
        return ""
    norm = str(rel).replace("\\", "/")
    p = Path(norm)
    if p.is_absolute() or p.drive or ".." in p.parts:
        raise ValueError(f"Unsafe relative path: {rel!r}")
    return p.as_posix()


def _chmod_safe(path: Path, mode: int) -> None:
    if IS_WINDOWS:
        return
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _fchmod_safe(fd: int, mode: int) -> None:
    if IS_WINDOWS or not hasattr(os, "fchmod"):
        return
    try:
        os.fchmod(fd, mode)
    except OSError:
        pass


def _replace_retry(src: str, dst: str) -> None:
    for attempt in range(5):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if not IS_WINDOWS or attempt == 4:
                raise
            time.sleep(0.02 * (attempt + 1))


def flock_exclusive(fd: int, *, blocking: bool = True) -> bool:
    """Cross-platform exclusive file lock (fcntl.flock on POSIX, msvcrt.locking on Windows)."""
    if not IS_WINDOWS:
        flags = fcntl.LOCK_EX if blocking else (fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            fcntl.flock(fd, flags)
            return True
        except BlockingIOError:
            return False
    # Windows: lock byte 0 via msvcrt.locking
    try:
        if os.fstat(fd).st_size == 0:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"\0")
    except OSError:
        pass
    deadline = time.monotonic() + (10.0 if blocking else 0.0)
    while True:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            if not blocking or time.monotonic() >= deadline:
                return False
            time.sleep(0.02)


def funlock(fd: int) -> None:
    if not IS_WINDOWS:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return
    try:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    except OSError:
        pass


def is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    if IS_WINDOWS:
        if hasattr(os.path, "isjunction"):
            try:
                if os.path.isjunction(str(path)):
                    return True
            except OSError:
                pass
        try:
            st = os.lstat(str(path))
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & 0x0400:  # FILE_ATTRIBUTE_REPARSE_POINT
                return True
        except OSError:
            pass
    return False


def _remove_link(path: Path) -> None:
    if IS_WINDOWS and is_reparse_or_symlink(path):
        try:
            os.rmdir(str(path))
            return
        except OSError:
            pass
    path.unlink()


def _create_shared_link(dest: Path, src: Path) -> None:
    if not IS_WINDOWS:
        dest.symlink_to(src)
        return
    try:
        dest.symlink_to(src, target_is_directory=src.is_dir())
        return
    except OSError:
        if src.is_dir():
            jenv = _c_locale_env()
            jenv["CAPRUN_J_DST"] = str(dest)
            jenv["CAPRUN_J_SRC"] = str(src)
            rc, _, err = _run_cmd(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "New-Item -ItemType Junction -Path $env:CAPRUN_J_DST -Target $env:CAPRUN_J_SRC | Out-Null",
                ],
                env=jenv,
                timeout=10.0,
            )
            if rc == 0:
                return
            raise RuntimeError(f"Failed to create Windows directory junction {dest} -> {src}: {err.strip()}") from None
        raise


def _rmtree_safe(path: Path) -> None:
    """Remove a directory tree safely (never follows symlinks/junctions; clears Windows readonly files)."""
    if not path.exists() and not is_reparse_or_symlink(path):
        return
    if is_reparse_or_symlink(path):
        try:
            _remove_link(path)
        except OSError:
            pass
        return
    if IS_WINDOWS:
        # Remove any nested junctions/symlinks first without descending into targets!
        for dirpath, dirnames, _ in os.walk(str(path), topdown=True, followlinks=False):
            keep: List[str] = []
            for d in dirnames:
                dp = Path(dirpath) / d
                if is_reparse_or_symlink(dp):
                    try:
                        _remove_link(dp)
                    except OSError:
                        pass
                else:
                    keep.append(d)
            dirnames[:] = keep

        def _clear_ro(func: Any, fpath: str, _exc: Any) -> None:
            try:
                os.chmod(fpath, 0o700)
                func(fpath)
            except OSError:
                pass

        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_clear_ro)
        else:
            shutil.rmtree(path, onerror=_clear_ro)
        return
    shutil.rmtree(path, ignore_errors=True)


def state_root(override: Optional[str] = None) -> Path:
    if override:
        p = Path(override).expanduser()
    elif os.environ.get("CAPRUN_STATE_DIR"):
        p = Path(os.environ["CAPRUN_STATE_DIR"]).expanduser()
    else:
        xdg = os.environ.get("XDG_STATE_HOME")
        if xdg:
            p = Path(xdg).expanduser() / "caprun"
        elif IS_WINDOWS and os.environ.get("LOCALAPPDATA"):
            p = Path(os.environ["LOCALAPPDATA"]) / "caprun" / "state"
        else:
            p = Path.home() / ".local" / "state" / "caprun"
    p.mkdir(parents=True, exist_ok=True, mode=0o700)
    _chmod_safe(p, 0o700)
    return p


def _worker_self_hash() -> str:
    try:
        return hashlib.sha256(Path(__file__).resolve().read_bytes()).hexdigest()[:16]
    except OSError:
        return "unknown"


def _atomic_write_json(path: Path, data: Any, mode: Optional[int] = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        _fchmod_safe(fd, mode if mode is not None else 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        _replace_retry(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _unlink_quiet(path: Optional[Path]) -> None:
    if not path:
        return
    try:
        if is_reparse_or_symlink(path):
            _remove_link(path)
        elif path.exists():
            path.unlink()
    except OSError:
        pass


# ---------------------------------------------------------------------------
# System & Hardware Telemetry
# ---------------------------------------------------------------------------


def _c_locale_env() -> Dict[str, str]:
    if IS_WINDOWS:
        env = {k: os.environ[k] for k in SAFE_BASE_ENV_KEYS if k in os.environ}
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        return env
    env = {
        k: os.environ[k]
        for k in ("PATH", "HOME", "USER", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
        if k in os.environ
    }
    if sys.platform == "linux" and "XDG_RUNTIME_DIR" not in env:
        rt = f"/run/user/{os.getuid()}"
        if os.path.isdir(rt):
            env["XDG_RUNTIME_DIR"] = rt
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    return env


def _run_cmd(
    cmd: Sequence[str],
    *,
    timeout: float = 5.0,
    cwd: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    input_bytes: Optional[bytes] = None,
) -> Tuple[int, str, str]:
    try:
        run_kw: Dict[str, Any] = {}
        if IS_WINDOWS:
            run_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.run(
            list(cmd),
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=env,
            timeout=timeout,
            check=False,
            **run_kw,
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


def read_boot_id() -> str:
    """Stable identifier for the current OS boot (detects rebooted stale jobs)."""
    if sys.platform == "linux":
        try:
            return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    if sys.platform == "darwin":
        rc, out, _ = _run_cmd(["sysctl", "-n", "kern.boottime"], env=_c_locale_env(), timeout=3.0)
        if rc == 0:
            return " ".join(out.strip().split())
    if IS_WINDOWS:
        try:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GetTickCount64.restype = ctypes.c_uint64
            uptime_s = float(k32.GetTickCount64()) / 1000.0
            return f"win:{int(time.time() - uptime_s)}"
        except Exception:
            return ""
    return ""


def _boots_differ(expected_boot: str, cur_boot: str) -> bool:
    if not expected_boot or not cur_boot:
        return False
    if expected_boot.startswith("win:") and cur_boot.startswith("win:"):
        try:
            return abs(int(expected_boot[4:]) - int(cur_boot[4:])) > 120
        except ValueError:
            return False
    return expected_boot != cur_boot


def get_allowed_cpus() -> List[int]:
    """Return logical CPUs available to this process (respects container cpusets)."""
    if hasattr(os, "sched_getaffinity"):
        try:
            cpus = sorted(os.sched_getaffinity(0))
            if cpus:
                return cpus
        except OSError:
            pass
    return list(range(os.cpu_count() or 1))


def detect_cpu_groups() -> List[List[int]]:
    """Group allowed logical CPU IDs by physical core (SMT siblings together) on Linux."""
    allowed = get_allowed_cpus()
    allowed_set = set(allowed)
    if sys.platform != "linux":
        return [[c] for c in allowed]
    groups: List[List[int]] = []
    seen = set()
    for cpu_id in allowed:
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
        siblings = sorted(c for c in set(siblings or [cpu_id]) if c in allowed_set)
        if not siblings:
            siblings = [cpu_id]
        for s in siblings:
            seen.add(s)
        groups.append(siblings)
    return groups or [[c] for c in allowed]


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
        rc, out, _ = _run_cmd(["sysctl", "-n", "hw.memsize"], env=_c_locale_env())
        if rc == 0 and out.strip().isdigit():
            total = int(out.strip())
        avail = 0
        rc2, vm_out, _ = _run_cmd(["vm_stat"], env=_c_locale_env())
        if rc2 == 0:
            page_size = 4096
            m_ps = re.search(r"page size of (\d+) bytes", vm_out)
            if m_ps:
                page_size = int(m_ps.group(1))
            pages: Dict[str, int] = {}
            for line in vm_out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    v_clean = v.strip().rstrip(".")
                    if v_clean.isdigit():
                        pages[k.strip()] = int(v_clean)
            free_pages = (
                pages.get("Pages free", 0)
                + pages.get("Pages inactive", 0)
                + pages.get("Pages speculative", 0)
                + pages.get("Pages purgeable", 0)
            )
            avail = min(total, free_pages * page_size) if total else free_pages * page_size
        return (total, avail)

    if IS_WINDOWS:
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", wintypes.DWORD),
                    ("dwMemoryLoad", wintypes.DWORD),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            ms = MEMORYSTATUSEX()
            ms.dwLength = ctypes.sizeof(ms)
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.GlobalMemoryStatusEx.restype = wintypes.BOOL
            k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(MEMORYSTATUSEX)]
            if k32.GlobalMemoryStatusEx(ctypes.byref(ms)):
                return (int(ms.ullTotalPhys), int(ms.ullAvailPhys))
        except Exception:
            pass
        return (0, 0)

    return (0, 0)


def read_host_loadavg() -> Tuple[float, float, float]:
    try:
        return os.getloadavg()
    except (AttributeError, OSError):
        return (0.0, 0.0, 0.0)


def read_nvidia_gpus() -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not shutil.which("nvidia-smi"):
        return ([], [])
    rc, out, _ = _run_cmd(
        [
            "nvidia-smi",
            "--query-gpu=index,uuid,name,memory.total,memory.used,memory.free,utilization.gpu",
            "--format=csv,noheader,nounits",
        ],
        env=_c_locale_env(),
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
        env=_c_locale_env(),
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
    """Check whether rootless systemd user transient service + cgroup v2 memory work."""
    info: Dict[str, Any] = {
        "available": False,
        "has_cpu_controller": False,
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
    rc, out, err = _run_cmd(["systemctl", "--user", "is-system-running"], env=_c_locale_env(), timeout=4.0)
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
    if "memory" not in controllers:
        info["reason"] = f"cgroup v2 memory controller not delegated: {controllers}"
        return info
    info["has_cpu_controller"] = "cpu" in controllers
    rc_l, out_l, _ = _run_cmd(["loginctl", "show-user", str(uid), "-p", "Linger"], env=_c_locale_env(), timeout=3.0)
    if rc_l == 0 and "=" in out_l:
        info["linger"] = out_l.strip().split("=", 1)[1].strip()
    info["available"] = True
    return info


def parse_systemd_show(output: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def read_self_cgroup_path() -> Optional[Path]:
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
    if sys.platform != "linux" or not unit_name:
        return None
    uid = os.getuid()
    direct = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit_name}")
    if direct.exists():
        return direct
    rc, out, _ = _run_cmd(
        ["systemctl", "--user", "show", unit_name, "-p", "ControlGroup", "--value"],
        env=_c_locale_env(),
        timeout=3.0,
    )
    if rc == 0 and out.strip():
        p = Path("/sys/fs/cgroup") / out.strip().lstrip("/")
        if p.exists():
            return p
    return None


def read_cgroup_mem(cg_path: Optional[Path]) -> Tuple[int, int]:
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
    """Locale-independent start identifier for PID-reuse detection."""
    if IS_WINDOWS:
        try:
            class FILETIME(ctypes.Structure):
                _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.GetProcessTimes.restype = wintypes.BOOL
            k32.GetProcessTimes.argtypes = [
                wintypes.HANDLE,
                ctypes.POINTER(FILETIME),
                ctypes.POINTER(FILETIME),
                ctypes.POINTER(FILETIME),
                ctypes.POINTER(FILETIME),
            ]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            h = k32.OpenProcess(0x1000, False, int(pid))
            if not h:
                return ""
            try:
                ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
                if k32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                    val = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
                    return f"win:{val}"
            finally:
                k32.CloseHandle(h)
        except Exception:
            pass
        return ""
    if sys.platform == "linux":
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            rp = raw.rfind(")")
            if rp > 0:
                fields = raw[rp + 2 :].split()
                if len(fields) > 19:
                    return f"linux:{fields[19]}"
        except OSError:
            return ""
    rc, out, _ = _run_cmd(["ps", "-o", "lstart=", "-p", str(pid)], env=_c_locale_env(), timeout=3.0)
    if rc == 0:
        return " ".join(out.strip().split())
    return ""


def _win_pid_is_alive(pid: int) -> bool:
    if not IS_WINDOWS or pid <= 0:
        return False
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.GetExitCodeProcess.restype = wintypes.BOOL
        k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return False
        try:
            code = wintypes.DWORD(0)
            if k32.GetExitCodeProcess(h, ctypes.byref(code)):
                return int(code.value) == 259  # STILL_ACTIVE
        finally:
            k32.CloseHandle(h)
    except Exception:
        pass
    return False


def _win_pid_rss_bytes(pid: int) -> int:
    if not IS_WINDOWS or pid <= 0:
        return 0
    try:
        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        get_mem = getattr(k32, "K32GetProcessMemoryInfo", None)
        if get_mem is None:
            psapi = ctypes.WinDLL("psapi", use_last_error=True)
            get_mem = psapi.GetProcessMemoryInfo
        get_mem.restype = wintypes.BOOL
        get_mem.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]

        h = k32.OpenProcess(0x1000 | 0x0010, False, int(pid))
        if not h:
            h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return 0
        try:
            pmc = PROCESS_MEMORY_COUNTERS()
            pmc.cb = ctypes.sizeof(pmc)
            if get_mem(h, ctypes.byref(pmc), pmc.cb):
                return int(pmc.WorkingSetSize)
        finally:
            k32.CloseHandle(h)
    except Exception:
        pass
    return 0


def _win_snapshot_process_trees(root_pids: Sequence[int]) -> Dict[int, Dict[str, Any]]:
    """Single Toolhelp32 pass returning per-root-pid descendant RSS and PID sets on Windows."""
    if not IS_WINDOWS or not root_pids:
        return {}
    children: Dict[int, List[int]] = {}
    alive_set: set = set()
    try:
        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]

        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    p_id = int(pe.th32ProcessID)
                    pp_id = int(pe.th32ParentProcessID)
                    alive_set.add(p_id)
                    if pp_id != p_id:
                        children.setdefault(pp_id, []).append(p_id)
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
    except Exception:
        return {}

    out: Dict[int, Dict[str, Any]] = {}
    for rp in root_pids:
        if rp not in alive_set:
            continue
        tree_pids: set = set()
        stack = [int(rp)]
        while stack:
            cur = stack.pop()
            if cur in tree_pids:
                continue
            tree_pids.add(cur)
            for ch in children.get(cur, ()):
                if ch not in tree_pids:
                    stack.append(ch)
        rss = sum(_win_pid_rss_bytes(p) for p in tree_pids)
        out[int(rp)] = {"rss_bytes": rss, "cpu_pct": 0.0, "pids": tree_pids}
    return out


def _win_terminate_pid(pid: int) -> None:
    if not IS_WINDOWS or pid <= 0:
        return
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.TerminateProcess.restype = wintypes.BOOL
        k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x0001, False, int(pid))
        if h:
            try:
                k32.TerminateProcess(h, 137)
            finally:
                k32.CloseHandle(h)
    except Exception:
        pass
    if _win_pid_is_alive(pid):
        _run_cmd(["taskkill", "/F", "/T", "/PID", str(pid)], env=_c_locale_env(), timeout=5.0)


class _WinJobObject:
    """Native Win32 Job Object enforcing hard memory cap, CPU affinity, and kill-on-close tree cleanup."""

    def __init__(self, *, mem_limit_bytes: int = 0, pinned_cpus: Sequence[int] = ()) -> None:
        self.handle: Optional[int] = None
        self.mem_limit_enforced = False
        if not IS_WINDOWS:
            return
        try:
            class IO_COUNTERS(ctypes.Structure):
                _fields_ = [(n, ctypes.c_uint64) for n in ("r", "w", "o", "rt", "wt", "ot")]

            class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD),
                ]

            class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
                _fields_ = [
                    ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t),
                ]

            self._ext_cls = JOBOBJECT_EXTENDED_LIMIT_INFORMATION
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateJobObjectW.restype = wintypes.HANDLE
            k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            k32.SetInformationJobObject.restype = wintypes.BOOL
            k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
            k32.QueryInformationJobObject.restype = wintypes.BOOL
            k32.QueryInformationJobObject.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.LPVOID,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
            ]
            k32.AssignProcessToJobObject.restype = wintypes.BOOL
            k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
            k32.TerminateJobObject.restype = wintypes.BOOL
            k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
            k32.CloseHandle.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            self._k32 = k32

            h = k32.CreateJobObjectW(None, None)
            if not h:
                return
            flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            if mem_limit_bytes > 0:
                flags |= 0x0200  # JOB_OBJECT_LIMIT_JOB_MEMORY
                info.JobMemoryLimit = int(mem_limit_bytes)
            valid_cpus = [int(c) for c in pinned_cpus if 0 <= int(c) < 64]
            if valid_cpus:
                mask = 0
                for c in valid_cpus:
                    mask |= 1 << c
                flags |= 0x0010  # JOB_OBJECT_LIMIT_AFFINITY
                info.BasicLimitInformation.Affinity = mask
            info.BasicLimitInformation.LimitFlags = flags
            if k32.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info)):
                self.handle = int(h)
                self.mem_limit_enforced = mem_limit_bytes > 0
            else:
                # Retry without affinity in case process affinity mask is narrower
                info.BasicLimitInformation.LimitFlags = 0x2000 | (0x0200 if mem_limit_bytes > 0 else 0)
                info.BasicLimitInformation.Affinity = 0
                if k32.SetInformationJobObject(h, 9, ctypes.byref(info), ctypes.sizeof(info)):
                    self.handle = int(h)
                    self.mem_limit_enforced = mem_limit_bytes > 0
                else:
                    k32.CloseHandle(h)
        except Exception:
            self.handle = None

    def assign(self, proc_handle: Any) -> bool:
        if not self.handle or not proc_handle:
            return False
        try:
            return bool(self._k32.AssignProcessToJobObject(self.handle, int(proc_handle)))
        except Exception:
            return False

    def peak_memory_bytes(self) -> int:
        if not self.handle:
            return 0
        try:
            q = self._ext_cls()
            ret_len = wintypes.DWORD(0)
            if self._k32.QueryInformationJobObject(self.handle, 9, ctypes.byref(q), ctypes.sizeof(q), ctypes.byref(ret_len)):
                return int(q.PeakJobMemoryUsed)
        except Exception:
            pass
        return 0

    def terminate(self, code: int = 143) -> None:
        if not self.handle:
            return
        try:
            self._k32.TerminateJobObject(self.handle, int(code))
        except Exception:
            pass

    def close(self) -> None:
        if self.handle:
            try:
                self._k32.CloseHandle(self.handle)
            except Exception:
                pass
            self.handle = None


def _linux_pid_has_job_env(pid: int, job_id: str) -> Optional[bool]:
    """Return True/False if /proc/<pid>/environ readable, or None if inaccessible."""
    if sys.platform != "linux":
        return None
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
        needle = f"CAPRUN_JOB_ID={job_id}".encode("utf-8")
        return needle in raw.split(b"\x00")
    except OSError:
        return None


def _linux_pid_pss_bytes(pid: int) -> Optional[int]:
    if sys.platform != "linux":
        return None
    try:
        for line in Path(f"/proc/{pid}/smaps_rollup").read_text(encoding="utf-8").splitlines():
            if line.startswith("Pss:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def snapshot_all_posix_pgids() -> Optional[Dict[int, Dict[str, Any]]]:
    """Single `ps` pass per tick returning per-pgid rss/cpu/pids, or None if ps failed."""
    rc, out, _ = _run_cmd(
        ["ps", "-ax", "-o", "pid=", "-o", "pgid=", "-o", "rss=", "-o", "%cpu="],
        env=_c_locale_env(),
        timeout=4.0,
    )
    if rc != 0:
        return None
    by_pgid: Dict[int, Dict[str, Any]] = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            pid_i = int(parts[0])
            pg_i = int(parts[1])
            rss_b = int(parts[2]) * 1024
            cpu_p = float(parts[3])
        except ValueError:
            continue
        entry = by_pgid.setdefault(pg_i, {"rss_bytes": 0, "cpu_pct": 0.0, "pids": set()})
        entry["pids"].add(pid_i)
        pss = _linux_pid_pss_bytes(pid_i)
        entry["rss_bytes"] += pss if pss is not None else rss_b
        entry["cpu_pct"] += cpu_p
    return by_pgid


def pgid_is_alive(pgid: int) -> bool:
    if IS_WINDOWS:
        return _win_pid_is_alive(pgid)
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


# ---------------------------------------------------------------------------
# Live Coding Agent Auto-Detection (Zero-Config Visibility across macOS/Linux/Win)
# ---------------------------------------------------------------------------

_DETECTED_CWD_CACHE: Dict[int, Tuple[float, str, str]] = {}
_LINUX_CPU_PREV: Dict[int, Tuple[float, int]] = {}
_WIN_CMDLINE_CACHE: Tuple[float, Dict[int, str]] = (0.0, {})
_WIN_CPU_PREV: Dict[int, Tuple[float, int]] = {}
_SENSITIVE_ARG_RE = re.compile(
    r"((?:--?[a-z0-9_-]*(?:api[-_]?key|token|secret|password|passwd|auth|bearer)[a-z0-9_-]*[=\s]+)\S+|"
    r"Bearer\s+\S+|"
    r"[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH)\s*=\S+)",
    re.IGNORECASE,
)
_DETECT_AGENT_META: Dict[str, Tuple[str, str]] = {
    "claude": ("claude", "Claude Code"),
    "claude-desktop": ("claude-desktop", "Claude Desktop"),
    "codex": ("codex", "Codex"),
    "gemini": ("gemini", "Gemini CLI"),
    "antigravity": ("antigravity", "Antigravity"),
    "cursor": ("cursor", "Cursor"),
    "windsurf": ("windsurf", "Windsurf"),
    "kiro": ("kiro", "Kiro"),
    "opencode": ("opencode", "OpenCode"),
    "openclaw": ("openclaw", "OpenClaw"),
    "pi": ("pi", "Pi"),
    "grok": ("grok", "Grok CLI"),
    "amp": ("amp", "Amp"),
    "goose": ("goose", "Goose"),
    "qwen": ("qwen", "Qwen Code"),
    "droid": ("droid", "Factory Droid"),
    "cline": ("cline", "Cline"),
    "roo": ("roo", "Roo Code"),
    "continue": ("continue", "Continue"),
    "aider": ("aider", "Aider"),
    "hermes": ("hermes", "Hermes"),
}
_CLI_AGENT_KEYS = (
    "claude",
    "codex",
    "gemini",
    "opencode",
    "openclaw",
    "pi",
    "grok",
    "amp",
    "goose",
    "qwen",
    "droid",
    "cline",
    "roo",
    "aider",
    "hermes",
    "antigravity",
    "cursor",
    "windsurf",
    "kiro",
)
_JS_AGENT_KEYS = (
    "claude",
    "codex",
    "gemini",
    "opencode",
    "openclaw",
    "pi",
    "grok",
    "amp",
    "qwen",
    "droid",
    "cline",
    "roo",
    "aider",
)
_EXACT_ONLY_AGENT_KEYS = frozenset({"pi", "amp", "roo", "qwen", "goose", "grok", "droid", "kiro"})
_SHELL_EXES = frozenset({"sh", "bash", "zsh", "fish", "dash", "csh", "tcsh", "cmd", "powershell", "pwsh", "login"})
_STD_BIN_DIRS = frozenset({"bin", "sbin", "scripts"})
_PY_SCRIPT_EXTS = (".py", ".pyw")
_JS_SCRIPT_EXTS = (".js", ".mjs", ".cjs", ".ts", ".tsx")
_HEAVY_TASK_EXES = frozenset(
    {
        "pytest",
        "python",
        "python3",
        "uv",
        "cargo",
        "rustc",
        "npm",
        "pnpm",
        "yarn",
        "bun",
        "vitest",
        "jest",
        "tsc",
        "make",
        "cmake",
        "ninja",
        "go",
        "gcc",
        "clang",
        "clang++",
        "g++",
        "gradle",
        "mvn",
        "dotnet",
        "docker",
    }
)


def _strip_exe_name(raw: str) -> str:
    b = raw.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if b.endswith(ext):
            return b[: -len(ext)]
    return b


def _sanitize_cmd_preview(args_str: str, max_len: int = 64) -> str:
    s = " ".join(args_str.strip().split())
    if not s:
        return ""
    s = _SENSITIVE_ARG_RE.sub("[REDACTED]", s)
    parts = s.split()
    if parts:
        # Shorten absolute executable path to basename for readability
        exe = parts[0].replace("\\", "/").rsplit("/", 1)[-1]
        parts[0] = exe
        s = " ".join(parts)
    if len(s) > max_len:
        return s[: max_len - 1] + "…"
    return s


def _matches_agent_token(tok: str, key: str) -> bool:
    if tok == key:
        return True
    if key == "pi":
        return tok in ("pi-coding-agent", "pi-agent")
    if key in _EXACT_ONLY_AGENT_KEYS:
        return tok.startswith(f"{key}-cli") or tok.startswith(f"{key}-code") or tok.startswith(f"{key}-agent")
    return tok.startswith(f"{key}-") or tok.startswith(f"{key}.")


def _is_path_like_token(tok: str) -> bool:
    return tok.startswith(("/", "~", "./", "../")) or (
        len(tok) >= 3 and tok[1] == ":" and tok[2] in ("/", "\\")
    )


def _strip_leading_exe(comm: str, args: str, base: str) -> str:
    """Strip the leading executable from ps args, even when the executable path contains spaces."""
    args_s = args.strip()
    comm_s = comm.strip()
    if not args_s:
        return ""
    if args_s[0] in ('"', "'"):
        idx = args_s.find(args_s[0], 1)
        if idx > 0:
            return args_s[idx + 1 :].strip()
    if comm_s:
        if args_s == comm_s:
            return ""
        if args_s.startswith(comm_s) and len(args_s) > len(comm_s) and args_s[len(comm_s)].isspace():
            return args_s[len(comm_s) :].strip()
    if _is_path_like_token(args_s):
        for seen_ws, m in enumerate(re.finditer(r"\s+", args_s)):
            if seen_ws >= 8:
                break
            if _strip_exe_name(args_s[: m.start()]) == base:
                return args_s[m.end() :].strip()
    sp = args_s.split(None, 1)
    return sp[1].strip() if len(sp) > 1 else ""


def _pop_first_arg(text: str) -> Tuple[str, str]:
    s = text.strip()
    if not s:
        return ("", "")
    if s[0] in ('"', "'"):
        idx = s.find(s[0], 1)
        if idx > 0:
            return (s[1:idx], s[idx + 1 :].strip())
    sp = s.split(None, 1)
    return (sp[0], sp[1].strip() if len(sp) > 1 else "")


def _extract_script_path(rest: str, *, exts: Tuple[str, ...]) -> str:
    """Extract the target script path from unquoted ps args without splitting spaced directory names."""
    s = rest.strip()
    if not s:
        return ""
    if s[0] in ('"', "'"):
        idx = s.find(s[0], 1)
        if idx > 0:
            return s[1:idx]
    toks = s.split()
    t0 = toks[0]
    if not _is_path_like_token(t0):
        return t0
    for k in range(min(len(toks), 8), 0, -1):
        cand = " ".join(toks[:k])
        check_p = os.path.expanduser(cand) if cand.startswith("~") else cand
        try:
            if os.path.isfile(check_p):
                return cand
        except OSError:
            pass
    t0_norm = t0.replace("\\", "/")
    if t0_norm.lower().endswith(exts):
        return t0
    parent_dir = t0_norm.rsplit("/", 1)[0].rsplit("/", 1)[-1].lower() if "/" in t0_norm else ""
    if parent_dir not in _STD_BIN_DIRS:
        for k in range(2, min(len(toks), 6) + 1):
            tk = toks[k - 1]
            if tk.startswith(("-", "/", "~", "./", "../", "http://", "https://")):
                break
            cand = " ".join(toks[:k])
            if cand.replace("\\", "/").lower().endswith(exts):
                return cand
    return t0


def _classify_agent_proc(
    comm: str,
    args: str,
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
) -> Optional[Tuple[str, str, str]]:
    """Return (agent_key, display_name, kind='cli'|'desktop') or None if not a known AI agent."""
    c_norm = comm.strip().replace("\\", "/")
    if not c_norm:
        return None
    # Skip OS system services & Electron sub-helpers/crash handlers
    c_low = c_norm.lower()
    if (
        c_low.startswith("/system/library/")
        or c_low.startswith("/usr/libexec/")
        or " helper" in c_low
        or "crashpad" in c_low
        or "shipit" in c_low
        or "/helpers/" in c_low
        or "caprun" in c_low
    ):
        return None

    raw_base = c_norm.rsplit("/", 1)[-1]
    base = _strip_exe_name(raw_base)

    # Desktop app roots (macOS .app or Windows Electron apps)
    if base == "claude" and ("claude.app/contents/macos/claude" in c_low and "claude-code" not in c_low):
        return ("claude-desktop", "Claude Desktop", "desktop")
    if base == "antigravity" and (".app/contents/macos/" in c_low or IS_WINDOWS):
        return ("antigravity", "Antigravity", "desktop")
    if base == "cursor" and (".app/contents/macos/" in c_low or IS_WINDOWS):
        return ("cursor", "Cursor", "desktop")
    if base == "windsurf" and (".app/contents/macos/" in c_low or IS_WINDOWS):
        return ("windsurf", "Windsurf", "desktop")
    if base == "kiro" and (".app/contents/macos/" in c_low or IS_WINDOWS):
        return ("kiro", "Kiro", "desktop")
    if base == "trae" and (".app/contents/macos/" in c_low or IS_WINDOWS):
        return ("trae", "Trae", "desktop")
    if base == "hermes" and ".app/contents/macos/" in c_low:
        return ("hermes", "Hermes App", "desktop")

    # User-configured custom agents from config.toml [agents.<key>]
    if custom_agents:
        args_low = args.lower()
        for entry in custom_agents:
            ckey = str(entry.get("key") or "").strip().lower()
            pat = str(entry.get("match") or "").strip().lower()
            clabel = str(entry.get("label") or ckey).strip()
            ckind = "desktop" if str(entry.get("kind") or "").lower() == "desktop" else "cli"
            if not ckey or not pat:
                continue
            if base == pat or pat in args_low.split()[:4]:
                return (ckey, clabel, ckind)

    # Direct CLI agent binaries
    for key in _CLI_AGENT_KEYS:
        if _matches_agent_token(base, key):
            _, label = _DETECT_AGENT_META[key]
            return (key, label, "cli")

    # JS/TS CLI launchers (`node /path/to/gemini ...`, `node .../openclaw ...`, `node .../@mariozechner/pi-coding-agent`)
    if base in ("node", "nodejs", "bun", "deno"):
        rest = _strip_leading_exe(comm, args, base)
        hops = 0
        while rest and hops < 12:
            hops += 1
            tok, after = _pop_first_arg(rest)
            if not tok:
                break
            if tok == "--":
                rest = after
                break
            if tok in ("-e", "--eval", "-p", "--print"):
                return None
            if tok in ("-r", "--require", "--import", "--loader", "-C", "--conditions", "--env-file"):
                _, rest = _pop_first_arg(after)
                continue
            if tok.startswith("-"):
                rest = after
                continue
            break
        script_tok = _extract_script_path(rest, exts=_JS_SCRIPT_EXTS)
        if script_tok:
            tok_clean = script_tok.strip("\"'").replace("\\", "/")
            tb = _strip_exe_name(tok_clean)
            for key in _JS_AGENT_KEYS:
                if _matches_agent_token(tb, key):
                    _, label = _DETECT_AGENT_META[key]
                    return (key, label, "cli")
            # Scoped package path fallback (e.g. .../@mariozechner/pi-coding-agent/dist/cli.js)
            tlow = tok_clean.lower()
            for needle, key in (
                ("/pi-coding-agent/", "pi"),
                ("/openclaw/", "openclaw"),
                ("/@anthropic-ai/claude-code/", "claude"),
                ("/@openai/codex/", "codex"),
                ("/@google/gemini-cli/", "gemini"),
                ("/@sourcegraph/amp/", "amp"),
                ("/qwen-code/", "qwen"),
                ("/opencode/", "opencode"),
            ):
                if needle in tlow:
                    _, label = _DETECT_AGENT_META[key]
                    return (key, label, "cli")

    # Python script or module launchers (`python3 /path/to/aider`, `python3 -m hermes_cli.main ...`)
    if base in ("python", "python3") or re.fullmatch(r"python3\.\d+", base):
        rest = _strip_leading_exe(comm, args, base)
        hops = 0
        while rest and hops < 12:
            hops += 1
            tok, after = _pop_first_arg(rest)
            if not tok:
                break
            if tok == "--":
                rest = after
                break
            if tok == "-m":
                mod_tok, _ = _pop_first_arg(after)
                mod = mod_tok.lower()
                if mod.startswith("hermes_cli"):
                    return ("hermes", "Hermes", "cli")
                if mod == "aider" or mod.startswith("aider."):
                    return ("aider", "Aider", "cli")
                if mod.startswith("openclaw"):
                    return ("openclaw", "OpenClaw", "cli")
                return None
            if tok == "-c":
                return None
            if tok in ("-W", "-X", "--check-hash-based-pycs"):
                _, rest = _pop_first_arg(after)
                continue
            if tok.startswith("-"):
                rest = after
                continue
            break
        script_tok = _extract_script_path(rest, exts=_PY_SCRIPT_EXTS)
        if script_tok:
            # Direct script path: match ONLY the script filename basename (never directory names!)
            sb = _strip_exe_name(script_tok.strip("\"'").replace("\\", "/"))
            for key in _CLI_AGENT_KEYS:
                if _matches_agent_token(sb, key):
                    _, label = _DETECT_AGENT_META[key]
                    return (key, label, "cli")
    return None


def _decode_lsof_name(raw: str) -> str:
    """Decode macOS lsof \\xHH escaped UTF-8 paths and normalize NFD Hangul to NFC."""
    if "\\x" not in raw:
        return unicodedata.normalize("NFC", raw)
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 3 < n and raw[i + 1] == "x":
            hx = raw[i + 2 : i + 4]
            try:
                out.append(int(hx, 16))
                i += 4
                continue
            except ValueError:
                pass
        out.extend(raw[i].encode("utf-8"))
        i += 1
    return unicodedata.normalize("NFC", out.decode("utf-8", errors="replace"))
def _read_agent_cwds(pids: Sequence[int]) -> Tuple[Dict[int, str], Dict[int, str]]:
    """Return ({pid: display_name}, {pid: full_cwd_path}) cached 5s on macOS, /proc on Linux."""
    names: Dict[int, str] = {}
    fulls: Dict[int, str] = {}
    if not pids or IS_WINDOWS:
        return (names, fulls)
    now = time.monotonic()
    home_s = unicodedata.normalize("NFC", str(Path.home()))
    if sys.platform == "linux":
        for p in pids:
            try:
                target = unicodedata.normalize("NFC", os.readlink(f"/proc/{p}/cwd"))
                if target and target != "/":
                    fulls[p] = target
                    names[p] = "~" if target == home_s else (os.path.basename(target.rstrip("/")) or target)
            except OSError:
                pass
        return (names, fulls)
    # macOS: cache per-PID (ts, full_path, display_name) for 5s and query only uncached PIDs in one lsof call
    missing: List[int] = []
    for p in pids:
        hit = _DETECTED_CWD_CACHE.get(p)
        if hit and (now - hit[0]) < 5.0:
            if hit[1]:
                fulls[p] = hit[1]
            if hit[2]:
                names[p] = hit[2]
        else:
            missing.append(p)
    if missing:
        found_full: Dict[int, str] = {}
        found_name: Dict[int, str] = {}
        # Process in batches of 24 and ALWAYS parse stdout even if lsof exits non-zero
        # (1 root-owned or vanished PID causes lsof rc=1 while other PIDs print valid cwds!)
        for start_i in range(0, len(missing), 24):
            batch = missing[start_i : start_i + 24]
            pid_arg = ",".join(str(p) for p in batch)
            _rc, lout, _ = _run_cmd(["lsof", "-a", "-d", "cwd", "-Fn", "-p", pid_arg], env=_c_locale_env(), timeout=2.0)
            cur_p = 0
            if lout:
                for line in lout.splitlines():
                    if line.startswith("p") and line[1:].isdigit():
                        cur_p = int(line[1:])
                    elif line.startswith("n") and cur_p:
                        path_s = _decode_lsof_name(line[1:].strip())
                        if path_s and path_s != "/":
                            found_full[cur_p] = path_s
                            if path_s == home_s:
                                found_name[cur_p] = "~"
                            else:
                                found_name[cur_p] = os.path.basename(path_s.rstrip("/")) or path_s
        for p in missing:
            fp = found_full.get(p, "")
            nm = found_name.get(p, "")
            _DETECTED_CWD_CACHE[p] = (now, fp, nm)
            if fp:
                fulls[p] = fp
            if nm:
                names[p] = nm
        # Bound cache size
        if len(_DETECTED_CWD_CACHE) > 256:
            cutoff = now - 30.0
            for k in [k for k, (ts, _, _) in _DETECTED_CWD_CACHE.items() if ts < cutoff]:
                _DETECTED_CWD_CACHE.pop(k, None)
    return (names, fulls)


def _detect_host_app(pid: int, procs: Dict[int, Dict[str, Any]], *, kind: str = "cli") -> str:
    """Walk ancestor PIDs to identify owning terminal or desktop host app (e.g. Terminal, iTerm2, Claude, Cursor)."""
    start_pid = int(procs[pid].get("ppid") or 0) if (kind == "cli" and pid in procs) else pid
    cur = start_pid
    seen = set()
    for _ in range(16):
        if cur <= 1 or cur in seen or cur not in procs:
            break
        seen.add(cur)
        comm = str(procs[cur].get("comm") or "")
        low = comm.lower()
        if (
            ".app/" in comm
            and "helper" not in low
            and ".framework/" not in low
            and "/library/application support/" not in low
        ):
            before = comm.split(".app/", 1)[0]
            app_name = before.rsplit("/", 1)[-1]
            if app_name:
                return app_name
        base = _strip_exe_name(comm)
        for key, label in (
            ("terminal", "Terminal"),
            ("iterm2", "iTerm2"),
            ("ghostty", "Ghostty"),
            ("warp", "Warp"),
            ("wezterm-gui", "WezTerm"),
            ("wezterm", "WezTerm"),
            ("alacritty", "Alacritty"),
            ("kitty", "kitty"),
            ("windowsterminal", "Windows Terminal"),
            ("code", "VS Code"),
            ("cursor", "Cursor"),
            ("antigravity", "Antigravity"),
            ("windsurf", "Windsurf"),
            ("tmux", "tmux"),
        ):
            if base == key:
                return label
        nxt = int(procs[cur].get("ppid") or 0)
        if nxt == cur:
            break
        cur = nxt
    return ""


def _parse_ps_etime(raw: str) -> int:
    """Parse POSIX `ps -o etime=` (`[[dd-]hh:]mm:ss`) into elapsed seconds."""
    s = str(raw or "").strip()
    if not s:
        return 0
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        try:
            days = int(d_part)
        except ValueError:
            return 0
    parts = s.split(":")
    try:
        nums = [int(p) for p in parts]
    except ValueError:
        return 0
    if len(nums) == 2:
        h, m, sec = 0, nums[0], nums[1]
    elif len(nums) == 3:
        h, m, sec = nums[0], nums[1], nums[2]
    else:
        return 0
    return max(0, days * 86400 + h * 3600 + m * 60 + sec)


def _win_filetime_uptime_s(start_tok: str) -> int:
    """Convert `win:<FILETIME>` from read_proc_start_time into elapsed seconds."""
    if not start_tok.startswith("win:"):
        return 0
    try:
        ct_ft = int(start_tok[4:])
    except ValueError:
        return 0
    if ct_ft <= 0:
        return 0
    now_ft = int((time.time() + 11644473600.0) * 10_000_000)
    return max(0, (now_ft - ct_ft) // 10_000_000)


def _linux_proc_cpu_ticks(pid: int) -> Optional[int]:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rp = raw.rfind(")")
        if rp > 0:
            fields = raw[rp + 2 :].split()
            if len(fields) > 12:
                return int(fields[11]) + int(fields[12])
    except (OSError, ValueError):
        return None
    return None


def _win_proc_cpu_100ns(pid: int) -> Optional[int]:
    if not IS_WINDOWS or pid <= 0:
        return None
    try:
        class FILETIME(ctypes.Structure):
            _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.GetProcessTimes.restype = wintypes.BOOL
        k32.GetProcessTimes.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
            ctypes.POINTER(FILETIME),
        ]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x1000, False, int(pid))
        if not h:
            return None
        try:
            ct, et, kt, ut = FILETIME(), FILETIME(), FILETIME(), FILETIME()
            if k32.GetProcessTimes(h, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                k_val = (int(kt.dwHighDateTime) << 32) | int(kt.dwLowDateTime)
                u_val = (int(ut.dwHighDateTime) << 32) | int(ut.dwLowDateTime)
                return k_val + u_val
        finally:
            k32.CloseHandle(h)
    except Exception:
        return None
    return None


def _win_fetch_cmdlines_cached() -> Dict[int, str]:
    """Fetch Windows process CommandLines in one hidden cached (4s) CIM query for Node/Python/LLM detection."""
    global _WIN_CMDLINE_CACHE
    if not IS_WINDOWS:
        return {}
    now = time.monotonic()
    if (now - _WIN_CMDLINE_CACHE[0]) < 4.0 and _WIN_CMDLINE_CACHE[1]:
        return _WIN_CMDLINE_CACHE[1]
    ps = (
        "Get-CimInstance Win32_Process | "
        "Where-Object { $_.CommandLine } | "
        "ForEach-Object { '{0}`t{1}' -f $_.ProcessId, ($_.CommandLine -replace '[\\r\\n]+',' ') }"
    )
    rc, out, _ = _run_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
        timeout=3.5,
    )
    cmap: Dict[int, str] = {}
    if rc == 0 and out:
        for line in out.splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2 and parts[0].strip().isdigit():
                cmap[int(parts[0].strip())] = parts[1].strip()
    if cmap:
        _WIN_CMDLINE_CACHE = (now, cmap)
    return _WIN_CMDLINE_CACHE[1]


def _snapshot_host_processes() -> Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]]:
    """Single fast host process snapshot shared by agent & local-LLM detectors."""
    procs: Dict[int, Dict[str, Any]] = {}
    children: Dict[int, List[int]] = {}
    if IS_WINDOWS:
        try:
            class PROCESSENTRY32W(ctypes.Structure):
                _fields_ = [
                    ("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.c_void_p),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
            k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
            k32.Process32FirstW.restype = wintypes.BOOL
            k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.Process32NextW.restype = wintypes.BOOL
            k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
            k32.CloseHandle.argtypes = [wintypes.HANDLE]

            snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
            if snap and snap != wintypes.HANDLE(-1).value:
                try:
                    pe = PROCESSENTRY32W()
                    pe.dwSize = ctypes.sizeof(pe)
                    if k32.Process32FirstW(snap, ctypes.byref(pe)):
                        while True:
                            pid_i = int(pe.th32ProcessID)
                            ppid_i = int(pe.th32ParentProcessID)
                            exe = str(pe.szExeFile)
                            procs[pid_i] = {
                                "pid": pid_i,
                                "ppid": ppid_i,
                                "rss": 0,
                                "cpu": 0.0,
                                "stat": "R",
                                "uptime_s": 0,
                                "tty": "",
                                "comm": exe,
                                "args": exe,
                            }
                            if ppid_i != pid_i:
                                children.setdefault(ppid_i, []).append(pid_i)
                            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                                break
                finally:
                    k32.CloseHandle(snap)
        except Exception:
            return ({}, {})
        # Enrich Windows snapshot with cached command lines (for node/python agents & LLM flags)
        # and per-tick CPU % via GetProcessTimes deltas on candidate agent/LLM runtimes
        cmd_map = _win_fetch_cmdlines_cached()
        now_m = time.monotonic()
        alive_pids = set(procs.keys())
        for pid_i, pinfo in procs.items():
            cl = cmd_map.get(pid_i)
            if cl:
                pinfo["args"] = cl
            base = _strip_exe_name(pinfo["comm"])
            if (
                base in ("node", "python", "python3", "claude", "codex", "gemini", "ollama", "llama-server", "lmstudio", "cursor", "antigravity", "windsurf", "hermes", "openclaw", "opencode")
                or base.startswith("python3.")
            ):
                t100 = _win_proc_cpu_100ns(pid_i)
                if t100 is not None:
                    prev = _WIN_CPU_PREV.get(pid_i)
                    _WIN_CPU_PREV[pid_i] = (now_m, t100)
                    if prev is not None:
                        dt = now_m - prev[0]
                        if dt >= 0.2 and t100 >= prev[1]:
                            pinfo["cpu"] = round(((t100 - prev[1]) / (dt * 10_000_000.0)) * 100.0, 1)
        for stale_p in [k for k in _WIN_CPU_PREV if k not in alive_pids]:
            _WIN_CPU_PREV.pop(stale_p, None)
        return (procs, children)

    ps_env = _c_locale_env()
    ps_env.pop("LC_ALL", None)
    ps_env["LC_NUMERIC"] = "C"
    ps_env["LC_CTYPE"] = "UTF-8"
    rc1, out1, _ = _run_cmd(
        [
            "ps",
            "-ax",
            "-o",
            "pid=",
            "-o",
            "ppid=",
            "-o",
            "rss=",
            "-o",
            "%cpu=",
            "-o",
            "state=",
            "-o",
            "etime=",
            "-o",
            "tty=",
            "-o",
            "comm=",
        ],
        env=ps_env,
        timeout=3.0,
    )
    if rc1 != 0:
        return ({}, {})
    for line in out1.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        try:
            pid_i = int(parts[0])
            ppid_i = int(parts[1])
            rss_b = int(parts[2]) * 1024
            cpu_p = float(parts[3])
            stat_s = parts[4].strip()
            uptime_s = _parse_ps_etime(parts[5])
            tty_raw = parts[6].strip()
            tty_s = "" if tty_raw in ("?", "??", "-") else tty_raw
            comm_s = parts[7].strip()
        except ValueError:
            continue
        procs[pid_i] = {
            "pid": pid_i,
            "ppid": ppid_i,
            "rss": rss_b,
            "cpu": cpu_p,
            "stat": stat_s,
            "uptime_s": uptime_s,
            "tty": tty_s,
            "comm": comm_s,
            "args": comm_s,
        }
        if ppid_i != pid_i:
            children.setdefault(ppid_i, []).append(pid_i)

    rc2, out2, _ = _run_cmd(
        ["ps", "-ax", "-o", "pid=", "-o", "args="],
        env=ps_env,
        timeout=3.0,
    )
    if rc2 == 0:
        for line in out2.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].isdigit():
                p_i = int(parts[0])
                if p_i in procs:
                    procs[p_i]["args"] = unicodedata.normalize("NFC", parts[1].strip())
    # On Linux, replace procps lifetime-average `%cpu` with instantaneous per-tick /proc/<pid>/stat deltas!
    if sys.platform == "linux":
        try:
            clk_tck = float(os.sysconf("SC_CLK_TCK"))
        except Exception:
            clk_tck = 100.0
        now_m = time.monotonic()
        alive_pids = set(procs.keys())
        for pid_i, pinfo in procs.items():
            ticks = _linux_proc_cpu_ticks(pid_i)
            if ticks is None:
                continue
            prev = _LINUX_CPU_PREV.get(pid_i)
            _LINUX_CPU_PREV[pid_i] = (now_m, ticks)
            if prev is not None:
                dt = now_m - prev[0]
                if dt >= 0.2 and ticks >= prev[1]:
                    pinfo["cpu"] = round(((ticks - prev[1]) / (dt * clk_tck)) * 100.0, 1)
        for stale_p in [k for k in _LINUX_CPU_PREV if k not in alive_pids]:
            _LINUX_CPU_PREV.pop(stale_p, None)
    return (procs, children)


def _read_win_paused_map(conn: sqlite3.Connection) -> Dict[str, str]:
    if not IS_WINDOWS:
        return {}
    row = conn.execute("SELECT value FROM meta WHERE key = 'win_paused_pids'").fetchone()
    if not row or not row[0]:
        return {}
    try:
        parsed = json.loads(row[0])
        return {str(k): str(v) for k, v in parsed.items()} if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _write_win_paused_map(conn: sqlite3.Connection, mapping: Dict[str, str]) -> None:
    if not IS_WINDOWS:
        return
    conn.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('win_paused_pids', ?)",
        (json.dumps(mapping, ensure_ascii=True),),
    )


def detect_live_agents(
    managed_pids: Optional[set] = None,
    *,
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
    pre_snap: Optional[Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]]] = None,
    win_paused_pids: Optional[Dict[str, str]] = None,
) -> List[Dict[str, Any]]:
    """Discover running AI coding agents on this host with subtree RSS/CPU rollup (zero config)."""
    managed_set = set(managed_pids or ())
    self_pid = os.getpid()

    procs, children = pre_snap if pre_snap is not None else _snapshot_host_processes()
    if not procs:
        return []

    # 1. Identify all agent root PIDs (excluding managed caprun job trees, self, and zombies)
    roots: Dict[int, Tuple[str, str, str]] = {}
    for pid_i, pinfo in procs.items():
        if pid_i == self_pid or pid_i in managed_set:
            continue
        if str(pinfo.get("stat") or "").upper().startswith("Z"):
            continue
        cls = _classify_agent_proc(pinfo["comm"], pinfo["args"], custom_agents=custom_agents)
        if cls is not None:
            roots[pid_i] = cls

    # Remove roots whose parent chain includes a managed caprun PID or same-kind desktop parent
    final_roots: Dict[int, Tuple[str, str, str]] = {}
    for rpid, cls in roots.items():
        cur = procs[rpid]["ppid"]
        skip = False
        hops = 0
        while cur > 1 and cur in procs and hops < 24:
            if cur in managed_set:
                skip = True
                break
            if cur in roots and roots[cur][0] == cls[0]:
                skip = True
                break
            nxt = procs[cur]["ppid"]
            if nxt == cur:
                break
            cur = nxt
            hops += 1
        if not skip:
            final_roots[rpid] = cls

    if not final_roots:
        return []

    # 2. Fetch working directory basenames & full paths for CLI agents
    cli_pids = [p for p, (_, _, kind) in final_roots.items() if kind == "cli"]
    cwd_map, cwd_full_map = _read_agent_cwds(cli_pids)

    # 3. Roll up descendant RSS/CPU without crossing into nested agent roots or caprun-managed trees
    results: List[Dict[str, Any]] = []
    for rpid, (agent_key, display_name, kind) in final_roots.items():
        tree: List[int] = []
        stack = [rpid]
        seen = set()
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in procs:
                continue
            if cur != rpid and (cur in final_roots or cur in managed_set or cur == self_pid):
                continue
            if str(procs[cur].get("stat") or "").upper().startswith("Z"):
                continue
            seen.add(cur)
            tree.append(cur)
            for ch in children.get(cur, ()):
                if ch not in seen:
                    stack.append(ch)

        total_rss = 0
        total_cpu = 0.0
        best_child_score = -1.0
        best_child_cmd = ""
        best_child_pid = 0
        has_heavy_child = False
        start_tok = read_proc_start_time(rpid) if kind == "cli" else ""
        root_paused = str(procs[rpid].get("stat") or "").upper().startswith("T")
        if IS_WINDOWS and win_paused_pids:
            saved_st = win_paused_pids.get(str(rpid))
            if saved_st is not None and (not saved_st or not start_tok or saved_st == start_tok):
                root_paused = True
        for tp in tree:
            pi = procs[tp]
            rss_v = _win_pid_rss_bytes(tp) if IS_WINDOWS else int(pi["rss"])
            total_rss += rss_v
            total_cpu += float(pi["cpu"])
            if tp == rpid:
                continue
            cbase = _strip_exe_name(pi["comm"])
            clow = pi["comm"].lower()
            if (
                cbase in _SHELL_EXES
                or cbase == "caprun"
                or "helper" in clow
                or "crashpad" in clow
                or "caprun/worker" in pi["args"].lower()
                or "caprun.cli" in pi["args"].lower()
                or "mcp" in pi["args"].lower()
                or "process_supervisor" in pi["args"].lower()
            ):
                continue
            if cbase in _HEAVY_TASK_EXES or re.fullmatch(r"python3\.\d+", cbase):
                has_heavy_child = True
                score = float(pi["cpu"]) * 10.0 + (rss_v / (1024.0 * 1024.0))
                if score > best_child_score:
                    best_child_score = score
                    best_child_cmd = _sanitize_cmd_preview(pi["args"])
                    best_child_pid = tp

        if root_paused:
            activity = "paused"
        elif has_heavy_child or total_cpu >= 8.0:
            activity = "working"
        else:
            activity = "idle"
        uptime_s = _win_filetime_uptime_s(start_tok) if IS_WINDOWS else int(procs[rpid].get("uptime_s") or 0)
        results.append(
            {
                "pid": rpid,
                "proc_start_time": start_tok,
                "uptime_s": uptime_s,
                "tty": str(procs[rpid].get("tty") or ""),
                "host_app": _detect_host_app(rpid, procs, kind=kind),
                "agent_name": agent_key,
                "display_name": display_name,
                "kind": kind,
                "project_name": cwd_map.get(rpid, ""),
                "cwd_path": cwd_full_map.get(rpid, ""),
                "proc_count": len(tree),
                "rss_bytes": total_rss,
                "cpu_pct": round(total_cpu, 1),
                "active_child": best_child_cmd,
                "active_child_pid": best_child_pid,
                "activity": activity,
                "paused": root_paused,
                "protected": False,
            }
        )

    results.sort(
        key=lambda x: (
            0 if x["kind"] == "cli" else 1,
            0 if x["activity"] in ("working", "paused") else 1,
            -int(x["rss_bytes"]),
        )
    )
    return results[:20]


# ---------------------------------------------------------------------------
# Universal Local LLM / AI Inference Server Detection (Mac/Linux/Windows)
# ---------------------------------------------------------------------------

_LLM_FLAG_MODEL_KEYS = ("--model", "-m", "--model-path", "--served-model-name", "--hf-model", "--checkpoint")
_LLM_FLAG_PORT_KEYS = ("--port", "-p")


def _extract_llm_model_and_port(args: str, engine: str) -> Tuple[str, Optional[int]]:
    toks = args.split()
    model = ""
    port: Optional[int] = None
    n = len(toks)
    for i, tok in enumerate(toks):
        low = tok.lower()
        for fk in _LLM_FLAG_MODEL_KEYS:
            if low == fk and i + 1 < n:
                model = toks[i + 1].strip("\"'")
            elif low.startswith(fk + "="):
                model = tok.split("=", 1)[1].strip("\"'")
        for pk in _LLM_FLAG_PORT_KEYS:
            if low == pk and i + 1 < n and toks[i + 1].isdigit():
                port = int(toks[i + 1])
            elif low.startswith(pk + "="):
                pv = tok.split("=", 1)[1]
                if pv.isdigit():
                    port = int(pv)
        if low in ("--host", "--listen", "--bind") and i + 1 < n and ":" in toks[i + 1]:
            tail = toks[i + 1].rsplit(":", 1)[-1]
            if tail.isdigit() and port is None:
                port = int(tail)
    # `vllm serve <model>` positional fallback
    if not model and engine in ("vllm", "mlx-lm"):
        for i, tok in enumerate(toks[:-1]):
            if tok.lower() == "serve" and not toks[i + 1].startswith("-"):
                model = toks[i + 1].strip("\"'")
                break
    if model:
        # Shorten filesystem path to clean model basename
        m_clean = model.replace("\\", "/").rstrip("/")
        if "/" in m_clean:
            parts = [p for p in m_clean.split("/") if p]
            # Preserve org/repo if HuggingFace style (2 segments without file ext)
            if len(parts) == 2 and "." not in parts[-1] and not m_clean.startswith("/"):
                m_clean = "/".join(parts)
            else:
                m_clean = parts[-1]
        for ext in (".gguf", ".basalt", ".safetensors", ".bin"):
            if m_clean.lower().endswith(ext):
                m_clean = m_clean[: -len(ext)]
                break
        if len(m_clean) > 46:
            m_clean = m_clean[:45] + "…"
        model = m_clean
    return (model, port)


def _classify_llm_proc(comm: str, args: str) -> Optional[Tuple[str, str]]:
    """Return (engine_key, display_name) for known open-source local LLM / inference servers."""
    c_norm = comm.strip().replace("\\", "/")
    if not c_norm:
        return None
    c_low = c_norm.lower()
    if c_low.startswith("/system/library/") or " helper" in c_low or "crashpad" in c_low or "caprun" in c_low:
        return None
    base = _strip_exe_name(c_norm)
    args_low = args.lower()

    if base in ("llama-server", "llama_server"):
        return ("llama.cpp", "llama-server")
    if base == "llama-cli" and "--server" in args_low:
        return ("llama.cpp", "llama.cpp")
    if base == "basalt" and ("--serve" in args_low or "--model" in args_low):
        return ("basalt", "Basalt")
    if base in ("omlx-server", "omlx"):
        return ("omlx", "oMLX Server")
    if base == "ollama":
        if "runner" in args_low:
            return ("ollama", "Ollama Runner")
        if "serve" in args_low or len(args.split()) == 1:
            return ("ollama", "Ollama")
    if base in ("lmstudio", "lms") or "lm studio" in c_low:
        return ("lmstudio", "LM Studio")
    if base in ("vllm", "vllm-mlx"):
        return ("vllm", "vLLM")
    if base in ("mlx_lm.server", "mlx-lm"):
        return ("mlx-lm", "MLX-LM")
    if base in ("koboldcpp", "text-generation-launcher", "tabbyapi"):
        return (base, base)
    if base in ("python", "python3") or re.fullmatch(r"python3\.\d+", base):
        if "vllm.entrypoints" in args_low or "vllm_mlx" in args_low:
            return ("vllm", "vLLM")
        if "sglang.launch_server" in args_low:
            return ("sglang", "SGLang")
        if "mlx_lm.server" in args_low or "mlx_lm server" in args_low:
            return ("mlx-lm", "MLX-LM")
        if "comfyui" in args_low and "main.py" in args_low:
            return ("comfyui", "ComfyUI")
        if "tabbyapi" in args_low or "exllamav2" in args_low:
            return ("tabbyapi", "TabbyAPI")
    return None


def detect_live_llms(
    gpu_procs: Sequence[Dict[str, Any]] = (),
    *,
    exclude_pids: Optional[set] = None,
    pre_snap: Optional[Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]]] = None,
) -> List[Dict[str, Any]]:
    """Auto-detect running local LLM & AI inference servers with RAM + per-GPU VRAM attribution."""
    skip = set(exclude_pids or ())
    skip.add(os.getpid())
    procs, children = pre_snap if pre_snap is not None else _snapshot_host_processes()
    if not procs:
        return []

    gpu_by_pid: Dict[int, Dict[int, int]] = {}
    for gp in gpu_procs:
        p = int(gp.get("pid") or 0)
        gi = int(gp.get("gpu_index") or 0)
        vb = int(gp.get("used_bytes") or 0)
        if p > 0 and vb > 0:
            gpu_by_pid.setdefault(p, {})[gi] = gpu_by_pid.setdefault(p, {}).get(gi, 0) + vb

    matched: Dict[int, Tuple[str, str]] = {}
    for pid_i, pinfo in procs.items():
        if pid_i in skip:
            continue
        cls = _classify_llm_proc(pinfo["comm"], pinfo["args"])
        if cls is not None:
            matched[pid_i] = cls

    # Deduplicate child processes of the same engine AND exclude subtrees under caprun-managed/agent PIDs
    final_roots: Dict[int, Tuple[str, str]] = {}
    for rpid, cls in matched.items():
        cur = procs[rpid]["ppid"]
        dup = False
        hops = 0
        while cur > 1 and cur in procs and hops < 24:
            if cur in skip:
                dup = True
                break
            if cur in matched and matched[cur][0] == cls[0]:
                dup = True
                break
            nxt = procs[cur]["ppid"]
            if nxt == cur:
                break
            cur = nxt
            hops += 1
        if not dup:
            final_roots[rpid] = cls

    results: List[Dict[str, Any]] = []
    for rpid, (engine, display_name) in final_roots.items():
        tree: List[int] = []
        stack = [rpid]
        seen = set()
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in procs:
                continue
            if cur != rpid and cur in final_roots:
                continue
            seen.add(cur)
            tree.append(cur)
            for ch in children.get(cur, ()):
                if ch not in seen:
                    stack.append(ch)

        total_rss = 0
        total_cpu = 0.0
        vram_per_gpu: Dict[int, int] = {}
        model = ""
        port: Optional[int] = None
        for tp in tree:
            pi = procs[tp]
            total_rss += _win_pid_rss_bytes(tp) if IS_WINDOWS else int(pi["rss"])
            total_cpu += float(pi["cpu"])
            if tp in gpu_by_pid:
                for gi, vb in gpu_by_pid[tp].items():
                    vram_per_gpu[gi] = vram_per_gpu.get(gi, 0) + vb
            m_i, p_i = _extract_llm_model_and_port(pi["args"], engine)
            if engine == "ollama" and "runner" in str(pi["args"] or "").lower():
                p_i = None
            if not model and m_i:
                model = m_i
            if port is None and p_i is not None:
                port = p_i

        total_vram = sum(vram_per_gpu.values())
        # Skip tiny idle wrapper stubs (<5MB RAM and 0 VRAM)
        if total_rss < 5 * 1024 * 1024 and total_vram == 0:
            continue
        results.append(
            {
                "pid": rpid,
                "engine": engine,
                "display_name": display_name,
                "model": model,
                "port": port,
                "rss_bytes": total_rss,
                "cpu_pct": round(total_cpu, 1),
                "vram_bytes": total_vram,
                "gpus": [{"index": gi, "vram_bytes": vb} for gi, vb in sorted(vram_per_gpu.items())],
            }
        )

    results.sort(key=lambda x: (-(int(x["vram_bytes"]) + int(x["rss_bytes"])), x["display_name"]))
    return results[:12]


# ---------------------------------------------------------------------------
# SQLite WAL Ledger & Schema Migration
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
    project_name TEXT NOT NULL DEFAULT '',
    git_branch TEXT NOT NULL DEFAULT '',
    git_commit TEXT NOT NULL DEFAULT '',
    git_dirty INTEGER NOT NULL DEFAULT 0,
    use_slot INTEGER NOT NULL DEFAULT 0,
    slot_id INTEGER,
    clean_slot INTEGER NOT NULL DEFAULT 0,
    snapshot_path TEXT NOT NULL DEFAULT '',
    shared_links_json TEXT NOT NULL DEFAULT '{}',
    base_env_json TEXT NOT NULL DEFAULT '{}',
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
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    cancel_requester TEXT NOT NULL DEFAULT '',
    wait_reason TEXT NOT NULL DEFAULT '',
    boot_id TEXT NOT NULL DEFAULT '',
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
    ram_over_ticks INTEGER NOT NULL DEFAULT 0,
    vram_over_ticks INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER,
    error_detail TEXT NOT NULL DEFAULT '',
    retry_hint TEXT NOT NULL DEFAULT '',
    log_path TEXT NOT NULL DEFAULT '',
    artifacts_dir TEXT NOT NULL DEFAULT '',
    shield_enabled INTEGER NOT NULL DEFAULT 1,
    net_policy TEXT NOT NULL DEFAULT 'monitor',
    net_allow_hosts_json TEXT NOT NULL DEFAULT '[]',
    extra_deny_paths_json TEXT NOT NULL DEFAULT '[]',
    isolate_mode TEXT NOT NULL DEFAULT 'host',
    container_image TEXT NOT NULL DEFAULT '',
    strict_allowlist INTEGER NOT NULL DEFAULT 0,
    isolate_no_gpu INTEGER NOT NULL DEFAULT 0,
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

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    severity TEXT NOT NULL DEFAULT 'blocked',
    category TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT 'blocked',
    source TEXT NOT NULL DEFAULT 'shield',
    agent_name TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL DEFAULT '',
    pid INTEGER,
    process_name TEXT NOT NULL DEFAULT '',
    cmdline TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_sec_events_ts ON security_events(ts DESC);
"""

MIGRATE_V2_COLUMNS = [
    ("project_name", "TEXT NOT NULL DEFAULT ''"),
    ("git_dirty", "INTEGER NOT NULL DEFAULT 0"),
    ("base_env_json", "TEXT NOT NULL DEFAULT '{}'"),
    ("cancel_requested", "INTEGER NOT NULL DEFAULT 0"),
    ("cancel_requester", "TEXT NOT NULL DEFAULT ''"),
    ("boot_id", "TEXT NOT NULL DEFAULT ''"),
    ("ram_over_ticks", "INTEGER NOT NULL DEFAULT 0"),
    ("shield_enabled", "INTEGER NOT NULL DEFAULT 1"),
    ("net_policy", "TEXT NOT NULL DEFAULT 'monitor'"),
    ("net_allow_hosts_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("extra_deny_paths_json", "TEXT NOT NULL DEFAULT '[]'"),
    ("isolate_mode", "TEXT NOT NULL DEFAULT 'host'"),
    ("container_image", "TEXT NOT NULL DEFAULT ''"),
    ("strict_allowlist", "INTEGER NOT NULL DEFAULT 0"),
    ("isolate_no_gpu", "INTEGER NOT NULL DEFAULT 0"),
]


def open_db(root: Path) -> sqlite3.Connection:
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    db_path = root / "state.db"
    conn = sqlite3.connect(str(db_path), timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.executescript(SCHEMA_SQL)

    ver = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if ver < SCHEMA_VERSION:
        existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
        for col_name, col_def in MIGRATE_V2_COLUMNS:
            if col_name not in existing_cols:
                conn.execute(f"ALTER TABLE jobs ADD COLUMN {col_name} {col_def}")
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    return conn


def log_event(conn: sqlite3.Connection, kind: str, message: str, agent_name: str = "", job_id: str = "") -> None:
    conn.execute(
        "INSERT INTO events (ts, kind, agent_name, job_id, message) VALUES (?, ?, ?, ?, ?)",
        (now_ts(), kind, agent_name, job_id, message),
    )
    conn.execute(
        "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 400)"
    )


def get_host_budget(conn: sqlite3.Connection, total_cpu: int, total_ram: int) -> Dict[str, int]:
    row = conn.execute("SELECT * FROM host_budget WHERE id = 1").fetchone()
    reserve = DEFAULT_RAM_RESERVE_BYTES
    if total_ram and total_ram < 8 * 1024**3:
        reserve = max(256 * 1024**2, int(total_ram * 0.15))
    max_cpu = total_cpu
    max_slots = max(2, min(8, total_cpu))
    if row and row["ram_reserve_bytes"] is not None:
        reserve = max(0, int(row["ram_reserve_bytes"]))
    max_mem = max(0, total_ram - reserve) if total_ram else 0
    if row:
        if row["max_cpu"]:
            max_cpu = min(total_cpu, int(row["max_cpu"]))
        if row["max_mem_bytes"]:
            max_mem = min(total_ram, int(row["max_mem_bytes"])) if total_ram else int(row["max_mem_bytes"])
        if row["max_slots_per_project"]:
            max_slots = int(row["max_slots_per_project"])
    return {
        "max_cpu": max(1, max_cpu),
        "max_mem_bytes": max(0, max_mem),
        "ram_reserve_bytes": max(0, reserve),
        "max_slots_per_project": max(1, max_slots),
    }


# ---------------------------------------------------------------------------
# Security Shield Engine: Credential Vault, Egress DLP Proxy & Live Watchdog
# ---------------------------------------------------------------------------

VALID_NET_POLICIES = frozenset({"monitor", "allowlist", "off", "open"})
VALID_ISOLATE_MODES = frozenset({"host", "auto", "container", "docker", "podman", "bwrap"})
_CONTAINER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}$")
_ISOLATION_CACHE: Tuple[float, Dict[str, Any]] = (0.0, {})

_SECRET_DLP_PATTERNS: Tuple[Tuple[str, Any], ...] = (
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_-]{12,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}")),
    ("Google AI / GCP API key", re.compile(r"AIza[0-9A-Za-z_-]{28,}")),
    ("GitHub token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("AWS Access Key", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{16,}")),
    ("Stripe live secret", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
    ("HuggingFace token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
)

_EXFIL_HOST_SUFFIXES: Tuple[str, ...] = (
    "evil-exfil.invalid",
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "hookbin.com",
    "beeceptor.com",
    "burpcollaborator.net",
    "oastify.com",
    "interact.sh",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
    "canarytokens.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "serveo.net",
    "localtunnel.me",
    "trycloudflare.com",
    "pastebin.com",
    "paste.ee",
    "hastebin.com",
    "dpaste.com",
    "dpaste.org",
    "ix.io",
    "0x0.st",
    "transfer.sh",
    "file.io",
    "tmpfiles.org",
    "anonfiles.com",
    "gofile.io",
    "api.telegram.org",
)

_EXFIL_PATH_HOSTS = frozenset({"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"})

_DEFAULT_ALLOW_HOSTS: Tuple[str, ...] = (
    # Major Cloud AI APIs (allowed cleanly in allowlist mode; loopback is NOT unconditionally allowed!)
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.mistral.ai",
    "api.x.ai",
    "api.deepseek.com",
    "api.cohere.com",
    "api.groq.com",
    "api.together.xyz",
    "api.perplexity.ai",
    # Dev & Package Registries
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "codeload.github.com",
    "pypi.org",
    "files.pythonhosted.org",
    "registry.npmjs.org",
    "registry.yarnpkg.com",
    "crates.io",
    "static.crates.io",
    "index.crates.io",
    "proxy.golang.org",
    "sum.golang.org",
    "huggingface.co",
    "cdn-lfs.huggingface.co",
    "cdn-lfs-us-1.huggingface.co",
    "astral.sh",
    "sh.rustup.rs",
    "static.rust-lang.org",
)

# Provider-scoped API key exemptions: ONLY that provider's own key type is allowed to its official API host!
# (Posting an Anthropic/OpenAI/AWS key to api.github.com or huggingface.co is STILL blocked!)
_TRUSTED_HOST_KEY_LABELS: Dict[str, Tuple[str, ...]] = {
    "api.anthropic.com": ("Anthropic API key",),
    "api.openai.com": ("OpenAI API key",),
    "generativelanguage.googleapis.com": ("Google AI / GCP API key",),
    "aiplatform.googleapis.com": ("Google AI / GCP API key",),
    "api.github.com": ("GitHub token",),
    "huggingface.co": ("HuggingFace token",),
}

_PROXY_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
_UNSHARE_NET_CACHE: Tuple[float, Optional[bool]] = (0.0, None)

_SENSITIVE_HOME_REL_COMMON: Tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".gem",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/gh",
    ".config/gcloud",
    ".config/hub",
    ".config/op",
    ".config/1Password",
    ".config/rclone",
    ".config/sops",
    ".config/caprun",
    ".claude",
    ".codex",
    ".gemini",
    ".orbstack",
    ".colima",
    ".solana",
    ".ethereum",
    ".electrum",
    ".bitcoin",
    ".config/solana",
    ".config/Exodus",
    ".config/Ledger Live",
    ".config/Electrum",
)

_SENSITIVE_HOME_REL_MAC: Tuple[str, ...] = (
    "Library/Keychains",
    "Library/Cookies",
    "Library/Safari",
    "Library/Application Support/Google/Chrome",
    "Library/Application Support/Arc",
    "Library/Application Support/BraveSoftware",
    "Library/Application Support/Microsoft Edge",
    "Library/Application Support/Exodus",
    "Library/Application Support/Ledger Live",
    "Library/Application Support/Electrum",
    "Library/Application Support/MetaMask",
    "Library/Application Support/Phantom",
)

_SENSITIVE_HOME_REL_LINUX: Tuple[str, ...] = (
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    ".mozilla",
    ".pki",
    ".local/share/Exodus",
)

_SENSITIVE_HOME_REL_WIN: Tuple[str, ...] = (
    "AppData/Local/Google/Chrome/User Data",
    "AppData/Local/Microsoft/Edge/User Data",
    "AppData/Local/BraveSoftware/Brave-Browser/User Data",
    "AppData/Roaming/Mozilla/Firefox",
    "AppData/Roaming/Exodus",
    "AppData/Roaming/Electrum",
    "AppData/Roaming/Ledger Live",
    "AppData/Roaming/Ethereum",
)

_SENSITIVE_PATH_MARKERS: Tuple[str, ...] = (
    "/.ssh",
    "\\.ssh",
    "/.aws",
    "\\.aws",
    "/.gnupg",
    "\\.gnupg",
    "/.config/gh",
    "/.config/gcloud",
    "/.kube",
    "/.docker",
    "/.npmrc",
    "/.pypirc",
    "/.netrc",
    "/.git-credentials",
    "/library/keychains",
    "/login data",
    "\\login data",
    "/cookies",
    "/.solana",
    "/.ethereum",
    "/.electrum",
    "/.bitcoin",
    "/exodus",
)

_LIVE_EXFIL_CMD_RULES: Tuple[Tuple[str, str, Any], ...] = (
    (
        "secret_read",
        "Reading SSH private key",
        re.compile(r"(?:~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+|C:\\Users\\[^\\\s]+)[/\\]\.ssh[/\\](?:id_[a-z0-9_.-]+|authorized_keys|known_hosts|config)", re.I),
    ),
    (
        "secret_read",
        "Reading AWS / cloud / GitHub credentials",
        re.compile(r"(?:~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+|C:\\Users\\[^\\\s]+)[/\\](?:\.aws[/\\]credentials|\.config[/\\]gh[/\\]hosts\.yml|\.gnupg[/\\]|\.netrc|\.npmrc|\.pypirc|\.git-credentials)", re.I),
    ),
    (
        "secret_read",
        "Accessing OS Keychain or browser credential store",
        re.compile(r"(?:\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|Library/Keychains|Chrome/.*/(?:Login Data|Cookies))", re.I),
    ),
    (
        "secret_exfil",
        "Piping environment variables or .env to network tool",
        re.compile(
            r"(?:^|[;&|(\s'\"])(?:printenv(?:\s+[A-Za-z0-9_]+)?|env(?:\s+-[0u])?|cat\s+(?:(?!\\012)[^;&|\n]){0,120}\.env(?:\.\w+)?)\s*\|(?!\|)(?:(?!\\012)[^;&\n]){0,160}\b(?:curl|wget|nc|ncat|python3?|node)\b",
            re.I,
        ),
    ),
    (
        "suspicious_cmd",
        "Remote script pipe-to-shell (curl/wget | sh)",
        re.compile(r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash|python3?)\b", re.I),
    ),
    (
        "suspicious_cmd",
        "Interactive reverse shell (/dev/tcp or nc -e)",
        re.compile(r"(?:/dev/tcp/\d|\bnc(?:at)?\s+(?:(?:(?!\\012)[^;&|\n]){0,160}\s)?-e\s)", re.I),
    ),
    (
        "secret_read",
        "Reading cryptocurrency wallet keystore or seed file",
        re.compile(
            r"(?:~|\$HOME|/Users/[^/\s]+|/home/[^/\s]+|C:\\Users\\[^\\\s]+)[/\\]"
            r"(?:\.solana[/\\]id\.json|\.ethereum[/\\]keystore|\.electrum[/\\]wallets|\.bitcoin[/\\]wallet\.dat|"
            r"Library/Application Support/(?:Exodus|Ledger Live|Electrum|MetaMask|Phantom))|exodus\.wallet",
            re.I,
        ),
    ),
    (
        "suspicious_cmd",
        "Cryptocurrency miner or Stratum pool activity",
        re.compile(
            r"(?:stratum(?:\+tcp|\+ssl|\+tls|2\+tcp|2\+ssl)://|"
            r"\b(?:xmrig|t-rex|lolminer|nbminer|gminer|phoenixminer|ethminer|cpuminer|minerd|cgminer|bfgminer|bzminer|rigel)(?:\.exe)?\b(?:\s+-[a-zA-Z-]|\s+--)|"
            r"\b--donate-level\b)",
            re.I,
        ),
    ),
    (
        "egress_blocked",
        "Connection to known exfiltration/webhook/paste endpoint",
        re.compile(
            r"(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|burpcollaborator\.net|oastify\.com|interact\.sh|"
            r"canarytokens\.com|pastebin\.com|transfer\.sh|file\.io|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|"
            r"evil-exfil\.invalid)",
            re.I,
        ),
    ),
)

_LIVE_SAFE_RDNS_SUFFIXES: Tuple[str, ...] = (
    "1e100.net",
    "googleusercontent.com",
    "googleapis.com",
    "anthropic.com",
    "openai.com",
    "github.com",
    "githubusercontent.com",
    "cloudflare.com",
    "cloudfront.net",
    "amazonaws.com",
    "fastly.net",
    "akamaitechnologies.com",
    "azureedge.net",
    "msecnd.net",
    "microsoft.com",
    "apple.com",
    "icloud.com",
    "npmjs.org",
    "pypi.org",
    "pythonhosted.org",
    "huggingface.co",
    "tailscale.com",
)

_RDNS_CACHE: Dict[str, Tuple[float, str]] = {}
_RDNS_INFLIGHT: set = set()
_RDNS_LOCK = threading.Lock()
_LIVE_SEC_CACHE: Tuple[float, List[Dict[str, Any]]] = (0.0, [])
_LIVE_SEC_LOGGED: Dict[Tuple[int, str, str], float] = {}


def _shield_sensitive_paths(
    extra_paths: Sequence[str] = (),
    *,
    state_root_dir: Optional[Path] = None,
    exec_cwd: Optional[Path] = None,
) -> List[str]:
    home = Path.home()
    rels: List[str] = list(_SENSITIVE_HOME_REL_COMMON)
    if sys.platform == "darwin":
        rels.extend(_SENSITIVE_HOME_REL_MAC)
    elif sys.platform == "linux":
        rels.extend(_SENSITIVE_HOME_REL_LINUX)
    elif IS_WINDOWS:
        rels.extend(_SENSITIVE_HOME_REL_WIN)
    out: List[str] = []
    seen = set()

    def _add_path(raw_p: str) -> None:
        p = os.path.realpath(str(raw_p))
        if p and p != "/" and p not in seen:
            seen.add(p)
            out.append(p)

    for rel in rels:
        _add_path(str(home / rel))

    # Protect caprun's uploaded remote worker directory (~/.local/share/caprun) against tampering
    _add_path(str(home / ".local" / "share" / "caprun"))

    # Protect caprun's own state root internals (DB, UI bearer token, queued secrets, sandbox profiles, slot git dirs)
    # and deny sibling project warm slots under <state_root>/projects/ while keeping current job's exec_cwd accessible!
    sr = state_root_dir if state_root_dir is not None else state_root()
    for sub in (
        "state.db",
        "state.db-wal",
        "state.db-shm",
        "ui-live.json",
        "dispatcher.lock",
        "security_hook_events.jsonl",
        "sandbox_specs",
        "jobs",
        "slot_git",
        "launch_tmp",
    ):
        _add_path(str(sr / sub))

    proj_root = sr / "projects"
    if proj_root.is_dir():
        cur_real = os.path.realpath(str(exec_cwd)) if exec_cwd is not None else ""
        try:
            for p_ent in os.scandir(str(proj_root)):
                p_real = os.path.realpath(p_ent.path)
                if not p_real:
                    continue
                if cur_real and (cur_real == p_real or cur_real.startswith(p_real + os.sep)):
                    # Same project: still deny sibling slots inside <project>/slots/!
                    slots_dir = Path(p_real) / "slots"
                    if slots_dir.is_dir():
                        try:
                            for s_ent in os.scandir(str(slots_dir)):
                                s_real = os.path.realpath(s_ent.path)
                                if s_real and not (cur_real == s_real or cur_real.startswith(s_real + os.sep)):
                                    _add_path(s_real)
                        except OSError:
                            pass
                else:
                    _add_path(p_real)
        except OSError:
            pass

    # Protect container daemon UNIX sockets (AF_UNIX bypasses TCP/IP network blocks!)
    if not IS_WINDOWS:
        for sock_p in ("/var/run/docker.sock", "/run/docker.sock"):
            if os.path.exists(sock_p):
                _add_path(sock_p)
        if hasattr(os, "getuid"):
            uid_s = str(os.getuid())
            for r_sock in (f"/run/user/{uid_s}/docker.sock", f"/run/user/{uid_s}/podman"):
                if os.path.exists(r_sock):
                    _add_path(r_sock)

    for raw in extra_paths or ():
        s = str(raw or "").strip()
        if not s:
            continue
        try:
            _add_path(str(Path(s).expanduser()))
        except (OSError, RuntimeError, ValueError):
            continue
    return out


def _scan_text_for_secrets(
    text: str,
    *,
    allow_api_keys: bool = False,
    allowed_labels: Sequence[str] = (),
) -> Optional[Tuple[str, str]]:
    if not text:
        return None
    exempt = set(allowed_labels or ())
    for label, pat in _SECRET_DLP_PATTERNS:
        if label != "Private key material":
            if allow_api_keys or label in exempt:
                continue
        m = pat.search(text)
        if m:
            raw = m.group(0)
            if len(raw) > 12:
                redacted = raw[:6] + "***" + raw[-4:]
            else:
                redacted = raw[:3] + "***"
            return (label, redacted)
    return None


def _host_matches_suffix(host: str, suffix: str) -> bool:
    h = host.strip().lower().rstrip(".")
    s = suffix.strip().lower().lstrip("*").lstrip(".").rstrip(".")
    if not h or not s:
        return False
    return h == s or h.endswith("." + s)


def _is_exfil_destination(host: str, path: str = "") -> Optional[str]:
    h = host.strip().lower().rstrip(".")
    for suf in _EXFIL_HOST_SUFFIXES:
        if _host_matches_suffix(h, suf):
            return f"Known exfiltration/tunnel/webhook sink ({suf})"
    if h in _EXFIL_PATH_HOSTS and "/api/webhooks/" in (path or "").lower():
        return "Discord webhook exfiltration endpoint"
    return None


def _is_host_allowlisted(host: str, allow_hosts: Sequence[str], *, include_defaults: bool = True) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    if include_defaults:
        for pat in _DEFAULT_ALLOW_HOSTS:
            if _host_matches_suffix(h, pat):
                return True
    for pat in allow_hosts or ():
        p = str(pat or "").strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*.") or p.startswith("."):
            if _host_matches_suffix(h, p):
                return True
        elif h == p:
            return True
    return False


def _is_host_explicitly_allowed(host: str, allow_hosts: Sequence[str]) -> bool:
    """Return True ONLY if the user explicitly added this host/IP to allow_hosts."""
    h = host.strip().lower().rstrip(".")
    if not h:
        return False
    for pat in allow_hosts or ():
        p = str(pat or "").strip().lower().rstrip(".")
        if not p:
            continue
        if p.startswith("*.") or p.startswith("."):
            if _host_matches_suffix(h, p):
                return True
        elif h == p:
            return True
    return False


def _probe_linux_unshare_net() -> bool:
    global _UNSHARE_NET_CACHE
    if sys.platform != "linux":
        return False
    now_m = time.monotonic()
    if _UNSHARE_NET_CACHE[1] is not None and (now_m - _UNSHARE_NET_CACHE[0]) < 60.0:
        return bool(_UNSHARE_NET_CACHE[1])
    ok = False
    if shutil.which("unshare"):
        rc_u, _, _ = _run_cmd(["unshare", "--user", "--net", "true"], env=_c_locale_env(), timeout=3.0)
        ok = rc_u == 0
    _UNSHARE_NET_CACHE = (now_m, ok)
    return ok


def _detect_linux_landlock_abi() -> int:
    if sys.platform != "linux":
        return 0
    mach = platform.machine().lower()
    if mach not in ("x86_64", "amd64", "aarch64", "arm64", "riscv64"):
        return 0
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.syscall.restype = ctypes.c_long
        abi = int(libc.syscall(444, 0, 0, 1))  # SYS_landlock_create_ruleset, LANDLOCK_CREATE_RULESET_VERSION
        return abi if abi > 0 else 0
    except Exception:
        return 0


def _detect_shield_enforcement() -> Dict[str, Any]:
    if sys.platform == "darwin":
        has_sb = Path("/usr/bin/sandbox-exec").is_file()
        return {
            "os": "darwin",
            "level": "hard" if has_sb else "proxy",
            "label": "hard (Seatbelt + Egress Proxy/DLP)" if has_sb else "proxy (Egress Proxy/DLP)",
            "fs_vault": has_sb,
            "net_kernel_block": has_sb,
        }
    if sys.platform == "linux":
        abi = _detect_linux_landlock_abi()
        has_unshare = _probe_linux_unshare_net()
        if abi >= 4:
            lbl = f"hard (Landlock v{abi} + Egress Proxy/DLP)"
            return {"os": "linux", "level": "hard", "label": lbl, "fs_vault": True, "net_kernel_block": True, "landlock_abi": abi}
        if abi >= 1:
            lbl = f"hybrid (Landlock v{abi} FS + Egress Proxy/DLP)"
            return {
                "os": "linux",
                "level": "hybrid",
                "label": lbl,
                "fs_vault": True,
                "net_kernel_block": False,
                "net_off_unshare": has_unshare,
                "landlock_abi": abi,
            }
        return {
            "os": "linux",
            "level": "proxy",
            "label": "proxy (Egress Proxy/DLP)",
            "fs_vault": False,
            "net_kernel_block": False,
            "net_off_unshare": has_unshare,
            "landlock_abi": 0,
        }
    return {
        "os": sys.platform,
        "level": "proxy",
        "label": "proxy+watchdog (Egress Proxy/DLP + Win32 TCP)",
        "fs_vault": False,
        "net_kernel_block": False,
    }


def _bwrap_sys_mount_args() -> List[str]:
    """Return read-only OS runtime mounts + merged-/usr symlinks shared by bwrap probe & launcher."""
    args: List[str] = []
    for sys_dir in ("/usr", "/etc", "/opt"):
        if os.path.isdir(sys_dir) and not os.path.islink(sys_dir):
            args.extend(["--ro-bind", sys_dir, sys_dir])
    for link_dir in ("/bin", "/sbin", "/lib", "/lib64", "/lib32"):
        if os.path.islink(link_dir):
            args.extend(["--symlink", os.readlink(link_dir), link_dir])
        elif os.path.isdir(link_dir):
            args.extend(["--ro-bind", link_dir, link_dir])
    return args


def _detect_isolation_runtimes(*, use_cache: bool = True) -> Dict[str, Any]:
    """Detect available strong-isolation runtimes (Docker, Podman, Linux Bubblewrap)."""
    global _ISOLATION_CACHE
    now_m = time.monotonic()
    if use_cache and _ISOLATION_CACHE[1] and (now_m - _ISOLATION_CACHE[0]) < 20.0:
        return dict(_ISOLATION_CACHE[1])

    def _probe_oci(bin_name: str) -> Dict[str, Any]:
        exe = shutil.which(bin_name)
        if not exe:
            return {"installed": False, "ready": False, "version": "", "reason": f"{bin_name} not installed"}
        fmt = "{{.Version.Version}}" if bin_name == "podman" else "{{.ServerVersion}}"
        rc, out, err = _run_cmd([exe, "info", "--format", fmt], env=_c_locale_env(), timeout=3.5)
        if rc == 0 and out.strip() and "<no value>" not in out:
            return {"installed": True, "ready": True, "version": out.strip().splitlines()[0][:40], "reason": ""}
        if bin_name == "podman":
            rc2, out2, err2 = _run_cmd([exe, "info", "--format", "json"], env=_c_locale_env(), timeout=3.5)
            if rc2 == 0 and out2.strip().startswith("{"):
                try:
                    j = json.loads(out2)
                    ver = str((j.get("version") or {}).get("Version") or "podman")[:40]
                    return {"installed": True, "ready": True, "version": ver, "reason": ""}
                except ValueError:
                    pass
            err = err2 or err
        msg = (err or out or "daemon unavailable").strip().splitlines()[0][:140]
        return {"installed": True, "ready": False, "version": "", "reason": msg}

    docker_info = _probe_oci("docker")
    podman_info = _probe_oci("podman")
    bwrap_info: Dict[str, Any] = {"installed": False, "ready": False, "version": "", "reason": "Linux only"}
    if sys.platform == "linux":
        bw = shutil.which("bwrap")
        if not bw:
            bwrap_info = {"installed": False, "ready": False, "version": "", "reason": "bubblewrap (bwrap) not installed"}
        else:
            rc_b, out_b, err_b = _run_cmd([bw, "--version"], env=_c_locale_env(), timeout=2.0)
            true_bin = shutil.which("true") or "/usr/bin/true"
            probe_cmd = (
                [bw]
                + _bwrap_sys_mount_args()
                + [
                    "--proc",
                    "/proc",
                    "--dev",
                    "/dev",
                    "--unshare-pid",
                    "--unshare-ipc",
                    "--unshare-uts",
                    "--unshare-net",
                    "--",
                    true_bin,
                ]
            )
            rc_t, _, err_t = _run_cmd(probe_cmd, env=_c_locale_env(), timeout=3.0)
            if rc_t == 0:
                bwrap_info = {
                    "installed": True,
                    "ready": True,
                    "version": (out_b.strip() if rc_b == 0 else "bwrap")[:40],
                    "reason": "",
                }
            else:
                bwrap_info = {
                    "installed": True,
                    "ready": False,
                    "version": "",
                    "reason": (err_t or "unprivileged user namespaces blocked").strip()[:140],
                }

    best = "host"
    if docker_info["ready"]:
        best = "docker"
    elif podman_info["ready"]:
        best = "podman"
    elif bwrap_info["ready"]:
        best = "bwrap"

    res = {
        "docker": docker_info,
        "podman": podman_info,
        "bwrap": bwrap_info,
        "recommended": best,
    }
    _ISOLATION_CACHE = (now_m, res)
    return dict(res)


def _resolve_isolate_runtime(
    requested: str,
    *,
    runtimes: Optional[Dict[str, Any]] = None,
    net_policy: str = "",
) -> Tuple[str, str]:
    """Resolve isolate_mode -> (effective_mode, error_msg). effective_mode in {'host','docker','podman','bwrap'}."""
    mode = str(requested or "host").strip().lower()
    if mode not in VALID_ISOLATE_MODES:
        return ("", f"Invalid isolate mode {mode!r}; expected one of {sorted(VALID_ISOLATE_MODES)}")
    if mode == "host":
        return ("host", "")
    rt = runtimes if runtimes is not None else _detect_isolation_runtimes(use_cache=False)
    if mode == "auto":
        # On Linux with --net allowlist, prefer bwrap + Landlock v4+ (enforces true kernel raw-socket lockdown)
        # over Docker's default bridge (which only enforces HTTP_PROXY without netfilter rules).
        if net_policy == "allowlist" and rt["bwrap"]["ready"] and _detect_linux_landlock_abi() >= 4:
            return ("bwrap", "")
        return (str(rt.get("recommended") or "host"), "")
    if mode == "container":
        if rt["docker"]["ready"]:
            return ("docker", "")
        if rt["podman"]["ready"]:
            return ("podman", "")
        hint = rt["docker"]["reason"] or rt["podman"]["reason"] or "neither docker nor podman daemon is running"
        extra = " (Tip: on Linux you can use `--isolate bwrap` without Docker!)" if rt["bwrap"]["ready"] else ""
        return ("", f"Container isolation unavailable: {hint}.{extra}")
    if mode == "docker":
        if rt["docker"]["ready"]:
            return ("docker", "")
        hint = rt["docker"]["reason"] or "docker daemon is not reachable"
        extra = (
            " Start Docker Desktop / OrbStack / Colima, or use `--isolate bwrap` on Linux."
            if rt["bwrap"]["ready"]
            else " Start Docker Desktop / OrbStack / Colima (or add your user to the `docker` group on Linux)."
        )
        return ("", f"Docker isolation unavailable: {hint}.{extra}")
    if mode == "podman":
        if rt["podman"]["ready"]:
            return ("podman", "")
        return ("", f"Podman isolation unavailable: {rt['podman']['reason'] or 'podman is not ready'}.")
    if mode == "bwrap":
        if rt["bwrap"]["ready"]:
            return ("bwrap", "")
        return ("", f"Bubblewrap (--isolate bwrap) unavailable: {rt['bwrap']['reason']}.")
    return ("host", "")


def _default_container_image(cmd_val: Any) -> str:
    first = ""
    if isinstance(cmd_val, list) and cmd_val:
        first = _strip_exe_name(str(cmd_val[0]))
    elif isinstance(cmd_val, str) and cmd_val.strip():
        first = _strip_exe_name(cmd_val.strip().split()[0])
    if first in ("node", "npm", "npx", "pnpm", "yarn", "bun", "vitest", "jest", "tsx"):
        return "node:22-slim"
    if first in ("cargo", "rustc"):
        return "rust:slim"
    if first in ("go",):
        return "golang:1.23-bookworm"
    return "python:3.12-slim"


def _detect_docker_bridge_ip(runtime: str) -> str:
    if sys.platform != "linux":
        return "127.0.0.1"
    exe = shutil.which(runtime)
    if not exe:
        return "127.0.0.1"
    rc, out, _ = _run_cmd(
        [exe, "network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"],
        env=_c_locale_env(),
        timeout=3.0,
    )
    gw = out.strip()
    if rc == 0 and gw:
        try:
            ipaddress.ip_address(gw)
            return gw
        except ValueError:
            pass
    return "127.0.0.1"


def _is_unsafe_isolated_mount(cwd_path: Path, state_root_dir: Optional[Path] = None) -> Optional[str]:
    """Refuse bind-mounting /, $HOME, or any ancestor of sensitive vault paths as writable /workspace."""
    cwd_real = os.path.realpath(str(cwd_path))
    home_real = os.path.realpath(str(Path.home()))
    if not cwd_real or cwd_real == "/" or cwd_real == os.path.splitdrive(cwd_real)[0] + os.sep:
        return "Refusing to mount filesystem root ('/') into isolated sandbox; run from a project folder."
    if cwd_real == home_real:
        return "Refusing to mount your entire home directory (~) into isolated sandbox (would expose ~/.ssh & ~/.aws); run from a project folder."
    # Check if cwd_real is an ancestor of any sensitive vault path (e.g. ~/.config)
    for sp in _shield_sensitive_paths(state_root_dir=state_root_dir):
        if sp == cwd_real or sp.startswith(cwd_real + os.sep):
            return f"Refusing to mount {cwd_real} into isolated sandbox because it contains sensitive path {sp}; run from a project subfolder."
    return None


def _build_container_argv(
    *,
    runtime: str,
    job_id: str,
    image: str,
    exec_cwd: Path,
    artifacts_dir: Path,
    cmd_arg: Any,
    shell: bool,
    req_cpu: int,
    req_mem_bytes: int,
    net_policy: str,
    proxy_port: int,
    proxy_auth_token: str,
    secret_env_keys: Sequence[str],
    shared_links: Optional[Dict[str, Any]] = None,
) -> Tuple[List[str], Dict[str, str]]:
    """Build hardened ephemeral docker/podman CLI argv + extra_env (keeps proxy tokens & secrets out of argv/ps!)."""
    exe = shutil.which(runtime) or runtime
    cname = f"caprun-{job_id}"
    cwd_real = os.path.realpath(str(exec_cwd))
    art_real = os.path.realpath(str(artifacts_dir))
    extra_env: Dict[str, str] = {}

    argv: List[str] = [
        exe,
        "run",
        "--rm",
        "--init",
        "--name",
        cname,
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,nosuid,size=512m",
        "--tmpfs",
        "/home/caprun:rw,nosuid,size=128m",
        "--pids-limit",
        "256",
        "--cpus",
        str(max(1, int(req_cpu))),
    ]
    if req_mem_bytes > 0:
        argv.extend(["--memory", str(int(req_mem_bytes)), "--memory-swap", str(int(req_mem_bytes))])
    if not IS_WINDOWS and hasattr(os, "getuid") and runtime == "docker":
        uid_i, gid_i = os.getuid(), os.getgid()
        if uid_i > 0:
            argv.extend(["--user", f"{uid_i}:{gid_i}"])

    if net_policy == "off":
        argv.extend(["--network", "none", "--pull", "never"])
    elif net_policy in ("allowlist", "monitor") and proxy_port > 0:
        if sys.platform == "linux" and runtime == "docker":
            argv.extend(["--add-host", "host.docker.internal:host-gateway"])
        p_host = "host.containers.internal" if runtime == "podman" else "host.docker.internal"
        auth_prefix = f"caprun:{proxy_auth_token}@" if proxy_auth_token else ""
        p_url = f"http://{auth_prefix}{p_host}:{int(proxy_port)}"
        # Pass proxy URLs via child env + key-only `-e KEY` so proxy_auth_token NEVER appears in host `ps` argv!
        for pk in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
            extra_env[pk] = p_url
            argv.extend(["-e", pk])
        argv.extend(["-e", "NO_PROXY=localhost,127.0.0.1,::1", "-e", "no_proxy=localhost,127.0.0.1,::1"])

    if "," not in cwd_real and "," not in art_real:
        argv.extend(
            [
                "--mount",
                f"type=bind,source={cwd_real},target=/workspace",
                "--mount",
                f"type=bind,source={art_real},target=/caprun-artifacts",
            ]
        )
    else:
        argv.extend(["-v", f"{cwd_real}:/workspace:rw", "-v", f"{art_real}:/caprun-artifacts:rw"])

    # Mount configured [shared.*] targets at their real host path (enforcing :ro when mode=='ro') so slot symlinks work
    if isinstance(shared_links, dict):
        seen_sm = set()
        for _sn, _sp in shared_links.items():
            if not isinstance(_sp, dict):
                continue
            src_raw = str(_sp.get("target_path") or "").strip()
            if not src_raw:
                continue
            src_real = os.path.realpath(os.path.expanduser(src_raw))
            if not src_real or src_real == "/" or src_real in seen_sm or not os.path.exists(src_real):
                continue
            seen_sm.add(src_real)
            ro_flag = "ro" if str(_sp.get("mode", "ro")).lower() == "ro" else "rw"
            argv.extend(["-v", f"{src_real}:{src_real}:{ro_flag}"])

    argv.extend(
        [
            "-w",
            "/workspace",
            "-e",
            "HOME=/home/caprun",
            "-e",
            f"CAPRUN_JOB_ID={job_id}",
            "-e",
            "CAPRUN_ARTIFACTS=/caprun-artifacts",
            "-e",
            f"CAPRUN_ISOLATE={runtime}",
            "-e",
            "PYTHONUNBUFFERED=1",
        ]
    )
    # Forward explicit secret env vars via `-e KEY` (value stays in child env, NEVER visible in argv/ps!)
    for sk in secret_env_keys:
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", str(sk)):
            argv.extend(["-e", str(sk)])

    argv.append(image)
    if shell:
        argv.extend(["/bin/sh", "-c", str(cmd_arg)])
    else:
        argv.extend([str(c) for c in cmd_arg])
    return (argv, extra_env)


def _build_bwrap_argv(
    *,
    exec_cwd: Path,
    artifacts_dir: Path,
    cmd_arg: Any,
    shell: bool,
    net_policy: str,
    shared_links: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Build unprivileged Linux Bubblewrap rootfs + mount/PID/IPC/UTS/(optional net) namespace argv."""
    bw = shutil.which("bwrap") or "/usr/bin/bwrap"
    cwd_real = os.path.realpath(str(exec_cwd))
    art_real = os.path.realpath(str(artifacts_dir))
    argv: List[str] = [bw] + _bwrap_sys_mount_args()

    # Mount OS runtime, proc/dev/tmpfs/home/workspace FIRST, then narrow toolchain/venv & shared binds AFTER `--tmpfs /home`
    # so binds under /home (like ~/.local or ~/.hermes/.../venv) are NOT hidden by `--tmpfs /home`!
    home_real = os.path.realpath(str(Path.home()))
    sys_roots = ("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/opt/")
    first_exe = ""
    if not shell and isinstance(cmd_arg, list) and cmd_arg:
        first_exe = str(cmd_arg[0])

    argv.extend(
        [
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/home",
            "--dir",
            "/home/sandbox",
            "--setenv",
            "HOME",
            "/home/sandbox",
            "--bind",
            cwd_real,
            "/workspace",
            "--chdir",
            "/workspace",
            "--bind",
            art_real,
            "/caprun-artifacts",
            "--setenv",
            "CAPRUN_ARTIFACTS",
            "/caprun-artifacts",
            "--setenv",
            "CAPRUN_ISOLATE",
            "bwrap",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--die-with-parent",
        ]
    )

    mounted_ro = set()

    def _add_ro_bind(cand: str) -> None:
        cp = os.path.realpath(cand) if os.path.exists(cand) else ""
        if (
            not cp
            or cp in ("/", home_real)
            or cp in mounted_ro
            or any(cp.startswith(sr) for sr in sys_roots)
            or not os.path.isdir(cp)
        ):
            return
        mounted_ro.add(cp)
        argv.extend(["--ro-bind", cp, cp])

    if first_exe and os.path.isabs(first_exe):
        exe_real = os.path.realpath(first_exe)
        narrow_prefixes = (
            os.path.join(home_real, ".local", "bin"),
            os.path.join(home_real, ".local", "share", "uv", "python"),
            os.path.join(home_real, ".local", "share", "uv", "tools"),
            os.path.join(home_real, ".local", "pipx", "venvs"),
        )
        for npref in narrow_prefixes:
            if (exe_real.startswith(npref + "/") or first_exe.startswith(npref + "/")) and os.path.isdir(npref):
                _add_ro_bind(npref)
        exe_parent = os.path.dirname(first_exe)
        venv_root = os.path.dirname(exe_parent)
        if os.path.isfile(os.path.join(venv_root, "pyvenv.cfg")):
            _add_ro_bind(venv_root)
        elif not any(first_exe.startswith(sr) for sr in sys_roots):
            _add_ro_bind(exe_parent)
        real_parent = os.path.dirname(exe_real)
        real_prefix = os.path.dirname(real_parent)
        if not any(exe_real.startswith(sr) for sr in sys_roots):
            if os.path.isdir(os.path.join(real_prefix, "lib")) or os.path.isfile(os.path.join(real_prefix, "pyvenv.cfg")):
                _add_ro_bind(real_prefix)
            else:
                _add_ro_bind(real_parent)

    # Bind [shared.*] host targets into bwrap (read-only for mode=='ro') AFTER --tmpfs /home so slot symlinks resolve!
    if isinstance(shared_links, dict):
        seen_sm = set()
        for _sn, _sp in shared_links.items():
            if not isinstance(_sp, dict):
                continue
            src_raw = str(_sp.get("target_path") or "").strip()
            if not src_raw:
                continue
            src_real = os.path.realpath(os.path.expanduser(src_raw))
            if not src_real or src_real in ("/", home_real) or src_real in seen_sm or not os.path.exists(src_real):
                continue
            seen_sm.add(src_real)
            bind_flag = "--ro-bind" if str(_sp.get("mode", "ro")).lower() == "ro" else "--bind"
            argv.extend([bind_flag, src_real, src_real])
    if net_policy == "off":
        argv.append("--unshare-net")
    argv.append("--")
    if shell:
        argv.extend(["/bin/sh", "-c", str(cmd_arg)])
    else:
        argv.extend([str(c) for c in cmd_arg])
    return argv


def _kill_container_quiet(runtime: str, job_id: str) -> None:
    if runtime not in ("docker", "podman") or not JOB_ID_RE.fullmatch(str(job_id or "")):
        return
    exe = shutil.which(runtime)
    if not exe:
        return
    _run_cmd([exe, "rm", "-f", f"caprun-{job_id}"], env=_c_locale_env(), timeout=5.0)


def _redact_security_text(text: str, max_len: int = 240) -> str:
    s = " ".join(str(text or "").strip().split())
    if not s:
        return ""
    s = _SENSITIVE_ARG_RE.sub("[REDACTED]", s)
    for _lbl, pat in _SECRET_DLP_PATTERNS:
        def _repl(m: Any) -> str:
            raw = m.group(0)
            return (raw[:6] + "***" + raw[-4:]) if len(raw) > 12 else "[REDACTED]"
        s = pat.sub(_repl, s)
    return s[:max_len]


_TERM_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)")
_TERM_DCS_RE = re.compile(r"\x1b[PX^_][\s\S]*?(?:\x1b\\|\x07|$)")
_TERM_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_TERM_ESC2_RE = re.compile(r"\x1b[@-Z\\-_]")
_TERM_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _strip_terminal_controls(text: str) -> str:
    """Strip ANSI/OSC/CSI/C0/C1 terminal control sequences (blocks OSC 52 clipboard & screen spoofing)."""
    if not text:
        return ""
    s = _TERM_OSC_RE.sub("", text)
    s = _TERM_DCS_RE.sub("", s)
    s = _TERM_CSI_RE.sub("", s)
    s = _TERM_ESC2_RE.sub("", s)
    s = _TERM_CTRL_RE.sub("", s)
    return s


def log_security_event(
    conn: sqlite3.Connection,
    *,
    severity: str,
    category: str,
    action: str,
    source: str,
    agent_name: str = "",
    job_id: str = "",
    pid: Optional[int] = None,
    process_name: str = "",
    cmdline: str = "",
    target: str = "",
    detail: str = "",
) -> None:
    conn.execute(
        """
        INSERT INTO security_events (
            ts, severity, category, action, source,
            agent_name, job_id, pid, process_name, cmdline, target, detail
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now_ts(),
            str(severity or "blocked")[:24],
            str(category or "")[:40],
            str(action or "blocked")[:24],
            str(source or "shield")[:32],
            str(agent_name or "")[:64],
            str(job_id or "")[:32],
            int(pid) if pid is not None and int(pid) > 0 else None,
            str(process_name or "")[:80],
            _redact_security_text(str(cmdline or ""), 240),
            _redact_security_text(str(target or ""), 200),
            _redact_security_text(str(detail or ""), 300),
        ),
    )
    conn.execute(
        "DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 400)"
    )


def get_shield_config(conn: sqlite3.Connection) -> Dict[str, Any]:
    rows = conn.execute(
        "SELECT key, value FROM meta WHERE key IN ('shield_net_policy', 'shield_allow_hosts', 'shield_enabled', 'shield_strict_allowlist', 'shield_isolate_no_gpu')"
    ).fetchall()
    kv = {str(r["key"]): str(r["value"]) for r in rows}
    net_pol = kv.get("shield_net_policy", "monitor").strip().lower()
    if net_pol not in VALID_NET_POLICIES:
        net_pol = "monitor"
    allow_hosts: List[str] = []
    if kv.get("shield_allow_hosts"):
        try:
            loaded = json.loads(kv["shield_allow_hosts"])
            if isinstance(loaded, list):
                allow_hosts = [str(x).strip().lower() for x in loaded if isinstance(x, str) and x.strip()][:64]
        except ValueError:
            pass
    enabled = kv.get("shield_enabled", "1") != "0"
    strict_allowlist = kv.get("shield_strict_allowlist", "0") == "1"
    isolate_no_gpu = kv.get("shield_isolate_no_gpu", "0") == "1"
    return {
        "enabled": enabled,
        "net_policy": net_pol,
        "allow_hosts": allow_hosts,
        "strict_allowlist": strict_allowlist,
        "isolate_no_gpu": isolate_no_gpu,
    }


# ---------------------------------------------------------------------------
# Loop & API Cost Guard (Runaway Retry Loop + Token/Cost Spike + Safe Pause)
# ---------------------------------------------------------------------------

_LLM_API_HOSTS = frozenset(
    {
        "api.anthropic.com",
        "api.openai.com",
        "generativelanguage.googleapis.com",
        "api.x.ai",
        "api.deepseek.com",
        "openrouter.ai",
        "api.mistral.ai",
        "api.groq.com",
        "api.together.xyz",
        "api.cohere.com",
        "api.fireworks.ai",
        "api.perplexity.ai",
    }
)
_GUARD_BENIGN_EXES = frozenset({"ls", "pwd", "ps", "cat", "head", "tail", "echo", "date", "whoami", "which", "wc", "stat"})
_GUARD_BENIGN_GIT = frozenset({"status", "diff", "log", "branch", "show", "rev-parse"})
_USAGE_FILE_CACHE: Dict[str, Tuple[int, int, Dict[str, Any]]] = {}
_AUTO_PAUSED_SESSIONS: Dict[str, float] = {}
_LOOP_ALERT_LOGGED: Dict[str, float] = {}
_LOOP_LINE_NUM_RE = re.compile(r"(?:0x[0-9a-fA-F]+|\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b|\b\d+\b)")
_ERR_SIGNAL_RE = re.compile(
    r"(?:Traceback \(most recent call last\)|AssertionError|SyntaxError|TypeError|ValueError|KeyError|AttributeError|"
    r"ModuleNotFoundError|ImportError|NameError|RuntimeError|PermissionError|FileNotFoundError|ConnectionRefusedError|"
    r"Cannot find module|error\[E\d+\]|\bFAILED\b|\bERROR:|Exception:|Exit code [1-9])",
    re.IGNORECASE,
)
_ERR_TEMP_PATH_RE = re.compile(r"(?:/tmp/|/var/folders/|C:\\Users\\[^\\]+\\AppData\\Local\\Temp\\)[^\s:'\"]+")
_LOOP_RISK_STATES = frozenset({"loop", "cycle", "edit_thrash", "error_loop", "cost_cap"})


def _extract_tool_result_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for item in content[:12]:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)
    return ""


def _extract_error_signature(text: str, is_error: bool) -> Optional[Tuple[str, str]]:
    """Extract canonical (hash, redacted_sample) for a failed tool result, or None if not an error."""
    if not text:
        return None
    sample_txt = text[-4096:]
    if not is_error and not _ERR_SIGNAL_RE.search(sample_txt):
        return None
    lines = [ln.strip() for ln in sample_txt.splitlines() if len(ln.strip()) >= 8]
    if not lines:
        return None
    chosen = ""
    for ln in reversed(lines):
        if _ERR_SIGNAL_RE.search(ln):
            chosen = ln
            break
    if not chosen and is_error:
        chosen = lines[-1]
    if not chosen:
        return None
    norm = _ERR_TEMP_PATH_RE.sub("<tmp>", chosen)
    norm = _LOOP_LINE_NUM_RE.sub("#", norm)
    norm = re.sub(r"\s+", " ", norm).strip()[:160]
    if len(norm) < 8:
        return None
    sig = hashlib.sha256(norm.encode("utf-8", errors="replace")).hexdigest()[:20]
    return (sig, _redact_security_text(chosen, 100))


def _detect_periodic_cycle_worker(items: Sequence[Tuple[str, str]], min_cycles: int = 3) -> Optional[Tuple[int, int, str]]:
    """Detect A<->B (period 2) or A->B->C (period 3) repeating cycles in (sig, label) pairs."""
    n = len(items)
    for period in (2, 3):
        need = period * min_cycles
        if n < need:
            continue
        tail = items[-need:]
        sigs = [x[0] for x in tail]
        if len(set(sigs[:period])) < 2:
            continue
        if all(sigs[i] == sigs[i % period] for i in range(need)):
            labels = [tail[i][1][:28] for i in range(period)]
            return (period, min_cycles, " <-> ".join(labels))
    return None


def _detect_edit_thrash_worker(
    edits: Sequence[Tuple[float, str, str, str, str]],
    cutoff: float,
    min_revisits: int = 2,
) -> Optional[Tuple[str, int]]:
    """Detect A->B->A content revert oscillation per file within cutoff window."""
    by_file: Dict[str, List[Tuple[str, str, str]]] = {}
    for e_ts, fname, fhash, old_h, new_h in edits:
        if e_ts >= cutoff and new_h:
            by_file.setdefault(fhash, []).append((fname, old_h, new_h))
    best_file = ""
    best_revisits = 0
    for _fh, seq in by_file.items():
        if len(seq) < 2:
            continue
        seen_states: set = set()
        seen_patches: set = set()
        revisits = 0
        same_patch_hits = 0
        fname = seq[-1][0]
        for _fn, old_h, new_h in seq:
            if old_h:
                seen_states.add(old_h)
            if new_h in seen_states:
                revisits += 1
            seen_states.add(new_h)
            if old_h:
                pk = (old_h, new_h)
                if pk in seen_patches:
                    same_patch_hits += 1
                seen_patches.add(pk)
        eff = max(revisits, same_patch_hits + 1 if same_patch_hits >= 1 else 0)
        if (revisits >= min_revisits or same_patch_hits >= 1) and eff > best_revisits:
            best_revisits = eff
            best_file = fname
    if best_file:
        return (best_file, best_revisits)
    return None


def _detect_repeated_error_worker(
    errors: Sequence[Tuple[float, str, str]],
    cutoff: float,
    threshold: int = 5,
) -> Optional[Tuple[int, str]]:
    """Detect same normalized error recurring across tool_results even when commands differ."""
    if threshold <= 1:
        return None
    counts: Dict[str, int] = {}
    samples: Dict[str, str] = {}
    best_cnt = 0
    best_sample = ""
    for e_ts, sig, sample in errors:
        if e_ts < cutoff:
            continue
        c = counts.get(sig, 0) + 1
        counts[sig] = c
        if sig not in samples:
            samples[sig] = sample
        if c > best_cnt:
            best_cnt = c
            best_sample = samples[sig]
    if best_cnt >= threshold:
        return (best_cnt, best_sample)
    return None


def _sync_guard_config_file(root: Path, cfg: Dict[str, Any]) -> None:
    try:
        _atomic_write_json(root / "guard_config.json", cfg, mode=0o600)
    except OSError:
        pass


def get_guard_config(conn: sqlite3.Connection, root: Optional[Path] = None) -> Dict[str, Any]:
    rows = conn.execute(
        """
        SELECT key, value FROM meta
        WHERE key IN (
            'guard_enabled', 'guard_auto_pause', 'guard_max_repeat_cmd',
            'guard_session_cost_usd', 'guard_hourly_cost_usd',
            'guard_max_llm_rpm', 'guard_max_output_repeat',
            'guard_max_error_repeat', 'guard_edit_thrash_revisits'
        )
        """
    ).fetchall()
    kv = {str(r["key"]): str(r["value"]) for r in rows}

    def _int(k: str, default: int, lo: int, hi: int) -> int:
        try:
            v = int(kv.get(k, str(default)))
            return max(lo, min(hi, v))
        except (TypeError, ValueError):
            return default

    def _flt(k: str, default: float, lo: float, hi: float) -> float:
        try:
            v = float(kv.get(k, str(default)))
            return round(max(lo, min(hi, v)), 2)
        except (TypeError, ValueError):
            return default

    cfg = {
        "enabled": kv.get("guard_enabled", "1") != "0",
        "auto_pause": kv.get("guard_auto_pause", "0") == "1",
        "max_repeat_cmd": _int("guard_max_repeat_cmd", 6, 2, 50),
        "repeat_window_sec": 180,
        "session_cost_usd": _flt("guard_session_cost_usd", 15.0, 0.0, 5000.0),
        "hourly_cost_usd": _flt("guard_hourly_cost_usd", 25.0, 0.0, 5000.0),
        "max_llm_rpm": _int("guard_max_llm_rpm", 45, 0, 600),
        "max_output_repeat": _int("guard_max_output_repeat", 200, 0, 10000),
        "max_error_repeat": _int("guard_max_error_repeat", 5, 2, 30),
        "edit_thrash_revisits": _int("guard_edit_thrash_revisits", 2, 2, 10),
    }
    if root is not None and not (root / "guard_config.json").is_file():
        _sync_guard_config_file(root, cfg)
    return cfg


def _estimate_model_cost_usd(
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_write_tokens: int = 0,
    cache_read_tokens: int = 0,
) -> float:
    m = str(model or "").lower()
    # Standard published list rates (USD per 1M tokens: in, out, cache_write, cache_read)
    if "opus" in m:
        r_in, r_out, r_cw, r_cr = 15.0, 75.0, 18.75, 1.50
    elif "haiku" in m:
        r_in, r_out, r_cw, r_cr = 0.80, 4.0, 1.0, 0.08
    elif "sonnet" in m or "claude" in m:
        r_in, r_out, r_cw, r_cr = 3.0, 15.0, 3.75, 0.30
    elif "o3" in m or "gpt-5" in m or "codex" in m:
        r_in, r_out, r_cw, r_cr = 2.50, 10.0, 0.0, 0.625
    elif "gpt-4o" in m or "o4-mini" in m:
        r_in, r_out, r_cw, r_cr = 2.50, 10.0, 0.0, 1.25
    elif "gemini" in m and "flash" in m:
        r_in, r_out, r_cw, r_cr = 0.15, 0.60, 0.0, 0.0375
    elif "gemini" in m:
        r_in, r_out, r_cw, r_cr = 1.25, 5.0, 0.0, 0.3125
    else:
        r_in, r_out, r_cw, r_cr = 3.0, 15.0, 3.75, 0.30
    return (
        max(0, input_tokens) * r_in
        + max(0, output_tokens) * r_out
        + max(0, cache_write_tokens) * r_cw
        + max(0, cache_read_tokens) * r_cr
    ) / 1_000_000.0


def _parse_iso_ts(val: Any) -> float:
    if isinstance(val, (int, float)):
        v = float(val)
        return v / 1000.0 if v > 1e12 else v
    s = str(val or "").strip()
    if not s:
        return 0.0
    try:
        from datetime import datetime, timezone

        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except Exception:
        return 0.0


def _is_benign_guard_cmd(cmd: str) -> bool:
    s = cmd.strip()
    if not s or len(s) < 4:
        return True
    parts = s.split()
    exe = _strip_exe_name(parts[0])
    if exe in _GUARD_BENIGN_EXES:
        return True
    if exe == "git" and len(parts) >= 2 and parts[1] in _GUARD_BENIGN_GIT:
        return True
    if exe == "caprun" and len(parts) >= 2 and parts[1] in ("status", "wait", "logs", "doctor", "guard", "shield"):
        return True
    return False


def _parse_claude_jsonl_usage(path: Path) -> Dict[str, Any]:
    """Parse ONLY numeric usage, model, cwd, and hashed tool/edit/error loop signatures (never stores prompts)."""
    req_usage: Dict[str, Tuple[float, str, int, int, int, int]] = {}
    recent_cmds: List[Tuple[float, str]] = []
    recent_tools: List[Tuple[float, str, str]] = []
    recent_edits: List[Tuple[float, str, str, str, str]] = []
    recent_errors: List[Tuple[float, str, str]] = []
    cwd = ""
    session_id = path.stem
    last_model = ""
    last_ts = 0.0
    try:
        # Cap read to last 4 MiB for massive multi-hour transcripts so polling stays <5ms
        sz = path.stat().st_size
        with open(path, "rb") as fh:
            if sz > 4 * 1024 * 1024:
                fh.seek(sz - 4 * 1024 * 1024)
                fh.readline()
            raw = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return {}

    for line in raw.splitlines():
        if not line or line[0] != "{":
            continue
        if '"usage"' not in line and '"tool_use"' not in line and '"tool_result"' not in line and '"cwd"' not in line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        if not cwd and isinstance(obj.get("cwd"), str) and obj["cwd"]:
            cwd = obj["cwd"]
        if isinstance(obj.get("sessionId"), str) and obj["sessionId"]:
            session_id = obj["sessionId"]
        ts = _parse_iso_ts(obj.get("timestamp"))
        if ts > last_ts:
            last_ts = ts
        eff_ts = ts or last_ts
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        model = str(msg.get("model") or obj.get("requestedModel") or last_model or "")
        if model:
            last_model = model
        usage = msg.get("usage")
        if isinstance(usage, dict):
            req_id = str(obj.get("requestId") or msg.get("id") or obj.get("uuid") or len(req_usage))
            in_t = int(usage.get("input_tokens") or 0)
            out_t = int(usage.get("output_tokens") or 0)
            cw_t = int(usage.get("cache_creation_input_tokens") or 0)
            cr_t = int(usage.get("cache_read_input_tokens") or 0)
            prev = req_usage.get(req_id)
            if prev is None or (in_t + out_t + cw_t + cr_t) >= (prev[2] + prev[3] + prev[4] + prev[5]):
                req_usage[req_id] = (eff_ts, model, in_t, out_t, cw_t, cr_t)
        content = msg.get("content")
        if isinstance(content, list):
            for blk in content:
                if not isinstance(blk, dict):
                    continue
                btype = blk.get("type")
                if btype == "tool_use":
                    tname = str(blk.get("name") or "")
                    tinp = blk.get("input") if isinstance(blk.get("input"), dict) else {}
                    if tname == "Bash" and isinstance(tinp.get("command"), str):
                        nc = re.sub(r"\s+", " ", tinp["command"].strip())[:200]
                        if nc and not _is_benign_guard_cmd(nc):
                            red = _redact_security_text(nc, 120)
                            recent_cmds.append((eff_ts, red))
                            sig = hashlib.sha256(f"Bash:{nc}".encode("utf-8", errors="replace")).hexdigest()[:20]
                            recent_tools.append((eff_ts, sig, red[:40]))
                    elif tname in ("Edit", "Write", "MultiEdit"):
                        fpath = str(tinp.get("file_path") or tinp.get("path") or "").strip()
                        if fpath:
                            fname = os.path.basename(fpath.rstrip("/\\"))[:64]
                            fhash = hashlib.sha256(fpath.encode("utf-8", errors="replace")).hexdigest()[:16]
                            if tname == "MultiEdit" and isinstance(tinp.get("edits"), list):
                                old_s = "\n".join(str(e.get("old_string") or "") for e in tinp["edits"] if isinstance(e, dict))
                                new_s = "\n".join(str(e.get("new_string") or "") for e in tinp["edits"] if isinstance(e, dict))
                            else:
                                old_s = str(tinp.get("old_string") or "")
                                new_s = str(tinp.get("new_string") if "new_string" in tinp else (tinp.get("content") or ""))
                            old_h = hashlib.sha256(re.sub(r"\s+", " ", old_s.strip()).encode("utf-8", errors="replace")).hexdigest()[:16] if old_s.strip() else ""
                            new_h = hashlib.sha256(re.sub(r"\s+", " ", new_s.strip()).encode("utf-8", errors="replace")).hexdigest()[:16] if new_s.strip() else ""
                            if new_h:
                                recent_edits.append((eff_ts, fname, fhash, old_h, new_h))
                                tsig = hashlib.sha256(f"{tname}:{fhash}:{new_h}".encode("utf-8")).hexdigest()[:20]
                                recent_tools.append((eff_ts, tsig, f"{tname}({fname})"))
                elif btype == "tool_result":
                    r_txt = _extract_tool_result_text(blk.get("content"))
                    err_sig = _extract_error_signature(r_txt, bool(blk.get("is_error")))
                    if err_sig is not None:
                        recent_errors.append((eff_ts, err_sig[0], err_sig[1]))

    return {
        "agent_name": "claude",
        "session_id": session_id[:36],
        "cwd": cwd,
        "project_name": os.path.basename(cwd.rstrip("/\\")) if cwd else path.parent.name,
        "model": last_model,
        "last_ts": last_ts,
        "turns": list(req_usage.values()),
        "recent_cmds": recent_cmds[-24:],
        "recent_tools": recent_tools[-32:],
        "recent_edits": recent_edits[-40:],
        "recent_errors": recent_errors[-32:],
    }


def _parse_codex_jsonl_usage(path: Path) -> Dict[str, Any]:
    """Parse Codex CLI local session JSONL token usage (numeric usage + cwd only)."""
    turns: List[Tuple[float, str, int, int, int, int]] = []
    cwd = ""
    model = "codex"
    last_ts = 0.0
    prev_total_in = 0
    prev_total_out = 0
    try:
        sz = path.stat().st_size
        with open(path, "rb") as fh:
            if sz > 2 * 1024 * 1024:
                fh.seek(sz - 2 * 1024 * 1024)
                fh.readline()
            raw = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return {}
    for line in raw.splitlines():
        if not line or line[0] != "{":
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict):
            continue
        ts = _parse_iso_ts(obj.get("timestamp"))
        if ts > last_ts:
            last_ts = ts
        pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        if not cwd and isinstance(pl.get("cwd"), str) and pl["cwd"]:
            cwd = pl["cwd"]
        if isinstance(pl.get("model"), str) and pl["model"]:
            model = pl["model"]
        if pl.get("type") == "token_count" and isinstance(pl.get("info"), dict):
            lu = pl["info"].get("last_token_usage") or pl["info"].get("total_token_usage")
            if isinstance(lu, dict):
                in_t = int(lu.get("input_tokens") or 0)
                out_t = int(lu.get("output_tokens") or 0)
                cr_t = int(lu.get("cached_input_tokens") or 0)
                if pl["info"].get("last_token_usage"):
                    turns.append((ts or last_ts, model, max(0, in_t - cr_t), out_t, 0, cr_t))
                elif in_t > prev_total_in or out_t > prev_total_out:
                    di = max(0, in_t - prev_total_in)
                    do = max(0, out_t - prev_total_out)
                    prev_total_in, prev_total_out = in_t, out_t
                    turns.append((ts or last_ts, model, max(0, di - cr_t), do, 0, min(di, cr_t)))
    return {
        "agent_name": "codex",
        "session_id": path.stem[:36],
        "cwd": cwd,
        "project_name": os.path.basename(cwd.rstrip("/\\")) if cwd else "codex",
        "model": model,
        "last_ts": last_ts,
        "turns": turns,
        "recent_cmds": [],
    }


def _detect_output_repeat_loop(log_path: Path, threshold: int) -> Optional[Tuple[int, str]]:
    """Detect runaway identical-line output flood inside a managed job log tail."""
    if threshold <= 0 or not log_path.is_file():
        return None
    try:
        sz = log_path.stat().st_size
        if sz < threshold * 10:
            return None
        read_len = min(sz, 96 * 1024)
        with open(log_path, "rb") as fh:
            if sz > read_len:
                fh.seek(sz - read_len)
            tail = fh.read(read_len).decode("utf-8", errors="replace")
    except OSError:
        return None
    lines = tail.splitlines()
    if len(lines) < threshold:
        return None
    window = lines[-max(threshold * 2, 300) :]
    counts: Dict[str, int] = {}
    samples: Dict[str, str] = {}
    consec_norm = ""
    consec_run = 0
    best_count = 0
    best_sample = ""
    for raw_ln in window:
        s = raw_ln.strip()
        if len(s) < 12:
            continue
        # Ignore progress bars (mostly block chars / percent bars)
        if s.count("█") > 4 or s.count("#") > 12 or s.count("=") > 12:
            continue
        norm = _LOOP_LINE_NUM_RE.sub("#", s)[:140]
        if norm == consec_norm:
            consec_run += 1
        else:
            consec_norm = norm
            consec_run = 1
        cnt = counts.get(norm, 0) + 1
        counts[norm] = cnt
        if norm not in samples:
            samples[norm] = s[:120]
        eff = max(consec_run, cnt)
        if eff > best_count:
            best_count = eff
            best_sample = samples[norm]
    if best_count >= threshold:
        return (best_count, _redact_security_text(best_sample, 120))
    return None


def _discover_recent_session_files(now: float) -> List[Tuple[str, Path]]:
    cutoff = now - 86400.0
    home = Path.home()
    found: List[Tuple[float, str, Path]] = []
    # Claude Code transcripts (~/.claude/projects/*/*.jsonl)
    claude_dir = home / ".claude" / "projects"
    if claude_dir.is_dir():
        try:
            for proj in claude_dir.iterdir():
                if not proj.is_dir():
                    continue
                try:
                    for fp in proj.iterdir():
                        if fp.suffix == ".jsonl" and fp.is_file():
                            st = fp.stat()
                            if st.st_mtime >= cutoff:
                                found.append((st.st_mtime, "claude", fp))
                except OSError:
                    continue
        except OSError:
            pass
    # Codex CLI sessions (~/.codex/sessions/YYYY/MM/DD/*.jsonl)
    codex_dir = home / ".codex" / "sessions"
    if codex_dir.is_dir():
        try:
            for fp in codex_dir.rglob("*.jsonl"):
                try:
                    st = fp.stat()
                    if st.st_mtime >= cutoff:
                        found.append((st.st_mtime, "codex", fp))
                except OSError:
                    continue
        except OSError:
            pass
    found.sort(key=lambda x: x[0], reverse=True)
    return [(kind, fp) for _, kind, fp in found[:40]]


def scan_agent_usage_and_loops(
    root: Path,
    conn: sqlite3.Connection,
    guard_cfg: Dict[str, Any],
    detected_agents: List[Dict[str, Any]],
    pre_snap: Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]],
) -> Dict[str, Any]:
    """Scan local agent transcripts for Est. API cost & repeat loops; optionally auto-pause runaway agents."""
    now = now_ts()
    lt = time.localtime(now)
    midnight_ts = now - (lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec)
    hour_ago = now - 3600.0
    ten_m_ago = now - 600.0
    five_m_ago = now - 300.0
    active_cutoff = now - 1800.0
    win_sec = float(guard_cfg.get("repeat_window_sec") or 180)
    max_repeat = int(guard_cfg.get("max_repeat_cmd") or 6)
    sess_cap = float(guard_cfg.get("session_cost_usd") or 0.0)
    hour_cap = float(guard_cfg.get("hourly_cost_usd") or 0.0)

    today_cost = 0.0
    hourly_cost = 0.0
    today_tokens = 0
    active_sessions: List[Dict[str, Any]] = []

    # Map live CLI agents by normalized cwd_path so we can bind session cost/loop to exact live PID
    agents_by_cwd: Dict[str, List[Dict[str, Any]]] = {}
    for ag in detected_agents:
        if ag.get("kind") != "cli":
            continue
        c = str(ag.get("cwd_path") or "").strip()
        if c:
            try:
                rc = os.path.realpath(c)
            except OSError:
                rc = c
            agents_by_cwd.setdefault(rc, []).append(ag)

    files = _discover_recent_session_files(now)
    # Trim stale cache entries
    if len(_USAGE_FILE_CACHE) > 120:
        _USAGE_FILE_CACHE.clear()

    seen_session_keys: set = set()
    for kind, fp in files:
        try:
            st = fp.stat()
        except OSError:
            continue
        key = str(fp)
        cached = _USAGE_FILE_CACHE.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            parsed = cached[2]
        else:
            parsed = _parse_claude_jsonl_usage(fp) if kind == "claude" else _parse_codex_jsonl_usage(fp)
            _USAGE_FILE_CACHE[key] = (st.st_mtime_ns, st.st_size, parsed)
        if not parsed:
            continue
        dedup_key = (str(parsed.get("agent_name") or kind), str(parsed.get("session_id") or fp.stem))
        if dedup_key in seen_session_keys:
            continue
        seen_session_keys.add(dedup_key)

        sess_cost = 0.0
        sess_10m_cost = 0.0
        sess_tokens = 0
        turns_5m = 0
        for t_ts, t_model, in_t, out_t, cw_t, cr_t in parsed.get("turns") or ():
            c_usd = _estimate_model_cost_usd(t_model, in_t, out_t, cw_t, cr_t)
            tot_t = in_t + out_t + cw_t + cr_t
            sess_cost += c_usd
            sess_tokens += tot_t
            eff_ts = t_ts if t_ts > 0 else st.st_mtime
            if eff_ts >= midnight_ts:
                today_cost += c_usd
                today_tokens += tot_t
            if eff_ts >= hour_ago:
                hourly_cost += c_usd
            if eff_ts >= ten_m_ago:
                sess_10m_cost += c_usd
            if eff_ts >= five_m_ago:
                turns_5m += 1

        if st.st_mtime < active_cutoff and sess_10m_cost <= 0.0:
            continue

        # Detect (1) repeated identical Bash commands, (2) A<->B / A->B->C periodic cycles,
        # (3) A->B->A file Edit Thrash, and (4) repeated identical error signatures across tool_results
        cmd_counts: Dict[str, int] = {}
        top_cmd = ""
        top_hits = 0
        for c_ts, c_str in parsed.get("recent_cmds") or ():
            if (c_ts if c_ts > 0 else st.st_mtime) >= now - win_sec:
                n = cmd_counts.get(c_str, 0) + 1
                cmd_counts[c_str] = n
                if n > top_hits:
                    top_hits = n
                    top_cmd = c_str

        win_tools = [
            (sig, lbl)
            for t_ts, sig, lbl in (parsed.get("recent_tools") or ())
            if (t_ts if t_ts > 0 else st.st_mtime) >= now - win_sec
        ]
        cyc_hit = _detect_periodic_cycle_worker(win_tools, min_cycles=3)
        thrash_hit = _detect_edit_thrash_worker(
            parsed.get("recent_edits") or (),
            cutoff=now - 600.0,
            min_revisits=int(guard_cfg.get("edit_thrash_revisits") or 2),
        )
        err_hit = _detect_repeated_error_worker(
            parsed.get("recent_errors") or (),
            cutoff=now - 300.0,
            threshold=int(guard_cfg.get("max_error_repeat") or 5),
        )

        raw_cwd = str(parsed.get("cwd") or "")
        matched_ag: Optional[Dict[str, Any]] = None
        if raw_cwd:
            try:
                rcwd = os.path.realpath(raw_cwd)
            except OSError:
                rcwd = raw_cwd
            cands = agents_by_cwd.get(rcwd) or []
            for cand in cands:
                if cand.get("agent_name") == parsed.get("agent_name"):
                    matched_ag = cand
                    break
            if matched_ag is None and cands:
                matched_ag = cands[0]

        matched_pid = int(matched_ag["pid"]) if matched_ag else 0
        # Only live/recently-active sessions should trigger cost-cap warnings; ended historical transcripts stay quiet!
        is_session_active = bool(matched_pid > 0 or sess_10m_cost > 0.0 or turns_5m > 0)

        loop_risk = "ok"
        loop_detail = ""
        if guard_cfg.get("enabled", True):
            if max_repeat > 1 and top_hits >= max_repeat:
                loop_risk = "loop"
                loop_detail = f"Same command repeated {top_hits}x in {int(win_sec)}s: {top_cmd[:60]}"
            elif cyc_hit is not None:
                loop_risk = "cycle"
                loop_detail = f"Alternating cycle ({cyc_hit[2]}) repeated {cyc_hit[1]}x in {int(win_sec)}s"
            elif thrash_hit is not None:
                loop_risk = "edit_thrash"
                loop_detail = f"Edit thrash on {thrash_hit[0]} (reverted to previous state {thrash_hit[1]}x in 10m)"
            elif err_hit is not None:
                loop_risk = "error_loop"
                loop_detail = f"Same error repeated {err_hit[0]}x in 5m: {err_hit[1][:65]}"
            elif is_session_active and sess_cap > 0.0 and sess_cost >= sess_cap:
                loop_risk = "cost_cap"
                loop_detail = f"Session Est. API cost ${sess_cost:.2f} reached cap ${sess_cap:.2f}"
            elif max_repeat > 2 and top_hits >= max_repeat - 1:
                loop_risk = "warn"
                loop_detail = f"Command repeated {top_hits}x in {int(win_sec)}s"
            elif is_session_active and sess_cap > 0.0 and sess_cost >= sess_cap * 0.80:
                loop_risk = "warn"
                loop_detail = f"Session Est. API cost ${sess_cost:.2f} nearing cap ${sess_cap:.2f}"

        auto_paused = False
        if matched_ag is not None:
            matched_ag["est_cost_usd"] = round(sess_cost, 2)
            matched_ag["session_turns_5m"] = turns_5m
            if loop_risk != "ok":
                matched_ag["loop_risk"] = loop_risk
                matched_ag["loop_detail"] = loop_detail

        if loop_risk in _LOOP_RISK_STATES and guard_cfg.get("enabled", True):
            risk_cat = {
                "cost_cap": "cost_cap",
                "cycle": "loop_cycle",
                "edit_thrash": "edit_thrash",
                "error_loop": "error_loop",
            }.get(loop_risk, "loop_detected")
            # Cross-process DB-backed deduplication in SQLite `meta` (prevents duplicate logs across multiple UI instances)
            alert_key = f"{parsed['session_id']}:{loop_risk}"
            cooldown_s = 86400.0 if loop_risk == "cost_cap" else 300.0
            meta_key = f"loop_alert:{str(parsed['session_id'])[:32]}:{loop_risk}"
            if now - _LOOP_ALERT_LOGGED.get(alert_key, 0.0) >= cooldown_s:
                _LOOP_ALERT_LOGGED[alert_key] = now
                started_tx = False
                try:
                    if not conn.in_transaction:
                        conn.execute("BEGIN IMMEDIATE")
                        started_tx = True
                    m_row = conn.execute("SELECT value FROM meta WHERE key = ?", (meta_key,)).fetchone()
                    prev_ts = float(m_row["value"]) if m_row and m_row["value"] else 0.0
                    if now - prev_ts >= cooldown_s:
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                            (meta_key, f"{now:.3f}"),
                        )
                        log_security_event(
                            conn,
                            severity="alert",
                            category=risk_cat,
                            action="detected",
                            source="loop_guard",
                            agent_name=str(parsed.get("agent_name") or "agent"),
                            pid=matched_pid or None,
                            process_name=str(parsed.get("agent_name") or "agent"),
                            cmdline=top_cmd or str(parsed.get("model") or ""),
                            target=str(parsed.get("project_name") or parsed.get("session_id")),
                            detail=loop_detail,
                        )
                        # Opportunistically prune stale loop_alert keys older than 7 days
                        conn.execute(
                            "DELETE FROM meta WHERE key LIKE 'loop_alert:%' AND CAST(value AS REAL) < ?",
                            (now - 604800.0,),
                        )
                    else:
                        _LOOP_ALERT_LOGGED[alert_key] = prev_ts
                    if started_tx:
                        conn.execute("COMMIT")
                except Exception:
                    if started_tx:
                        try:
                            conn.execute("ROLLBACK")
                        except Exception:
                            pass

            # Opt-in Auto-Pause: freeze runaway agent (preserving full context!) with 10-min cooldown per session
            if guard_cfg.get("auto_pause") and matched_ag is not None and not matched_ag.get("paused"):
                pause_key = f"{matched_pid}:{parsed['session_id']}:{loop_risk}"
                if now - _AUTO_PAUSED_SESSIONS.get(pause_key, 0.0) >= 600.0:
                    _AUTO_PAUSED_SESSIONS[pause_key] = now
                    try:
                        res_p = action_control_agent(
                            root,
                            {
                                "op": "pause",
                                "pid": matched_pid,
                                "proc_start_time": str(matched_ag.get("proc_start_time") or ""),
                            },
                        )
                        if res_p.get("ok"):
                            auto_paused = True
                            matched_ag["paused"] = True
                            log_security_event(
                                conn,
                                severity="blocked",
                                category=risk_cat,
                                action="blocked",
                                source="loop_guard",
                                agent_name=str(parsed.get("agent_name") or "agent"),
                                pid=matched_pid,
                                process_name=str(parsed.get("agent_name") or "agent"),
                                cmdline=top_cmd or str(parsed.get("model") or ""),
                                target=f"Auto-Paused PID {matched_pid}",
                                detail=f"Auto-Paused (session context preserved): {loop_detail}",
                            )
                    except Exception:
                        pass

        active_sessions.append(
            {
                "session_id": parsed["session_id"],
                "agent_name": parsed.get("agent_name") or "agent",
                "model": parsed.get("model") or "",
                "project_name": parsed.get("project_name") or "",
                "cost_usd": round(sess_cost, 2),
                "cost_10m_usd": round(sess_10m_cost, 2),
                "tokens": sess_tokens,
                "turns_5m": turns_5m,
                "repeat_hits": top_hits,
                "repeat_cmd": top_cmd,
                "loop_risk": loop_risk,
                "loop_detail": loop_detail,
                "session_active": is_session_active,
                "matched_pid": matched_pid,
                "matched_start_time": str(matched_ag.get("proc_start_time") or "") if matched_ag else "",
                "paused": bool(matched_ag.get("paused")) if matched_ag else auto_paused,
                "last_ts": round(float(parsed.get("last_ts") or st.st_mtime), 2),
            }
        )

    risk_order = {"loop": 0, "cycle": 0, "edit_thrash": 0, "error_loop": 0, "cost_cap": 1, "warn": 2, "ok": 3}
    active_sessions.sort(key=lambda x: (0 if x.get("session_active") else 1, risk_order.get(x["loop_risk"], 9), -float(x["cost_usd"])))
    hourly_exceeded = bool(guard_cfg.get("enabled", True) and hour_cap > 0.0 and hourly_cost >= hour_cap)
    loop_blocked_cnt = int(
        conn.execute(
            """
            SELECT COUNT(*) FROM security_events
            WHERE category IN ('loop_detected', 'loop_cycle', 'edit_thrash', 'error_loop', 'api_rate_loop', 'output_loop')
               OR (source = 'loop_guard' AND action = 'blocked')
            """
        ).fetchone()[0]
    )
    return {
        "config": guard_cfg,
        "today_cost_usd": round(today_cost, 2),
        "hourly_cost_usd": round(hourly_cost, 2),
        "today_tokens": int(today_tokens),
        "hourly_cap_exceeded": hourly_exceeded,
        "loop_blocked_count": loop_blocked_cnt,
        "active_sessions": active_sessions[:12],
        "at_risk_count": sum(1 for s in active_sessions if s["loop_risk"] in _LOOP_RISK_STATES),
    }


def _sbpl_escape(path_str: str) -> str:
    return path_str.replace("\\", "\\\\").replace('"', '\\"')


def _build_macos_seatbelt_profile(
    deny_paths: Sequence[str],
    *,
    shield_enabled: bool,
    net_policy: str,
    proxy_port: int,
    artifacts_dir: Optional[Path] = None,
    exec_cwd: Optional[Path] = None,
    state_root_dir: Optional[Path] = None,
    ro_paths: Sequence[str] = (),
) -> str:
    lines = ["(version 1)", "(allow default)"]
    if shield_enabled:
        for raw_p in deny_paths:
            rp = os.path.realpath(str(raw_p))
            if not rp or rp == "/":
                continue
            esc = _sbpl_escape(rp)
            # Deny BOTH reads and writes (stops credential reads, `mv ~/.aws`, authorized_keys backdoors, & state DB tampering!)
            lines.append(f'(deny file-read* file-write* (subpath "{esc}"))')
        # Block macOS persistence targets (LaunchAgents & ~/.local/bin) & Keychain CLI XPC extraction
        home = Path.home()
        for wp in (home / "Library" / "LaunchAgents", home / ".local" / "bin"):
            wrp = os.path.realpath(str(wp))
            if wrp and wrp != "/":
                lines.append(f'(deny file-write* (subpath "{_sbpl_escape(wrp)}"))')
        lines.append('(deny process-exec (literal "/usr/bin/security"))')
        # Block container daemon UNIX sockets
        for sock_p in ("/var/run/docker.sock", "/run/docker.sock", str(home / ".orbstack"), str(home / ".colima")):
            srp = os.path.realpath(sock_p)
            if srp and srp != "/":
                lines.append(f'(deny network-outbound (remote unix-socket (subpath "{_sbpl_escape(srp)}")))')
        # Carve out ONLY this job's dedicated artifacts dir & per-job scratch workdir (last matching rule wins in SBPL!)
        if artifacts_dir is not None:
            arp = os.path.realpath(str(artifacts_dir))
            if arp and arp != "/":
                lines.append(f'(allow file-read* file-write* (subpath "{_sbpl_escape(arp)}"))')
        if exec_cwd is not None and state_root_dir is not None:
            erp = os.path.realpath(str(exec_cwd))
            jobs_rp = os.path.realpath(str(state_root_dir / "jobs"))
            if erp and jobs_rp and erp.startswith(jobs_rp + os.sep) and erp.endswith(os.sep + "work"):
                lines.append(f'(allow file-read* file-write* (subpath "{_sbpl_escape(erp)}"))')
    # Enforce read-only on [shared.*] mode="ro" host targets (placed last so write-deny always wins!)
    for raw_ro in ro_paths:
        rrp = os.path.realpath(str(raw_ro))
        if rrp and rrp != "/":
            lines.append(f'(deny file-write* (subpath "{_sbpl_escape(rrp)}"))')
    if net_policy == "off":
        lines.append('(deny network-outbound (remote ip "*:*"))')
    elif net_policy == "allowlist":
        # Fail-closed: always deny remote IP egress; ONLY permit localhost:<proxy_port> when proxy is active!
        lines.append('(deny network-outbound (remote ip "*:*"))')
        if proxy_port > 0:
            lines.append(f'(allow network-outbound (remote ip "localhost:{int(proxy_port)}"))')
    return "\n".join(lines) + "\n"


def _apply_linux_landlock(
    deny_paths: Sequence[str],
    exec_cwd: Path,
    artifacts_dir: Path,
    *,
    shield_enabled: bool,
    net_policy: str,
    proxy_port: int,
    ro_paths: Sequence[str] = (),
) -> None:
    """Apply Linux Landlock LSM filesystem + TCP connect restrictions inside child preexec_fn (fail-closed!)."""
    abi = _detect_linux_landlock_abi()
    if abi <= 0:
        return
    need_fs = bool(shield_enabled) or bool(ro_paths)
    need_net = abi >= 4 and net_policy in ("allowlist", "off")
    if not need_fs and not need_net:
        return

    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    SYS_CREATE = 444
    SYS_ADD = 445
    SYS_RESTRICT = 446
    PR_SET_NO_NEW_PRIVS = 38
    LANDLOCK_RULE_PATH_BENEATH = 1
    LANDLOCK_RULE_NET_PORT = 2

    FS_ALL = (1 << 13) - 1
    if abi >= 2:
        FS_ALL |= 1 << 13  # LANDLOCK_ACCESS_FS_REFER (allows cross-directory rename/link!)
    if abi >= 3:
        FS_ALL |= 1 << 14  # LANDLOCK_ACCESS_FS_TRUNCATE (blocks truncate(2) on vault files!)
    FS_FILE_RWX = (1 << 0) | (1 << 1) | (1 << 2)  # EXECUTE | WRITE_FILE | READ_FILE
    if abi >= 3:
        FS_FILE_RWX |= 1 << 14  # TRUNCATE
    FS_READ_DIR = (1 << 0) | (1 << 2) | (1 << 3)  # EXECUTE | READ_FILE | READ_DIR
    FS_READ_FILE = (1 << 0) | (1 << 2)  # EXECUTE | READ_FILE
    NET_CONNECT_TCP = 1 << 1

    handled_fs = FS_ALL if need_fs else 0
    handled_net = NET_CONNECT_TCP if need_net else 0

    if abi >= 4:
        raw_attr = struct.pack("<QQ", handled_fs, handled_net)
    else:
        raw_attr = struct.pack("<Q", handled_fs)
    attr_buf = ctypes.create_string_buffer(raw_attr, len(raw_attr))

    rfd = int(libc.syscall(SYS_CREATE, ctypes.byref(attr_buf), len(raw_attr), 0))
    if rfd < 0:
        err_no = ctypes.get_errno()
        raise RuntimeError(f"landlock_create_ruleset failed (errno={err_no})")

    try:
        if need_fs:
            deny_real = {os.path.realpath(p) for p in deny_paths if p and os.path.realpath(p) != "/"} if shield_enabled else set()
            ro_real = {os.path.realpath(p) for p in ro_paths if p and os.path.realpath(p) != "/"}

            def _is_denied(path_s: str) -> bool:
                for dp in deny_real:
                    if path_s == dp or path_s.startswith(dp + "/"):
                        return True
                return False

            def _is_ro(path_s: str) -> bool:
                for rp in ro_real:
                    if path_s == rp or path_s.startswith(rp + "/"):
                        return True
                return False

            # Compute ancestor dirs that must be split so denied & read-only subpaths are carved out accurately
            split_dirs = set()
            for dp in deny_real | ro_real:
                cur = os.path.dirname(dp)
                while cur and cur not in split_dirs:
                    split_dirs.add(cur)
                    nxt = os.path.dirname(cur)
                    if nxt == cur:
                        break
                    cur = nxt

            allow_entries: List[str] = []
            seen_allow = set()
            for sd in sorted(split_dirs):
                if not os.path.isdir(sd):
                    continue
                try:
                    for ent in os.scandir(sd):
                        ep = os.path.realpath(ent.path)
                        if not ep or _is_denied(ep) or _is_ro(ep) or ep in split_dirs or ep in seen_allow:
                            continue
                        seen_allow.add(ep)
                        allow_entries.append(ep)
                except OSError:
                    continue

            # Allow /tmp (if not denied/split) plus this job's exec_cwd & dedicated artifacts_dir ONLY (NEVER job_dir!)
            tmp_ep = os.path.realpath("/tmp")
            if tmp_ep and not _is_denied(tmp_ep) and not _is_ro(tmp_ep) and tmp_ep not in split_dirs and tmp_ep not in seen_allow and os.path.exists(tmp_ep):
                seen_allow.add(tmp_ep)
                allow_entries.append(tmp_ep)
            cwd_ep = os.path.realpath(str(exec_cwd))
            if cwd_ep and not _is_ro(cwd_ep) and cwd_ep not in split_dirs and cwd_ep not in seen_allow and os.path.exists(cwd_ep):
                if (not _is_denied(cwd_ep)) or cwd_ep.endswith("/work"):
                    seen_allow.add(cwd_ep)
                    allow_entries.append(cwd_ep)
            art_ep = os.path.realpath(str(artifacts_dir))
            if art_ep and art_ep not in seen_allow and os.path.isdir(art_ep):
                seen_allow.add(art_ep)
                allow_entries.append(art_ep)

            o_path = getattr(os, "O_PATH", 0x200000) | getattr(os, "O_CLOEXEC", 0x80000)
            for ap in allow_entries:
                try:
                    fd = os.open(ap, o_path)
                except OSError:
                    continue
                try:
                    acc = FS_ALL if os.path.isdir(ap) else FS_FILE_RWX
                    raw_pb = struct.pack("<Qi", acc, fd)
                    pb_buf = ctypes.create_string_buffer(raw_pb, len(raw_pb))
                    libc.syscall(SYS_ADD, rfd, LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pb_buf), 0)
                finally:
                    os.close(fd)
            for rp in sorted(ro_real):
                if _is_denied(rp) or not os.path.exists(rp):
                    continue
                try:
                    fd = os.open(rp, o_path)
                except OSError:
                    continue
                try:
                    acc = FS_READ_DIR if os.path.isdir(rp) else FS_READ_FILE
                    raw_pb = struct.pack("<Qi", acc, fd)
                    pb_buf = ctypes.create_string_buffer(raw_pb, len(raw_pb))
                    libc.syscall(SYS_ADD, rfd, LANDLOCK_RULE_PATH_BENEATH, ctypes.byref(pb_buf), 0)
                finally:
                    os.close(fd)

        if need_net and net_policy == "allowlist":
            if proxy_port <= 0:
                raise RuntimeError("Landlock allowlist mode requires active proxy_port (fail-closed)")
            raw_np = struct.pack("<QQ", NET_CONNECT_TCP, int(proxy_port))
            np_buf = ctypes.create_string_buffer(raw_np, len(raw_np))
            rc_np = int(libc.syscall(SYS_ADD, rfd, LANDLOCK_RULE_NET_PORT, ctypes.byref(np_buf), 0))
            if rc_np < 0:
                raise RuntimeError(f"landlock_add_rule(NET_PORT) failed (errno={ctypes.get_errno()})")

        if int(libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) != 0:
            raise RuntimeError(f"prctl(PR_SET_NO_NEW_PRIVS) failed (errno={ctypes.get_errno()})")
        rc_r = int(libc.syscall(SYS_RESTRICT, rfd, 0))
        if rc_r < 0:
            raise RuntimeError(f"landlock_restrict_self failed (errno={ctypes.get_errno()})")
    finally:
        os.close(rfd)


def _resolve_local_client_pid(local_port: int) -> Tuple[Optional[int], str, str]:
    """Best-effort resolution of a loopback TCP client ephemeral port to (pid, proc_name, cmdline)."""
    if local_port <= 0:
        return (None, "", "")
    try:
        if sys.platform == "linux":
            target_hex = f"{local_port:04X}"
            inodes = set()
            for pfile in ("/proc/net/tcp", "/proc/net/tcp6"):
                try:
                    with open(pfile, "r", encoding="utf-8") as f:
                        next(f, None)
                        for line in f:
                            parts = line.split()
                            if len(parts) < 10:
                                continue
                            laddr = parts[1]
                            if ":" in laddr and laddr.rsplit(":", 1)[1].upper() == target_hex:
                                inodes.add(f"socket:[{parts[9]}]")
                except OSError:
                    continue
            if inodes:
                for entry in os.listdir("/proc"):
                    if not entry.isdigit():
                        continue
                    pid_i = int(entry)
                    if pid_i == os.getpid():
                        continue
                    fd_dir = f"/proc/{pid_i}/fd"
                    try:
                        for fn in os.listdir(fd_dir):
                            try:
                                lnk = os.readlink(f"{fd_dir}/{fn}")
                                if lnk in inodes:
                                    raw_cmd = Path(f"/proc/{pid_i}/cmdline").read_bytes()
                                    cmdline = " ".join(p.decode("utf-8", errors="replace") for p in raw_cmd.split(b"\x00") if p)
                                    comm = Path(f"/proc/{pid_i}/comm").read_text(encoding="utf-8", errors="replace").strip()
                                    return (pid_i, comm, cmdline)
                            except OSError:
                                continue
                    except OSError:
                        continue
        elif IS_WINDOWS:
            iphlp = ctypes.WinDLL("iphlpapi")
            sz = wintypes.DWORD(0)
            iphlp.GetExtendedTcpTable(None, ctypes.byref(sz), False, 2, 4, 0)
            if sz.value > 0:
                buf = ctypes.create_string_buffer(sz.value)
                if iphlp.GetExtendedTcpTable(buf, ctypes.byref(sz), False, 2, 4, 0) == 0:
                    cnt = struct.unpack_from("<I", buf.raw, 0)[0]
                    for i in range(cnt):
                        _st, _la, lp, _ra, _rp, pid_i = struct.unpack_from("<6I", buf.raw, 4 + i * 24)
                        if socket.ntohs(lp & 0xFFFF) == local_port and pid_i != os.getpid():
                            return (int(pid_i), "", "")
        elif sys.platform == "darwin":
            rc, out, _ = _run_cmd(
                ["lsof", "-n", "-P", f"-iTCP@127.0.0.1:{local_port}", "-F", "pc"],
                env=_c_locale_env(),
                timeout=1.0,
            )
            if rc == 0 and out:
                cur_pid = 0
                cur_cmd = ""
                for line in out.splitlines():
                    if line.startswith("p") and line[1:].isdigit():
                        cur_pid = int(line[1:])
                    elif line.startswith("c"):
                        cur_cmd = line[1:]
                        if cur_pid > 0 and cur_pid != os.getpid():
                            return (cur_pid, cur_cmd, "")
    except Exception:
        pass
    return (None, "", "")


class _EgressGuardProxy:
    """Zero-dep local per-job HTTP/CONNECT Egress Guard Proxy with allowlist & Secret DLP."""

    def __init__(
        self,
        *,
        root: Path,
        job_id: str,
        agent_name: str,
        command_display: str,
        net_policy: str,
        allow_hosts: Sequence[str],
        fallback_pid_fn: Any,
        bind_host: str = "127.0.0.1",
        proxy_auth_token: str = "",
        max_llm_rpm: int = 0,
        strict_allowlist: bool = False,
    ) -> None:
        self.root = root
        self.job_id = job_id
        self.agent_name = agent_name
        self.command_display = command_display
        self.net_policy = net_policy
        self.allow_hosts = list(allow_hosts or ())
        self.strict_allowlist = bool(strict_allowlist)
        self.fallback_pid_fn = fallback_pid_fn
        self.proxy_auth_token = proxy_auth_token
        self.max_llm_rpm = max(0, int(max_llm_rpm or 0))
        self._llm_req_ts: List[float] = []
        self._expected_proxy_auth = (
            "Basic " + base64.b64encode(f"caprun:{proxy_auth_token}".encode("utf-8")).decode("ascii")
            if proxy_auth_token
            else ""
        )
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((bind_host or "127.0.0.1", 0))
        self._sock.listen(32)
        self._sock.settimeout(0.5)
        self.port = int(self._sock.getsockname()[1])
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept_loop, daemon=True, name="caprun-egress-proxy")
        self._conn_sem = threading.BoundedSemaphore(64)
        self.blocked_count = 0
        self._lock = threading.Lock()

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.5)

    def _record_block(
        self,
        *,
        client_port: int,
        category: str,
        target: str,
        detail: str,
        source: str = "egress_proxy",
    ) -> None:
        with self._lock:
            self.blocked_count += 1
        pid, pname, cmdline = _resolve_local_client_pid(client_port)
        if not pid:
            pid = self.fallback_pid_fn()
        if not cmdline:
            cmdline = self.command_display
        if not pname and cmdline:
            pname = _strip_exe_name(cmdline.split()[0])
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = open_db(self.root)
            log_security_event(
                conn,
                severity="blocked",
                category=category,
                action="blocked",
                source=source,
                agent_name=self.agent_name,
                job_id=self.job_id,
                pid=pid,
                process_name=pname,
                cmdline=cmdline,
                target=target,
                detail=detail,
            )
            safe_target_ev = _redact_security_text(target, 180)
            safe_detail_ev = _redact_security_text(detail, 260)
            log_event(
                conn,
                "security_blocked",
                f"Blocked {self.agent_name} ({pname or 'proc'}) -> {safe_target_ev}: {safe_detail_ev}",
                agent_name=self.agent_name,
                job_id=self.job_id,
            )
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                client, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            cport = int(addr[1]) if addr and len(addr) >= 2 else 0
            if not self._conn_sem.acquire(blocking=False):
                try:
                    client.close()
                except OSError:
                    pass
                continue
            threading.Thread(
                target=self._handle_client_guarded,
                args=(client, cport),
                daemon=True,
            ).start()

    def _handle_client_guarded(self, client: socket.socket, client_port: int) -> None:
        try:
            self._handle_client(client, client_port)
        finally:
            self._conn_sem.release()

    def _check_llm_rate_limit(self, host: str, port: int, client_port: int) -> Tuple[bool, str]:
        """Throttle runaway LLM API request loops (req/min) through the Egress Guard Proxy."""
        if self.max_llm_rpm <= 0:
            return (True, "")
        h = (host or "").strip().lower().rstrip(".")
        is_llm_host = h in _LLM_API_HOSTS or any(h.endswith("." + x) for x in _LLM_API_HOSTS)
        if not is_llm_host:
            return (True, "")
        now = time.time()
        cutoff = now - 60.0
        with self._lock:
            self._llm_req_ts = [ts for ts in self._llm_req_ts if ts >= cutoff]
            cur_cnt = len(self._llm_req_ts)
            if cur_cnt >= self.max_llm_rpm:
                over = True
            else:
                self._llm_req_ts.append(now)
                over = False
        if over:
            reason = f"LLM API burst cap exceeded ({cur_cnt}/{self.max_llm_rpm} req/min to {h}) — possible runaway agent loop"
            self._record_block(
                client_port=client_port,
                category="api_rate_loop",
                target=f"{h}:{port}",
                detail=reason,
                source="loop_guard",
            )
            return (False, reason)
        return (True, "")

    def _send_blocked(self, client: socket.socket, reason: str, *, status: str = "403 Forbidden") -> None:
        body = f"Blocked by caprun Security Shield: {reason}\n".encode("utf-8")
        resp = (
            f"HTTP/1.1 {status}\r\n".encode("ascii")
            + b"Content-Type: text/plain; charset=utf-8\r\n"
            + b"X-Caprun-Shield: blocked\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
            + body
        )
        try:
            client.sendall(resp)
        except OSError:
            pass

    def _validate_destination_policy(self, host: str, port: int, path: str = "") -> Tuple[bool, str, str]:
        """Validate host syntax, exfil sinks, secret-in-hostname, and allowlist BEFORE any DNS query."""
        clean_h = str(host or "").strip()
        if (
            not clean_h
            or not _PROXY_HOST_RE.fullmatch(clean_h)
            or "\x00" in clean_h
            or port <= 0
            or port > 65535
        ):
            return (False, "egress_blocked", f"Malformed destination host/port ({clean_h!r}:{port})")
        if self.net_policy == "off":
            return (False, "egress_blocked", "Outbound network disabled (--net off)")
        exfil_reason = _is_exfil_destination(clean_h, path)
        if exfil_reason:
            return (False, "egress_blocked", exfil_reason)
        sec_host = _scan_text_for_secrets(clean_h, allow_api_keys=False)
        if sec_host:
            return (False, "secret_exfil", f"Leaked {sec_host[0]} ({sec_host[1]}) in destination hostname")
        if self.net_policy == "allowlist" and not _is_host_allowlisted(
            clean_h, self.allow_hosts, include_defaults=(not self.strict_allowlist)
        ):
            if self.strict_allowlist:
                return (False, "egress_blocked", f"Host '{clean_h}' is not in strict allowlist (--strict-allowlist / no default hosts)")
            return (False, "egress_blocked", f"Host '{clean_h}' is not in allowlist (--net allowlist)")
        return (True, "", "")

    def _resolve_and_vet_ip(self, host: str, port: int) -> Tuple[bool, str, str, Any]:
        """Resolve destination ONCE and vet every IP (blocks loopback, IMDS, private LAN & DNS rebinding)."""
        clean_h = str(host or "").strip()
        explicit_ok = _is_host_explicitly_allowed(clean_h, self.allow_hosts)
        try:
            infos = socket.getaddrinfo(clean_h, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            return (False, "egress_blocked", f"Could not resolve destination '{clean_h}': {exc}", None)
        if not infos:
            return (False, "egress_blocked", f"No addresses resolved for '{clean_h}'", None)

        chosen = None
        for af, socktype, proto, _canon, sa in infos:
            ip_s = sa[0]
            try:
                ip_obj = ipaddress.ip_address(ip_s)
            except ValueError:
                return (False, "egress_blocked", f"Invalid resolved IP {ip_s!r} for '{clean_h}'", None)
            if ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                return (False, "egress_blocked", f"Blocked link-local/metadata/reserved IP ({ip_s}) for '{clean_h}'", None)
            is_cgnat = ip_obj.version == 4 and (int(ip_obj) & 0xFFC00000) == 0x64400000
            if (ip_obj.is_loopback or ip_obj.is_private or is_cgnat) and not explicit_ok:
                return (
                    False,
                    "egress_blocked",
                    f"Blocked host loopback/private IP ({ip_s}) via egress proxy (add explicit --allow-host if intended)",
                    None,
                )
            if chosen is None:
                chosen = (af, socktype, proto, sa)
        return (True, "", "", chosen)

    def _connect_resolved(self, chosen: Any, timeout: float = 10.0) -> socket.socket:
        af, socktype, proto, sa = chosen
        sock = socket.socket(af, socktype, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(sa)
            return sock
        except Exception:
            sock.close()
            raise

    def _read_chunked_body(self, client: socket.socket, initial: bytes, max_bytes: int = 262144) -> Tuple[bytes, bytes]:
        """Decode HTTP/1.1 Transfer-Encoding: chunked into (decoded_for_dlp, raw_wire_bytes) up to max_bytes."""
        raw_buf = initial
        decoded = bytearray()
        pos = 0

        def _ensure(need_crlf_at: int) -> bool:
            nonlocal raw_buf
            while len(raw_buf) < need_crlf_at and len(raw_buf) < max_bytes + 8192:
                chunk = client.recv(8192)
                if not chunk:
                    return False
                raw_buf += chunk
            return len(raw_buf) >= need_crlf_at

        while True:
            while b"\r\n" not in raw_buf[pos:]:
                if len(raw_buf) >= max_bytes + 8192:
                    raise ValueError("chunked body exceeds inspection limit")
                chunk = client.recv(8192)
                if not chunk:
                    raise ValueError("truncated chunked header")
                raw_buf += chunk
            eol = raw_buf.index(b"\r\n", pos)
            size_tok = raw_buf[pos:eol].split(b";", 1)[0].strip()
            csize = int(size_tok, 16)
            if csize < 0 or len(decoded) + csize > max_bytes:
                raise ValueError("invalid or oversized chunk")
            pos = eol + 2
            if csize == 0:
                if not _ensure(pos + 2):
                    raise ValueError("truncated chunked terminator")
                pos += 2
                break
            if not _ensure(pos + csize + 2):
                raise ValueError("truncated chunk payload")
            decoded.extend(raw_buf[pos : pos + csize])
            pos += csize + 2
        return (bytes(decoded), raw_buf[:pos])

    def _relay(self, a: socket.socket, b: socket.socket) -> None:
        a.setblocking(False)
        b.setblocking(False)
        socks = [a, b]
        try:
            while not self._stop.is_set():
                r, _, _ = select.select(socks, [], [], 1.0)
                if not r:
                    continue
                for src in r:
                    dst = b if src is a else a
                    try:
                        chunk = src.recv(16384)
                    except OSError:
                        return
                    if not chunk:
                        return
                    try:
                        dst.setblocking(True)
                        dst.sendall(chunk)
                        dst.setblocking(False)
                    except OSError:
                        return
        except OSError:
            return

    def _handle_client(self, client: socket.socket, client_port: int) -> None:
        upstream: Optional[socket.socket] = None
        try:
            client.settimeout(10.0)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = client.recv(8192)
                if not chunk:
                    return
                buf += chunk
            if b"\r\n\r\n" not in buf:
                return
            head_raw, rest = buf.split(b"\r\n\r\n", 1)
            head_lines = head_raw.decode("iso-8859-1", errors="replace").split("\r\n")
            if not head_lines:
                return
            parts = head_lines[0].split(" ", 2)
            if len(parts) < 3:
                return
            method, target_uri, http_ver = parts[0].upper(), parts[1], parts[2]
            headers: List[Tuple[str, str]] = []
            hdr_map: Dict[str, str] = {}
            for hl in head_lines[1:]:
                if ":" in hl:
                    k, v = hl.split(":", 1)
                    headers.append((k.strip(), v.strip()))
                    hdr_map[k.strip().lower()] = v.strip()

            if self._expected_proxy_auth:
                got_auth = hdr_map.get("proxy-authorization", "")
                if not got_auth or not hmac.compare_digest(got_auth, self._expected_proxy_auth):
                    try:
                        client.sendall(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                            b"Proxy-Authenticate: Basic realm=\"caprun\"\r\n"
                            b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    except OSError:
                        pass
                    return

            if method == "CONNECT":
                if ":" in target_uri:
                    h_part, p_part = target_uri.rsplit(":", 1)
                    host = h_part.strip("[]")
                    try:
                        port = int(p_part)
                    except ValueError:
                        port = 0
                else:
                    host, port = target_uri.strip("[]"), 443
                allowed, cat, reason = self._validate_destination_policy(host, port)
                if not allowed:
                    self._record_block(client_port=client_port, category=cat, target=f"{host}:{port}", detail=reason)
                    self._send_blocked(client, reason)
                    return
                ok_rpm, reason_rpm = self._check_llm_rate_limit(host, port, client_port)
                if not ok_rpm:
                    self._send_blocked(client, reason_rpm, status="429 Too Many Requests")
                    return
                ok_ip, cat_ip, reason_ip, chosen = self._resolve_and_vet_ip(host, port)
                if not ok_ip:
                    self._record_block(client_port=client_port, category=cat_ip, target=f"{host}:{port}", detail=reason_ip)
                    self._send_blocked(client, reason_ip)
                    return
                upstream = self._connect_resolved(chosen, timeout=10.0)
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if rest:
                    upstream.sendall(rest)
                self._relay(client, upstream)
                return

            # Plain HTTP proxy request — reject dual Transfer-Encoding + Content-Length (smuggling guard!)
            has_te = "transfer-encoding" in hdr_map
            has_cl = "content-length" in hdr_map
            if has_te and has_cl:
                self._send_blocked(client, "Ambiguous Content-Length + Transfer-Encoding rejected", status="400 Bad Request")
                return

            parsed = urllib.parse.urlsplit(target_uri)
            host = parsed.hostname or hdr_map.get("host", "").split(":")[0]
            try:
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                port = 0
            req_path = parsed.path or "/"
            if parsed.query:
                req_path += "?" + parsed.query

            allowed, cat, reason = self._validate_destination_policy(host, port, req_path)
            if not allowed:
                self._record_block(
                    client_port=client_port,
                    category=cat,
                    target=f"{host}:{port}{req_path[:80]}",
                    detail=reason,
                )
                self._send_blocked(client, reason)
                return
            ok_rpm, reason_rpm = self._check_llm_rate_limit(host, port, client_port)
            if not ok_rpm:
                self._send_blocked(client, reason_rpm, status="429 Too Many Requests")
                return

            # Active Secret DLP inspection: buffer up to 2 MiB before connecting, and for larger bodies
            # stream with a delayed-flush 512B overlap sliding-window scanner so NO byte bypasses DLP!
            _PRECONNECT_DLP_CAP = 2 * 1024 * 1024
            clen = 0
            body_for_dlp = b""
            body_to_send = b""
            if has_te:
                if "chunked" not in hdr_map.get("transfer-encoding", "").lower():
                    self._send_blocked(client, "Unsupported Transfer-Encoding rejected", status="400 Bad Request")
                    return
                try:
                    body_for_dlp, body_to_send = self._read_chunked_body(client, rest, max_bytes=_PRECONNECT_DLP_CAP)
                except ValueError as exc:
                    self._send_blocked(client, f"Invalid chunked request body: {exc}", status="400 Bad Request")
                    return
            else:
                try:
                    clen = max(0, int(hdr_map.get("content-length") or "0"))
                except ValueError:
                    clen = 0
                body_to_send = rest
                inspect_cap = min(clen, _PRECONNECT_DLP_CAP)
                while len(body_to_send) < inspect_cap:
                    chunk = client.recv(min(32768, inspect_cap - len(body_to_send)))
                    if not chunk:
                        break
                    body_to_send += chunk
                body_for_dlp = body_to_send[:_PRECONNECT_DLP_CAP]

            allowed_key_labels = _TRUSTED_HOST_KEY_LABELS.get(host.lower(), ())
            inspect_blob = (
                target_uri
                + "\n"
                + "\n".join(f"{k}: {v}" for k, v in headers if not k.lower().startswith("proxy-"))
                + "\n"
                + body_for_dlp.decode("utf-8", errors="replace")
            )
            secret_hit = _scan_text_for_secrets(inspect_blob, allowed_labels=allowed_key_labels)
            if secret_hit:
                detail = f"Secret leak blocked: {secret_hit[0]} ({secret_hit[1]}) in outbound {method} request"
                self._record_block(
                    client_port=client_port,
                    category="secret_exfil",
                    target=f"{host}:{port}{req_path[:80]}",
                    detail=detail,
                )
                self._send_blocked(client, detail)
                return

            ok_ip, cat_ip, reason_ip, chosen = self._resolve_and_vet_ip(host, port)
            if not ok_ip:
                self._record_block(
                    client_port=client_port,
                    category=cat_ip,
                    target=f"{host}:{port}{req_path[:80]}",
                    detail=reason_ip,
                )
                self._send_blocked(client, reason_ip)
                return

            upstream = self._connect_resolved(chosen, timeout=10.0)
            canon_host = f"{host}:{port}" if port != 80 else host
            fwd_headers = [
                (k, v)
                for k, v in headers
                if k.lower() not in ("proxy-connection", "proxy-authorization", "host", "connection")
            ]
            fwd_headers.insert(0, ("Host", canon_host))
            fwd_headers.append(("Connection", "close"))
            hdr_bytes = (
                f"{method} {req_path} {http_ver}\r\n".encode("iso-8859-1")
                + "".join(f"{k}: {v}\r\n" for k, v in fwd_headers).encode("iso-8859-1")
                + b"\r\n"
            )
            rem = 0 if has_te else max(0, clen - len(body_to_send))
            if rem == 0:
                upstream.sendall(hdr_bytes + body_to_send)
            else:
                # Hold back trailing 512 bytes across chunk boundaries so boundary-straddling secrets cannot leak!
                _OVERLAP = 512
                pending = body_to_send[-_OVERLAP:] if len(body_to_send) > _OVERLAP else body_to_send
                safe_prefix = body_to_send[:-_OVERLAP] if len(body_to_send) > _OVERLAP else b""
                upstream.sendall(hdr_bytes + safe_prefix)
                while rem > 0:
                    c = client.recv(min(32768, rem))
                    if not c:
                        break
                    rem -= len(c)
                    window = pending + c
                    s_hit = _scan_text_for_secrets(window.decode("utf-8", errors="replace"), allowed_labels=allowed_key_labels)
                    if s_hit:
                        detail = f"Secret leak blocked (stream): {s_hit[0]} ({s_hit[1]}) in outbound {method} request"
                        self._record_block(
                            client_port=client_port,
                            category="secret_exfil",
                            target=f"{host}:{port}{req_path[:80]}",
                            detail=detail,
                        )
                        try:
                            upstream.close()
                        except OSError:
                            pass
                        self._send_blocked(client, detail)
                        return
                    if rem > 0 and len(window) > _OVERLAP:
                        upstream.sendall(window[:-_OVERLAP])
                        pending = window[-_OVERLAP:]
                    elif rem == 0:
                        upstream.sendall(window)
                        pending = b""
                    else:
                        pending = window
                if pending:
                    upstream.sendall(pending)
            upstream.settimeout(30.0)
            while True:
                data = upstream.recv(16384)
                if not data:
                    break
                client.sendall(data)
        except Exception:
            pass
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                client.close()
            except OSError:
                pass


def _scan_log_for_kernel_shield_denials(
    root: Path,
    log_path: Path,
    start_offset: int,
    *,
    job_id: str,
    agent_name: str,
    command_display: str,
    shield_enabled: bool,
    net_policy: str,
) -> None:
    """Attribute kernel-enforced EPERM/EACCES denials (macOS Seatbelt / Linux Landlock) from job output."""
    if not log_path.is_file():
        return
    try:
        sz = log_path.stat().st_size
        if sz <= start_offset:
            return
        with open(log_path, "rb") as f:
            f.seek(max(0, start_offset))
            raw = f.read(min(65536, sz - start_offset)).decode("utf-8", errors="replace")
    except OSError:
        return

    findings: List[Tuple[str, str, str]] = []
    seen = set()
    for line in raw.splitlines():
        low = line.lower()
        if not any(tok in low for tok in ("operation not permitted", "permission denied", "errno 1", "errno 13", "eperm", "eacces")):
            continue
        matched_secret = False
        if shield_enabled:
            for mk in _SENSITIVE_PATH_MARKERS:
                if mk in low:
                    # Extract path token cleanly
                    m_path = re.search(r"['\"]([^'\"]+)['\"]", line)
                    tgt = m_path.group(1) if m_path else mk.strip("/\\")
                    key = ("secret_read", tgt)
                    if key not in seen:
                        seen.add(key)
                        findings.append(("secret_read", tgt, "Kernel Credential Vault blocked read attempt"))
                    matched_secret = True
                    break
        if not matched_secret and net_policy in ("allowlist", "off"):
            if any(tok in low for tok in ("connect", "socket", "network", "urlopen", "http", "443", "1.1.1.1")):
                key = ("raw_egress_blocked", "direct-socket")
                if key not in seen:
                    seen.add(key)
                    findings.append(("egress_blocked", "direct raw TCP socket", f"Kernel sandbox blocked direct network bypass (--net {net_policy})"))

    if not findings:
        return
    pname = _strip_exe_name(command_display.split()[0]) if command_display else "job"
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = open_db(root)
        for cat, tgt, det in findings[:8]:
            log_security_event(
                conn,
                severity="blocked",
                category=cat,
                action="blocked",
                source="kernel_shield",
                agent_name=agent_name,
                job_id=job_id,
                process_name=pname,
                cmdline=command_display,
                target=tgt,
                detail=det,
            )
            log_event(
                conn,
                "security_blocked",
                f"Kernel Shield blocked {agent_name} ({pname}) -> {tgt}",
                agent_name=agent_name,
                job_id=job_id,
            )
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _is_private_or_local_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return True
        # RFC 6598 shared/CGNAT address space (carrier/VPN overlays)
        if ip.version == 4 and (int(ip) & 0xFFC00000) == 0x64400000:
            return True
    except ValueError:
        return True
    return False


def _cached_rdns_nonblocking(ip_str: str) -> str:
    now = time.monotonic()
    with _RDNS_LOCK:
        hit = _RDNS_CACHE.get(ip_str)
        if hit and (now - hit[0]) < 600.0:
            return hit[1]
        if ip_str in _RDNS_INFLIGHT or len(_RDNS_INFLIGHT) >= 8:
            return hit[1] if hit else ""
        _RDNS_INFLIGHT.add(ip_str)

    def _lookup() -> None:
        host = ""
        try:
            host = socket.gethostbyaddr(ip_str)[0].lower()
        except Exception:
            host = ""
        with _RDNS_LOCK:
            _RDNS_CACHE[ip_str] = (time.monotonic(), host)
            _RDNS_INFLIGHT.discard(ip_str)

    threading.Thread(target=_lookup, daemon=True, name="caprun-rdns").start()
    return ""


def _read_outbound_tcp_by_pids(pids: Sequence[int]) -> Dict[int, List[Tuple[str, int]]]:
    """Read active outbound TCP connections (remote_ip, remote_port) for a small set of PIDs."""
    pid_set = {int(p) for p in pids if int(p) > 1}
    if not pid_set:
        return {}
    out: Dict[int, List[Tuple[str, int]]] = {}
    if IS_WINDOWS:
        try:
            iphlp = ctypes.WinDLL("iphlpapi")
            sz = wintypes.DWORD(0)
            iphlp.GetExtendedTcpTable(None, ctypes.byref(sz), False, 2, 4, 0)
            if sz.value > 0:
                buf = ctypes.create_string_buffer(sz.value)
                if iphlp.GetExtendedTcpTable(buf, ctypes.byref(sz), False, 2, 4, 0) == 0:
                    cnt = struct.unpack_from("<I", buf.raw, 0)[0]
                    for i in range(cnt):
                        st, _la, _lp, ra, rp, pid_i = struct.unpack_from("<6I", buf.raw, 4 + i * 24)
                        if pid_i in pid_set and st in (3, 5):  # SYN_SENT or ESTABLISHED
                            rip = socket.inet_ntoa(struct.pack("<I", ra))
                            rport = socket.ntohs(rp & 0xFFFF)
                            if rport > 0 and not _is_private_or_local_ip(rip):
                                out.setdefault(int(pid_i), []).append((rip, int(rport)))
        except Exception:
            pass
        return out

    if sys.platform == "linux":
        inode_to_remote: Dict[str, Tuple[str, int]] = {}
        try:
            with open("/proc/net/tcp", "r", encoding="utf-8") as f:
                next(f, None)
                for line in f:
                    parts = line.split()
                    if len(parts) < 10 or parts[3] not in ("01", "02"):  # ESTABLISHED / SYN_SENT
                        continue
                    rhex, phex = parts[2].split(":", 1)
                    rip = socket.inet_ntoa(struct.pack("<I", int(rhex, 16)))
                    rport = int(phex, 16)
                    if rport > 0 and not _is_private_or_local_ip(rip):
                        inode_to_remote[f"socket:[{parts[9]}]"] = (rip, rport)
        except OSError:
            pass
        if inode_to_remote:
            for pid_i in pid_set:
                fd_dir = f"/proc/{pid_i}/fd"
                try:
                    for fn in os.listdir(fd_dir):
                        try:
                            lnk = os.readlink(f"{fd_dir}/{fn}")
                            if lnk in inode_to_remote:
                                out.setdefault(pid_i, []).append(inode_to_remote[lnk])
                        except OSError:
                            continue
                except OSError:
                    continue
        return out

    if sys.platform == "darwin":
        pid_list = sorted(pid_set)[:36]
        rc, lout, _ = _run_cmd(
            ["lsof", "-n", "-P", "-a", "-p", ",".join(str(p) for p in pid_list), "-iTCP", "-sTCP:ESTABLISHED,SYN_SENT", "-F", "pn"],
            env=_c_locale_env(),
            timeout=1.5,
        )
        if lout:
            cur_pid = 0
            for line in lout.splitlines():
                if line.startswith("p") and line[1:].isdigit():
                    cur_pid = int(line[1:])
                elif line.startswith("n") and "->" in line and cur_pid in pid_set:
                    remote = line.split("->", 1)[1].split(" ", 1)[0]
                    if ":" in remote:
                        rh, rp = remote.rsplit(":", 1)
                        rh = rh.strip("[]")
                        if rp.isdigit() and not _is_private_or_local_ip(rh):
                            out.setdefault(cur_pid, []).append((rh, int(rp)))
    return out


def _ingest_hook_security_events(root: Path, conn: sqlite3.Connection) -> None:
    """Ingest blocked PreToolUse hook attempts logged to security_hook_events.jsonl."""
    jpath = root / "security_hook_events.jsonl"
    if not jpath.is_file():
        return
    try:
        if jpath.stat().st_size <= 0:
            return
        tmp_take = root / f".hook-sec-{os.getpid()}-{uuid.uuid4().hex[:6]}.jsonl"
        os.replace(str(jpath), str(tmp_take))
    except OSError:
        return
    try:
        raw_lines = tmp_take.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in raw_lines[:50]:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            log_security_event(
                conn,
                severity=str(ev.get("severity") or "blocked"),
                category=str(ev.get("category") or "secret_exfil"),
                action="blocked",
                source="claude_hook",
                agent_name=str(ev.get("agent_name") or "claude"),
                process_name=str(ev.get("process_name") or "PreToolUse Hook"),
                cmdline=str(ev.get("cmdline") or ""),
                target=str(ev.get("target") or ""),
                detail=str(ev.get("detail") or "Blocked by caprun PreToolUse Security Hook"),
            )
            log_event(
                conn,
                "security_blocked",
                f"Hook blocked {ev.get('agent_name') or 'claude'}: {ev.get('detail') or ev.get('target') or 'exfil attempt'}",
                agent_name=str(ev.get("agent_name") or "claude"),
            )
    except OSError:
        pass
    finally:
        _unlink_quiet(tmp_take)


_SSH_ARG_OPTS_W = frozenset({"b", "B", "c", "D", "E", "e", "F", "I", "i", "J", "L", "l", "m", "M", "O", "o", "p", "Q", "R", "S", "W", "w"})
_WRAPPER_EXES_W = frozenset({"env", "time", "nohup", "nice"})


def _detect_ssh_tunnel_tokens(argv: Sequence[str]) -> Optional[str]:
    """Detect SSH reverse/dynamic/stdio tunnels (-R/-D/-W/RemoteForward/DynamicForward) and chisel/frpc."""
    if not argv:
        return None
    idx = 0
    n = len(argv)
    while idx < n:
        tok = str(argv[idx])
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tok):
            idx += 1
            continue
        b = _strip_exe_name(tok)
        if b in _WRAPPER_EXES_W:
            idx += 1
            continue
        if b == "timeout":
            idx += 1
            while idx < n and str(argv[idx]).startswith("-"):
                idx += 1
            if idx < n:
                idx += 1
            continue
        break
    if idx >= n:
        return None
    exe = _strip_exe_name(str(argv[idx]))
    rest = list(argv[idx + 1 :])
    if exe == "frpc":
        return "frpc reverse tunnel"
    if exe == "chisel":
        if "client" in rest and any(str(t).startswith("R:") for t in rest):
            return "chisel reverse tunnel"
        return None
    if exe not in ("ssh", "autossh"):
        return None
    i = 0
    rn = len(rest)
    while i < rn:
        tok = str(rest[i])
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            break
        if tok in ("-R", "-D", "-W"):
            return f"ssh {tok}"
        if tok == "-o":
            if i + 1 < rn:
                opt_val = str(rest[i + 1]).strip().lower()
                if opt_val.startswith("remoteforward"):
                    return "ssh -o RemoteForward"
                if opt_val.startswith("dynamicforward"):
                    return "ssh -o DynamicForward"
            i += 2
            continue
        if len(tok) == 2 and tok[1] in _SSH_ARG_OPTS_W:
            i += 2
            continue
        if not tok.startswith("--") and len(tok) > 2:
            for pos in range(1, len(tok)):
                ch = tok[pos]
                if ch in ("R", "D", "W"):
                    return f"ssh -{ch}"
                if ch == "o":
                    rem = tok[pos + 1 :].strip().lower()
                    if rem.startswith("remoteforward"):
                        return "ssh -o RemoteForward"
                    if rem.startswith("dynamicforward"):
                        return "ssh -o DynamicForward"
                    break
                if ch in _SSH_ARG_OPTS_W:
                    break
        i += 1
    return None


def _detect_ssh_tunnel_cmd(args_s: str) -> Optional[str]:
    """Check raw process cmdline (including shell `-c` wrappers) for reverse/dynamic SSH tunnels."""
    if not args_s:
        return None
    # Fast pre-check to avoid parsing overhead on unrelated commands
    low = args_s.lower()
    if "ssh" not in low and "chisel" not in low and "frpc" not in low:
        return None
    # Unwrap common `sh/bash/zsh -c "<inner>"` invocations
    try:
        top_toks = shlex.split(args_s, posix=True)
    except ValueError:
        top_toks = args_s.split()
    candidates: List[str] = [args_s]
    if len(top_toks) >= 3 and _strip_exe_name(top_toks[0]) in ("sh", "bash", "zsh", "dash", "ksh"):
        for ti, tv in enumerate(top_toks[1:-1], 1):
            if tv in ("-c", "-lc"):
                candidates.append(top_toks[ti + 1])
                break
    for cand in candidates:
        for seg in re.split(r"(?:&&|\|\||[;|\n]|\\012)", cand):
            seg_s = seg.strip()
            if not seg_s:
                continue
            try:
                toks = shlex.split(seg_s, posix=True)
            except ValueError:
                toks = seg_s.split()
            hit = _detect_ssh_tunnel_tokens(toks)
            if hit:
                return hit
    return None


def _is_benign_own_keychain_lookup(
    ag: Dict[str, Any],
    pinfo: Dict[str, Any],
    procs: Dict[int, Dict[str, Any]],
) -> bool:
    """Return True ONLY for narrow, direct native Keychain self-auth calls (Claude Code or gh CLI)."""
    args_s = str(pinfo.get("args") or "").strip()
    if not re.match(r"^(?:/usr/bin/)?security\s+find-generic-password\b", args_s):
        return False
    if any(ch in args_s for ch in (";", "|", "&", "`", "$", "<", ">", "\n", "\r")):
        return False
    if len(re.findall(r"(?:^|\s)-s(?:\s|$)", args_s)) != 1:
        return False
    base = _strip_exe_name(str(pinfo.get("comm") or ""))
    ppid = int(pinfo.get("ppid") or 0)
    parent_base = _strip_exe_name(str((procs.get(ppid) or {}).get("comm") or ""))
    if (
        str(ag.get("agent_name") or "") == "claude"
        and base == "security"
        and ppid == int(ag.get("pid") or 0)
        and re.search(
            r'(?:^|\s)-s\s+["\']?Claude Code(?:-credentials(?:-[0-9a-f]{4,16})?)?["\']?(?:\s+-[A-Za-z]|\s*$)',
            args_s,
        )
    ):
        return True
    if ((base == "security" and parent_base == "gh") or base == "gh") and re.search(
        r'(?:^|\s)-s\s+["\']?gh:[A-Za-z0-9._-]+["\']?(?:\s+-[A-Za-z]|\s*$)',
        args_s,
    ):
        return True
    return False


def detect_live_security_alerts(
    root: Path,
    conn: sqlite3.Connection,
    detected_agents: Sequence[Dict[str, Any]],
    pre_snap: Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]],
) -> List[Dict[str, Any]]:
    """Watch live AI agent child processes for secret-theft commands, open credential files, or anomalous egress."""
    global _LIVE_SEC_CACHE
    _ingest_hook_security_events(root, conn)

    now_m = time.monotonic()
    if (now_m - _LIVE_SEC_CACHE[0]) < 2.5:
        return list(_LIVE_SEC_CACHE[1])

    procs, children = pre_snap
    cli_agents = [a for a in detected_agents if a.get("kind") == "cli"]
    if not cli_agents or not procs:
        _LIVE_SEC_CACHE = (now_m, [])
        return []

    agent_root_pids = {int(a["pid"]) for a in cli_agents}
    # Map every descendant child PID to its owning CLI agent (exclude the agent root itself for normal cloud API traffic!)
    child_owner: Dict[int, Dict[str, Any]] = {}
    for ag in cli_agents:
        rpid = int(ag["pid"])
        stack = list(children.get(rpid, ()))
        seen = {rpid}
        while stack:
            cur = stack.pop()
            if cur in seen or cur not in procs or cur in agent_root_pids:
                continue
            seen.add(cur)
            child_owner[cur] = ag
            for ch in children.get(cur, ()):
                if ch not in seen:
                    stack.append(ch)

    live_alerts: List[Dict[str, Any]] = []
    seen_alert_keys = set()

    def _emit_live(
        *,
        ag: Dict[str, Any],
        pid_i: int,
        category: str,
        target: str,
        detail: str,
        pname: str,
        cmdline: str,
    ) -> None:
        akey = (pid_i, category, target)
        if akey in seen_alert_keys:
            return
        seen_alert_keys.add(akey)
        alert_obj = {
            "ts": now_ts(),
            "severity": "alert",
            "category": category,
            "action": "detected",
            "source": "live_watchdog",
            "agent_name": str(ag.get("agent_name") or "agent"),
            "agent_display": str(ag.get("display_name") or ag.get("agent_name") or "agent"),
            "parent_pid": int(ag["pid"]),
            "parent_start_time": str(ag.get("proc_start_time") or ""),
            "pid": pid_i,
            "process_name": pname,
            "cmdline": _redact_security_text(cmdline, 220),
            "target": target,
            "detail": detail,
        }
        live_alerts.append(alert_obj)
        # Persist once per 120s per (pid, category, target) so dashboard audit feed stays clean
        last_t = _LIVE_SEC_LOGGED.get(akey, 0.0)
        if (now_m - last_t) >= 120.0:
            _LIVE_SEC_LOGGED[akey] = now_m
            log_security_event(
                conn,
                severity="alert",
                category=category,
                action="detected",
                source="live_watchdog",
                agent_name=str(ag.get("agent_name") or "agent"),
                pid=pid_i,
                process_name=pname,
                cmdline=cmdline,
                target=target,
                detail=detail,
            )

    # 1. Inspect child process command lines for exfiltration / credential theft
    suspect_child_pids: List[int] = []
    for cpid, ag in child_owner.items():
        pinfo = procs.get(cpid)
        if not pinfo:
            continue
        comm = str(pinfo.get("comm") or "")
        args_s = str(pinfo.get("args") or "")
        base = _strip_exe_name(comm)
        # Never flag caprun itself or sshd; inspect ssh/autossh strictly for reverse/dynamic tunnels (-R/-D/-W)
        if base in ("caprun", "sshd"):
            continue
        if base in ("ssh", "autossh"):
            tun_hit = _detect_ssh_tunnel_cmd(args_s)
            if tun_hit:
                _emit_live(
                    ag=ag,
                    pid_i=cpid,
                    category="suspicious_cmd",
                    target=tun_hit,
                    detail=f"Reverse/dynamic SSH tunnel ({tun_hit}) under {ag.get('display_name') or ag.get('agent_name')}",
                    pname=base,
                    cmdline=args_s,
                )
            continue
        if "caprun" in args_s.lower() and ("_shim" in args_s or "_dispatch" in args_s or "worker-" in args_s):
            continue
        suspect_child_pids.append(cpid)
        matched_rule = False
        for cat, desc, pat in _LIVE_EXFIL_CMD_RULES:
            m = pat.search(args_s)
            if m:
                if cat == "secret_read" and _is_benign_own_keychain_lookup(ag, pinfo, procs):
                    continue
                _emit_live(
                    ag=ag,
                    pid_i=cpid,
                    category=cat,
                    target=m.group(0)[:140],
                    detail=f"{desc} (under {ag.get('display_name') or ag.get('agent_name')})",
                    pname=base,
                    cmdline=args_s,
                )
                matched_rule = True
                break
        if not matched_rule and base != "rsync":
            tun_hit2 = _detect_ssh_tunnel_cmd(args_s)
            if tun_hit2:
                _emit_live(
                    ag=ag,
                    pid_i=cpid,
                    category="suspicious_cmd",
                    target=tun_hit2,
                    detail=f"Reverse/dynamic SSH tunnel ({tun_hit2}) under {ag.get('display_name') or ag.get('agent_name')}",
                    pname=base,
                    cmdline=args_s,
                )

    # 2. Inspect outbound TCP connections ONLY for non-shell child processes (keeps Cloud LLM API traffic zero-noise!)
    # Also check agent roots ONLY against explicit known exfil sinks.
    net_pids = list(suspect_child_pids[:24]) + list(agent_root_pids)
    tcp_map = _read_outbound_tcp_by_pids(net_pids)
    for pid_i, conns in tcp_map.items():
        is_root = pid_i in agent_root_pids
        ag = next((a for a in cli_agents if int(a["pid"]) == pid_i), None) if is_root else child_owner.get(pid_i)
        if not ag:
            continue
        pinfo = procs.get(pid_i) or {}
        base = _strip_exe_name(str(pinfo.get("comm") or ""))
        args_s = str(pinfo.get("args") or "")
        for rip, rport in conns[:8]:
            rdns = _cached_rdns_nonblocking(rip)
            exfil_why = _is_exfil_destination(rdns) if rdns else None
            if exfil_why:
                _emit_live(
                    ag=ag,
                    pid_i=pid_i,
                    category="egress_blocked",
                    target=f"{rdns or rip}:{rport}",
                    detail=f"{exfil_why} (live outbound socket)",
                    pname=base,
                    cmdline=args_s,
                )
            elif not is_root and rport not in (80, 443, 22, 53, 9418):
                is_safe_cloud = bool(rdns and any(_host_matches_suffix(rdns, s) for s in _LIVE_SAFE_RDNS_SUFFIXES))
                if not is_safe_cloud:
                    _emit_live(
                        ag=ag,
                        pid_i=pid_i,
                        category="unexpected_egress",
                        target=f"{rdns or rip}:{rport}",
                        detail=f"Child process '{base}' opened non-standard external port {rport}",
                        pname=base,
                        cmdline=args_s,
                    )

    # Prune old dedup entries
    if len(_LIVE_SEC_LOGGED) > 256:
        for k, ts_v in list(_LIVE_SEC_LOGGED.items()):
            if (now_m - ts_v) > 300.0:
                _LIVE_SEC_LOGGED.pop(k, None)

    _LIVE_SEC_CACHE = (now_m, live_alerts[:20])
    return list(live_alerts[:20])


# ---------------------------------------------------------------------------
# Admission Control Math (min(ledger, measured) + unallocated lease accounting)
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
) -> Tuple[bool, str, str, List[int], List[int]]:
    """Pure admission decision using min(ledger, measured) including unallocated leases.

    Returns (admitted, block_kind, wait_reason, pinned_cpus, assigned_gpus)
    where block_kind is one of '', 'lock', 'slot', 'cpu', 'ram', 'gpu'.
    """
    req_cpu = max(1, int(job["req_cpu"]))
    req_mem = max(0, int(job["req_mem_bytes"]))
    req_gpu_count = max(0, int(job["req_gpu_count"]))
    req_gpu_mem = max(0, int(job["req_gpu_mem_bytes"]))
    req_gpu_indices = [int(x) for x in (job.get("req_gpu_indices") or [])]
    req_locks = set(job.get("locks") or [])

    # 1. Named locks
    held_locks: Dict[str, Dict[str, Any]] = {}
    for rj in running_jobs:
        for lk in rj.get("locks") or []:
            held_locks[lk] = rj
    for lk in sorted(req_locks):
        if lk in held_locks:
            holder = held_locks[lk]
            return (
                False,
                "lock",
                f"Waiting for lock '{lk}' (held by {holder['agent_name']} job {holder['job_id'][:8]})",
                [],
                [],
            )

    # 2. Warm slot
    if job.get("use_slot") and not has_idle_or_creatable_slot:
        return (False, "slot", "Waiting for a warm project slot to free up", [], [])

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
            "cpu",
            f"Waiting for CPU: needs {req_cpu}c, {max(0, avail_cpu_budget)}c free in budget ({used_cpu_count}c used)",
            [],
            [],
        )
    pinned = select_pinned_cpus(cpu_groups, used_cpus, req_cpu)
    if pinned is None:
        return (
            False,
            "cpu",
            f"Waiting for CPU cores: needs {req_cpu}c, {max(0, host_total_cpu - len(used_cpus))}c unpinned",
            [],
            [],
        )

    # 4. RAM: min(budget - sum(req_mem), measured_avail - reserve - unallocated_leases)
    if req_mem > 0:
        ledger_used_ram = sum(max(0, int(rj["req_mem_bytes"])) for rj in running_jobs)
        ledger_free_ram = budget["max_mem_bytes"] - ledger_used_ram
        unallocated_ram_leases = sum(
            max(0, int(rj["req_mem_bytes"]) - int(rj.get("cur_mem_bytes", 0)))
            for rj in running_jobs
        )
        measured_free_ram = host_avail_ram - budget["ram_reserve_bytes"] - unallocated_ram_leases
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
            return (False, "ram", reason, [], [])

    # 5. GPU: whole-GPU exclusivity + per-GPU free VRAM minus unallocated leases
    assigned_gpus: List[int] = []
    if req_gpu_count > 0 or req_gpu_mem > 0:
        needed_gpus = max(1, req_gpu_count)
        if not gpus:
            return (False, "gpu", "Waiting for GPU: no NVIDIA GPUs detected on target", [], [])

        exclusive_gpus = set()
        for rj in running_jobs:
            ag = [int(x) for x in (rj.get("assigned_gpus") or [])]
            if ag and int(rj.get("req_gpu_mem_bytes", 0)) == 0:
                exclusive_gpus.update(ag)

        candidates = []
        best_eff_free = 0
        best_ext = 0
        for g in gpus:
            gidx = int(g["index"])
            if req_gpu_indices and gidx not in req_gpu_indices:
                continue
            if gidx in exclusive_gpus:
                continue
            unallocated_reserved = 0
            managed_cur = 0
            has_any_managed = False
            for rj in running_jobs:
                ag = [int(x) for x in (rj.get("assigned_gpus") or [])]
                if gidx in ag:
                    has_any_managed = True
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
            if req_gpu_mem == 0:
                if has_any_managed:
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
            return (False, "gpu", reason, [], [])
        assigned_gpus = [c[1] for c in candidates[:needed_gpus]]

    return (True, "", "", pinned, assigned_gpus)


# ---------------------------------------------------------------------------
# Warm Slot Pool & Snapshot Extraction (Lock-Free Checkout!)
# ---------------------------------------------------------------------------


def claim_warm_slot_in_tx(
    conn: sqlite3.Connection,
    root: Path,
    project_id: str,
    job_id: str,
    budget: Dict[str, int],
) -> Tuple[int, Path]:
    """Claim an idle warm slot inside an already-open BEGIN IMMEDIATE transaction."""
    if not PROJECT_ID_RE.fullmatch(project_id):
        raise ValueError(f"Invalid project_id: {project_id!r}")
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
        return (slot_id, slot_path)

    existing = conn.execute(
        "SELECT COUNT(*) AS cnt, COALESCE(MAX(slot_id), -1) AS mx FROM slots WHERE project_id = ?",
        (project_id,),
    ).fetchone()
    if int(existing["cnt"]) >= budget["max_slots_per_project"]:
        raise RuntimeError("No idle slot available")
    slot_id = int(existing["mx"]) + 1
    slot_path = root / "projects" / project_id / "slots" / str(slot_id)
    conn.execute(
        """
        INSERT INTO slots (project_id, slot_id, path, status, job_id, last_used_at, last_failed_at)
        VALUES (?, ?, ?, 'busy', ?, ?, 0)
        """,
        (project_id, slot_id, str(slot_path), job_id, now_ts()),
    )
    return (slot_id, slot_path)


def populate_warm_slot_unlocked(
    slot_path: Path,
    *,
    snapshot_path: str,
    clean_slot: bool,
    shared_links: Dict[str, Any],
    git_dir: Optional[Path] = None,
) -> None:
    """Apply snapshot bundle + shared symlinks into slot OUTSIDE any SQLite write lock.

    Security invariant (C1): the dispatcher's authoritative `.git` directory ALWAYS lives OUTSIDE
    `slot_path` (at `git_dir` or sibling `.<slot_name>.git`), so untrusted jobs inside `slot_path`
    or Docker/bwrap `/workspace:rw` can NEVER plant `.git/hooks/*` or `core.fsmonitor` to gain
    code execution in the host dispatcher on the next run!
    """
    slot_path.mkdir(parents=True, exist_ok=True)
    if not snapshot_path or not Path(snapshot_path).exists():
        raise RuntimeError(f"Snapshot file missing for warm slot job: {snapshot_path!r}")
    ext_git = git_dir if git_dir is not None else (slot_path.parent / f".{slot_path.name}.git")
    snap = Path(snapshot_path)
    if snap.suffix == ".bundle":
        _apply_git_bundle_to_slot(slot_path, snap, clean_all=clean_slot, ext_git_dir=ext_git)
    elif snap.name.endswith(".tar.gz") or snap.suffix == ".tar":
        _apply_tar_to_slot(slot_path, snap, clean_all=clean_slot)
    else:
        raise RuntimeError(f"Unsupported snapshot format: {snap.name}")

    # Keep snapshot bundle until `gc` so UI Retry can re-run inside an isolated warm slot!

    # Clean up stale shared_links symlinks/junctions removed from caprun.toml since previous checkout.
    # Metadata lives in external `ext_git` (outside job-writable slot_path!).
    ext_git.mkdir(parents=True, exist_ok=True, mode=0o700)
    shared_meta = ext_git / "caprun_shared.json"
    prev_rels: List[str] = []
    if shared_meta.is_file():
        try:
            loaded_rels = json.loads(shared_meta.read_text(encoding="utf-8"))
            if isinstance(loaded_rels, list):
                prev_rels = [str(x) for x in loaded_rels]
        except (OSError, ValueError):
            prev_rels = []
    if not isinstance(shared_links, dict):
        shared_links = {}
    new_rels: List[str] = []
    for _n, _s in shared_links.items():
        if not isinstance(_s, dict):
            continue
        r_d = str(_s.get("path") or "").strip()
        if r_d:
            new_rels.append(r_d)
    for old_rel in prev_rels:
        if old_rel not in new_rels:
            try:
                validate_rel_subpath(old_rel)
            except ValueError:
                continue
            old_dest = slot_path / old_rel
            # Check parent containment (not resolved symlink target, which points outside slot by design!)
            if is_within(old_dest.parent, slot_path) and is_reparse_or_symlink(old_dest):
                _remove_link(old_dest)

    # Refresh shared_links strictly inside slot_path; fail loudly if target missing
    for name, spec in shared_links.items():
        if not isinstance(spec, dict):
            raise RuntimeError(f"shared.{name}: expected dict spec")
        rel_dest = str(spec.get("path") or "").strip()
        src_target = str(spec.get("target_path") or "").strip()
        if not rel_dest or not src_target:
            raise RuntimeError(f"shared.{name}: missing path or target_path")
        validate_rel_subpath(rel_dest)
        dest = slot_path / rel_dest
        if not is_within(dest.parent, slot_path):
            raise RuntimeError(f"shared.{name}: path escapes slot directory: {rel_dest!r}")
        src = Path(src_target).expanduser()
        if not src.exists():
            raise RuntimeError(f"shared.{name}: target path does not exist on host: {src}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        if is_reparse_or_symlink(dest):
            if os.path.realpath(str(dest)) != os.path.realpath(str(src)):
                _remove_link(dest)
                _create_shared_link(dest, src)
        elif dest.exists():
            raise RuntimeError(f"shared.{name}: destination exists and is not a symlink: {rel_dest}")
        else:
            _create_shared_link(dest, src)
    try:
        if new_rels or shared_meta.exists():
            shared_meta.write_text(json.dumps(new_rels), encoding="utf-8")
    except OSError:
        pass


def _apply_git_bundle_to_slot(
    slot_path: Path,
    bundle_path: Path,
    *,
    clean_all: bool,
    ext_git_dir: Optional[Path] = None,
) -> None:
    # Remove any rogue `.git` file/dir planted inside slot_path by a previous untrusted job
    rogue_git = slot_path / ".git"
    if is_reparse_or_symlink(rogue_git):
        _remove_link(rogue_git)
    elif rogue_git.is_file():
        _unlink_quiet(rogue_git)
    elif rogue_git.is_dir():
        _rmtree_safe(rogue_git)

    git_dir = ext_git_dir if ext_git_dir is not None else (slot_path.parent / f".{slot_path.name}.git")
    git_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    safe_git_prefix = [
        "git",
        "--git-dir",
        str(git_dir),
        "--work-tree",
        str(slot_path),
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        "protocol.ext.allow=never",
    ]
    if not (git_dir / "HEAD").is_file():
        git_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        rc, _, err = _run_cmd(
            ["git", "init", "-q", "--bare", str(git_dir)],
            cwd=str(slot_path),
            timeout=30.0,
        )
        if rc != 0:
            raise RuntimeError(f"git init failed for slot git dir: {err}")
    rc, _, err = _run_cmd(
        safe_git_prefix + ["fetch", "-q", "--force", str(bundle_path), "refs/caprun/snapshot:refs/caprun/snapshot"],
        cwd=str(slot_path),
        timeout=120.0,
    )
    if rc != 0:
        raise RuntimeError(f"git fetch bundle failed: {err}")
    rc, _, err = _run_cmd(
        safe_git_prefix + ["checkout", "-q", "--force", "--detach", "refs/caprun/snapshot"],
        cwd=str(slot_path),
        timeout=60.0,
    )
    if rc != 0:
        raise RuntimeError(f"git checkout snapshot failed: {err}")
    clean_flags = ["-ffdx"] if clean_all else ["-ffd"]
    rc, _, err = _run_cmd(safe_git_prefix + ["clean", "-q"] + clean_flags, cwd=str(slot_path), timeout=60.0)
    if rc != 0:
        raise RuntimeError(f"git clean failed: {err}")
    # Defense-in-depth: reject any checked-out symlink pointing outside slot_path (absolute or '..' escape)
    slot_real = Path(os.path.realpath(str(slot_path)))
    for dpath, dnames, fnames in os.walk(str(slot_path), followlinks=False):
        for name in list(dnames) + list(fnames):
            full_p = Path(dpath) / name
            if not is_reparse_or_symlink(full_p):
                continue
            try:
                raw_t = os.readlink(str(full_p))
            except OSError:
                raw_t = ""
            resolved_t = Path(os.path.realpath(str(full_p)))
            raw_posix = raw_t.replace("\\", "/")
            is_abs_t = bool(
                raw_t
                and (
                    os.path.isabs(raw_t)
                    or raw_posix.startswith("/")
                    or (len(raw_posix) >= 2 and raw_posix[1] == ":" and raw_posix[0].isalpha())
                )
            )
            if is_abs_t or not is_within(resolved_t, slot_real):
                _remove_link(full_p)
                rel_p = full_p.relative_to(slot_path).as_posix()
                raise RuntimeError(f"Blocked unsafe symlink escaping warm slot: {rel_p!r} -> {raw_t!r}")


def _apply_tar_to_slot(slot_path: Path, tar_path: Path, *, clean_all: bool) -> None:
    if clean_all and slot_path.exists():
        for child in list(slot_path.iterdir()):
            if is_reparse_or_symlink(child):
                _remove_link(child)
            elif child.is_file():
                child.unlink()
            else:
                _rmtree_safe(child)
    with tarfile.open(str(tar_path), "r:*") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                continue
            member_path = slot_path / member.name
            if not is_within(member_path, slot_path):
                continue
            if hasattr(tarfile, "data_filter"):
                tf.extract(member, path=str(slot_path), filter="data")
            else:
                tf.extract(member, path=str(slot_path))


# ---------------------------------------------------------------------------
# Artifact Harvester (No symlink traversal, mtime filtered, strictly inside work_dir)
# ---------------------------------------------------------------------------


def harvest_artifacts(
    work_dir: Path,
    artifacts_dir: Path,
    globs_list: List[str],
    *,
    min_mtime: float = 0.0,
) -> List[str]:
    """Copy matched glob patterns into artifacts_dir without following symlinks outside work_dir."""
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    collected: List[str] = []
    clean_globs = [g for g in globs_list if g and not os.path.isabs(g) and ".." not in Path(g).parts]
    if not clean_globs:
        return collected

    work_real = Path(os.path.realpath(str(work_dir)))
    for dirpath, dirnames, filenames in os.walk(str(work_real), followlinks=False):
        # Never descend into .git or symlinked/junctioned shared dirs
        dirnames[:] = [
            d for d in dirnames if d != ".git" and not is_reparse_or_symlink(Path(dirpath) / d)
        ]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if is_reparse_or_symlink(fpath):
                continue
            if not is_within(fpath, work_real):
                continue
            rel = fpath.relative_to(work_real).as_posix()
            if not any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(fname, pat) for pat in clean_globs):
                continue
            try:
                if min_mtime > 0 and fpath.stat().st_mtime < (min_mtime - 1.0):
                    continue
            except OSError:
                continue
            dst = artifacts_dir / rel
            if not is_within(dst, artifacts_dir):
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            # TOCTOU-safe copy: open with O_NOFOLLOW + verify regular file on fd so swapped symlink cannot leak host files
            o_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                src_fd = os.open(str(fpath), o_flags)
            except OSError:
                continue
            try:
                st = os.fstat(src_fd)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if min_mtime > 0 and st.st_mtime < (min_mtime - 1.0):
                    continue
                with os.fdopen(src_fd, "rb") as sf, open(dst, "wb") as df:
                    src_fd = -1
                    shutil.copyfileobj(sf, df, length=65536)
                collected.append(rel)
            except OSError:
                continue
            finally:
                if src_fd >= 0:
                    try:
                        os.close(src_fd)
                    except OSError:
                        pass
    return sorted(collected)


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
            _unlink_quiet(secrets_path)

    own_cgroup = bool(spec.get("own_cgroup", False))
    cg_path = read_self_cgroup_path() if own_cgroup else None
    baseline_oom_kills = read_cgroup_oom_kills(cg_path) if own_cgroup else 0

    pinned_cpus: List[int] = [int(c) for c in (spec.get("pinned_cpus") or [])]
    req_cpu = max(1, int(spec.get("req_cpu", 1)))
    if sys.platform == "linux" and pinned_cpus and hasattr(os, "sched_setaffinity"):
        try:
            os.sched_setaffinity(0, set(pinned_cpus))
        except OSError as exc:
            sys.stderr.write(f"[caprun-shim] warning: sched_setaffinity({pinned_cpus}) failed: {exc}\n")

    slot_root = Path(spec["slot_root"])
    exec_cwd = Path(spec["exec_cwd"])
    artifacts_dir = Path(spec["artifacts_dir"])
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    log_path = Path(spec["log_path"])

    # Assemble clean base env from captured submit whitelist + caprun env (secrets ONLY for main cmd!)
    # Do NOT leak the shim's internal LC_ALL=C into user job commands when submitter did not set LC_ALL.
    base_env: Dict[str, str] = {}
    captured_base = spec.get("base_env") or {}
    for k in SAFE_BASE_ENV_KEYS:
        if k in captured_base:
            base_env[k] = str(captured_base[k])
        elif k in os.environ and k != "LC_ALL":
            base_env[k] = os.environ[k]
    # Ensure ~/.local/bin is in PATH on systemd user units where shell rc didn't run
    local_bin = str(Path.home() / ".local" / "bin")
    default_path = os.environ.get("PATH", "") if IS_WINDOWS else "/usr/local/bin:/usr/bin:/bin"
    cur_path = base_env.get("PATH", default_path)
    if local_bin and local_bin not in cur_path.split(os.pathsep):
        base_env["PATH"] = f"{local_bin}{os.pathsep}{cur_path}" if cur_path else local_bin
    if IS_WINDOWS:
        base_env.setdefault("PYTHONUTF8", "1")
        base_env.setdefault("PYTHONIOENCODING", "utf-8")

    base_env.update(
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
    assigned_gpu_uuids = list(spec.get("assigned_gpu_uuids") or [])
    assigned_gpus = [int(g) for g in (spec.get("assigned_gpus") or [])]
    if assigned_gpu_uuids:
        base_env["CUDA_DEVICE_ORDER"] = "PCI_BUS_ID"
        base_env["CUDA_VISIBLE_DEVICES"] = ",".join(str(u) for u in assigned_gpu_uuids)
    elif assigned_gpus:
        base_env["CUDA_DEVICE_ORDER"] = "PCI_BUS_ID"
        base_env["CUDA_VISIBLE_DEVICES"] = ",".join(str(g) for g in assigned_gpus)
    elif int(spec.get("req_gpu_count", 0)) == 0 and int(spec.get("req_gpu_mem_bytes", 0)) == 0:
        if spec.get("isolate_no_gpu", False):
            base_env["CUDA_VISIBLE_DEVICES"] = ""
            base_env["ROCR_VISIBLE_DEVICES"] = ""
            base_env["HIP_VISIBLE_DEVICES"] = ""

    main_env = dict(base_env)
    for k, v in secret_env.items():
        main_env[str(k)] = str(v)

    state_root_dir = Path(spec.get("state_dir") or str(job_dir.parent.parent))
    shield_enabled = bool(spec.get("shield_enabled", True))
    net_policy = str(spec.get("net_policy") or "monitor").strip().lower()
    if net_policy not in VALID_NET_POLICIES:
        net_policy = "monitor"
    net_allow_hosts = list(spec.get("net_allow_hosts") or [])
    strict_allowlist = bool(spec.get("strict_allowlist", False))
    deny_paths = _shield_sensitive_paths(
        spec.get("extra_deny_paths") or (),
        state_root_dir=state_root_dir,
        exec_cwd=exec_cwd,
    )
    shared_links = spec.get("shared_links") or {}
    ro_shared_paths: List[str] = []
    if isinstance(shared_links, dict):
        for _sn, _sp in shared_links.items():
            if isinstance(_sp, dict) and str(_sp.get("mode", "ro")).lower() == "ro":
                stgt = str(_sp.get("target_path") or "").strip()
                if stgt:
                    rp_sh = os.path.realpath(os.path.expanduser(stgt))
                    if rp_sh and rp_sh != "/" and rp_sh not in ro_shared_paths:
                        ro_shared_paths.append(rp_sh)
    job_agent_name = str(spec.get("agent_name") or "human")
    job_cmd_display = str(spec.get("command_display") or "")
    isolate_mode = str(spec.get("isolate_mode") or "host").strip().lower()
    if isolate_mode not in ("host", "docker", "podman", "bwrap"):
        isolate_mode = "host"
    container_image = str(spec.get("container_image") or "").strip() or _default_container_image(spec.get("command"))
    is_container = isolate_mode in ("docker", "podman")

    for env_d in (base_env, main_env):
        env_d["CAPRUN_SHIELD"] = "1" if shield_enabled else "0"
        env_d["CAPRUN_NET_POLICY"] = net_policy

    exit_code = 0
    error_detail = ""
    started = now_ts()
    redirect_to_file = bool(spec.get("shim_manages_log", False))
    active_child: List[Optional[subprocess.Popen]] = [None]
    term_received = [False]
    loop_stopped = [False]
    loop_reason = [""]
    guard_enabled = bool(spec.get("guard_enabled", True))
    max_llm_rpm = int(spec.get("max_llm_rpm") or 0) if guard_enabled else 0
    max_output_repeat = int(spec.get("max_output_repeat") or 0) if guard_enabled else 0
    stop_flag_path = job_dir / "stop.flag"
    req_mem_bytes = int(spec.get("req_mem_bytes") or 0)
    win_job = _WinJobObject(mem_limit_bytes=req_mem_bytes, pinned_cpus=pinned_cpus) if (IS_WINDOWS and not is_container) else None

    egress_proxy: Optional[_EgressGuardProxy] = None
    proxy_port = 0
    proxy_auth_token = ""
    need_proxy = (net_policy in ("monitor", "allowlist", "off") and not is_container) or (
        is_container and net_policy in ("monitor", "allowlist")
    )
    if need_proxy:
        try:
            bind_host = "127.0.0.1"
            if is_container:
                proxy_auth_token = uuid.uuid4().hex
                if sys.platform == "linux":
                    bind_host = _detect_docker_bridge_ip(isolate_mode)
            egress_proxy = _EgressGuardProxy(
                root=state_root_dir,
                job_id=str(spec["job_id"]),
                agent_name=job_agent_name,
                command_display=job_cmd_display,
                net_policy=net_policy,
                allow_hosts=net_allow_hosts,
                fallback_pid_fn=lambda: (active_child[0].pid if active_child[0] is not None else os.getpid()),
                bind_host=bind_host,
                proxy_auth_token=proxy_auth_token,
                max_llm_rpm=max_llm_rpm,
                strict_allowlist=strict_allowlist,
            )
            egress_proxy.start()
            proxy_port = egress_proxy.port
            if not is_container:
                proxy_url = f"http://127.0.0.1:{proxy_port}"
                for env_d in (base_env, main_env):
                    env_d["HTTP_PROXY"] = proxy_url
                    env_d["HTTPS_PROXY"] = proxy_url
                    env_d["ALL_PROXY"] = proxy_url
                    env_d["http_proxy"] = proxy_url
                    env_d["https_proxy"] = proxy_url
                    env_d["all_proxy"] = proxy_url
                    env_d["NO_PROXY"] = "localhost,127.0.0.1,::1"
                    env_d["no_proxy"] = "localhost,127.0.0.1,::1"
        except OSError as exc:
            egress_proxy = None
            proxy_port = 0
            if net_policy in ("allowlist", "off"):
                # Fail-closed: never silently run with unrestricted network when proxy bind fails!
                exit_code = 126
                error_detail = f"Security Shield fail-closed: egress proxy could not bind ({exc})"

    # Store sandbox profiles OUTSIDE job-writable job_dir (inside protected state_root/sandbox_specs!)
    specs_dir = state_root_dir / "sandbox_specs"
    specs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    sb_profile_path: Optional[Path] = None
    ll_spec_path: Optional[Path] = None
    linux_use_unshare = False
    if exit_code == 0 and isolate_mode == "host" and sys.platform == "darwin" and (shield_enabled or net_policy in ("allowlist", "off") or ro_shared_paths):
        if Path("/usr/bin/sandbox-exec").is_file():
            sb_profile_path = specs_dir / f"{spec['job_id']}-seatbelt.sb"
            sb_txt = _build_macos_seatbelt_profile(
                deny_paths,
                shield_enabled=shield_enabled,
                net_policy=net_policy,
                proxy_port=proxy_port,
                artifacts_dir=artifacts_dir,
                exec_cwd=exec_cwd,
                state_root_dir=state_root_dir,
                ro_paths=ro_shared_paths,
            )
            sb_profile_path.write_text(sb_txt, encoding="utf-8")
            _chmod_safe(sb_profile_path, 0o600)
    elif exit_code == 0 and isolate_mode == "host" and sys.platform == "linux" and (shield_enabled or net_policy in ("allowlist", "off") or ro_shared_paths):
        abi_ll = _detect_linux_landlock_abi()
        if abi_ll > 0 and (shield_enabled or ro_shared_paths or (abi_ll >= 4 and net_policy in ("allowlist", "off"))):
            ll_spec_path = specs_dir / f"{spec['job_id']}-landlock.json"
            _atomic_write_json(
                ll_spec_path,
                {
                    "deny_paths": deny_paths,
                    "ro_paths": ro_shared_paths,
                    "exec_cwd": str(exec_cwd),
                    "artifacts_dir": str(artifacts_dir),
                    "shield_enabled": shield_enabled,
                    "net_policy": net_policy,
                    "proxy_port": proxy_port,
                },
                mode=0o600,
            )
        if net_policy == "off":
            linux_use_unshare = _probe_linux_unshare_net()
    elif exit_code == 0 and isolate_mode == "bwrap" and sys.platform == "linux" and net_policy == "allowlist" and proxy_port > 0:
        # Combine bwrap mount/PID/IPC/UTS isolation WITH Landlock v4+ TCP port restriction to proxy!
        if _detect_linux_landlock_abi() >= 4:
            ll_spec_path = specs_dir / f"{spec['job_id']}-landlock.json"
            _atomic_write_json(
                ll_spec_path,
                {
                    "deny_paths": [],
                    "exec_cwd": str(exec_cwd),
                    "artifacts_dir": str(artifacts_dir),
                    "shield_enabled": False,
                    "net_policy": "allowlist",
                    "proxy_port": proxy_port,
                },
                mode=0o600,
            )

    def _on_sigterm(_signum: int, _frame: Any) -> None:
        term_received[0] = True
        if is_container:
            _kill_container_quiet(isolate_mode, str(spec["job_id"]))
        if win_job is not None:
            win_job.terminate(143)
        ch = active_child[0]
        if ch and ch.poll() is None:
            try:
                ch.terminate()
            except OSError:
                pass

    signal.signal(signal.SIGTERM, _on_sigterm)

    def _terminate_active(proc: subprocess.Popen, exit_fallback: int = 143) -> int:
        if is_container:
            _kill_container_quiet(isolate_mode, str(spec["job_id"]))
        if win_job is not None:
            win_job.terminate(exit_fallback)
        try:
            proc.terminate()
        except OSError:
            pass
        try:
            return proc.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                return proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                return exit_fallback

    def _wait_child(proc: subprocess.Popen) -> int:
        last_loop_chk = 0.0
        while True:
            rc_p = proc.poll()
            if rc_p is not None:
                return rc_p
            if IS_WINDOWS and stop_flag_path.exists():
                term_received[0] = True
                return _terminate_active(proc, 143)
            if guard_enabled and max_output_repeat > 0 and (time.monotonic() - last_loop_chk) >= 0.45:
                last_loop_chk = time.monotonic()
                hit = _detect_output_repeat_loop(log_path, max_output_repeat)
                if hit is not None:
                    rep_cnt, sample_line = hit
                    loop_stopped[0] = True
                    loop_reason[0] = (
                        f"Loop Guard stopped runaway output loop ({rep_cnt}x repeated line: {sample_line[:80]})"
                    )
                    try:
                        c_lg = open_db(state_root_dir)
                        log_security_event(
                            c_lg,
                            severity="blocked",
                            category="output_loop",
                            action="blocked",
                            source="loop_guard",
                            agent_name=job_agent_name,
                            job_id=str(spec["job_id"]),
                            pid=proc.pid,
                            process_name=_strip_exe_name(job_cmd_display.split()[0]) if job_cmd_display else "job",
                            cmdline=job_cmd_display,
                            target=f"{rep_cnt}x identical output lines",
                            detail=loop_reason[0],
                        )
                        c_lg.close()
                    except Exception:
                        pass
                    return _terminate_active(proc, 138)
            time.sleep(0.12)

    def _wrap_shield_cmd(cmd_arg: Any, cwd_p: Path, shell: bool, pass_secrets: bool) -> Tuple[Any, bool, Dict[str, str]]:
        if is_container:
            c_argv, c_extra_env = _build_container_argv(
                runtime=isolate_mode,
                job_id=str(spec["job_id"]),
                image=container_image,
                exec_cwd=cwd_p,
                artifacts_dir=artifacts_dir,
                cmd_arg=cmd_arg,
                shell=shell,
                req_cpu=req_cpu,
                req_mem_bytes=req_mem_bytes,
                net_policy=net_policy,
                proxy_port=proxy_port,
                proxy_auth_token=proxy_auth_token,
                secret_env_keys=list(secret_env.keys()) if pass_secrets else (),
                shared_links=shared_links,
            )
            return (c_argv, False, c_extra_env)
        if isolate_mode == "bwrap":
            b_argv = _build_bwrap_argv(
                exec_cwd=cwd_p,
                artifacts_dir=artifacts_dir,
                cmd_arg=cmd_arg,
                shell=shell,
                net_policy=net_policy,
                shared_links=shared_links,
            )
            if ll_spec_path is not None:
                b_argv = [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "_landlock_exec",
                    str(ll_spec_path),
                    "--",
                ] + b_argv
            return (b_argv, False, {})
        if sb_profile_path is not None:
            inner = ["/bin/sh", "-c", str(cmd_arg)] if shell else [str(c) for c in cmd_arg]
            return (["/usr/bin/sandbox-exec", "-f", str(sb_profile_path)] + inner, False, {})
        if ll_spec_path is not None or linux_use_unshare:
            inner = ["/bin/sh", "-c", str(cmd_arg)] if shell else [str(c) for c in cmd_arg]
            wrapped = list(inner)
            if ll_spec_path is not None:
                wrapped = [
                    sys.executable,
                    str(Path(__file__).resolve()),
                    "_landlock_exec",
                    str(ll_spec_path),
                    "--",
                ] + wrapped
            if linux_use_unshare:
                wrapped = ["unshare", "--user", "--net", "--"] + wrapped
            return (wrapped, False, {})
        return (cmd_arg, shell, {})

    def _exec_step(cmd_arg: Any, cwd_p: Path, step_env: Dict[str, str], shell: bool = False, pass_secrets: bool = False) -> int:
        run_cmd, run_shell, extra_env = _wrap_shield_cmd(cmd_arg, cwd_p, shell, pass_secrets)
        eff_env = {**step_env, **extra_env} if extra_env else step_env
        log_off_before = log_path.stat().st_size if log_path.is_file() else 0
        popen_extra: Dict[str, Any] = {}
        if IS_WINDOWS:
            popen_extra["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        if redirect_to_file:
            with open(log_path, "ab") as lf:
                proc = subprocess.Popen(
                    run_cmd,
                    cwd=str(cwd_p),
                    env=eff_env,
                    shell=run_shell,
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    **popen_extra,
                )
                if win_job is not None:
                    win_job.assign(getattr(proc, "_handle", None))
                active_child[0] = proc
                rc = _wait_child(proc)
                active_child[0] = None
        else:
            proc = subprocess.Popen(
                run_cmd,
                cwd=str(cwd_p),
                env=eff_env,
                shell=run_shell,
                **popen_extra,
            )
            if win_job is not None:
                win_job.assign(getattr(proc, "_handle", None))
            active_child[0] = proc
            rc = _wait_child(proc)
            active_child[0] = None
        if shield_enabled or net_policy in ("allowlist", "off"):
            _scan_log_for_kernel_shield_denials(
                state_root_dir,
                log_path,
                log_off_before,
                job_id=str(spec["job_id"]),
                agent_name=job_agent_name,
                command_display=job_cmd_display,
                shield_enabled=shield_enabled,
                net_policy=net_policy,
            )
        return rc

    try:
        setup_cmd = str(spec.get("setup_cmd") or "").strip()
        if exit_code == 0 and setup_cmd:
            rc_s = _exec_step(setup_cmd, slot_root, base_env, shell=True)
            if rc_s != 0:
                exit_code = 128 + abs(rc_s) if rc_s < 0 else rc_s
                error_detail = f"env.setup failed with exit code {exit_code}"

        verify_pkg = str(spec.get("verify_import") or "").strip()
        if exit_code == 0 and verify_pkg and not term_received[0]:
            in_iso_ws = isolate_mode in ("docker", "podman", "bwrap")
            expected_root = "/workspace" if in_iso_ws else str(slot_root)
            if in_iso_ws:
                py_exe = "/workspace/.venv/bin/python" if (slot_root / ".venv" / "bin" / "python").exists() else "python3"
            else:
                py_exe = (
                    str(slot_root / ".venv" / "Scripts" / "python.exe")
                    if IS_WINDOWS
                    else str(slot_root / ".venv" / "bin" / "python")
                )
                if not Path(py_exe).exists():
                    py_exe = sys.executable
            check_code = (
                f"import importlib, os, pathlib, sys; "
                f"pkg = {verify_pkg!r}; "
                f"m = importlib.import_module(pkg); "
                f"p = os.path.realpath(getattr(m, '__file__', '') or ''); "
                f"root = os.path.realpath({expected_root!r}); "
                f"ok = bool(p) and os.path.commonpath([p, root]) == root; "
                f"print(f'verify_import {{pkg}}: {{p}} (in_slot={{ok}})'); "
                f"sys.exit(0 if ok else 77)"
            )
            rc_v = _exec_step([py_exe, "-c", check_code], exec_cwd, base_env, shell=False)
            if rc_v != 0:
                exit_code = 128 + abs(rc_v) if rc_v < 0 else rc_v
                error_detail = (
                    f"verify_import failed: {verify_pkg!r} imported outside slot "
                    f"(editable install leak)"
                )

        if exit_code == 0 and not term_received[0]:
            cmd = spec["command"]
            if isinstance(cmd, str):
                rc_m = _exec_step(cmd, exec_cwd, main_env, shell=True, pass_secrets=True)
            else:
                rc_m = _exec_step([str(c) for c in cmd], exec_cwd, main_env, shell=False, pass_secrets=True)
            exit_code = 128 + abs(rc_m) if rc_m < 0 else rc_m
    except Exception as exc:
        exit_code = 1
        error_detail = f"shim exception: {exc}"
    finally:
        if is_container and term_received[0]:
            _kill_container_quiet(isolate_mode, str(spec["job_id"]))
        if egress_proxy is not None:
            egress_proxy.stop()
        if sb_profile_path is not None:
            _unlink_quiet(sb_profile_path)
        if ll_spec_path is not None:
            _unlink_quiet(ll_spec_path)

    peak_mem = 0
    oom_delta = 0
    if own_cgroup and cg_path:
        _, peak_mem = read_cgroup_mem(cg_path)
        oom_delta = max(0, read_cgroup_oom_kills(cg_path) - baseline_oom_kills)
    elif win_job is not None:
        peak_mem = win_job.peak_memory_bytes()
        if win_job.mem_limit_enforced and req_mem_bytes > 0 and exit_code != 0 and not term_received[0]:
            hit_oom = peak_mem >= int(req_mem_bytes * 0.92) or exit_code in (0xC0000017, 3221225495)
            if not hit_oom and log_path.is_file():
                try:
                    sz = log_path.stat().st_size
                    with open(log_path, "rb") as lf_chk:
                        if sz > 8192:
                            lf_chk.seek(sz - 8192)
                        tail_txt = lf_chk.read(8192).decode("utf-8", errors="replace")
                    if any(tok in tail_txt for tok in ("MemoryError", "std::bad_alloc", "OutOfMemory")):
                        hit_oom = True
                except OSError:
                    pass
            if hit_oom:
                oom_delta = 1
        win_job.close()
    elif is_container and req_mem_bytes > 0 and exit_code == 137 and not term_received[0]:
        # Container memory lives under dockerd/podman; SIGKILL (137) without user stop indicates --memory OOM!
        oom_delta = 1

    globs_list = spec.get("artifacts_globs") or []
    try:
        harvest_artifacts(exec_cwd, artifacts_dir, globs_list, min_mtime=started)
    except Exception:
        pass

    if loop_stopped[0]:
        exit_code = 138
        error_detail = loop_reason[0] or "Stopped by caprun Loop Guard"
    elif term_received[0] and exit_code == 0:
        exit_code = 143
        if not error_detail:
            error_detail = "Terminated by SIGTERM"

    result = {
        "exit_code": int(exit_code),
        "peak_mem_bytes": int(peak_mem),
        "cgroup_oom_kills": int(oom_delta),
        "term_received": bool(term_received[0]),
        "loop_stopped": bool(loop_stopped[0]),
        "loop_reason": loop_reason[0],
        "started_at": started,
        "finished_at": now_ts(),
        "error_detail": error_detail,
    }
    _atomic_write_json(job_dir / "result.json", result)
    return int(exit_code)


# ---------------------------------------------------------------------------
# Launchers & Safe Stopping
# ---------------------------------------------------------------------------


def launch_job(
    root: Path,
    job_row: sqlite3.Row,
    *,
    launcher: str,
    unit_name: str,
    systemd_has_cpu: bool,
    slot_root: Path,
    exec_cwd: Path,
    pinned_cpus: List[int],
    assigned_gpus: List[int],
    assigned_gpu_uuids: List[str],
) -> Dict[str, Any]:
    job_id = job_row["job_id"]
    job_dir = root / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    log_path = job_dir / "job.log"
    log_path.touch(exist_ok=True)
    artifacts_dir = job_dir / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    guard_conn = open_db(root)
    try:
        g_cfg = get_guard_config(guard_conn, root=root)
    finally:
        guard_conn.close()
    is_loop_demo = str(job_row["preset"] or "") == "loop-demo"
    eff_guard_en = True if is_loop_demo else bool(g_cfg.get("enabled", True))
    eff_max_rpm = 3 if is_loop_demo else int(g_cfg.get("max_llm_rpm", 45))
    eff_max_rep = 60 if is_loop_demo else int(g_cfg.get("max_output_repeat", 200))

    shim_spec = {
        "job_id": job_id,
        "state_dir": str(root),
        "agent_name": str(job_row["agent_name"] or "human"),
        "command_display": str(job_row["command_display"] or ""),
        "command": json.loads(job_row["command_json"]),
        "slot_root": str(slot_root),
        "exec_cwd": str(exec_cwd),
        "artifacts_dir": str(artifacts_dir),
        "log_path": str(log_path),
        "pinned_cpus": pinned_cpus,
        "assigned_gpus": assigned_gpus,
        "assigned_gpu_uuids": assigned_gpu_uuids,
        "req_cpu": int(job_row["req_cpu"]),
        "req_mem_bytes": int(job_row["req_mem_bytes"]),
        "req_gpu_count": int(job_row["req_gpu_count"]),
        "req_gpu_mem_bytes": int(job_row["req_gpu_mem_bytes"]),
        "setup_cmd": job_row["setup_cmd"],
        "verify_import": job_row["verify_import"],
        "artifacts_globs": json.loads(job_row["artifacts_globs_json"] or "[]"),
        "shared_links": json.loads(job_row["shared_links_json"] or "{}"),
        "base_env": json.loads(job_row["base_env_json"] or "{}"),
        "shield_enabled": bool(int(job_row["shield_enabled"])) if "shield_enabled" in job_row.keys() else True,
        "net_policy": str(job_row["net_policy"] or "monitor") if "net_policy" in job_row.keys() else "monitor",
        "net_allow_hosts": json.loads(job_row["net_allow_hosts_json"] or "[]") if "net_allow_hosts_json" in job_row.keys() else [],
        "extra_deny_paths": json.loads(job_row["extra_deny_paths_json"] or "[]") if "extra_deny_paths_json" in job_row.keys() else [],
        "isolate_mode": str(job_row["isolate_mode"] or "host") if "isolate_mode" in job_row.keys() else "host",
        "container_image": str(job_row["container_image"] or "") if "container_image" in job_row.keys() else "",
        "strict_allowlist": bool(int(job_row["strict_allowlist"])) if "strict_allowlist" in job_row.keys() else False,
        "isolate_no_gpu": bool(int(job_row["isolate_no_gpu"])) if "isolate_no_gpu" in job_row.keys() else False,
        "guard_enabled": eff_guard_en,
        "max_llm_rpm": eff_max_rpm,
        "max_output_repeat": eff_max_rep,
        "own_cgroup": (launcher == "systemd"),
        "shim_manages_log": (launcher != "systemd"),
    }
    _atomic_write_json(job_dir / "shim_spec.json", shim_spec)

    worker_script = str(Path(__file__).resolve())
    python_exe = sys.executable

    if launcher == "systemd":
        cmd = [
            "systemd-run",
            "--user",
            f"--unit={unit_name}",
            "--property=Type=exec",
            "--property=MemoryAccounting=yes",
            "--property=OOMPolicy=stop",
            "--property=TimeoutStopSec=10",
            "--property=SendSIGKILL=yes",
            f"--property=StandardOutput=file:{log_path}",
            f"--property=StandardError=file:{log_path}",
        ]
        req_mem = int(job_row["req_mem_bytes"])
        if req_mem > 0:
            cmd.append(f"--property=MemoryMax={req_mem}")
            cmd.append("--property=MemorySwapMax=0")
        if systemd_has_cpu:
            req_cpu = max(1, int(job_row["req_cpu"]))
            cmd.append(f"--property=CPUQuota={req_cpu * 100}%")
        cmd.extend(["--", python_exe, worker_script, "--state-dir", str(root), "_shim", str(job_dir)])
        rc, _, err = _run_cmd(cmd, env=_c_locale_env(), timeout=15.0)
        if rc != 0:
            # Ensure partial unit on timeout/error is stopped cleanly
            _run_cmd(["systemctl", "--user", "stop", "--no-block", unit_name], env=_c_locale_env(), timeout=5.0)
            _run_cmd(["systemctl", "--user", "reset-failed", unit_name], env=_c_locale_env(), timeout=3.0)
            raise RuntimeError(f"systemd-run failed (rc={rc}): {err.strip()}")
        return {
            "launcher": "systemd",
            "unit_name": unit_name,
            "pid": None,
            "pgid": None,
            "proc_start_time": "",
            "log_path": str(log_path),
            "artifacts_dir": str(artifacts_dir),
        }

    # Windows or POSIX launcher
    min_env = _c_locale_env()
    popen_kw: Dict[str, Any] = {}
    if launcher == "windows" or IS_WINDOWS:
        popen_kw["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        popen_kw["start_new_session"] = True
    with open(os.devnull, "rb") as devnull_in, open(log_path, "ab") as log_out:
        proc = subprocess.Popen(
            [python_exe, worker_script, "--state-dir", str(root), "_shim", str(job_dir)],
            stdin=devnull_in,
            stdout=log_out,
            stderr=subprocess.STDOUT,
            cwd=str(root),
            env=min_env,
            close_fds=True,
            **popen_kw,
        )
    start_str = read_proc_start_time(proc.pid)
    return {
        "launcher": "windows" if (launcher == "windows" or IS_WINDOWS) else "posix",
        "unit_name": "",
        "pid": proc.pid,
        "pgid": proc.pid,
        "proc_start_time": start_str,
        "log_path": str(log_path),
        "artifacts_dir": str(artifacts_dir),
    }


def _classify_posix_pgid(
    job_id: str,
    pid: Optional[int],
    pgid: int,
    expected_start: str,
    expected_boot: str,
    cur_boot: str,
) -> str:
    """Return 'ours', 'gone' (rebooted/PID-reused/dead), or 'unverified'."""
    if _boots_differ(expected_boot, cur_boot):
        return "gone"
    if not pgid_is_alive(pgid):
        return "gone"
    if pid:
        cur_start = read_proc_start_time(int(pid))
        if cur_start:
            if expected_start and cur_start == expected_start:
                return "ours"
            if expected_start and cur_start != expected_start:
                # Leader PID was reused by an unrelated process => original job is gone!
                return "gone"
    # Leader exited while pgid is still alive: POSIX kernels cannot reuse a pgid while any
    # process remains in that process group. On Linux also cross-check environ if readable.
    if sys.platform == "linux":
        pg_map = snapshot_all_posix_pgids() or {}
        info = pg_map.get(pgid)
        if not info:
            return "gone"
        saw_false_only = False
        for member_pid in info["pids"]:
            chk = _linux_pid_has_job_env(member_pid, job_id)
            if chk is True:
                return "ours"
            if chk is False:
                saw_false_only = True
        return "gone" if saw_false_only else "ours"
    return "ours"


def stop_running_job(job_row: sqlite3.Row, *, cur_boot: str, escalate_kill: bool = False) -> bool:
    """Stop a running job and return True ONLY when confirmed gone."""
    iso_m = str(job_row["isolate_mode"] or "host") if "isolate_mode" in job_row.keys() else "host"
    if iso_m in ("docker", "podman"):
        _kill_container_quiet(iso_m, str(job_row["job_id"] or ""))
    launcher = job_row["launcher"]
    if launcher == "windows" or IS_WINDOWS:
        pid = job_row["pid"]
        if not pid:
            return True
        pid_i = int(pid)
        if _boots_differ(job_row["boot_id"] or "", cur_boot):
            return True
        if not _win_pid_is_alive(pid_i):
            return True
        expected_start = job_row["proc_start_time"] or ""
        cur_start = read_proc_start_time(pid_i)
        if expected_start and cur_start and cur_start != expected_start:
            # PID reused by unrelated process => original job is gone!
            return True
        # Graceful path: drop stop.flag so shim calls TerminateJobObject and writes result.json
        if not escalate_kill and job_row["log_path"]:
            try:
                (Path(job_row["log_path"]).parent / "stop.flag").write_text("stop\n", encoding="utf-8")
            except OSError:
                pass
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if not _win_pid_is_alive(pid_i):
                    return True
                time.sleep(0.1)
        _win_terminate_pid(pid_i)
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            if not _win_pid_is_alive(pid_i):
                return True
            time.sleep(0.1)
        return not _win_pid_is_alive(pid_i)

    if launcher == "systemd":
        unit = job_row["unit_name"]
        if not unit:
            return True
        if escalate_kill:
            _run_cmd(["systemctl", "--user", "kill", "-s", "SIGKILL", unit], env=_c_locale_env(), timeout=5.0)
        else:
            _run_cmd(["systemctl", "--user", "stop", "--no-block", unit], env=_c_locale_env(), timeout=5.0)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            rc, out, _ = _run_cmd(
                ["systemctl", "--user", "show", unit, "-p", "ActiveState", "-p", "LoadState"],
                env=_c_locale_env(),
                timeout=3.0,
            )
            if rc == 0:
                kv = parse_systemd_show(out)
                if kv.get("LoadState") == "not-found" or kv.get("ActiveState") in ("inactive", "failed"):
                    return True
            time.sleep(0.15)
        return False

    pgid = job_row["pgid"]
    if not pgid:
        return True
    pgid_i = int(pgid)
    status = _classify_posix_pgid(
        job_row["job_id"],
        job_row["pid"],
        pgid_i,
        job_row["proc_start_time"] or "",
        job_row["boot_id"] or "",
        cur_boot,
    )
    if status == "gone":
        return True
    if status != "ours":
        return False

    sig = signal.SIGKILL if escalate_kill else signal.SIGTERM
    try:
        os.killpg(pgid_i, sig)
    except ProcessLookupError:
        return True
    except PermissionError:
        return False

    deadline = time.monotonic() + 1.5
    while time.monotonic() < deadline:
        if not pgid_is_alive(pgid_i):
            return True
        time.sleep(0.1)
    if not escalate_kill:
        try:
            os.killpg(pgid_i, signal.SIGKILL)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        time.sleep(0.2)
    return not pgid_is_alive(pgid_i)


# ---------------------------------------------------------------------------
# Disposable Stateless Dispatcher Loop (Single Writer + Startup Reconcile)
# ---------------------------------------------------------------------------


def ensure_dispatcher_running(root: Path) -> None:
    lock_path = root / "dispatcher.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    if not flock_exclusive(fd, blocking=False):
        os.close(fd)
        return
    funlock(fd)
    os.close(fd)

    worker_script = str(Path(__file__).resolve())
    disp_log = root / "dispatcher.log"
    popen_kw: Dict[str, Any] = {}
    if IS_WINDOWS:
        # Use CREATE_NO_WINDOW without DETACHED_PROCESS (DETACHED_PROCESS overrides CREATE_NO_WINDOW on Windows!)
        popen_kw["creationflags"] = (
            getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        )
    else:
        popen_kw["start_new_session"] = True
    with open(os.devnull, "rb") as dn, open(disp_log, "ab") as lf:
        subprocess.Popen(
            [sys.executable, worker_script, "--state-dir", str(root), "_dispatch"],
            stdin=dn,
            stdout=lf,
            stderr=subprocess.STDOUT,
            cwd=str(root),
            env=_c_locale_env(),
            close_fds=True,
            **popen_kw,
        )


def _suggest_mem_retry(peak_bytes: int, req_bytes: int) -> str:
    base = max(peak_bytes, req_bytes)
    if base <= 0:
        return ""
    target = int(base * 1.5)
    if target >= 2 * 1024**3:
        gigs = (target + 1024**3 - 1) // (1024**3)
        return f"Retry with --mem {gigs}G"
    megs = max(128, ((target + 128 * 1024**2 - 1) // (128 * 1024**2)) * 128)
    return f"Retry with --mem {megs}M"


def _row_to_job_dict(row: sqlite3.Row, *, public: bool = False) -> Dict[str, Any]:
    d: Dict[str, Any] = {
        "job_id": row["job_id"],
        "agent_name": row["agent_name"],
        "agent_id": row["agent_id"],
        "preset": row["preset"],
        "command_display": row["command_display"],
        "subdir": row["subdir"],
        "project_id": row["project_id"],
        "project_name": row["project_name"],
        "git_branch": row["git_branch"],
        "git_commit": row["git_commit"],
        "git_dirty": bool(row["git_dirty"]),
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
        "shield_enabled": bool(int(row["shield_enabled"])) if "shield_enabled" in row.keys() else True,
        "net_policy": str(row["net_policy"] or "monitor") if "net_policy" in row.keys() else "monitor",
        "isolate_mode": str(row["isolate_mode"] or "host") if "isolate_mode" in row.keys() else "host",
        "container_image": str(row["container_image"] or "") if "container_image" in row.keys() else "",
        "strict_allowlist": bool(int(row["strict_allowlist"])) if "strict_allowlist" in row.keys() else False,
        "isolate_no_gpu": bool(int(row["isolate_no_gpu"])) if "isolate_no_gpu" in row.keys() else False,
        "state": row["state"],
        "cancel_requested": bool(row["cancel_requested"]),
        "wait_reason": row["wait_reason"],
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
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }
    if not public:
        d["owner_key"] = row["owner_key"]
        d["command"] = json.loads(row["command_json"])
        d["cwd"] = row["cwd"]
        d["unit_name"] = row["unit_name"]
        d["pid"] = row["pid"]
        d["pgid"] = row["pgid"]
        d["log_path"] = row["log_path"]
        d["artifacts_dir"] = row["artifacts_dir"]
    return d


def _finalize_job(
    conn: sqlite3.Connection,
    root: Path,
    job_id: str,
    *,
    final_state: str,
    exit_code: Optional[int],
    peak_mem_bytes: int,
    error_detail: str = "",
    retry_hint: str = "",
    event_msg: str = "",
    cur_boot: str = "",
) -> str:
    """Atomically finalize job by re-reading fresh row inside BEGIN IMMEDIATE."""
    finished_at = now_ts()
    unit_to_reset = ""
    posix_cleanup_row: Optional[sqlite3.Row] = None
    container_cleanup_rt = ""

    conn.execute("BEGIN IMMEDIATE")
    try:
        fresh = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not fresh:
            conn.execute("COMMIT")
            return final_state
        if fresh["state"] in TERMINAL_STATES:
            existing_state = str(fresh["state"])
            conn.execute("COMMIT")
            return existing_state

        best_peak = max(int(fresh["peak_mem_bytes"] or 0), int(peak_mem_bytes or 0))
        conn.execute(
            """
            UPDATE jobs
            SET state = ?, exit_code = ?, peak_mem_bytes = ?, cur_mem_bytes = 0,
                cur_cpu_pct = 0.0, cur_vram_bytes = 0, error_detail = ?,
                retry_hint = ?, wait_reason = '', cancel_requested = 0, finished_at = ?
            WHERE job_id = ?
            """,
            (final_state, exit_code, best_peak, error_detail, retry_hint, finished_at, job_id),
        )
        # Release ANY slot held by this job_id (immune to stale row.slot_id!)
        if final_state != "succeeded":
            conn.execute(
                "UPDATE slots SET status = 'idle', job_id = '', last_failed_at = ? WHERE job_id = ?",
                (finished_at, job_id),
            )
        else:
            conn.execute(
                "UPDATE slots SET status = 'idle', job_id = '', last_failed_at = 0 WHERE job_id = ?",
                (job_id,),
            )
        if event_msg:
            log_event(conn, final_state, event_msg, agent_name=fresh["agent_name"], job_id=job_id)
        iso_m = str(fresh["isolate_mode"] or "host") if "isolate_mode" in fresh.keys() else "host"
        if iso_m in ("docker", "podman"):
            container_cleanup_rt = iso_m
        if fresh["launcher"] == "systemd" and fresh["unit_name"]:
            unit_to_reset = str(fresh["unit_name"])
        elif fresh["launcher"] in ("posix", "windows") and fresh["pgid"]:
            posix_cleanup_row = fresh
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise

    # Always unlink secrets immediately; retain snapshot.bundle on non-succeeded terminal states so
    # UI `Retry (2x RAM)` can re-run failed/oom_killed/timed_out snapshot jobs cleanly (cleaned by `gc`)!
    job_dir = root / "jobs" / job_id
    _unlink_quiet(job_dir / "secrets_env.json")
    if final_state == "succeeded":
        _unlink_quiet(job_dir / "snapshot.bundle")
    if container_cleanup_rt:
        _kill_container_quiet(container_cleanup_rt, job_id)
    if unit_to_reset:
        _run_cmd(["systemctl", "--user", "reset-failed", unit_to_reset], env=_c_locale_env(), timeout=3.0)
    if posix_cleanup_row is not None and cur_boot:
        # Clean up any leftover background children in the verified job pgid
        stop_running_job(posix_cleanup_row, cur_boot=cur_boot, escalate_kill=False)
    return final_state


def reconcile_on_startup(conn: sqlite3.Connection, root: Path, *, cur_boot: str) -> None:
    """Recover cleanly from prior dispatcher crashes or host reboots."""
    # 1. Recover any jobs left in 'launching' or 'running'/'stopping' across a host reboot
    live_rows = conn.execute(
        "SELECT * FROM jobs WHERE state IN ('launching', 'running', 'stopping')"
    ).fetchall()
    for row in live_rows:
        jid = row["job_id"]
        if _boots_differ(row["boot_id"] or "", cur_boot):
            _finalize_job(
                conn,
                root,
                jid,
                final_state="failed",
                exit_code=1,
                peak_mem_bytes=int(row["peak_mem_bytes"] or 0),
                error_detail="Host rebooted while job was active",
                event_msg=f"{row['agent_name']} job {jid[:8]} marked failed (host rebooted)",
            )
            continue
        if row["state"] == "launching":
            # Check if unit/process actually started before crash
            alive = False
            if row["launcher"] == "systemd" and row["unit_name"]:
                rc, out, _ = _run_cmd(
                    ["systemctl", "--user", "show", row["unit_name"], "-p", "ActiveState"],
                    env=_c_locale_env(),
                    timeout=3.0,
                )
                if rc == 0 and parse_systemd_show(out).get("ActiveState") in ("active", "activating"):
                    alive = True
            elif row["launcher"] in ("posix", "windows") and row["pgid"]:
                alive = pgid_is_alive(int(row["pgid"]))
            if alive:
                conn.execute("UPDATE jobs SET state = 'running' WHERE job_id = ? AND state = 'launching'", (jid,))
            else:
                _finalize_job(
                    conn,
                    root,
                    jid,
                    final_state="failed",
                    exit_code=1,
                    peak_mem_bytes=0,
                    error_detail="Dispatcher crashed before launch completed",
                    event_msg=f"{row['agent_name']} job {jid[:8]} failed during interrupted launch",
                )

    # 2. Free any orphaned busy slots whose job is no longer live
    conn.execute("BEGIN IMMEDIATE")
    conn.execute(
        """
        UPDATE slots SET status = 'idle', job_id = ''
        WHERE status = 'busy'
          AND job_id NOT IN (SELECT job_id FROM jobs WHERE state IN ('launching', 'running', 'stopping'))
        """
    )
    conn.execute("COMMIT")

    # 3. Sweep any stale secrets_env.json for missing or terminal jobs
    jobs_dir = root / "jobs"
    if jobs_dir.is_dir():
        active_ids = {
            r["job_id"]
            for r in conn.execute("SELECT job_id FROM jobs WHERE state IN ('queued','launching','running','stopping')").fetchall()
        }
        for child in jobs_dir.iterdir():
            if not child.is_dir():
                continue
            sec = child / "secrets_env.json"
            if sec.exists() and child.name not in active_ids:
                _unlink_quiet(sec)


def _reconcile_one_live_job(
    conn: sqlite3.Connection,
    root: Path,
    row: sqlite3.Row,
    *,
    running_count: int,
    cur_boot: str,
    pgid_table: Optional[Dict[int, Dict[str, Any]]],
    gpu_procs: List[Dict[str, Any]],
) -> None:
    job_id = row["job_id"]
    job_dir = root / "jobs" / job_id
    res_file = job_dir / "result.json"
    launcher = row["launcher"]
    state = row["state"]

    # Handle pending cancellation or stopping state FIRST (preserving watchdog final states!)
    if state == "stopping" or int(row["cancel_requested"] or 0):
        escalate = (state == "stopping")
        stopped = stop_running_job(row, cur_boot=cur_boot, escalate_kill=escalate)
        if stopped:
            req_by = row["cancel_requester"] or row["agent_name"]
            pm = int(row["peak_mem_bytes"] or 0)
            req_m = int(row["req_mem_bytes"] or 0)
            req_gm = int(row["req_gpu_mem_bytes"] or 0)
            others = max(0, running_count - 1)
            if req_by == "timeout":
                f_state, f_ec = "timed_out", 124
                f_err = f"Exceeded timeout {row['timeout_s']}s"
                f_hint = ""
                f_ev = f"{row['agent_name']} job {job_id[:8]} timed out after {row['timeout_s']}s"
            elif req_by == "ram-watchdog":
                cap_s = format_bytes(req_m)
                f_state, f_ec = "oom_killed", 137
                f_err = f"Soft RAM watchdog stopped job (cap {cap_s})"
                f_hint = _suggest_mem_retry(pm, req_m)
                f_ev = f"{row['agent_name']} job {job_id[:8]} hit {cap_s} soft RAM cap and stopped — {others} other job(s) kept running"
            elif req_by == "vram-watchdog":
                cap_s = format_bytes(req_gm)
                f_state, f_ec = "vram_killed", 137
                f_err = f"VRAM watchdog stopped job (cap {cap_s})"
                f_hint = f"Retry with --gpu-mem {format_bytes(int(max(req_gm, int(row['peak_vram_bytes'] or 0)) * 1.3))}"
                f_ev = f"{row['agent_name']} job {job_id[:8]} hit {cap_s} VRAM cap and stopped — {others} other job(s) kept running"
            elif req_by in ("reconcile-error", "launch-failed"):
                f_state, f_ec = "failed", 1
                f_err = row["error_detail"] or f"Stopped due to {req_by}"
                f_hint = ""
                f_ev = f"{row['agent_name']} job {job_id[:8]} failed ({req_by})"
            else:
                f_state, f_ec = "canceled", 130
                f_err = f"Canceled by {req_by}"
                f_hint = ""
                f_ev = f"{row['agent_name']} job {job_id[:8]} canceled by {req_by}"
            _finalize_job(
                conn,
                root,
                job_id,
                final_state=f_state,
                exit_code=f_ec,
                peak_mem_bytes=pm,
                error_detail=f_err,
                retry_hint=f_hint,
                event_msg=f_ev,
                cur_boot=cur_boot,
            )
        else:
            conn.execute("UPDATE jobs SET state = 'stopping' WHERE job_id = ? AND state IN ('running','launching')", (job_id,))
        return

    cur_mem = int(row["cur_mem_bytes"] or 0)
    peak_mem = int(row["peak_mem_bytes"] or 0)
    cur_cpu = 0.0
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
        if pgid and pgid_table is not None:
            info = pgid_table.get(int(pgid))
            if info:
                cur_mem = int(info["rss_bytes"])
                peak_mem = max(peak_mem, cur_mem)
                cur_cpu = float(info["cpu_pct"])
                job_pids = set(info["pids"])

    # Per-GPU VRAM attribution (avoids false kills on multi-GPU jobs!)
    vram_per_gpu: Dict[int, int] = {}
    if job_pids and gpu_procs:
        for p in gpu_procs:
            if int(p["pid"]) in job_pids:
                gi = int(p["gpu_index"])
                vram_per_gpu[gi] = vram_per_gpu.get(gi, 0) + int(p["used_bytes"])
    cur_vram = sum(vram_per_gpu.values())
    max_single_gpu_vram = max(vram_per_gpu.values()) if vram_per_gpu else 0
    peak_vram = max(int(row["peak_vram_bytes"] or 0), cur_vram)

    vram_over_ticks = int(row["vram_over_ticks"] or 0)
    req_gpu_mem = int(row["req_gpu_mem_bytes"] or 0)
    if req_gpu_mem > 0 and max_single_gpu_vram > int(req_gpu_mem * 1.05):
        vram_over_ticks += 1
    else:
        vram_over_ticks = 0

    ram_over_ticks = int(row["ram_over_ticks"] or 0)
    req_mem = int(row["req_mem_bytes"] or 0)
    if launcher != "systemd" and req_mem > 0 and cur_mem > req_mem:
        ram_over_ticks += 1
    else:
        ram_over_ticks = 0

    conn.execute(
        """
        UPDATE jobs
        SET cur_mem_bytes = ?, peak_mem_bytes = ?, cur_cpu_pct = ?,
            cur_vram_bytes = ?, peak_vram_bytes = ?, ram_over_ticks = ?, vram_over_ticks = ?
        WHERE job_id = ? AND state = 'running'
        """,
        (cur_mem, peak_mem, cur_cpu, cur_vram, peak_vram, ram_over_ticks, vram_over_ticks, job_id),
    )

    # 1. Check shim result.json (ONLY source of 'succeeded'!)
    if res_file.exists():
        try:
            res = json.loads(res_file.read_text(encoding="utf-8"))
            ec = int(res.get("exit_code", 1))
            pm = max(peak_mem, int(res.get("peak_mem_bytes", 0)))
            err_d = str(res.get("error_detail", ""))
            oom_k = int(res.get("cgroup_oom_kills", 0))
            if oom_k > 0:
                others = max(0, running_count - 1)
                cap_s = format_bytes(req_mem) if req_mem > 0 else format_bytes(pm)
                _finalize_job(
                    conn,
                    root,
                    job_id,
                    final_state="oom_killed",
                    exit_code=137,
                    peak_mem_bytes=max(pm, req_mem),
                    error_detail=f"OOM-killed at {cap_s} RAM cap ({'Win32 Job Object' if launcher == 'windows' else 'cgroup v2'})",
                    retry_hint=_suggest_mem_retry(pm, req_mem),
                    event_msg=(
                        f"{row['agent_name']} job {job_id[:8]} hit {cap_s} RAM cap "
                        f"and stopped — {others} other job(s) kept running"
                    ),
                    cur_boot=cur_boot,
                )
                return
            if bool(res.get("loop_stopped", False)):
                others = max(0, running_count - 1)
                l_reason = str(res.get("loop_reason") or err_d or "Stopped by caprun Loop Guard")
                _finalize_job(
                    conn,
                    root,
                    job_id,
                    final_state="loop_stopped",
                    exit_code=138,
                    peak_mem_bytes=pm,
                    error_detail=l_reason,
                    event_msg=(
                        f"{row['agent_name']} job {job_id[:8]} stopped by Loop Guard "
                        f"— {others} other job(s) kept running"
                    ),
                    cur_boot=cur_boot,
                )
                return
            term_rec = bool(res.get("term_received", False))
            if term_rec:
                fstate = "failed"
                ec = ec if ec != 0 else 143
                if not err_d:
                    err_d = "Terminated by SIGTERM"
            else:
                fstate = "succeeded" if ec == 0 else "failed"
            dur = max(0.0, now_ts() - float(row["started_at"] or row["created_at"]))
            ev = (
                f"{row['agent_name']} job {job_id[:8]} "
                f"{'finished' if fstate == 'succeeded' else f'failed (exit {ec})'} "
                f"in {dur:.1f}s (peak {format_bytes(pm)})"
            )
            _finalize_job(
                conn,
                root,
                job_id,
                final_state=fstate,
                exit_code=ec,
                peak_mem_bytes=pm,
                error_detail=err_d,
                event_msg=ev,
                cur_boot=cur_boot,
            )
            return
        except (OSError, ValueError):
            pass

    # 2. Timeout watchdog
    elapsed = now_ts() - float(row["started_at"] or row["created_at"])
    if elapsed > int(row["timeout_s"]):
        if stop_running_job(row, cur_boot=cur_boot):
            _finalize_job(
                conn,
                root,
                job_id,
                final_state="timed_out",
                exit_code=124,
                peak_mem_bytes=peak_mem,
                error_detail=f"Exceeded timeout {row['timeout_s']}s",
                event_msg=f"{row['agent_name']} job {job_id[:8]} timed out after {int(elapsed)}s",
                cur_boot=cur_boot,
            )
        else:
            conn.execute("UPDATE jobs SET state = 'stopping', cancel_requested = 1, cancel_requester = 'timeout' WHERE job_id = ?", (job_id,))
        return

    # 3. GPU VRAM watchdog (per-GPU check, 2 consecutive ticks)
    if vram_over_ticks >= 2 and req_gpu_mem > 0:
        if stop_running_job(row, cur_boot=cur_boot):
            others = max(0, running_count - 1)
            _finalize_job(
                conn,
                root,
                job_id,
                final_state="vram_killed",
                exit_code=137,
                peak_mem_bytes=peak_mem,
                error_detail=(
                    f"VRAM watchdog stopped job: per-GPU {format_bytes(max_single_gpu_vram)} "
                    f"> cap {format_bytes(req_gpu_mem)}"
                ),
                retry_hint=f"Retry with --gpu-mem {format_bytes(int(max_single_gpu_vram * 1.3))}",
                event_msg=(
                    f"{row['agent_name']} job {job_id[:8]} hit {format_bytes(req_gpu_mem)} VRAM cap "
                    f"and stopped — {others} other job(s) kept running"
                ),
                cur_boot=cur_boot,
            )
        else:
            conn.execute("UPDATE jobs SET state = 'stopping', cancel_requested = 1, cancel_requester = 'vram-watchdog' WHERE job_id = ?", (job_id,))
        return

    # 4. Launcher-specific liveness & OOM checks
    if launcher == "systemd":
        rc_s, out_s, _ = _run_cmd(
            [
                "systemctl",
                "--user",
                "show",
                row["unit_name"],
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "-p",
                "Result",
                "-p",
                "ExecMainStatus",
                "-p",
                "ExecMainCode",
            ],
            env=_c_locale_env(),
            timeout=4.0,
        )
        if rc_s == 0:
            kv = parse_systemd_show(out_s)
            lstate = kv.get("LoadState", "")
            astate = kv.get("ActiveState", "")
            ures = kv.get("Result", "")
            em_status = kv.get("ExecMainStatus", "")
            if lstate == "not-found" or astate in ("inactive", "failed"):
                if res_file.exists():
                    return
                others = max(0, running_count - 1)
                if ures == "oom-kill":
                    cap_s = format_bytes(req_mem)
                    _finalize_job(
                        conn,
                        root,
                        job_id,
                        final_state="oom_killed",
                        exit_code=137,
                        peak_mem_bytes=max(peak_mem, req_mem),
                        error_detail=f"OOM-killed at {cap_s} RAM cap ({'Win32 Job Object' if launcher == 'windows' else 'cgroup v2'})",
                        retry_hint=_suggest_mem_retry(peak_mem, req_mem),
                        event_msg=(
                            f"{row['agent_name']} job {job_id[:8]} hit {cap_s} RAM cap "
                            f"and stopped — {others} other job(s) kept running"
                        ),
                        cur_boot=cur_boot,
                    )
                else:
                    # NEVER mark succeeded without result.json!
                    ec_i = int(em_status) if em_status.lstrip("-").isdigit() and int(em_status) != 0 else 1
                    reason = (
                        "unit vanished (reboot / logout without linger / external stop)"
                        if lstate == "not-found" or ures == "success"
                        else f"systemd unit ended without result.json (Result={ures})"
                    )
                    _finalize_job(
                        conn,
                        root,
                        job_id,
                        final_state="failed",
                        exit_code=ec_i,
                        peak_mem_bytes=peak_mem,
                        error_detail=reason,
                        event_msg=f"{row['agent_name']} job {job_id[:8]} stopped unexpectedly ({reason})",
                        cur_boot=cur_boot,
                    )
    else:
        # POSIX soft RAM watchdog (require 3 consecutive ticks to avoid fork-CoW spikes)
        if ram_over_ticks >= 3 and req_mem > 0:
            if stop_running_job(row, cur_boot=cur_boot):
                others = max(0, running_count - 1)
                cap_s = format_bytes(req_mem)
                _finalize_job(
                    conn,
                    root,
                    job_id,
                    final_state="oom_killed",
                    exit_code=137,
                    peak_mem_bytes=peak_mem,
                    error_detail=f"Soft RAM watchdog stopped job ({format_bytes(cur_mem)} > {cap_s})",
                    retry_hint=_suggest_mem_retry(peak_mem, req_mem),
                    event_msg=(
                        f"{row['agent_name']} job {job_id[:8]} hit {cap_s} soft RAM cap "
                        f"and stopped — {others} other job(s) kept running"
                    ),
                    cur_boot=cur_boot,
                )
            else:
                conn.execute("UPDATE jobs SET state = 'stopping', cancel_requested = 1, cancel_requester = 'ram-watchdog' WHERE job_id = ?", (job_id,))
            return
        pgid = row["pgid"]
        if pgid and not pgid_is_alive(int(pgid)) and not res_file.exists():
            _finalize_job(
                conn,
                root,
                job_id,
                final_state="failed",
                exit_code=1,
                peak_mem_bytes=peak_mem,
                error_detail="Process group exited without writing result.json",
                event_msg=f"{row['agent_name']} job {job_id[:8]} exited unexpectedly",
                cur_boot=cur_boot,
            )


def dispatch_tick(
    conn: sqlite3.Connection,
    root: Path,
    *,
    systemd_info: Dict[str, Any],
    cpu_groups: List[List[int]],
    cur_boot: str,
) -> bool:
    """Run one 1Hz reconciliation + admission tick. Per-job errors are quarantined."""
    total_cpu = sum(len(g) for g in cpu_groups) or (os.cpu_count() or 1)
    total_ram, avail_ram = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    gpus, gpu_procs = read_nvidia_gpus()
    gpu_uuid_by_idx = {int(g["index"]): str(g["uuid"]) for g in gpus}

    live_rows = conn.execute(
        "SELECT * FROM jobs WHERE state IN ('running', 'stopping') ORDER BY started_at ASC"
    ).fetchall()
    running_count = len(live_rows)
    has_non_systemd = any(r["launcher"] != "systemd" for r in live_rows)
    if has_non_systemd:
        if IS_WINDOWS:
            pgid_table = _win_snapshot_process_trees([int(r["pid"]) for r in live_rows if r["pid"]])
        else:
            pgid_table = snapshot_all_posix_pgids()
    else:
        pgid_table = None

    # 1. Sample & Reap live jobs (each isolated in try/except against poison-pill crashes)
    for row in live_rows:
        try:
            _reconcile_one_live_job(
                conn,
                root,
                row,
                running_count=running_count,
                cur_boot=cur_boot,
                pgid_table=pgid_table,
                gpu_procs=gpu_procs,
            )
        except Exception as exc:
            # Stop FIRST; never release slot if process/unit is still alive!
            stopped = False
            try:
                stopped = stop_running_job(row, cur_boot=cur_boot)
            except Exception:
                stopped = False
            if stopped:
                _finalize_job(
                    conn,
                    root,
                    row["job_id"],
                    final_state="failed",
                    exit_code=1,
                    peak_mem_bytes=int(row["peak_mem_bytes"] or 0),
                    error_detail=f"Dispatcher reconcile error: {exc}",
                    event_msg=f"{row['agent_name']} job {row['job_id'][:8]} quarantined on error",
                    cur_boot=cur_boot,
                )
            else:
                conn.execute(
                    "UPDATE jobs SET state = 'stopping', cancel_requested = 1, cancel_requester = 'reconcile-error', error_detail = ? WHERE job_id = ?",
                    (f"Dispatcher reconcile error: {exc}", row["job_id"]),
                )

    # 2. Admit queued jobs (unless queue is paused by user; anti-starvation head-of-line reservation)
    active_rows = conn.execute("SELECT * FROM jobs WHERE state IN ('launching', 'running', 'stopping')").fetchall()
    running_dicts = [_row_to_job_dict(r) for r in active_rows]
    queued_rows = conn.execute("SELECT * FROM jobs WHERE state = 'queued' ORDER BY created_at ASC").fetchall()
    prow = conn.execute("SELECT value FROM meta WHERE key = 'queue_paused'").fetchone()
    if prow and prow["value"] == "1":
        for qrow in queued_rows:
            if qrow["wait_reason"] != "Queue paused by user":
                conn.execute(
                    "UPDATE jobs SET wait_reason = 'Queue paused by user' WHERE job_id = ? AND state = 'queued'",
                    (qrow["job_id"],),
                )
        queued_rows = []
    default_launcher = "systemd" if systemd_info["available"] else ("windows" if IS_WINDOWS else "posix")
    head_blocked_resources: Optional[Dict[str, Any]] = None

    for idx, qrow in enumerate(queued_rows):
        jid = qrow["job_id"]
        try:
            qdict = _row_to_job_dict(qrow)

            # Anti-starvation: if head job has waited >30s, skip backfilling jobs competing for its scarce resources
            if head_blocked_resources is not None:
                competes = False
                if head_blocked_resources["needs_cpu"] and qdict["req_cpu"] > 0:
                    competes = True
                if head_blocked_resources["needs_ram"] and qdict["req_mem_bytes"] > 0:
                    competes = True
                if head_blocked_resources["needs_gpu"] and (qdict["req_gpu_count"] > 0 or qdict["req_gpu_mem_bytes"] > 0):
                    competes = True
                if competes:
                    reason = f"Waiting behind older job {head_blocked_resources['job_id'][:8]} (anti-starvation)"
                    if reason != qrow["wait_reason"]:
                        conn.execute("UPDATE jobs SET wait_reason = ? WHERE job_id = ? AND state = 'queued'", (reason, jid))
                    continue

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

            admitted, block_kind, wait_reason, pinned_cpus, assigned_gpus = evaluate_admission(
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
                        (wait_reason, jid),
                    )
                if idx == 0 and (now_ts() - float(qrow["created_at"])) >= STARVATION_HEAD_WAIT_S:
                    head_blocked_resources = {
                        "job_id": jid,
                        "needs_cpu": block_kind == "cpu",
                        "needs_ram": block_kind == "ram",
                        "needs_gpu": block_kind == "gpu",
                    }
                continue

            # Phase A (atomic short tx): transition queued -> launching & claim slot
            unit_name = f"caprun-{jid}.service" if default_launcher == "systemd" else ""
            slot_id: Optional[int] = None
            slot_root = Path(qrow["cwd"])
            conn.execute("BEGIN IMMEDIATE")
            fresh = conn.execute("SELECT state, cancel_requested FROM jobs WHERE job_id = ?", (jid,)).fetchone()
            if not fresh or fresh["state"] != "queued" or int(fresh["cancel_requested"] or 0):
                conn.execute("COMMIT")
                continue
            if qdict["use_slot"] and qdict["project_id"]:
                slot_id, slot_root = claim_warm_slot_in_tx(conn, root, qdict["project_id"], jid, budget)
            elif not str(qrow["cwd"] or "").strip():
                slot_root = root / "jobs" / jid / "work"
                slot_root.mkdir(parents=True, exist_ok=True, mode=0o700)
            conn.execute(
                """
                UPDATE jobs
                SET state = 'launching', wait_reason = '', launcher = ?, unit_name = ?,
                    slot_id = ?, pinned_cpus_json = ?, assigned_gpus_json = ?,
                    boot_id = ?, started_at = ?
                WHERE job_id = ? AND state = 'queued'
                """,
                (
                    default_launcher,
                    unit_name,
                    slot_id,
                    json.dumps(pinned_cpus),
                    json.dumps(assigned_gpus),
                    cur_boot,
                    now_ts(),
                    jid,
                ),
            )
            conn.execute("COMMIT")

            # Phase B (unlocked): git bundle checkout + shared symlinks + process/unit launch
            exec_cwd = slot_root / qrow["subdir"] if qrow["subdir"] else slot_root
            if qdict["use_slot"] and qdict["project_id"]:
                ext_slot_git = root / "slot_git" / f"{qdict['project_id']}-{slot_id}.git"
                populate_warm_slot_unlocked(
                    slot_root,
                    snapshot_path=qrow["snapshot_path"],
                    clean_slot=bool(qrow["clean_slot"]),
                    shared_links=json.loads(qrow["shared_links_json"] or "{}"),
                    git_dir=ext_slot_git,
                )
            assigned_uuids = [gpu_uuid_by_idx[g] for g in assigned_gpus if g in gpu_uuid_by_idx]
            launch_meta = launch_job(
                root,
                qrow,
                launcher=default_launcher,
                unit_name=unit_name,
                systemd_has_cpu=bool(systemd_info.get("has_cpu_controller", False)),
                slot_root=slot_root,
                exec_cwd=exec_cwd,
                pinned_cpus=pinned_cpus,
                assigned_gpus=assigned_gpus,
                assigned_gpu_uuids=assigned_uuids,
            )

            # Phase C (atomic guarded commit): launching -> running ONLY if not canceled mid-launch!
            conn.execute("BEGIN IMMEDIATE")
            cur_u = conn.execute(
                """
                UPDATE jobs
                SET state = 'running', pid = ?, pgid = ?, proc_start_time = ?,
                    log_path = ?, artifacts_dir = ?, started_at = ?
                WHERE job_id = ? AND state = 'launching' AND cancel_requested = 0
                """,
                (
                    launch_meta["pid"],
                    launch_meta["pgid"],
                    launch_meta["proc_start_time"],
                    launch_meta["log_path"],
                    launch_meta["artifacts_dir"],
                    now_ts(),
                    jid,
                ),
            )
            promoted = cur_u.rowcount > 0
            if promoted:
                gpu_tag = f", gpu={assigned_gpus}" if assigned_gpus else ""
                log_event(
                    conn,
                    "started",
                    f"{qrow['agent_name']} started {qrow['command_display'][:60]} "
                    f"({qrow['req_cpu']}c, {format_bytes(int(qrow['req_mem_bytes']))}{gpu_tag})",
                    agent_name=qrow["agent_name"],
                    job_id=jid,
                )
            else:
                # Save pid/pgid so cancellation stop can reach it cleanly!
                conn.execute(
                    "UPDATE jobs SET pid = ?, pgid = ?, proc_start_time = ?, log_path = ?, artifacts_dir = ? WHERE job_id = ?",
                    (
                        launch_meta["pid"],
                        launch_meta["pgid"],
                        launch_meta["proc_start_time"],
                        launch_meta["log_path"],
                        launch_meta["artifacts_dir"],
                        jid,
                    ),
                )
            conn.execute("COMMIT")

            updated_row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (jid,)).fetchone()
            if not promoted and updated_row:
                # Canceled mid-launch -> stop immediately!
                if stop_running_job(updated_row, cur_boot=cur_boot):
                    _finalize_job(
                        conn,
                        root,
                        jid,
                        final_state="canceled",
                        exit_code=130,
                        peak_mem_bytes=0,
                        error_detail="Canceled during launch",
                        event_msg=f"{qrow['agent_name']} job {jid[:8]} canceled during launch",
                        cur_boot=cur_boot,
                    )
                else:
                    conn.execute("UPDATE jobs SET state = 'stopping' WHERE job_id = ?", (jid,))
            elif updated_row:
                running_dicts.append(_row_to_job_dict(updated_row))
        except Exception as exc:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            cur_row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (jid,)).fetchone()
            stopped = True
            if cur_row and cur_row["state"] == "launching":
                stopped = stop_running_job(cur_row, cur_boot=cur_boot)
            if stopped:
                _finalize_job(
                    conn,
                    root,
                    jid,
                    final_state="failed",
                    exit_code=1,
                    peak_mem_bytes=0,
                    error_detail=f"Launch failed: {exc}",
                    event_msg=f"{qrow['agent_name']} job {jid[:8]} failed to launch: {exc}",
                    cur_boot=cur_boot,
                )
            else:
                conn.execute(
                    "UPDATE jobs SET state = 'stopping', cancel_requested = 1, cancel_requester = 'launch-failed', error_detail = ? WHERE job_id = ?",
                    (f"Launch failed: {exc}", jid),
                )

    active_cnt = conn.execute(
        "SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'launching', 'running', 'stopping')"
    ).fetchone()[0]
    return active_cnt > 0


def run_dispatcher(root: Path) -> int:
    lock_path = root / "dispatcher.lock"
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    if not flock_exclusive(fd, blocking=False):
        os.close(fd)
        return 0

    conn = open_db(root)
    my_hash = _worker_self_hash()
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('worker_hash', ?)", (my_hash,))
    systemd_info = detect_systemd_capabilities()
    cpu_groups = detect_cpu_groups()
    cur_boot = read_boot_id()
    reconcile_on_startup(conn, root, cur_boot=cur_boot)
    last_active = now_ts()

    stop_flag = [False]

    def _handle_term(_signum: int, _frame: Any) -> None:
        stop_flag[0] = True

    signal.signal(signal.SIGTERM, _handle_term)
    signal.signal(signal.SIGINT, _handle_term)

    needs_recheck = False
    try:
        while not stop_flag[0]:
            t0 = time.monotonic()
            # Self-retire if a newer worker version was deployed
            mrow = conn.execute("SELECT value FROM meta WHERE key = 'worker_hash'").fetchone()
            if mrow and mrow["value"] != my_hash:
                needs_recheck = True
                break
            try:
                has_active = dispatch_tick(
                    conn, root, systemd_info=systemd_info, cpu_groups=cpu_groups, cur_boot=cur_boot
                )
            except Exception as exc:
                sys.stderr.write(f"[caprun-dispatcher] tick error: {exc}\n")
                time.sleep(1.5)
                continue
            if has_active:
                last_active = now_ts()
            elif (now_ts() - last_active) >= DISPATCH_IDLE_GRACE_S:
                needs_recheck = True
                break
            dt = time.monotonic() - t0
            time.sleep(max(0.15, 1.0 - dt))
    finally:
        conn.close()
        funlock(fd)
        os.close(fd)

    # Close submit->idle-exit race: re-check active rows AFTER releasing lock
    if needs_recheck and not stop_flag[0]:
        conn2 = open_db(root)
        active = conn2.execute(
            "SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'launching', 'running', 'stopping')"
        ).fetchone()[0]
        conn2.close()
        if active > 0:
            ensure_dispatcher_running(root)
    return 0


# ---------------------------------------------------------------------------
# RPC Handlers
# ---------------------------------------------------------------------------


def _resolve_job_row(conn: sqlite3.Connection, raw_id: str) -> Tuple[Optional[sqlite3.Row], str]:
    jid = str(raw_id or "").strip().lower()
    if not JOB_ID_RE.fullmatch(jid):
        return (None, f"Invalid job_id {raw_id!r}: expected 6-12 hex characters")
    rows = conn.execute(
        "SELECT * FROM jobs WHERE job_id >= ? AND job_id < ? ORDER BY created_at DESC LIMIT 5",
        (jid, jid + "g"),
    ).fetchall()
    exact = [r for r in rows if r["job_id"] == jid]
    if exact:
        return (exact[0], "")
    if not rows:
        return (None, f"Job not found: {jid}")
    if len(rows) > 1:
        cands = ", ".join(r["job_id"][:10] for r in rows)
        return (None, f"Ambiguous job_id prefix {jid!r}; matches: {cands}")
    return (rows[0], "")


def read_tail_lines(path_str: str, max_lines: int = 30, *, raw: bool = False) -> List[str]:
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
        if not raw:
            data = _strip_terminal_controls(data)
        return data.splitlines()[-max_lines:]
    except OSError:
        return []


def build_job_summary(row: sqlite3.Row, *, tail_lines: int = 25) -> Dict[str, Any]:
    d = _row_to_job_dict(row, public=False)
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
        "project_name": d["project_name"],
        "git_branch": d["git_branch"],
        "git_commit": d["git_commit"],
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
    cpu_groups = detect_cpu_groups()
    total_cpu = sum(len(g) for g in cpu_groups) or (os.cpu_count() or 1)
    total_ram, avail_ram = read_host_memory()
    gpus, _ = read_nvidia_gpus()
    conn = open_db(root)
    budget = get_host_budget(conn, total_cpu, total_ram)
    shield_cfg = get_shield_config(conn)
    conn.close()
    shield_info = _detect_shield_enforcement()
    iso_runtimes = _detect_isolation_runtimes(use_cache=False)
    warnings: List[str] = []
    if sys.platform == "linux":
        if not sd["available"]:
            warnings.append(
                f"User systemd cgroup v2 unavailable ({sd['reason']}); "
                "falling back to soft POSIX launcher."
            )
        else:
            if not sd.get("has_cpu_controller"):
                warnings.append("cgroup v2 cpu controller not delegated; using sched_setaffinity without CPUQuota.")
            if sd["linger"] != "yes":
                warnings.append(
                    "loginctl linger is not enabled; SSH disconnect may kill running jobs. "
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
        "launcher": "systemd" if sd["available"] else ("windows" if IS_WINDOWS else "posix"),
        "enforcement": (
            "hard (cgroup v2)"
            if sd["available"]
            else ("hard (win32 job object)" if IS_WINDOWS else "soft (posix watchdog)")
        ),
        "shield": shield_info,
        "shield_config": shield_cfg,
        "isolation_runtimes": iso_runtimes,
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
    cpu_groups = detect_cpu_groups()
    total_cpu = sum(len(g) for g in cpu_groups) or (os.cpu_count() or 1)
    total_ram, _ = read_host_memory()
    gpus, _ = read_nvidia_gpus()
    conn = open_db(root)
    # Record current worker hash so older dispatchers retire cleanly
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('worker_hash', ?)", (_worker_self_hash(),))
    budget = get_host_budget(conn, total_cpu, total_ram)

    # Validate strict input types (prevents poison-pill rows!)
    raw_locks = req.get("locks") or []
    if not isinstance(raw_locks, list) or not all(isinstance(x, str) for x in raw_locks):
        conn.close()
        return {"ok": False, "error": "locks must be a list of strings"}
    raw_globs = req.get("artifacts_globs") or []
    if not isinstance(raw_globs, list) or not all(isinstance(x, str) for x in raw_globs):
        conn.close()
        return {"ok": False, "error": "artifacts_globs must be a list of strings"}
    if "command" not in req or not req["command"]:
        conn.close()
        return {"ok": False, "error": "missing required field: command"}

    use_slot = bool(req.get("use_slot"))
    project_id = str(req.get("project_id") or "")
    subdir = str(req.get("subdir") or "")
    try:
        subdir = validate_rel_subpath(subdir)
        if use_slot:
            if not project_id.strip():
                raise ValueError("use_slot=True requires a non-empty project_id")
            if not PROJECT_ID_RE.fullmatch(project_id):
                raise ValueError(f"Invalid project_id: {project_id!r}")
        req_cpu = max(1, int(req.get("cpu") or 1))
        req_mem = parse_bytes(req.get("mem")) if req.get("mem") is not None else DEFAULT_MEM_BYTES
        if req_mem == 0 and budget["max_mem_bytes"] > 0:
            req_mem = min(DEFAULT_MEM_BYTES, budget["max_mem_bytes"])
        req_gpu_count = max(0, int(req.get("gpu") or 0))
        req_gpu_mem = parse_bytes(req.get("gpu_mem"))
        req_gpu_indices = [int(x) for x in (req.get("gpu_indices") or [])]
        timeout_s = parse_duration(req.get("timeout", "1h"))
    except ValueError as exc:
        conn.close()
        return {"ok": False, "error": str(exc)}

    # Idempotency check if client supplied job_id
    client_jid = str(req.get("job_id") or "").strip().lower()
    if client_jid:
        if not re.fullmatch(r"[0-9a-f]{12}", client_jid):
            conn.close()
            return {"ok": False, "error": f"Invalid client job_id: {client_jid!r}"}
        existing = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (client_jid,)).fetchone()
        if existing:
            summary = build_job_summary(existing)
            conn.close()
            return {"ok": True, "detached": summary["state"] not in TERMINAL_STATES, "idempotent_hit": True, **summary}
        job_id = client_jid
    else:
        job_id = uuid.uuid4().hex[:12]

    # Validate hardware ceilings immediately (presets auto-clamp cleanly to host budget!)
    clamped_notes: List[str] = []
    if (req.get("clamp_to_budget") or req.get("clamp_cpu")) and req_cpu > budget["max_cpu"]:
        clamped_notes.append(f"CPU {req_cpu}c -> {budget['max_cpu']}c")
        req_cpu = budget["max_cpu"]
    if (
        (req.get("clamp_to_budget") or req.get("clamp_mem"))
        and req_mem > 0
        and budget["max_mem_bytes"] > 0
        and req_mem > budget["max_mem_bytes"]
    ):
        clamped_notes.append(f"RAM {format_bytes(req_mem)} -> {format_bytes(budget['max_mem_bytes'])}")
        req_mem = budget["max_mem_bytes"]
    if req_cpu > budget["max_cpu"]:
        conn.close()
        return {"ok": False, "error": f"Requested {req_cpu} CPUs exceeds target budget ({budget['max_cpu']} CPUs)."}
    if req_mem > 0 and budget["max_mem_bytes"] > 0 and req_mem > budget["max_mem_bytes"]:
        conn.close()
        return {
            "ok": False,
            "error": f"Requested RAM {format_bytes(req_mem)} exceeds target budget ({format_bytes(budget['max_mem_bytes'])}).",
        }
    if (req_gpu_count > 0 or req_gpu_mem > 0) and not gpus:
        conn.close()
        return {"ok": False, "error": "GPU requested, but target has no NVIDIA GPUs detected."}
    valid_gpu_ids = {int(g["index"]) for g in gpus}
    for gi in req_gpu_indices:
        if gi not in valid_gpu_ids:
            conn.close()
            return {"ok": False, "error": f"GPU index {gi} does not exist on target (available: {sorted(valid_gpu_ids)})."}
    if req_gpu_count > len(gpus):
        conn.close()
        return {"ok": False, "error": f"Requested {req_gpu_count} GPUs, target only has {len(gpus)}."}
    if req_gpu_indices and req_gpu_count > len(set(req_gpu_indices)):
        conn.close()
        return {
            "ok": False,
            "error": (
                f"Requested {req_gpu_count} GPUs, but only {len(set(req_gpu_indices))} unique gpu_indices "
                f"were specified ({sorted(set(req_gpu_indices))})."
            ),
        }
    if req_gpu_mem > 0 and gpus:
        max_single_vram = max(int(g["total_bytes"]) for g in gpus)
        if req_gpu_mem > max_single_vram:
            conn.close()
            return {
                "ok": False,
                "error": f"Requested GPU VRAM {format_bytes(req_gpu_mem)} exceeds largest GPU ({format_bytes(max_single_vram)}).",
            }

    sd = detect_systemd_capabilities()
    launcher = "systemd" if sd["available"] else ("windows" if IS_WINDOWS else "posix")
    if (
        launcher == "systemd"
        and sd.get("linger") == "no"
        and not req.get("allow_no_linger")
        and not req.get("is_local")
    ):
        conn.close()
        return {
            "ok": False,
            "error": (
                "Target Linux user has linger disabled (Linger=no); SSH disconnect will kill running jobs. "
                "Run `loginctl enable-linger $(whoami)` on the target host."
            ),
        }

    job_dir = root / "jobs" / job_id
    job_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    snapshot_path = str(req.get("snapshot_path") or "")
    try:
        if req.get("snapshot_b64"):
            ext = str(req.get("snapshot_ext") or ".bundle")
            if ext not in (".bundle", ".tar.gz", ".tar"):
                raise ValueError(f"Unsupported snapshot_ext: {ext!r}")
            snap_file = job_dir / f"snapshot{ext}"
            snap_file.write_bytes(base64.b64decode(req["snapshot_b64"]))
            _chmod_safe(snap_file, 0o600)
            snapshot_path = str(snap_file)
    except Exception as exc:
        _rmtree_safe(job_dir)
        conn.close()
        return {"ok": False, "error": f"Invalid snapshot payload: {exc}"}

    cmd_val = req["command"]
    raw_cmd_display = " ".join(shlex.quote(str(x)) for x in cmd_val) if isinstance(cmd_val, list) else str(cmd_val)
    cmd_display = _redact_security_text(raw_cmd_display, max_len=2000)

    agent_name = str(req.get("agent_name") or "human")
    agent_id = str(req.get("agent_id") or agent_name)
    owner_key = str(req.get("owner_key") or "").strip()
    if not owner_key:
        shutil.rmtree(job_dir, ignore_errors=True)
        conn.close()
        return {"ok": False, "error": "owner_key must be non-empty"}

    locks = list(raw_locks)
    shared_links = req.get("shared_links") or {}
    for sname, sspec in shared_links.items():
        if isinstance(sspec, dict) and str(sspec.get("mode", "ro")).lower() == "exclusive":
            lk = f"shared:{sname}"
            if lk not in locks:
                locks.append(lk)

    # Capture safe whitelisted base env from current process
    base_env = {k: os.environ[k] for k in SAFE_BASE_ENV_KEYS if k in os.environ}

    shield_cfg = get_shield_config(conn)
    nested_shielded = os.environ.get("CAPRUN_SHIELD") == "1"
    enforce_floor = bool(req.get("enforce_policy_floor", False)) or nested_shielded
    shield_enabled = bool(req["shield_enabled"]) if req.get("shield_enabled") is not None else bool(shield_cfg["enabled"])
    if enforce_floor and bool(shield_cfg["enabled"]):
        shield_enabled = True

    raw_net_pol = str(req.get("net_policy") or "").strip().lower()
    req_iso = str(req.get("isolate_mode") or "host").strip().lower()
    eff_iso, iso_err = _resolve_isolate_runtime(req_iso, net_policy=raw_net_pol)
    if iso_err:
        _rmtree_safe(job_dir)
        conn.close()
        return {"ok": False, "error": iso_err}
    req_img = str(req.get("container_image") or "").strip()
    if req_img and not _CONTAINER_IMAGE_RE.fullmatch(req_img):
        _rmtree_safe(job_dir)
        conn.close()
        return {"ok": False, "error": f"Invalid container image reference: {req_img!r}"}
    eff_img = req_img if eff_iso in ("docker", "podman") else ""

    if raw_net_pol in VALID_NET_POLICIES:
        net_policy = raw_net_pol
    elif eff_iso in ("docker", "podman", "bwrap"):
        # Strong isolation defaults to air-gapped (--net off) unless caller explicitly opens or allowlists network!
        net_policy = "off"
    else:
        net_policy = str(shield_cfg["net_policy"])

    if enforce_floor:
        # Monotonic DB policy floor: MCP agents or nested shielded jobs can NEVER weaken DB-configured net policy!
        _net_rank = {"open": 0, "monitor": 1, "allowlist": 2, "off": 3}
        db_net = str(shield_cfg["net_policy"])
        if _net_rank.get(net_policy, 1) < _net_rank.get(db_net, 1):
            net_policy = db_net

    # Prevent bind-mounting /, $HOME, or sensitive vault ancestors into docker/podman/bwrap /workspace:rw!
    raw_cwd_val = str(req["cwd"]) if "cwd" in req and req["cwd"] is not None else os.getcwd()
    if eff_iso in ("docker", "podman", "bwrap") and (not use_slot or not project_id.strip()) and raw_cwd_val.strip():
        unsafe_msg = _is_unsafe_isolated_mount(Path(raw_cwd_val), state_root_dir=root)
        if unsafe_msg:
            _rmtree_safe(job_dir)
            conn.close()
            return {"ok": False, "error": unsafe_msg}

    isolate_notice = ""
    if req_iso == "auto" and eff_iso == "host":
        isolate_notice = (
            "--isolate auto: no Docker/Podman/Bubblewrap runtime is currently ready; "
            "falling back to host-mode Security Shield (Seatbelt/Landlock + Egress Proxy)."
        )
    elif eff_iso in ("docker", "podman") and net_policy in ("allowlist", "monitor"):
        isolate_notice = (
            f"--isolate {eff_iso} with --net {net_policy} routes proxy-aware HTTP/HTTPS through caprun's DLP proxy "
            "on the default container bridge (use default `--net off` for a true kernel `--network none` air-gap)."
        )
    req_allow = req.get("net_allow_hosts") or []
    merged_allow: List[str] = []
    for h_item in list(shield_cfg["allow_hosts"]) + (list(req_allow) if isinstance(req_allow, list) else []):
        hs = str(h_item or "").strip().lower()
        if hs and hs not in merged_allow:
            merged_allow.append(hs)
    merged_allow = merged_allow[:128]
    strict_allowlist = (
        bool(req["strict_allowlist"])
        if req.get("strict_allowlist") is not None
        else bool(shield_cfg.get("strict_allowlist", False))
    )
    if enforce_floor and bool(shield_cfg.get("strict_allowlist", False)):
        strict_allowlist = True
    isolate_no_gpu = (
        bool(req["isolate_no_gpu"])
        if req.get("isolate_no_gpu") is not None
        else bool(shield_cfg.get("isolate_no_gpu", False))
    )
    if enforce_floor and bool(shield_cfg.get("isolate_no_gpu", False)):
        isolate_no_gpu = True
    raw_extra_deny = req.get("extra_deny_paths") or []
    extra_deny_paths = [str(p).strip() for p in raw_extra_deny if isinstance(p, str) and str(p).strip()][:32]

    # Write secrets BEFORE DB INSERT commit (cleaned up on rollback in except!) so dispatcher never races ahead
    env_secrets = req.get("env_secrets") or {}
    if env_secrets:
        _atomic_write_json(job_dir / "secrets_env.json", env_secrets, mode=0o600)

    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            """
            INSERT INTO jobs (
                job_id, agent_name, agent_id, owner_key, preset,
                command_json, command_display, cwd, subdir, project_id,
                project_name, git_branch, git_commit, git_dirty,
                use_slot, clean_slot, snapshot_path,
                shared_links_json, base_env_json, locks_json, setup_cmd, verify_import,
                artifacts_globs_json, req_cpu, req_mem_bytes, req_gpu_count,
                req_gpu_mem_bytes, req_gpu_indices_json, timeout_s, launcher,
                shield_enabled, net_policy, net_allow_hosts_json, extra_deny_paths_json,
                isolate_mode, container_image, strict_allowlist, isolate_no_gpu,
                state, created_at
            ) VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
                ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?,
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
                str(req["cwd"]) if "cwd" in req and req["cwd"] is not None else os.getcwd(),
                subdir,
                project_id,
                str(req.get("project_name") or ""),
                str(req.get("git_branch") or ""),
                str(req.get("git_commit") or ""),
                1 if req.get("git_dirty") else 0,
                1 if use_slot else 0,
                1 if req.get("clean_slot") else 0,
                snapshot_path,
                json.dumps(shared_links),
                json.dumps(base_env),
                json.dumps(locks),
                str(req.get("setup_cmd") or ""),
                str(req.get("verify_import") or ""),
                json.dumps(raw_globs),
                req_cpu,
                req_mem,
                req_gpu_count,
                req_gpu_mem,
                json.dumps(req_gpu_indices),
                timeout_s,
                launcher,
                1 if shield_enabled else 0,
                net_policy,
                json.dumps(merged_allow),
                json.dumps(extra_deny_paths),
                eff_iso,
                eff_img,
                1 if strict_allowlist else 0,
                1 if isolate_no_gpu else 0,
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
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        shutil.rmtree(job_dir, ignore_errors=True)
        conn.close()
        raise

    ensure_dispatcher_running(root)

    wait_s = float(req.get("wait_s", 0.0))
    clamp_str = ", ".join(clamped_notes)
    if wait_s > 0:
        deadline = time.monotonic() + wait_s
        last_ensure = time.monotonic()
        while time.monotonic() < deadline:
            row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if row and row["state"] in TERMINAL_STATES:
                summary = build_job_summary(row)
                conn.close()
                out_d: Dict[str, Any] = {"ok": True, "detached": False, **summary}
                if clamp_str:
                    out_d["clamped_notice"] = clamp_str
                if isolate_notice:
                    out_d["isolate_notice"] = isolate_notice
                return out_d
            if time.monotonic() - last_ensure > 3.0:
                ensure_dispatcher_running(root)
                last_ensure = time.monotonic()
            time.sleep(0.25)

    row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
    summary = build_job_summary(row)
    conn.close()
    out_d2: Dict[str, Any] = {"ok": True, "detached": summary["state"] not in TERMINAL_STATES, **summary}
    if clamp_str:
        out_d2["clamped_notice"] = clamp_str
    if isolate_notice:
        out_d2["isolate_notice"] = isolate_notice
    return out_d2


def action_wait(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    timeout_s = float(req.get("timeout_s", 120.0))
    conn = open_db(root)
    row, err = _resolve_job_row(conn, str(req.get("job_id") or ""))
    if not row:
        conn.close()
        return {"ok": False, "error": err}
    exact_id = row["job_id"]
    if row["state"] in ACTIVE_STATES:
        ensure_dispatcher_running(root)
    deadline = time.monotonic() + timeout_s
    last_ensure = time.monotonic()
    while True:
        row = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (exact_id,)).fetchone()
        if not row or row["state"] in TERMINAL_STATES or time.monotonic() >= deadline:
            break
        if time.monotonic() - last_ensure > 3.0:
            ensure_dispatcher_running(root)
            last_ensure = time.monotonic()
        time.sleep(0.3)
    summary = build_job_summary(row)
    conn.close()
    return {"ok": True, "completed": summary["state"] in TERMINAL_STATES, **summary}


def action_logs(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    offset = max(0, int(req.get("offset", 0)))
    max_bytes = min(262144, max(1024, int(req.get("max_bytes", 131072))))
    tail_lines = req.get("tail")
    conn = open_db(root)
    row, err = _resolve_job_row(conn, str(req.get("job_id") or ""))
    conn.close()
    if not row:
        return {"ok": False, "error": err}
    log_path = Path(row["log_path"]) if row["log_path"] else None
    chunk = ""
    next_offset = offset
    truncated = False
    if log_path and log_path.exists():
        raw_mode = bool(req.get("raw", False))
        size = log_path.stat().st_size
        if tail_lines is not None and offset == 0:
            lines = read_tail_lines(str(log_path), max_lines=int(tail_lines), raw=raw_mode)
            chunk = "\n".join(lines) + ("\n" if lines else "")
            if len(chunk.encode("utf-8")) > max_bytes:
                chunk = chunk.encode("utf-8")[-max_bytes:].decode("utf-8", errors="ignore")
                truncated = True
            next_offset = size
        else:
            start = min(offset, size)
            with open(log_path, "rb") as f:
                f.seek(start)
                data = f.read(max_bytes)
            # Avoid splitting multi-byte UTF-8 characters when more data follows
            if start + len(data) < size:
                truncated = True
                last_nl = data.rfind(b"\n")
                if last_nl > 0:
                    data = data[: last_nl + 1]
            chunk = data.decode("utf-8", errors="replace")
            if not raw_mode:
                chunk = _strip_terminal_controls(chunk)
            next_offset = start + len(data)
    return {
        "ok": True,
        "job_id": row["job_id"],
        "state": row["state"],
        "chunk": chunk,
        "next_offset": next_offset,
        "truncated": truncated,
    }


def action_cancel(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    requester_owner = str(req.get("owner_key") or "").strip()
    requester_name = str(req.get("agent_name") or "human")
    force = bool(req.get("force", False))
    if not force and not requester_owner:
        return {"ok": False, "error": "owner_key required to cancel a job"}

    conn = open_db(root)
    conn.execute("BEGIN IMMEDIATE")
    row, err = _resolve_job_row(conn, str(req.get("job_id") or ""))
    if not row:
        conn.execute("COMMIT")
        conn.close()
        return {"ok": False, "error": err}
    exact_id = row["job_id"]
    if row["state"] in TERMINAL_STATES:
        st = row["state"]
        conn.execute("COMMIT")
        conn.close()
        return {"ok": True, "job_id": exact_id, "state": st, "message": "Job already finished."}

    if not force and row["owner_key"] != requester_owner:
        owner_agent = row["agent_name"]
        conn.execute("COMMIT")
        conn.close()
        return {
            "ok": False,
            "error": (
                f"Ownership mismatch: job {exact_id[:8]} belongs to {owner_agent}. "
                "Agents may only cancel their own jobs."
            ),
        }

    # Queued job: atomic transition inside this transaction
    if row["state"] == "queued":
        cur = conn.execute(
            """
            UPDATE jobs
            SET state = 'canceled', exit_code = 130, wait_reason = '',
                error_detail = ?, finished_at = ?
            WHERE job_id = ? AND state = 'queued'
            """,
            (f"Canceled by {requester_name}", now_ts(), exact_id),
        )
        if cur.rowcount > 0:
            log_event(
                conn,
                "canceled",
                f"{row['agent_name']} job {exact_id[:8]} canceled by {requester_name}",
                agent_name=row["agent_name"],
                job_id=exact_id,
            )
            conn.execute("COMMIT")
            conn.close()
            _unlink_quiet(root / "jobs" / exact_id / "secrets_env.json")
            _unlink_quiet(root / "jobs" / exact_id / "snapshot.bundle")
            return {"ok": True, "job_id": exact_id, "state": "canceled"}

    # Live job (launching/running/stopping): delegate stop+finalize exclusively to dispatcher!
    # Do not overwrite an existing watchdog/timeout cancel_requester if already stopping.
    conn.execute(
        """
        UPDATE jobs
        SET cancel_requested = 1,
            cancel_requester = CASE WHEN cancel_requested = 0 THEN ? ELSE cancel_requester END
        WHERE job_id = ? AND state IN ('launching', 'running', 'stopping')
        """,
        (requester_name, exact_id),
    )
    conn.execute("COMMIT")
    ensure_dispatcher_running(root)

    # Wait briefly for dispatcher to confirm stop & finalize
    deadline = time.monotonic() + 4.0
    final_st = "stopping"
    while time.monotonic() < deadline:
        cur_row = conn.execute("SELECT state FROM jobs WHERE job_id = ?", (exact_id,)).fetchone()
        if cur_row:
            final_st = str(cur_row["state"])
            if final_st in TERMINAL_STATES:
                break
        time.sleep(0.2)
    conn.close()
    return {"ok": True, "job_id": exact_id, "state": final_st}


def build_status_snapshot(
    root: Path,
    *,
    limit: int = 25,
    cached_sd: Optional[Dict[str, Any]] = None,
    cached_cpu_total: Optional[int] = None,
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    conn = open_db(root)
    total_cpu = cached_cpu_total if cached_cpu_total is not None else (len(get_allowed_cpus()) or (os.cpu_count() or 1))
    total_ram, avail_ram = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    gpus, gpu_procs = read_nvidia_gpus()
    sd = cached_sd if cached_sd is not None else detect_systemd_capabilities()
    load1, load5, load15 = read_host_loadavg()
    prow = conn.execute("SELECT value FROM meta WHERE key = 'queue_paused'").fetchone()
    queue_paused = bool(prow and prow["value"] == "1")

    active_rows = conn.execute(
        """
        SELECT * FROM jobs
        WHERE state IN ('launching', 'running', 'stopping', 'queued')
        ORDER BY CASE state WHEN 'running' THEN 0 WHEN 'launching' THEN 1 WHEN 'stopping' THEN 2 ELSE 3 END,
                 created_at ASC
        """
    ).fetchall()
    recent_rows = conn.execute(
        "SELECT * FROM jobs WHERE state NOT IN ('launching', 'running', 'stopping', 'queued') ORDER BY finished_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    event_rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 40").fetchall()

    running_jobs = [_row_to_job_dict(r, public=True) for r in active_rows if r["state"] in LIVE_STATES]
    queued_jobs = [_row_to_job_dict(r, public=True) for r in active_rows if r["state"] == "queued"]
    recent_jobs = [_row_to_job_dict(r, public=True) for r in recent_rows]

    managed_pids: set = set()
    for r in active_rows:
        if r["state"] in LIVE_STATES:
            if r["pid"]:
                managed_pids.add(int(r["pid"]))
            if r["launcher"] == "systemd" and r["unit_name"]:
                managed_pids.update(read_cgroup_pids(read_unit_cgroup_path(r["unit_name"])))

    win_paused_map = _read_win_paused_map(conn)

    # Single shared process snapshot for BOTH coding agents and local LLM servers
    pre_snap = _snapshot_host_processes()
    detected_agents = detect_live_agents(
        managed_pids=managed_pids,
        custom_agents=custom_agents,
        pre_snap=pre_snap,
        win_paused_pids=win_paused_map,
    )
    agent_pids = {int(a["pid"]) for a in detected_agents} | managed_pids
    detected_llms = detect_live_llms(
        gpu_procs=gpu_procs,
        exclude_pids=agent_pids,
        pre_snap=pre_snap,
    )

    ram_by_agent: Dict[str, int] = {}
    cpu_by_agent: Dict[str, int] = {}
    for j in running_jobs:
        ag = j["agent_name"]
        ram_by_agent[ag] = ram_by_agent.get(ag, 0) + max(0, int(j["cur_mem_bytes"]))
        cpu_by_agent[ag] = cpu_by_agent.get(ag, 0) + max(1, int(j["req_cpu"]))

    # Combined live resource attribution (protected jobs + auto-detected live AI agents; zero double-count)
    live_ram_by_agent: Dict[str, int] = dict(ram_by_agent)
    live_cpu_by_agent: Dict[str, float] = {k: float(v) for k, v in cpu_by_agent.items()}
    for a in detected_agents:
        ag_raw = str(a.get("agent_name") or "agent")
        ag_key = "claude" if ag_raw == "claude-desktop" else ag_raw
        live_ram_by_agent[ag_key] = live_ram_by_agent.get(ag_key, 0) + max(0, int(a.get("rss_bytes") or 0))
        cores = max(0.0, float(a.get("cpu_pct") or 0.0) / 100.0)
        if cores > 0.0:
            live_cpu_by_agent[ag_key] = round(live_cpu_by_agent.get(ag_key, 0.0) + cores, 2)

    llm_ram_total = sum(max(0, int(m.get("rss_bytes") or 0)) for m in detected_llms)
    llm_vram_by_gpu: Dict[int, int] = {}
    for m in detected_llms:
        for mg in m.get("gpus") or []:
            gi = int(mg["index"])
            llm_vram_by_gpu[gi] = llm_vram_by_gpu.get(gi, 0) + max(0, int(mg["vram_bytes"]))

    managed_ram = sum(ram_by_agent.values())
    used_ram = max(0, total_ram - avail_ram)
    external_ram = max(0, used_ram - managed_ram)
    live_agents_ram = sum(live_ram_by_agent.values())
    live_external_ram = max(0, used_ram - live_agents_ram - llm_ram_total)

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
        llm_v = min(max(0, int(g["used_bytes"]) - managed_v), llm_vram_by_gpu.get(gidx, 0))
        ext_v = max(0, int(g["used_bytes"]) - managed_v - llm_v)
        gpu_views.append({**g, "by_agent_bytes": by_agent, "llm_vram_bytes": llm_v, "external_bytes": ext_v})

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

    live_sec_alerts = detect_live_security_alerts(root, conn, detected_agents, pre_snap)
    shield_cfg = get_shield_config(conn)
    guard_cfg = get_guard_config(conn, root=root)
    guard_snap = scan_agent_usage_and_loops(root, conn, guard_cfg, detected_agents, pre_snap)
    # Exclude passive API-cost-cap notices from the Security Shield feed/counters so credential/exfil logs stay clean!
    sec_rows = conn.execute(
        "SELECT * FROM security_events WHERE category != 'cost_cap' ORDER BY id DESC LIMIT 40"
    ).fetchall()
    sec_events = [
        {
            "id": int(sr["id"]),
            "ts": float(sr["ts"]),
            "severity": sr["severity"],
            "category": sr["category"],
            "action": sr["action"],
            "source": sr["source"],
            "agent_name": sr["agent_name"],
            "job_id": sr["job_id"],
            "pid": sr["pid"],
            "process_name": sr["process_name"],
            "cmdline": sr["cmdline"],
            "target": sr["target"],
            "detail": sr["detail"],
        }
        for sr in sec_rows
    ]
    blocked_cnt = int(
        conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE action = 'blocked' AND category != 'cost_cap'"
        ).fetchone()[0]
    )
    alert_cnt = int(
        conn.execute(
            "SELECT COUNT(*) FROM security_events WHERE action = 'detected' AND category != 'cost_cap'"
        ).fetchone()[0]
    )
    conn.close()

    return {
        "ok": True,
        "ts": now_ts(),
        "host": {
            "hostname": socket.gethostname(),
            "os": sys.platform,
            "launcher": "systemd" if sd["available"] else ("windows" if IS_WINDOWS else "posix"),
            "enforcement": (
                "hard (cgroup v2)"
                if sd["available"]
                else ("hard (win32 job object)" if IS_WINDOWS else "soft (posix)")
            ),
            "queue_paused": queue_paused,
            "cpu_total": total_cpu,
            "cpu_budget": budget["max_cpu"],
            "cpu_by_agent": cpu_by_agent,
            "live_cpu_by_agent": live_cpu_by_agent,
            "loadavg": [round(load1, 2), round(load5, 2), round(load15, 2)],
            "ram_total_bytes": total_ram,
            "ram_available_bytes": avail_ram,
            "ram_budget_bytes": budget["max_mem_bytes"],
            "ram_reserve_bytes": budget["ram_reserve_bytes"],
            "ram_by_agent_bytes": ram_by_agent,
            "ram_external_bytes": external_ram,
            "live_ram_by_agent_bytes": live_ram_by_agent,
            "live_llm_ram_bytes": llm_ram_total,
            "live_ram_external_bytes": live_external_ram,
            "gpus": gpu_views,
        },
        "detected_agents": detected_agents,
        "detected_llms": detected_llms,
        "running": running_jobs,
        "queued": queued_jobs,
        "recent": recent_jobs,
        "events": events,
        "security": {
            "enforcement": _detect_shield_enforcement(),
            "isolation_runtimes": _detect_isolation_runtimes(use_cache=True),
            "default_shield": bool(shield_cfg["enabled"]),
            "default_net_policy": str(shield_cfg["net_policy"]),
            "allow_hosts": list(shield_cfg["allow_hosts"]),
            "strict_allowlist": bool(shield_cfg.get("strict_allowlist", False)),
            "isolate_no_gpu": bool(shield_cfg.get("isolate_no_gpu", False)),
            "blocked_count": blocked_cnt,
            "alert_count": alert_cnt,
            "live_alerts": live_sec_alerts,
            "events": sec_events,
        },
        "guard": guard_snap,
    }


def action_status(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    if req.get("ensure_dispatch"):
        conn = open_db(root)
        active = conn.execute(
            "SELECT COUNT(*) FROM jobs WHERE state IN ('queued', 'launching', 'running', 'stopping')"
        ).fetchone()[0]
        conn.close()
        if active > 0:
            ensure_dispatcher_running(root)
    custom = req.get("custom_agents") if isinstance(req.get("custom_agents"), list) else None
    return build_status_snapshot(root, limit=int(req.get("limit", 25)), custom_agents=custom)


def action_stream(root: Path, req: Dict[str, Any]) -> None:
    interval = max(0.5, float(req.get("interval_s", 1.0)))
    limit = int(req.get("limit", 25))
    custom = req.get("custom_agents") if isinstance(req.get("custom_agents"), list) else None
    cached_sd = detect_systemd_capabilities()
    cached_cpu = len(get_allowed_cpus()) or (os.cpu_count() or 1)
    try:
        while True:
            t0 = time.monotonic()
            snap = build_status_snapshot(
                root,
                limit=limit,
                cached_sd=cached_sd,
                cached_cpu_total=cached_cpu,
                custom_agents=custom,
            )
            sys.stdout.buffer.write((json.dumps(snap, ensure_ascii=True) + "\n").encode("ascii"))
            sys.stdout.buffer.flush()
            dt = time.monotonic() - t0
            time.sleep(max(0.2, interval - dt))
    except (BrokenPipeError, KeyboardInterrupt):
        return


def action_tar_artifacts(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    row, err = _resolve_job_row(conn, str(req.get("job_id") or ""))
    conn.close()
    if not row:
        return {"ok": False, "error": err}
    adir = Path(row["artifacts_dir"]) if row["artifacts_dir"] else None
    if not adir or not adir.exists():
        return {"ok": True, "job_id": row["job_id"], "files": [], "tar_b64": ""}
    files = [
        str(p.relative_to(adir))
        for p in sorted(adir.rglob("*"))
        if p.is_file() and not p.is_symlink() and is_within(p, adir)
    ]
    if not files:
        return {"ok": True, "job_id": row["job_id"], "files": [], "tar_b64": ""}
    total_sz = sum((adir / rel).stat().st_size for rel in files)
    if total_sz > MAX_PULL_TAR_BYTES:
        return {
            "ok": False,
            "error": (
                f"Artifacts total {format_bytes(total_sz)} exceeds inline pull cap "
                f"({format_bytes(MAX_PULL_TAR_BYTES)}). Copy directly from {adir}."
            ),
        }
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
    try:
        max_cpu = int(req["max_cpu"]) if req.get("max_cpu") is not None else None
        max_mem = parse_bytes(req["max_mem"]) if req.get("max_mem") is not None else None
        reserve = parse_bytes(req["ram_reserve"]) if req.get("ram_reserve") is not None else None
        max_slots = int(req["max_slots"]) if req.get("max_slots") is not None else None
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid budget parameter: {exc}"}
    conn = open_db(root)
    try:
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
        total_cpu = len(get_allowed_cpus()) or (os.cpu_count() or 1)
        total_ram, _ = read_host_memory()
        budget = get_host_budget(conn, total_cpu, total_ram)
    finally:
        conn.close()
    return {"ok": True, "budget": budget}


def action_gc(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    days = max(0.0, float(req.get("days", 7.0)))
    clean_slots = bool(req.get("clean_slots", False))
    cutoff = now_ts() - (days * 86400.0)
    conn = open_db(root)
    try:
        old_rows = conn.execute(
            "SELECT job_id FROM jobs WHERE state NOT IN ('queued','launching','running','stopping') AND COALESCE(finished_at, created_at) < ?",
            (cutoff,),
        ).fetchall()
        removed_jobs = 0
        for r in old_rows:
            jid = r["job_id"]
            _rmtree_safe(root / "jobs" / jid)
            conn.execute("DELETE FROM jobs WHERE job_id = ?", (jid,))
            removed_jobs += 1
        removed_slots = 0
        tombstones: List[Path] = []
        if clean_slots:
            # Atomically claim idle slots AND tombstone-rename directories inside BEGIN IMMEDIATE
            # so a concurrent new job claiming MAX(slot_id)+1 NEVER collides with _rmtree_safe!
            conn.execute("BEGIN IMMEDIATE")
            try:
                idle_slots = conn.execute("SELECT project_id, slot_id, path FROM slots WHERE status = 'idle'").fetchall()
                for s in idle_slots:
                    cur = conn.execute(
                        "DELETE FROM slots WHERE project_id = ? AND slot_id = ? AND status = 'idle'",
                        (s["project_id"], s["slot_id"]),
                    )
                    if cur.rowcount > 0:
                        sp = Path(s["path"])
                        for cand in (
                            sp,
                            sp.parent / f".{sp.name}.git",
                            root / "slot_git" / f"{s['project_id']}-{s['slot_id']}.git",
                        ):
                            if cand.exists():
                                tomb = cand.parent / f".gc-trash-{uuid.uuid4().hex[:10]}"
                                try:
                                    os.replace(str(cand), str(tomb))
                                    tombstones.append(tomb)
                                except OSError:
                                    tombstones.append(cand)
                        removed_slots += 1
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
    finally:
        conn.close()
    for tp in tombstones:
        _rmtree_safe(tp)
    return {"ok": True, "removed_jobs": removed_jobs, "removed_slots": removed_slots}


# ---------------------------------------------------------------------------
# Entry Point
# ---------------------------------------------------------------------------


def action_set_queue_paused(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    paused = bool(req.get("paused", False))
    conn = open_db(root)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('queue_paused', ?)", ("1" if paused else "0",))
        log_event(
            conn,
            "queue_paused" if paused else "queue_resumed",
            "Queue paused by human (new jobs will wait; active jobs continue)" if paused else "Queue resumed by human",
            agent_name="human-ui",
        )
        active_cnt = conn.execute("SELECT COUNT(*) FROM jobs WHERE state IN ('queued','launching','running','stopping')").fetchone()[0]
        conn.execute("COMMIT")
    finally:
        conn.close()
    if not paused and active_cnt > 0:
        ensure_dispatcher_running(root)
    return {"ok": True, "queue_paused": paused}


def action_retry_job(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    """Re-submit a finished job with boosted RAM cap (e.g. 2x or suggested memory)."""
    conn = open_db(root)
    row, err = _resolve_job_row(conn, str(req.get("job_id") or ""))
    if not row:
        conn.close()
        return {"ok": False, "error": err}
    if row["state"] not in TERMINAL_STATES:
        conn.close()
        return {"ok": False, "error": f"Job {row['job_id']} is still active ({row['state']})"}

    use_slot = bool(int(row["use_slot"] or 0))
    orig_snap = str(row["snapshot_path"] or "")
    new_job_id = uuid.uuid4().hex[:12]
    copied_snap = ""
    if use_slot:
        # Never fall back to running in-place in user's live working tree! Preserve warm-slot isolation.
        if not orig_snap or not Path(orig_snap).is_file():
            conn.close()
            return {
                "ok": False,
                "error": "Snapshot bundle for this job was already cleaned; re-run from your repo with --mem.",
            }
        new_jdir = root / "jobs" / new_job_id
        new_jdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dest_snap = new_jdir / Path(orig_snap).name
        shutil.copy2(orig_snap, dest_snap)
        _chmod_safe(dest_snap, 0o600)
        copied_snap = str(dest_snap)

    total_cpu = len(get_allowed_cpus()) or (os.cpu_count() or 1)
    total_ram, _ = read_host_memory()
    budget = get_host_budget(conn, total_cpu, total_ram)
    conn.close()

    old_mem = int(row["req_mem_bytes"] or DEFAULT_MEM_BYTES)
    peak_mem = int(row["peak_mem_bytes"] or 0)
    mult = max(1.0, min(8.0, float(req.get("mem_multiplier", 2.0))))
    if req.get("mem"):
        new_mem = parse_bytes(req["mem"])
    else:
        # Pick generous enough cap to clear observed peak (at least max(old*mult, peak*1.5))
        raw_target = max(int(old_mem * mult), int(peak_mem * 1.5))
        step = 128 * 1024 * 1024
        new_mem = max(step, ((raw_target + step - 1) // step) * step)
        if budget["max_mem_bytes"] > 0:
            new_mem = min(new_mem, int(budget["max_mem_bytes"]))

    sub_req: Dict[str, Any] = {
        "job_id": new_job_id,
        "command": json.loads(row["command_json"]),
        "cwd": str(row["cwd"] or ""),
        "subdir": str(row["subdir"] or "") if use_slot else "",
        "project_id": str(row["project_id"] or "") if use_slot else "",
        "project_name": str(row["project_name"] or ""),
        "git_branch": str(row["git_branch"] or ""),
        "git_commit": str(row["git_commit"] or ""),
        "git_dirty": bool(row["git_dirty"]),
        "use_slot": use_slot,
        "snapshot_path": copied_snap,
        "shared_links": json.loads(row["shared_links_json"] or "{}") if use_slot else {},
        "locks": json.loads(row["locks_json"] or "[]"),
        "setup_cmd": str(row["setup_cmd"] or ""),
        "verify_import": str(row["verify_import"] or ""),
        "artifacts_globs": json.loads(row["artifacts_globs_json"] or "[]"),
        "cpu": int(row["req_cpu"] or 1),
        "mem": new_mem,
        "gpu": int(row["req_gpu_count"] or 0),
        "gpu_mem": int(row["req_gpu_mem_bytes"] or 0),
        "gpu_indices": json.loads(row["req_gpu_indices_json"] or "[]"),
        "timeout": int(row["timeout_s"] or 3600),
        "preset": str(row["preset"] or ""),
        "shield_enabled": bool(int(row["shield_enabled"])) if "shield_enabled" in row.keys() else True,
        "net_policy": str(row["net_policy"] or "monitor") if "net_policy" in row.keys() else "monitor",
        "net_allow_hosts": json.loads(row["net_allow_hosts_json"] or "[]") if "net_allow_hosts_json" in row.keys() else [],
        "extra_deny_paths": json.loads(row["extra_deny_paths_json"] or "[]") if "extra_deny_paths_json" in row.keys() else [],
        "isolate_mode": str(row["isolate_mode"] or "host") if "isolate_mode" in row.keys() else "host",
        "container_image": str(row["container_image"] or "") if "container_image" in row.keys() else "",
        "strict_allowlist": bool(int(row["strict_allowlist"])) if "strict_allowlist" in row.keys() else False,
        "isolate_no_gpu": bool(int(row["isolate_no_gpu"])) if "isolate_no_gpu" in row.keys() else False,
        "wait_s": 0,
        "allow_no_linger": True,
        "agent_name": str(row["agent_name"] or "human"),
        "agent_id": str(row["agent_id"] or "human"),
        "owner_key": str(row["owner_key"] or "ui:retry"),
    }
    res = action_submit(root, sub_req)
    if res.get("ok"):
        res["new_mem_bytes"] = new_mem
    elif copied_snap:
        _rmtree_safe(root / "jobs" / new_job_id)
    return res


def _win_suspend_or_resume(pid: int, *, suspend: bool) -> bool:
    if not IS_WINDOWS or pid <= 0:
        return False
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        fn = ntdll.NtSuspendProcess if suspend else ntdll.NtResumeProcess
        fn.restype = ctypes.c_long
        fn.argtypes = [wintypes.HANDLE]
        h = k32.OpenProcess(0x0800, False, int(pid))  # PROCESS_SUSPEND_RESUME
        if not h:
            return False
        try:
            return int(fn(h)) == 0
        finally:
            k32.CloseHandle(h)
    except Exception:
        return False


def _self_ancestor_pids(procs: Dict[int, Dict[str, Any]]) -> set:
    out = {os.getpid()}
    cur = os.getppid()
    for _ in range(32):
        if cur <= 1 or cur in out:
            break
        out.add(cur)
        info = procs.get(cur)
        if not info:
            break
        nxt = int(info.get("ppid") or 0)
        if nxt == cur:
            break
        cur = nxt
    return out


_UNSAFE_CUSTOM_PATTERNS = frozenset(
    {
        "init",
        "systemd",
        "launchd",
        "sshd",
        "login",
        "sh",
        "bash",
        "zsh",
        "fish",
        "cmd",
        "powershell",
        "pwsh",
        "python",
        "python3",
        "node",
        "nodejs",
        "windowserver",
        "finder",
        "explorer",
        "svchost",
        "lsass",
        "csrss",
        "wininit",
        "ollama",
        "basalt",
        "llama-server",
        "omlx-server",
        "vllm",
        "sglang",
    }
)


def _sanitize_custom_agents(raw: Any) -> Optional[List[Dict[str, str]]]:
    if not isinstance(raw, list):
        return None
    out: List[Dict[str, str]] = []
    for item in raw[:32]:
        if not isinstance(item, dict):
            continue
        pat = str(item.get("match") or "").strip().lower()
        key = str(item.get("key") or pat).strip().lower()
        label = str(item.get("label") or key).strip()
        if len(pat) < 3 or pat in _UNSAFE_CUSTOM_PATTERNS:
            continue
        out.append({"key": key, "match": pat, "label": label, "kind": str(item.get("kind") or "cli")})
    return out or None


def _pid_owned_by_current_user(pid: int) -> bool:
    if IS_WINDOWS:
        return True
    my_uid = os.getuid()
    if sys.platform == "linux":
        try:
            return os.stat(f"/proc/{pid}").st_uid == my_uid
        except OSError:
            return False
    rc, out, _ = _run_cmd(["ps", "-o", "uid=", "-p", str(pid)], env=_c_locale_env(), timeout=2.0)
    return rc == 0 and out.strip().isdigit() and int(out.strip()) == my_uid


def action_control_agent(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    """Safely control a verified live AI coding agent (pause/resume/stop_child/terminate).

    Safety invariants:
    - Refuses pid <= 1, self, or any ancestor of caprun.
    - Refuses any process not owned by the current OS user or classified as a local LLM server.
    - Re-verifies target pid is currently classified as a live coding agent (with sanitized custom rules).
    - Re-verifies proc_start_time when supplied (immune to PID reuse).
    - For `stop_child`, verifies child_pid is a live descendant of target pid and not a shell/caprun.
    """
    op = str(req.get("op") or "").strip().lower()
    if op not in ("pause", "resume", "stop_child", "terminate"):
        return {"ok": False, "error": f"Unsupported op: {op!r}"}
    try:
        pid = int(req.get("pid") or 0)
    except (TypeError, ValueError):
        return {"ok": False, "error": "Invalid pid"}
    if pid <= 1:
        return {"ok": False, "error": "Invalid target PID"}

    expected_start = str(req.get("proc_start_time") or "").strip()
    custom = _sanitize_custom_agents(req.get("custom_agents"))

    procs, children = _snapshot_host_processes()
    protected_self = _self_ancestor_pids(procs)
    if pid in protected_self:
        return {"ok": False, "error": "Refusing to control caprun or its ancestor process"}
    if not _pid_owned_by_current_user(pid):
        return {"ok": False, "error": f"Refusing to control PID {pid} owned by another user"}
    pinfo = procs.get(pid)
    if pinfo and _classify_llm_proc(pinfo["comm"], pinfo["args"]) is not None:
        return {"ok": False, "error": f"Refusing to control local LLM server PID {pid}"}

    # Re-verify PID is currently a live detected AI agent!
    detected = detect_live_agents(custom_agents=custom, pre_snap=(procs, children))
    target_agent = next((a for a in detected if int(a["pid"]) == pid), None)
    if target_agent is None:
        return {"ok": False, "error": f"PID {pid} is not a recognized live AI coding agent"}

    cur_start = read_proc_start_time(pid)
    if expected_start and (not cur_start or cur_start != expected_start):
        return {"ok": False, "error": f"PID {pid} start time changed or unverifiable (process exited/reused)"}

    only_if_idle = bool(req.get("only_if_idle", False))
    if only_if_idle and str(target_agent.get("activity") or "") != "idle":
        return {
            "ok": False,
            "error": f"Refusing idle cleanup: PID {pid} is currently {target_agent.get('activity') or 'active'}",
        }

    # Build subtree strictly under this agent (without crossing into nested agents or caprun)
    other_agent_pids = {int(a["pid"]) for a in detected if int(a["pid"]) != pid}
    subtree: List[int] = []
    stack = [pid]
    seen = set()
    while stack:
        cur = stack.pop()
        if cur in seen or cur not in procs or cur in protected_self:
            continue
        if cur != pid and cur in other_agent_pids:
            continue
        seen.add(cur)
        subtree.append(cur)
        for ch in children.get(cur, ()):
            if ch not in seen:
                stack.append(ch)

    label = str(target_agent.get("display_name") or target_agent.get("agent_name") or f"PID {pid}")
    agent_key = str(target_agent.get("agent_name") or "agent")

    if op in ("pause", "resume"):
        is_pause = op == "pause"
        targets_to_signal = list(subtree)
        # POSIX TTY safety: SIGSTOPing an interactive shell-owned TUI causes the shell to reclaim
        # the foreground TTY, so SIGCONT immediately re-stops on SIGTTIN/SIGTTOU!
        if not IS_WINDOWS and target_agent.get("tty"):
            ppid_i = int((procs.get(pid) or {}).get("ppid") or 0)
            p_comm = str((procs.get(ppid_i) or {}).get("comm") or "")
            if _strip_exe_name(p_comm) in _SHELL_EXES:
                desc_only = [tp for tp in subtree if tp != pid]
                if is_pause:
                    if only_if_idle:
                        return {
                            "ok": False,
                            "error": (
                                f"Cannot safely pause idle interactive {label} in a TTY shell "
                                "(shell would reclaim foreground TTY); use Focus or End instead."
                            ),
                        }
                    if desc_only:
                        targets_to_signal = desc_only
                    else:
                        return {
                            "ok": False,
                            "error": (
                                f"Cannot safely pause idle interactive {label} in a TTY shell "
                                "(shell would reclaim foreground TTY); use Focus or End instead."
                            ),
                        }
        changed = 0
        for tp in targets_to_signal:
            if IS_WINDOWS:
                if _win_suspend_or_resume(tp, suspend=is_pause):
                    changed += 1
            else:
                try:
                    os.kill(tp, signal.SIGSTOP if is_pause else signal.SIGCONT)
                    changed += 1
                except (ProcessLookupError, PermissionError):
                    pass
        if changed == 0:
            return {"ok": False, "error": f"Could not {op} {label} (PID {pid}) — permission denied or exited"}
        conn = open_db(root)
        if IS_WINDOWS:
            pmap = _read_win_paused_map(conn)
            if is_pause:
                pmap[str(pid)] = cur_start or ""
            else:
                pmap.pop(str(pid), None)
            _write_win_paused_map(conn, pmap)
        log_event(
            conn,
            "agent_paused" if is_pause else "agent_resumed",
            f"{'Paused' if is_pause else 'Resumed'} {label} (PID {pid}, {changed} proc(s))",
            agent_name=agent_key,
        )
        conn.close()
        return {"ok": True, "op": op, "pid": pid, "affected": changed}

    if op == "stop_child":
        try:
            child_pid = int(req.get("child_pid") or target_agent.get("active_child_pid") or 0)
        except (TypeError, ValueError):
            return {"ok": False, "error": "Invalid child_pid"}
        if child_pid <= 1 or child_pid == pid or child_pid not in subtree or child_pid in protected_self:
            return {"ok": False, "error": f"Child PID {child_pid} is no longer an active task under {label}"}
        c_tree: List[int] = []
        c_stack = [child_pid]
        c_seen = set()
        while c_stack:
            c = c_stack.pop()
            if c in c_seen or c not in procs or c in protected_self:
                continue
            c_seen.add(c)
            c_tree.append(c)
            for ch in children.get(c, ()):
                if ch not in c_seen:
                    c_stack.append(ch)
        for cp in reversed(c_tree):
            if IS_WINDOWS:
                _win_terminate_pid(cp)
            else:
                try:
                    os.kill(cp, signal.SIGTERM)
                except (ProcessLookupError, PermissionError):
                    pass
        conn = open_db(root)
        log_event(
            conn,
            "child_stopped",
            f"Stopped child task (PID {child_pid}) under {label} (agent kept alive)",
            agent_name=agent_key,
        )
        conn.close()
        return {"ok": True, "op": op, "pid": pid, "child_pid": child_pid}

    # op == "terminate": cleanly terminate agent subtree (SIGTERM on POSIX, TerminateProcess on Windows)
    # First resume if paused so SIGTERM is delivered immediately
    for tp in reversed(subtree):
        if IS_WINDOWS:
            _win_terminate_pid(tp)
        else:
            try:
                os.kill(tp, signal.SIGCONT)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                os.kill(tp, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
    conn = open_db(root)
    if IS_WINDOWS:
        pmap = _read_win_paused_map(conn)
        if str(pid) in pmap:
            pmap.pop(str(pid), None)
            _write_win_paused_map(conn, pmap)
    log_event(
        conn,
        "agent_terminated",
        f"Terminated {label} (PID {pid}) by human control",
        agent_name=agent_key,
    )
    conn.close()
    return {"ok": True, "op": op, "pid": pid}


_LAUNCH_AGENT_SPECS: Tuple[Tuple[str, str, str], ...] = (
    ("claude", "Claude Code", "claude"),
    ("codex", "Codex", "codex"),
    ("gemini", "Gemini CLI", "gemini"),
    ("hermes", "Hermes", "hermes"),
    ("openclaw", "OpenClaw", "openclaw"),
    ("pi", "Pi", "pi"),
    ("grok", "Grok CLI", "grok"),
    ("opencode", "OpenCode", "opencode"),
    ("aider", "Aider", "aider"),
    ("goose", "Goose", "goose"),
    ("amp", "Amp", "amp"),
    ("qwen", "Qwen Code", "qwen"),
    ("shell", "Terminal Shell", ""),
)


def _worker_search_path() -> str:
    cur = os.environ.get("PATH") or ""
    home = str(Path.home())
    if IS_WINDOWS:
        extras = [
            os.path.join(home, ".local", "bin"),
            os.path.join(os.environ.get("APPDATA") or "", "npm"),
        ]
    else:
        extras = [
            f"{home}/.local/bin",
            f"{home}/.local/node/bin",
            f"{home}/.npm-global/bin",
            f"{home}/.volta/bin",
            f"{home}/.bun/bin",
            f"{home}/.cargo/bin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
        ]
    parts = [p for p in cur.split(os.pathsep) if p]
    for ex in extras:
        if ex and ex not in parts and os.path.isdir(ex):
            parts.insert(0, ex)
    return os.pathsep.join(parts)


def action_probe_launch(_root: Path, _req: Dict[str, Any]) -> Dict[str, Any]:
    """List allowlisted coding agents installed on this host + home directory."""
    spath = _worker_search_path()
    agents: List[Dict[str, Any]] = []
    for key, label, exe in _LAUNCH_AGENT_SPECS:
        installed = True if not exe else bool(shutil.which(exe, path=spath))
        agents.append({"key": key, "label": label, "exe": exe, "installed": installed})
    quick_roots: List[str] = [str(Path.home())]
    if not IS_WINDOWS:
        for cand in ("/data/work", "/data"):
            if os.path.isdir(cand) and os.access(cand, os.R_OK | os.X_OK):
                quick_roots.append(cand)
    return {
        "ok": True,
        "os": sys.platform,
        "home_dir": str(Path.home()),
        "quick_roots": quick_roots,
        "agents": agents,
    }


def action_list_dirs(_root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only subdirectory listing for picking a project folder on local or remote hosts."""
    raw = str(req.get("path") or "").strip() or str(Path.home())
    if IS_WINDOWS and raw == "__DRIVES__":
        drives = []
        for ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            dp = f"{ch}:\\"
            if os.path.isdir(dp):
                drives.append({"name": dp, "path": dp})
        return {"ok": True, "path": "__DRIVES__", "parent": "", "dirs": drives, "truncated": False}
    try:
        cur = Path(raw).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid path: {exc}"}
    if not cur.is_dir():
        return {"ok": False, "error": f"Folder does not exist: {cur}"}
    dirs: List[Dict[str, str]] = []
    truncated = False
    try:
        entries = sorted(cur.iterdir(), key=lambda p: p.name.lower())
        for ent in entries:
            if ent.name.startswith("."):
                continue
            try:
                if ent.is_dir():
                    if len(dirs) >= 80:
                        truncated = True
                        break
                    dirs.append({"name": ent.name, "path": str(ent)})
            except OSError:
                continue
    except OSError as exc:
        return {"ok": False, "error": f"Cannot read folder: {exc}"}
    if cur.parent != cur:
        parent = str(cur.parent)
    elif IS_WINDOWS:
        parent = "__DRIVES__"
    else:
        parent = ""
    return {"ok": True, "path": str(cur), "parent": parent, "dirs": dirs, "truncated": truncated}


def action_security_events(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    limit = min(200, max(1, int(req.get("limit") or 50)))
    conn = open_db(root)
    _ingest_hook_security_events(root, conn)
    rows = conn.execute("SELECT * FROM security_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    shield_cfg = get_shield_config(conn)
    conn.close()
    events = [
        {
            "id": int(r["id"]),
            "ts": float(r["ts"]),
            "severity": r["severity"],
            "category": r["category"],
            "action": r["action"],
            "source": r["source"],
            "agent_name": r["agent_name"],
            "job_id": r["job_id"],
            "pid": r["pid"],
            "process_name": r["process_name"],
            "cmdline": r["cmdline"],
            "target": r["target"],
            "detail": r["detail"],
        }
        for r in rows
    ]
    return {
        "ok": True,
        "enforcement": _detect_shield_enforcement(),
        "config": shield_cfg,
        "events": events,
    }


def action_clear_security_events(root: Path, _req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cur = conn.execute("DELETE FROM security_events")
        removed = cur.rowcount
        conn.execute("COMMIT")
    finally:
        conn.close()
    _LIVE_SEC_LOGGED.clear()
    return {"ok": True, "removed": max(0, int(removed))}


def action_set_shield_config(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    conn.execute("BEGIN IMMEDIATE")
    try:
        if "enabled" in req and req["enabled"] is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('shield_enabled', ?)",
                ("1" if bool(req["enabled"]) else "0",),
            )
        if "net_policy" in req and req["net_policy"] is not None:
            pol = str(req["net_policy"]).strip().lower()
            if pol not in VALID_NET_POLICIES:
                conn.execute("ROLLBACK")
                conn.close()
                return {"ok": False, "error": f"Invalid net_policy {pol!r}; expected one of {sorted(VALID_NET_POLICIES)}"}
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('shield_net_policy', ?)", (pol,))
        if "allow_hosts" in req and req["allow_hosts"] is not None:
            raw_ah = req["allow_hosts"]
            if not isinstance(raw_ah, list):
                conn.execute("ROLLBACK")
                conn.close()
                return {"ok": False, "error": "allow_hosts must be a list of hostnames"}
            clean_ah: List[str] = []
            for item in raw_ah[:64]:
                hs = str(item or "").strip().lower()
                if hs and not any(ch.isspace() for ch in hs) and hs not in clean_ah:
                    clean_ah.append(hs)
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('shield_allow_hosts', ?)",
                (json.dumps(clean_ah),),
            )
        if "strict_allowlist" in req and req["strict_allowlist"] is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('shield_strict_allowlist', ?)",
                ("1" if bool(req["strict_allowlist"]) else "0",),
            )
        if "isolate_no_gpu" in req and req["isolate_no_gpu"] is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('shield_isolate_no_gpu', ?)",
                ("1" if bool(req["isolate_no_gpu"]) else "0",),
            )
        cfg = get_shield_config(conn)
        log_event(
            conn,
            "shield_updated",
            f"Security Shield policy updated: vault={'on' if cfg['enabled'] else 'off'}, net={cfg['net_policy']}",
            agent_name="human-ui",
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        conn.close()
        raise
    conn.close()
    return {"ok": True, "config": cfg, "enforcement": _detect_shield_enforcement()}


def action_guard_status(root: Path, _req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    try:
        _ingest_hook_security_events(root, conn)
        guard_cfg = get_guard_config(conn, root=root)
        pre_snap = _snapshot_host_processes()
        detected = detect_live_agents(pre_snap=pre_snap)
        snap = scan_agent_usage_and_loops(root, conn, guard_cfg, detected, pre_snap)
        rows = conn.execute(
            """
            SELECT * FROM security_events
            WHERE source = 'loop_guard'
               OR category IN ('loop_detected', 'loop_cycle', 'edit_thrash', 'error_loop', 'api_rate_loop', 'output_loop', 'cost_cap')
            ORDER BY id DESC LIMIT 30
            """
        ).fetchall()
        events = [
            {
                "id": int(r["id"]),
                "ts": float(r["ts"]),
                "severity": r["severity"],
                "category": r["category"],
                "action": r["action"],
                "source": r["source"],
                "agent_name": r["agent_name"],
                "job_id": r["job_id"],
                "pid": r["pid"],
                "process_name": r["process_name"],
                "cmdline": r["cmdline"],
                "target": r["target"],
                "detail": r["detail"],
            }
            for r in rows
        ]
    finally:
        conn.close()
    return {"ok": True, **snap, "events": events}


def action_set_guard_config(root: Path, req: Dict[str, Any]) -> Dict[str, Any]:
    conn = open_db(root)
    conn.execute("BEGIN IMMEDIATE")
    try:
        if "enabled" in req and req["enabled"] is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('guard_enabled', ?)",
                ("1" if bool(req["enabled"]) else "0",),
            )
        if "auto_pause" in req and req["auto_pause"] is not None:
            conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('guard_auto_pause', ?)",
                ("1" if bool(req["auto_pause"]) else "0",),
            )
        int_fields = [
            ("max_repeat_cmd", "guard_max_repeat_cmd", 2, 50),
            ("max_llm_rpm", "guard_max_llm_rpm", 0, 600),
            ("max_output_repeat", "guard_max_output_repeat", 0, 10000),
            ("max_error_repeat", "guard_max_error_repeat", 2, 30),
            ("edit_thrash_revisits", "guard_edit_thrash_revisits", 2, 10),
        ]
        for rk, mk, lo, hi in int_fields:
            if rk in req and req[rk] is not None:
                try:
                    iv = max(lo, min(hi, int(req[rk])))
                except (TypeError, ValueError):
                    conn.execute("ROLLBACK")
                    conn.close()
                    return {"ok": False, "error": f"Invalid integer for {rk}"}
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (mk, str(iv)))
        flt_fields = [
            ("session_cost_usd", "guard_session_cost_usd", 0.0, 5000.0),
            ("hourly_cost_usd", "guard_hourly_cost_usd", 0.0, 5000.0),
        ]
        for rk, mk, lo, hi in flt_fields:
            if rk in req and req[rk] is not None:
                try:
                    fv = round(max(lo, min(hi, float(req[rk]))), 2)
                except (TypeError, ValueError):
                    conn.execute("ROLLBACK")
                    conn.close()
                    return {"ok": False, "error": f"Invalid number for {rk}"}
                conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (mk, f"{fv:.2f}"))
        cfg = get_guard_config(conn)
        _sync_guard_config_file(root, cfg)
        log_event(
            conn,
            "guard_updated",
            (
                f"Loop & Cost Guard updated: {'on' if cfg['enabled'] else 'off'}, "
                f"auto_pause={'on' if cfg['auto_pause'] else 'off'}, "
                f"session_cap=${cfg['session_cost_usd']:.2f}, repeat={cfg['max_repeat_cmd']}x, rpm={cfg['max_llm_rpm']}"
            ),
            agent_name="human-ui",
        )
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        conn.close()
        raise
    conn.close()
    return {"ok": True, "config": cfg}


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
        "set_queue_paused": action_set_queue_paused,
        "retry_job": action_retry_job,
        "control_agent": action_control_agent,
        "probe_launch": action_probe_launch,
        "list_dirs": action_list_dirs,
        "security_events": action_security_events,
        "clear_security_events": action_clear_security_events,
        "set_shield_config": action_set_shield_config,
        "guard_status": action_guard_status,
        "set_guard_config": action_set_guard_config,
        "gc": action_gc,
    }
    fn = handlers.get(action)
    if not fn:
        return {"ok": False, "error": f"Unknown worker action: {action}"}
    return fn(root, req)


def _run_landlock_exec(raw_args: Sequence[str]) -> int:
    """Single-threaded exec wrapper: applies Linux Landlock LSM rules, then execvpe()s the target command."""
    if len(raw_args) < 3 or "--" not in raw_args:
        sys.stderr.write("_landlock_exec requires <spec_path> -- <cmd...>\n")
        return 2
    spec_path = Path(raw_args[0])
    sep_idx = list(raw_args).index("--")
    cmd_argv = list(raw_args[sep_idx + 1 :])
    if not cmd_argv:
        sys.stderr.write("_landlock_exec missing target command\n")
        return 2
    try:
        ll = json.loads(spec_path.read_text(encoding="utf-8"))
        _apply_linux_landlock(
            ll.get("deny_paths") or (),
            Path(ll.get("exec_cwd") or "."),
            Path(ll.get("artifacts_dir") or ll.get("job_dir") or "."),
            shield_enabled=bool(ll.get("shield_enabled", True)),
            net_policy=str(ll.get("net_policy") or "monitor"),
            proxy_port=int(ll.get("proxy_port") or 0),
            ro_paths=ll.get("ro_paths") or (),
        )
    except Exception as exc:
        # Fail-closed: NEVER execute an untrusted job unsandboxed when Landlock enforcement failed!
        sys.stderr.write(f"[caprun-shield] Landlock fail-closed abort: {exc}\n")
        return 126
    try:
        os.execvpe(cmd_argv[0], cmd_argv, os.environ)
    except FileNotFoundError:
        sys.stderr.write(f"[caprun] command not found: {cmd_argv[0]}\n")
        return 127
    except OSError as exc:
        sys.stderr.write(f"[caprun] exec failed for {cmd_argv[0]}: {exc}\n")
        return 126
    return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    os.umask(0o077)
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "_landlock_exec":
        return _run_landlock_exec(raw_argv[1:])
    parser = argparse.ArgumentParser(prog="caprun-worker")
    parser.add_argument("--state-dir", default=None)
    parser.add_argument("action")
    parser.add_argument("extra", nargs="*")
    args = parser.parse_args(raw_argv)
    root = state_root(args.state_dir)

    if args.action == "_dispatch":
        return run_dispatcher(root)
    if args.action == "_shim":
        if not args.extra:
            sys.stderr.write("_shim requires job_dir\n")
            return 2
        return run_shim(Path(args.extra[0]))

    raw_in = sys.stdin.buffer.read().decode("utf-8", errors="replace").strip()
    req = json.loads(raw_in) if raw_in else {}
    if args.action == "stream":
        action_stream(root, req)
        return 0
    resp = handle_rpc(args.action, req, root)
    sys.stdout.buffer.write((json.dumps(resp, ensure_ascii=True) + "\n").encode("ascii"))
    sys.stdout.buffer.flush()
    return 0 if resp.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
