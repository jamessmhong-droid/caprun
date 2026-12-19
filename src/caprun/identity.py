"""Agent identity and stable session/ancestor ownership detection.

Fixes self-lockout across separate subshells:
- Uses `LC_ALL=C` + `ps -o ppid= -o lstart= -o args=` and matches executable basenames
  (plus node/python script basenames like `node .../gemini`), NEVER substring-matching
  arbitrary project directory paths like `~/claude projects/.venv/bin/python`.
- Session env keys are independent of the display `--agent` name.
- Plain user / undetected-ancestor fallback is scoped per `(agent_name, uid, hostname)`
  so running in terminal tab A and canceling in tab B works without self-lockout.
"""

from __future__ import annotations

import getpass
import hashlib
import os
import socket
import subprocess
import sys
from typing import Dict, Optional, Tuple

IS_WINDOWS = sys.platform == "win32"

KNOWN_AGENT_ENVS = (
    ("ANTIGRAVITY_AGENT", "antigravity"),
    ("CLAUDECODE", "claude"),
    ("CLAUDE_CODE_ENTRYPOINT", "claude"),
    ("GEMINI_CLI", "gemini"),
    ("CODEX_SANDBOX", "codex"),
    ("CODEX_CI", "codex"),
    ("CURSOR_AGENT", "cursor"),
    ("CURSOR_TRACE_ID", "cursor"),
    ("OPENCODE", "opencode"),
    ("HERMES_AGENT", "hermes"),
)

KNOWN_AGENT_BINS = (
    "antigravity",
    "claude",
    "gemini",
    "codex",
    "cursor",
    "windsurf",
    "kiro",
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
)

_EXACT_ONLY_BINS = frozenset({"pi", "amp", "roo", "qwen", "goose", "grok", "droid", "kiro"})
_SCOPED_JS_PACKAGES = (
    ("@anthropic-ai/claude-code", "claude"),
    ("@google/gemini-cli", "gemini"),
    ("@openai/codex", "codex"),
    ("@mariozechner/pi-coding-agent", "pi"),
    ("@sourcegraph/amp", "amp"),
    ("@qwen-code/", "qwen"),
)
_PY_AGENT_MODS = (
    ("hermes_cli", "hermes"),
    ("hermes", "hermes"),
    ("openclaw", "openclaw"),
    ("aider", "aider"),
)

WRAPPER_RUNTIMES = frozenset({"node", "nodejs", "bun", "deno", "python", "python3", "uv"})


def _c_env() -> Dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER") if k in os.environ}
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    return env


def _strip_exe_ext(name: str) -> str:
    low = name.lower()
    for ext in (".exe", ".cmd", ".bat", ".com"):
        if low.endswith(ext):
            return low[: -len(ext)]
    return low


def _match_agent_from_proc(comm_str: str, args_str: str) -> Optional[str]:
    """Match an agent binary from `comm` basename (handles spaces & Windows .exe), plus JS/Python agent launchers."""
    raw_base = comm_str.strip().replace("\\", "/").rsplit("/", 1)[-1]
    bin0 = _strip_exe_ext(raw_base)
    for name in KNOWN_AGENT_BINS:
        if bin0 == name:
            return name
        if name not in _EXACT_ONLY_BINS and (bin0.startswith(f"{name}-") or bin0.startswith(f"{name}.")):
            return name
    is_py = bin0 in ("python", "python3") or (bin0.startswith("python3.") and bin0[8:].isdigit())
    if bin0 in WRAPPER_RUNTIMES or is_py:
        rest = args_str.strip()
        if rest.startswith(comm_str.strip()):
            rest = rest[len(comm_str.strip()) :].strip()
        else:
            parts = rest.split(None, 1)
            rest = parts[1] if len(parts) > 1 else ""
        if bin0 in ("node", "nodejs", "bun", "deno"):
            for tok in rest.split()[:4]:
                if tok.startswith("-"):
                    continue
                t_norm = tok.strip("\"'").replace("\\", "/")
                t_low = t_norm.lower()
                for pkg, key in _SCOPED_JS_PACKAGES:
                    if pkg in t_low:
                        return key
                b = _strip_exe_ext(t_norm.rsplit("/", 1)[-1])
                for name in KNOWN_AGENT_BINS:
                    if b == name:
                        return name
                    if name not in _EXACT_ONLY_BINS and (b.startswith(f"{name}-") or b.startswith(f"{name}.")):
                        return name
                break
        elif is_py:
            toks = rest.split()
            for i, tok in enumerate(toks[:4]):
                if tok == "-m" and i + 1 < len(toks):
                    mod = toks[i + 1].lower()
                    for prefix, key in _PY_AGENT_MODS:
                        if mod == prefix or mod.startswith(prefix + "."):
                            return key
                    break
                if tok.startswith("-"):
                    continue
                b = _strip_exe_ext(tok.strip("\"'").replace("\\", "/").rsplit("/", 1)[-1])
                for prefix, key in _PY_AGENT_MODS:
                    if b == prefix or b.startswith(f"{prefix}-") or b.startswith(f"{prefix}."):
                        return key
                break
    return None


def _ps_process_info(pid: int) -> Optional[Tuple[int, str, str, str]]:
    """Return (ppid, lstart_utc, comm, args) for a PID, or None."""
    try:
        p1 = subprocess.run(
            ["ps", "-o", "ppid=", "-o", "lstart=", "-o", "comm=", "-p", str(pid)],
            env=_c_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2.0,
            check=False,
        )
        if p1.returncode != 0:
            return None
        line = p1.stdout.decode("utf-8", errors="replace").strip()
        if not line:
            return None
        parts = line.split(None, 6)
        if len(parts) < 7 or not parts[0].isdigit():
            return None
        ppid = int(parts[0])
        lstart = " ".join(parts[1:6])
        comm = parts[6].strip()
        args_str = comm
        if os.path.basename(comm).lower() in WRAPPER_RUNTIMES:
            p2 = subprocess.run(
                ["ps", "-o", "args=", "-p", str(pid)],
                env=_c_env(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=2.0,
                check=False,
            )
            if p2.returncode == 0 and p2.stdout.strip():
                args_str = p2.stdout.decode("utf-8", errors="replace").strip()
        return (ppid, lstart, comm, args_str)
    except Exception:
        return None


def _win_process_table() -> Dict[int, Tuple[int, str]]:
    """Return {pid: (ppid, exe_name)} via Win32 CreateToolhelp32Snapshot (zero subprocesses)."""
    if not IS_WINDOWS:
        return {}
    try:
        import ctypes
        from ctypes import wintypes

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
        out: Dict[int, Tuple[int, str]] = {}
        try:
            pe = PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    out[int(pe.th32ProcessID)] = (int(pe.th32ParentProcessID), str(pe.szExeFile))
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:
        return {}


def _win_proc_creation_time(pid: int) -> str:
    try:
        import ctypes
        from ctypes import wintypes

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

        h = k32.OpenProcess(0x1000, False, pid)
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


def _find_nearest_agent_ancestor(max_hops: int = 10) -> Optional[Tuple[str, int, str]]:
    if IS_WINDOWS:
        ptable = _win_process_table()
        cur = os.getppid()
        seen = set()
        for _ in range(max_hops):
            if cur <= 0 or cur in seen or cur not in ptable:
                break
            seen.add(cur)
            ppid, exe = ptable[cur]
            matched = _match_agent_from_proc(exe, exe)
            if matched:
                return (matched, cur, _win_proc_creation_time(cur) or str(cur))
            if ppid == cur:
                break
            cur = ppid
        return None
    cur = os.getppid()
    for _ in range(max_hops):
        if cur <= 1:
            break
        info = _ps_process_info(cur)
        if not info:
            break
        ppid, lstart, comm, args_str = info
        matched = _match_agent_from_proc(comm, args_str)
        if matched:
            return (matched, cur, lstart)
        if ppid == cur:
            break
        cur = ppid
    return None


def detect_agent_identity(explicit_agent: Optional[str] = None) -> Dict[str, str]:
    """Return {agent_name, agent_id, owner_key, is_agent}."""
    env_override = os.environ.get("CAPRUN_AGENT", "").strip()
    ancestor = _find_nearest_agent_ancestor()

    env_agent = ""
    for env_key, label in KNOWN_AGENT_ENVS:
        if os.environ.get(env_key):
            env_agent = label
            break

    detected_agent = (ancestor[0] if ancestor else "") or env_agent
    agent_name = (explicit_agent or env_override or detected_agent or "human").strip()
    is_agent = bool(detected_agent)

    session_hint = (
        os.environ.get("CAPRUN_OWNER")
        or os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
        or os.environ.get("CLAUDE_SESSION_ID")
        or os.environ.get("GEMINI_SESSION_ID")
        or os.environ.get("CODEX_SESSION_ID")
        or ""
    ).strip()

    if session_hint:
        shash = hashlib.sha256(session_hint.encode("utf-8")).hexdigest()[:16]
        owner_key = f"sess:{shash}"
        agent_id = f"{agent_name}-{shash[:6]}"
    elif ancestor:
        anc_label, anc_pid, anc_start = ancestor
        shash = hashlib.sha256(anc_start.encode("utf-8")).hexdigest()[:8]
        owner_key = f"anc:{anc_label}:{anc_pid}:{shash}"
        agent_id = f"{agent_name}-{anc_pid}"
    else:
        host = socket.gethostname()
        uid_part = f"user={getpass.getuser()}" if IS_WINDOWS else f"uid={os.getuid()}"
        owner_key = f"user:{detected_agent or 'human'}:{uid_part}@{host}"
        agent_id = f"{agent_name}@{host.split('.')[0]}"

    return {
        "agent_name": agent_name,
        "agent_id": agent_id,
        "owner_key": owner_key,
        "is_agent": "1" if is_agent else "",
    }
