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

import hashlib
import os
import socket
import subprocess
from typing import Dict, Optional, Tuple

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
    "opencode",
    "hermes",
)

WRAPPER_RUNTIMES = frozenset({"node", "nodejs", "bun", "deno", "python", "python3", "uv"})


def _c_env() -> Dict[str, str]:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "USER") if k in os.environ}
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    return env


def _match_agent_from_proc(comm_str: str, args_str: str) -> Optional[str]:
    """Match an agent binary from `comm` basename (handles spaces in paths!), checking `args` only for node/python."""
    bin0 = os.path.basename(comm_str.strip()).lower()
    for name in KNOWN_AGENT_BINS:
        if bin0 == name or bin0.startswith(f"{name}-") or bin0.startswith(f"{name}."):
            return name
    if bin0 in WRAPPER_RUNTIMES:
        rest = args_str.strip()
        if rest.startswith(comm_str.strip()):
            rest = rest[len(comm_str.strip()) :].strip()
        else:
            parts = rest.split(None, 1)
            rest = parts[1] if len(parts) > 1 else ""
        # Only inspect JS/TS CLI launchers (`node`/`bun`/`deno`) so arbitrary python scripts in
        # directories named `claude ...` do not false-match as an agent session!
        if bin0 in ("node", "nodejs", "bun", "deno"):
            for tok in rest.split()[:3]:
                if tok.startswith("-"):
                    continue
                b = os.path.basename(tok).lower()
                for name in KNOWN_AGENT_BINS:
                    if b == name or b.startswith(f"{name}-") or b.startswith(f"{name}."):
                        return name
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


def _find_nearest_agent_ancestor(max_hops: int = 10) -> Optional[Tuple[str, int, str]]:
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
        uid = os.getuid()
        owner_key = f"user:{detected_agent or 'human'}:uid={uid}@{host}"
        agent_id = f"{agent_name}@{host.split('.')[0]}"

    return {
        "agent_name": agent_name,
        "agent_id": agent_id,
        "owner_key": owner_key,
        "is_agent": "1" if is_agent else "",
    }
