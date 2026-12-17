"""Agent identity and ancestor-based ownership detection."""

from __future__ import annotations

import os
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

KNOWN_AGENT_PROCS = (
    ("antigravity", "antigravity"),
    ("claude", "claude"),
    ("gemini", "gemini"),
    ("codex", "codex"),
    ("cursor", "cursor"),
    ("opencode", "opencode"),
    ("hermes", "hermes"),
)


def _ps_process_info(pid: int) -> Optional[Tuple[int, str, str]]:
    """Return (ppid, comm, lstart) for a PID, or None."""
    try:
        proc = subprocess.run(
            ["ps", "-o", "ppid=,comm=,lstart=", "-p", str(pid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=2.0,
            check=False,
        )
        if proc.returncode != 0:
            return None
        line = proc.stdout.decode("utf-8", errors="replace").strip()
        if not line:
            return None
        parts = line.split(None, 2)
        if len(parts) < 3 or not parts[0].isdigit():
            return None
        return (int(parts[0]), parts[1].strip(), " ".join(parts[2].split()))
    except Exception:
        return None


def _find_nearest_agent_ancestor(max_hops: int = 10) -> Optional[Tuple[str, int, str]]:
    """Walk parent PIDs to locate the nearest known coding-agent ancestor."""
    cur = os.getppid()
    for _ in range(max_hops):
        if cur <= 1:
            break
        info = _ps_process_info(cur)
        if not info:
            break
        ppid, comm, lstart = info
        low = comm.lower()
        for needle, label in KNOWN_AGENT_PROCS:
            if needle in low:
                return (label, cur, lstart)
        if ppid == cur:
            break
        cur = ppid
    return None


def detect_agent_identity(explicit_agent: Optional[str] = None) -> Dict[str, str]:
    """Return {agent_name, agent_id, owner_key} for attribution & safe cancellation."""
    env_override = os.environ.get("CAPRUN_AGENT", "").strip()
    agent_name = (explicit_agent or env_override or "").strip()

    ancestor = _find_nearest_agent_ancestor()

    if not agent_name:
        for env_key, label in KNOWN_AGENT_ENVS:
            if os.environ.get(env_key):
                agent_name = label
                break
    if not agent_name and ancestor:
        agent_name = ancestor[0]
    if not agent_name:
        agent_name = "human"

    # Build a stable owner_key scoped to this agent session / ancestor process
    session_hint = (
        os.environ.get("CAPRUN_OWNER")
        or os.environ.get("ANTIGRAVITY_CONVERSATION_ID")
        or os.environ.get("CLAUDE_SESSION_ID")
        or os.environ.get("GEMINI_SESSION_ID")
        or os.environ.get("CODEX_SESSION_ID")
        or ""
    ).strip()

    if session_hint:
        owner_key = f"{agent_name}:{session_hint[:24]}"
        agent_id = f"{agent_name}-{session_hint[:8]}"
    elif ancestor:
        anc_label, anc_pid, anc_start = ancestor
        owner_key = f"{anc_label}:pid={anc_pid}:{anc_start}"
        agent_id = f"{agent_name}-{anc_pid}"
    else:
        ppid = os.getppid()
        pinfo = _ps_process_info(ppid)
        pstart = pinfo[2] if pinfo else "unknown"
        owner_key = f"{agent_name}:pid={ppid}:{pstart}"
        agent_id = f"{agent_name}-{ppid}"

    return {
        "agent_name": agent_name,
        "agent_id": agent_id,
        "owner_key": owner_key,
    }
