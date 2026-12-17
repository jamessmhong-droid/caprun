"""Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.

Exposes 5 focused tools: run_job, wait_job, get_logs, get_status, cancel_job.
`cancel_job` strictly enforces ownership and NEVER exposes --force (accident prevention).
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .config import (
    load_effective_config,
    resolve_env_passthrough,
    resolve_shared_links,
    resolve_target,
)
from .identity import detect_agent_identity
from .snapshot import SnapshotError, build_snapshot
from .transport import TargetTransport, TransportError

PROTOCOL_VERSION = "2024-11-05"

TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "run_job",
        "description": (
            "Submit a resource-capped build, test, backtest, or GPU job to the shared caprun queue "
            "(local or remote SSH Linux box). Automatically snapshots the repo into an isolated warm slot, "
            "enforces CPU/RAM/GPU budgets, and detaches with a job_id if it runs longer than wait_s."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Command argv array, e.g. ['pytest', '-q']",
                },
                "cwd": {"type": "string", "description": "Working directory (defaults to server cwd)"},
                "target": {"type": "string", "description": "Target alias, 'local', or 'ssh://<host>'"},
                "preset": {"type": "string", "description": "Preset name from caprun.toml (e.g. test, backtest, gpu)"},
                "cpu": {"type": "integer", "description": "CPU cores requested & capped"},
                "mem": {"type": "string", "description": "RAM requested & capped (e.g. '8G', '32G')"},
                "gpu": {"type": "integer", "description": "Number of GPUs requested"},
                "gpu_mem": {"type": "string", "description": "GPU VRAM cap (e.g. '12G')"},
                "timeout": {"type": "string", "description": "Max job duration (e.g. '15m', '2h')"},
                "locks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Named exclusive locks (e.g. ['port:8000'])",
                },
                "artifacts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Glob patterns to harvest outside the warm slot",
                },
                "wait_s": {
                    "type": "number",
                    "description": "Seconds to wait inline before returning detached job_id (default 20)",
                },
                "no_snapshot": {"type": "boolean", "description": "Run in-place without warm slot snapshot"},
                "clean": {"type": "boolean", "description": "Clear warm slot ignored caches before running"},
            },
            "required": ["command"],
        },
    },
    {
        "name": "wait_job",
        "description": "Wait for a queued or running caprun job to finish and return its concise summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "target": {"type": "string"},
                "timeout_s": {"type": "number", "description": "Max wait seconds (default 60)"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "get_logs",
        "description": "Read tail lines or incremental log output from a caprun job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "target": {"type": "string"},
                "tail": {"type": "integer", "description": "Number of trailing lines to return (default 60)"},
                "offset": {"type": "integer", "description": "Byte offset for incremental reads"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "get_status",
        "description": "Inspect live host CPU/RAM/GPU usage (including external usage), running/queued jobs, and wait reasons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "limit": {"type": "integer", "description": "Max recent completed jobs to include (default 15)"},
            },
        },
    },
    {
        "name": "cancel_job",
        "description": "Cancel a queued or running job owned by this agent session (cannot cancel other agents' jobs).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "target": {"type": "string"},
            },
            "required": ["job_id"],
        },
    },
]


def _read_message() -> Optional[Dict[str, Any]]:
    """Read either newline-delimited JSON-RPC or Content-Length framed JSON-RPC from stdin."""
    stream = sys.stdin.buffer
    while True:
        line = stream.readline()
        if not line:
            return None
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            return json.loads(stripped.decode("utf-8"))
        # Content-Length framing
        headers: Dict[str, str] = {}
        cur = line.decode("ascii", errors="replace").strip()
        while cur:
            if ":" in cur:
                k, v = cur.split(":", 1)
                headers[k.strip().lower()] = v.strip()
            nxt = stream.readline()
            if not nxt:
                return None
            cur = nxt.decode("ascii", errors="replace").strip()
        clen = int(headers.get("content-length", "0"))
        if clen <= 0:
            continue
        body = stream.read(clen)
        return json.loads(body.decode("utf-8"))


def _write_message(msg: Dict[str, Any], *, framed: bool = False) -> None:
    raw = json.dumps(msg, ensure_ascii=False).encode("utf-8")
    out = sys.stdout.buffer
    if framed:
        hdr = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        out.write(hdr + raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def handle_tool_call(
    name: str,
    arguments: Dict[str, Any],
    *,
    default_target_uri: str,
    state_dir: Optional[str],
) -> Dict[str, Any]:
    cwd = Path(arguments.get("cwd") or Path.cwd()).expanduser().resolve()
    _, cfg = load_effective_config(cwd)
    target_arg = arguments.get("target")
    if target_arg:
        target_alias, target_uri = resolve_target(target_arg, cfg)
    else:
        target_uri = default_target_uri
        target_alias = "local" if target_uri == "local" else target_uri.replace("ssh://", "")

    tr = TargetTransport(target_uri, state_dir=state_dir)
    ident = detect_agent_identity()

    if name == "get_status":
        return tr.call(
            "status",
            {"limit": int(arguments.get("limit", 15)), "ensure_dispatch": True},
            timeout=20.0,
        )

    if name == "wait_job":
        to_s = float(arguments.get("timeout_s", 60.0))
        return tr.call("wait", {"job_id": arguments["job_id"], "timeout_s": to_s}, timeout=to_s + 20.0)

    if name == "get_logs":
        payload: Dict[str, Any] = {
            "job_id": arguments["job_id"],
            "offset": int(arguments.get("offset", 0)),
        }
        if "tail" in arguments or payload["offset"] == 0:
            payload["tail"] = int(arguments.get("tail", 60))
        return tr.call("logs", payload, timeout=20.0)

    if name == "cancel_job":
        # Never expose force=True via MCP!
        return tr.call(
            "cancel",
            {
                "job_id": arguments["job_id"],
                "owner_key": ident["owner_key"],
                "agent_name": ident["agent_name"],
                "force": False,
            },
            timeout=20.0,
        )

    if name == "run_job":
        presets = cfg.get("preset") or cfg.get("presets") or {}
        preset_name = str(arguments.get("preset") or "")
        preset_cfg = presets.get(preset_name, {}) if preset_name and isinstance(presets, dict) else {}
        env_cfg = cfg.get("env") or {}
        snap_cfg = cfg.get("snapshot") or {}

        use_slot = not bool(arguments.get("no_snapshot", False))
        snap_b64 = ""
        snap_ext = ""
        project_id = ""
        subdir = ""
        git_branch = ""
        git_commit = ""
        if use_slot:
            try:
                snap = build_snapshot(
                    cwd,
                    include_paths=list(snap_cfg.get("include") or []),
                    max_untracked_mb=int(snap_cfg.get("max_untracked_mb", 50)),
                    allow_non_git=(target_uri == "local"),
                )
            except SnapshotError as exc:
                return {"ok": False, "error": f"Snapshot failed: {exc}"}
            if snap.is_git and snap.bundle_bytes is not None:
                snap_b64 = base64.b64encode(snap.bundle_bytes).decode("ascii")
                snap_ext = ".bundle"
                project_id = snap.project_id
                subdir = snap.subdir
                git_branch = snap.git_branch
                git_commit = snap.git_commit
            else:
                use_slot = False

        wait_s = float(arguments.get("wait_s", 20.0))
        payload = {
            "command": list(arguments["command"]),
            "cwd": str(cwd),
            "subdir": subdir,
            "project_id": project_id,
            "git_branch": git_branch,
            "git_commit": git_commit,
            "use_slot": use_slot,
            "clean_slot": bool(arguments.get("clean", False)),
            "snapshot_b64": snap_b64,
            "snapshot_ext": snap_ext,
            "shared_links": resolve_shared_links(cfg, target_alias, target_uri),
            "locks": list(preset_cfg.get("locks") or []) + list(arguments.get("locks") or []),
            "setup_cmd": str(env_cfg.get("setup") or ""),
            "verify_import": str(env_cfg.get("verify_import") or ""),
            "artifacts_globs": list(preset_cfg.get("artifacts") or []) + list(arguments.get("artifacts") or []),
            "env_secrets": resolve_env_passthrough(cfg),
            "cpu": int(arguments.get("cpu") or preset_cfg.get("cpu") or 1),
            "mem": arguments.get("mem") or preset_cfg.get("mem") or "4G",
            "gpu": int(arguments.get("gpu") or preset_cfg.get("gpu") or 0),
            "gpu_mem": arguments.get("gpu_mem") or preset_cfg.get("gpu_mem") or 0,
            "timeout": arguments.get("timeout") or preset_cfg.get("timeout") or "1h",
            "preset": preset_name,
            "wait_s": wait_s,
            **ident,
        }
        return tr.call("submit", payload, timeout=max(60.0, wait_s + 30.0))

    return {"ok": False, "error": f"Unknown tool: {name}"}


def dispatch_jsonrpc(
    req: Dict[str, Any],
    *,
    default_target_uri: str,
    state_dir: Optional[str],
) -> Optional[Dict[str, Any]]:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "caprun", "version": __version__},
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_SPEC}}
    if method == "tools/call":
        tname = str(params.get("name") or "")
        targs = params.get("arguments") or {}
        try:
            res = handle_tool_call(
                tname,
                targs,
                default_target_uri=default_target_uri,
                state_dir=state_dir,
            )
            is_err = not bool(res.get("ok", True))
        except (TransportError, Exception) as exc:
            res = {"ok": False, "error": str(exc)}
            is_err = True
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}],
                "isError": is_err,
            },
        }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def run_mcp_stdio(*, default_target_uri: str, state_dir: Optional[str] = None) -> int:
    while True:
        try:
            msg = _read_message()
        except Exception as exc:
            _write_message(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            )
            continue
        if msg is None:
            return 0
        resp = dispatch_jsonrpc(msg, default_target_uri=default_target_uri, state_dir=state_dir)
        if resp is not None:
            _write_message(resp)
