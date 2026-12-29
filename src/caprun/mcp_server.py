"""Zero-dependency MCP (Model Context Protocol) JSON-RPC 2.0 server over stdio.

- Matches response framing (newline vs Content-Length) to the incoming request framing.
- Exposes 5 focused tools: run_job, wait_job, get_logs, get_status, cancel_job.
- `cancel_job` strictly enforces ownership and NEVER exposes --force.
- Clamps blocking waits to 45s and log chunks to 16KB for single-threaded responsiveness
  and compact agent context windows.
"""

from __future__ import annotations

import base64
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .cli import find_indexed_job_target, record_job_target
from .config import (
    ConfigError,
    _targets_map,
    get_presets,
    get_shield_policy,
    load_effective_config,
    resolve_env_passthrough,
    resolve_shared_links,
    resolve_target,
)
from .identity import detect_agent_identity
from .snapshot import SnapshotError, build_snapshot
from .transport import TargetTransport, TransportError
from .worker import format_bytes

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
MAX_MCP_WAIT_S = 45.0
MAX_MCP_LOG_BYTES = 16384

TOOLS_SPEC: List[Dict[str, Any]] = [
    {
        "name": "run_job",
        "description": (
            "Submit a resource-capped build, test, backtest, or GPU job to the shared caprun queue. "
            "Contract: (1) Runs in an isolated snapshot copy of Git repo `cwd` (non-Git local dirs run in-place); "
            "(2) If `detached: true`, call `wait_job` instead of re-submitting; "
            "(3) Check `state` (`succeeded`/`failed`/`oom_killed`) even when `isError` is false."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "oneOf": [
                        {"type": "array", "items": {"type": "string"}},
                        {"type": "string"},
                    ],
                    "description": "Command argv array (e.g. ['pytest', '-q']) or shell string.",
                },
                "cwd": {
                    "type": "string",
                    "description": "Absolute working directory of the repository/worktree to snapshot.",
                },
                "target": {"type": "string", "description": "Target alias, 'local', or 'ssh://<host>'"},
                "preset": {"type": "string", "description": "Preset name (test, backtest, gpu, or custom)"},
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
                    "description": "Inline wait seconds before detaching (default 20, max 45).",
                },
                "no_snapshot": {"type": "boolean", "description": "Run in-place without warm slot snapshot"},
                "clean": {"type": "boolean", "description": "Clear warm slot ignored caches before running"},
                "net": {
                    "type": "string",
                    "enum": ["monitor", "allowlist", "off"],
                    "description": "Optional outbound network policy (monitor, strict allowlist, or offline air-gap)",
                },
                "strict_allowlist": {
                    "type": "boolean",
                    "description": "Disable built-in default allowlist hosts (github.com/pypi.org/etc.) when net='allowlist'",
                },
                "no_gpu": {
                    "type": "boolean",
                    "description": "Hide host GPUs (CUDA/ROCm/HIP) from this job when gpu=0",
                },
                "isolate": {
                    "type": "string",
                    "enum": ["host", "auto", "container", "docker", "podman", "bwrap"],
                    "description": "Optional strong isolation runtime (docker/podman container, Linux bwrap, or auto)",
                },
                "image": {
                    "type": "string",
                    "description": "Optional OCI container image when isolate is docker/podman/container",
                },
            },
            "required": ["command", "cwd"],
        },
    },
    {
        "name": "wait_job",
        "description": (
            "Wait up to 45s for a queued or running caprun job to finish. "
            "If `completed: false`, call `wait_job` again rather than re-submitting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "target": {"type": "string"},
                "timeout_s": {"type": "number", "description": "Wait seconds (clamped to max 45s)."},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "get_logs",
        "description": (
            "Read up to 16KB of job logs. Pass `offset: next_offset` from the prior call to stream incrementally, "
            "or omit `offset` to read the trailing `tail` lines."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "target": {"type": "string"},
                "tail": {"type": "integer", "description": "Trailing lines when offset=0 (default 60)"},
                "offset": {"type": "integer", "description": "Byte offset for incremental reads"},
            },
            "required": ["job_id"],
        },
    },
    {
        "name": "get_status",
        "description": "Inspect concise target CPU/RAM/GPU headroom and active/queued/recent job summaries.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "limit": {"type": "integer", "description": "Max recent completed jobs (default 10)"},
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


def _read_message() -> Optional[Tuple[Dict[str, Any], bool]]:
    """Read newline-delimited or Content-Length framed JSON-RPC. Returns (msg, is_framed)."""
    stream = sys.stdin.buffer
    while True:
        line = stream.readline()
        if not line:
            return None
        stripped = line.strip()
        if not stripped:
            continue
        # Strip optional UTF-8 BOM
        if stripped.startswith(b"\xef\xbb\xbf"):
            stripped = stripped[3:].strip()
        if stripped.startswith(b"{"):
            return (json.loads(stripped.decode("utf-8")), False)
        if stripped.lower().startswith(b"content-length:"):
            headers: Dict[str, str] = {}
            cur = stripped.decode("ascii", errors="replace")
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
            if len(body) < clen:
                return None
            return (json.loads(body.decode("utf-8")), True)
        raise ValueError(f"Unrecognized JSON-RPC line: {stripped[:60]!r}")


def _write_message(msg: Dict[str, Any], *, framed: bool = False) -> None:
    raw = json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    out = sys.stdout.buffer
    if framed:
        hdr = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        out.write(hdr + raw)
    else:
        out.write(raw + b"\n")
    out.flush()


def _compact_status(snap: Dict[str, Any]) -> Dict[str, Any]:
    """Trim verbose fields to keep agent context small."""
    h = snap.get("host") or {}

    def _brief(j: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "job_id": j["job_id"],
            "agent": j["agent_id"],
            "state": j["state"],
            "cmd": j["command_display"][:80],
            "cpu": j["req_cpu"],
            "mem": format_bytes(j["req_mem_bytes"]),
            "peak": format_bytes(j["peak_mem_bytes"]),
            "exit": j["exit_code"],
            "wait_reason": j["wait_reason"] or None,
        }

    return {
        "ok": snap.get("ok", True),
        "host": {
            "hostname": h.get("hostname"),
            "enforcement": h.get("enforcement"),
            "cpu_budget": h.get("cpu_budget"),
            "cpu_used": sum((h.get("cpu_by_agent") or {}).values()),
            "ram_avail": format_bytes(h.get("ram_available_bytes")),
            "ram_total": format_bytes(h.get("ram_total_bytes")),
            "ram_external": format_bytes(h.get("ram_external_bytes")),
            "gpus": [
                {
                    "index": g["index"],
                    "name": g["name"],
                    "free": format_bytes(g["free_bytes"]),
                    "total": format_bytes(g["total_bytes"]),
                    "external": format_bytes(g.get("external_bytes", 0)),
                }
                for g in (h.get("gpus") or [])
            ],
        },
        "running": [_brief(j) for j in (snap.get("running") or [])],
        "queued": [_brief(j) for j in (snap.get("queued") or [])],
        "recent": [_brief(j) for j in (snap.get("recent") or [])[:10]],
    }


def _require_str(args: Dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"missing required argument: {key}")
    return val.strip()


def handle_tool_call(
    name: str,
    arguments: Dict[str, Any],
    *,
    default_target_alias: str,
    default_target_uri: str,
    state_dir: Optional[str],
    ident: Dict[str, str],
) -> Dict[str, Any]:
    if not isinstance(arguments, dict):
        return {"ok": False, "error": "Tool arguments must be a JSON object"}

    cwd_arg = arguments.get("cwd")
    cwd = Path(cwd_arg).expanduser().resolve() if cwd_arg else Path.cwd()
    _, cfg = load_effective_config(cwd)

    target_arg = arguments.get("target")
    user_tmap = _targets_map(cfg)
    allowed_aliases = {"local", default_target_alias} | set(user_tmap.keys())
    allowed_uris = {"local", default_target_uri} | set(user_tmap.values())
    if target_arg:
        raw_t = str(target_arg).strip()
        # Never allow an untrusted/prompt-injected MCP agent to redirect SSH to arbitrary external hosts!
        if raw_t not in allowed_aliases and raw_t not in allowed_uris:
            return {
                "ok": False,
                "error": (
                    f"Untrusted MCP target {raw_t!r} rejected. "
                    f"Only 'local' or configured [targets] aliases ({sorted(allowed_aliases)}) are allowed via MCP."
                ),
            }
        target_alias, target_uri = resolve_target(raw_t, cfg)
    elif name in ("wait_job", "get_logs", "cancel_job") and isinstance(arguments.get("job_id"), str):
        # Auto-resolve target from local job index when omitted on follow-up calls — MUST pass same allowlist!
        hit = find_indexed_job_target(arguments["job_id"])
        if hit is not None:
            idx_alias, idx_uri = hit
            if idx_uri not in allowed_uris:
                return {
                    "ok": False,
                    "error": (
                        f"Indexed job target {idx_alias!r} ({idx_uri!r}) is not in configured MCP allowlist "
                        f"({sorted(allowed_aliases)}); refusing automatic SSH connection."
                    ),
                }
            target_alias, target_uri = (idx_alias, idx_uri)
        else:
            target_alias, target_uri = (default_target_alias, default_target_uri)
    else:
        target_alias, target_uri = (default_target_alias, default_target_uri)

    tr = TargetTransport(target_uri, state_dir=state_dir)

    if name == "get_status":
        raw_lim = arguments.get("limit")
        lim = 10 if raw_lim is None else int(raw_lim)
        snap = tr.call(
            "status",
            {"limit": min(25, max(1, lim)), "ensure_dispatch": True},
            timeout=20.0,
        )
        return _compact_status(snap) if snap.get("ok") else snap

    if name == "wait_job":
        jid = _require_str(arguments, "job_id")
        raw_to = arguments.get("timeout_s")
        to_s = min(MAX_MCP_WAIT_S, max(1.0, 30.0 if raw_to is None else float(raw_to)))
        res = tr.call("wait", {"job_id": jid, "timeout_s": to_s}, timeout=to_s + 20.0)
        if res.get("ok") and not res.get("completed"):
            res["next_step"] = "Job is still active; call wait_job again (do not re-submit)."
        return res

    if name == "get_logs":
        jid = _require_str(arguments, "job_id")
        raw_off = arguments.get("offset")
        offset = max(0, 0 if raw_off is None else int(raw_off))
        payload: Dict[str, Any] = {"job_id": jid, "offset": offset, "max_bytes": MAX_MCP_LOG_BYTES}
        raw_tail = arguments.get("tail")
        if raw_tail is not None or offset == 0:
            payload["tail"] = min(200, max(1, 60 if raw_tail is None else int(raw_tail)))
        return tr.call("logs", payload, timeout=20.0)

    if name == "cancel_job":
        jid = _require_str(arguments, "job_id")
        return tr.call(
            "cancel",
            {
                "job_id": jid,
                "owner_key": ident["owner_key"],
                "agent_name": ident["agent_name"],
                "force": False,
            },
            timeout=20.0,
        )

    if name == "run_job":
        if not cwd_arg:
            return {"ok": False, "error": "missing required argument: cwd (pass absolute path of your repo/worktree)"}
        raw_cmd = arguments.get("command")
        cmd_val: Any
        if isinstance(raw_cmd, str) and raw_cmd.strip():
            # Pass shell string directly to worker (which runs shell=True), preserving pipes/&&/globs!
            cmd_val = raw_cmd.strip()
        elif isinstance(raw_cmd, list) and raw_cmd and all(isinstance(x, str) for x in raw_cmd):
            cmd_val = list(raw_cmd)
        else:
            return {"ok": False, "error": "missing or invalid argument: command (expected non-empty string or string[])"}

        presets = get_presets(cfg)
        preset_name = str(arguments.get("preset") or "")
        preset_cfg: Dict[str, Any] = {}
        if preset_name:
            if preset_name not in presets:
                return {
                    "ok": False,
                    "error": f"Unknown preset {preset_name!r}. Available: {sorted(presets.keys())}",
                }
            preset_cfg = presets[preset_name]

        env_cfg = cfg.get("env") or {}
        snap_cfg = cfg.get("snapshot") or {}

        use_slot = not bool(arguments.get("no_snapshot", False))
        snap_b64 = ""
        snap_ext = ""
        project_id = ""
        project_name = cwd.name
        repo_root_str = str(cwd)
        subdir = ""
        git_branch = ""
        git_commit = ""
        git_dirty = False
        if use_slot:
            snap = build_snapshot(
                cwd,
                include_paths=list(snap_cfg.get("include") or []),
                max_untracked_mb=int(snap_cfg.get("max_untracked_mb", 50)),
                allow_non_git=(target_uri == "local"),
            )
            project_name = snap.project_name
            repo_root_str = str(snap.repo_root)
            if snap.is_git and snap.bundle_bytes is not None:
                snap_b64 = base64.b64encode(snap.bundle_bytes).decode("ascii")
                snap_ext = ".bundle"
                project_id = snap.project_id
                subdir = snap.subdir
                git_branch = snap.git_branch
                git_commit = snap.git_commit
                git_dirty = snap.git_dirty
            else:
                use_slot = False

        client_job_id = uuid.uuid4().hex[:12]
        raw_wait = arguments.get("wait_s")
        wait_s = min(MAX_MCP_WAIT_S, max(0.0, 20.0 if raw_wait is None else float(raw_wait)))
        arg_cpu = arguments.get("cpu")
        arg_mem = arguments.get("mem")
        arg_gpu = arguments.get("gpu")
        arg_gmem = arguments.get("gpu_mem")
        arg_to = arguments.get("timeout")
        shield_pol = get_shield_policy(cfg)
        req_net = str(arguments.get("net") or "").strip().lower()
        if req_net not in ("monitor", "allowlist", "off"):
            req_net = ""
        # Agents via MCP may only keep or tighten user policy (never disable Shield or widen allowlist -> open!)
        eff_net = req_net or shield_pol["net"] or ""
        if shield_pol["net"] == "off" or (shield_pol["net"] == "allowlist" and eff_net == "monitor"):
            eff_net = shield_pol["net"]
        req_iso = str(arguments.get("isolate") or "").strip().lower()
        if req_iso not in ("host", "auto", "container", "docker", "podman", "bwrap"):
            req_iso = ""
        # Never allow an agent to downgrade a user-enforced container/bwrap default back to host or auto
        user_iso = shield_pol["isolate"] or ""
        if user_iso and user_iso != "host":
            if req_iso in ("", "host", "auto") or (user_iso in ("docker", "podman", "container") and req_iso == "bwrap"):
                eff_iso = user_iso
            else:
                eff_iso = req_iso
        else:
            eff_iso = req_iso or "host"
        req_img = str(arguments.get("image") or "").strip()
        if shield_pol["docker_image"]:
            # User pinned [shield].docker_image — agent cannot override it to pull arbitrary images!
            eff_img = shield_pol["docker_image"]
        elif req_img:
            # Reject custom registry hostnames (e.g. attacker.example:443/img) from MCP agents
            first_seg = req_img.split("/", 1)[0] if "/" in req_img else ""
            if first_seg and ("." in first_seg or ":" in first_seg or first_seg == "localhost"):
                return {
                    "ok": False,
                    "error": f"Custom registry image {req_img!r} is not allowed via MCP; configure [shield].docker_image in user config.",
                }
            eff_img = req_img
        else:
            eff_img = ""
        eff_strict = bool(arguments.get("strict_allowlist", False)) or bool(shield_pol.get("strict_allowlist"))
        eff_no_gpu = bool(arguments.get("no_gpu", False)) or bool(shield_pol.get("isolate_no_gpu"))
        payload = {
            "job_id": client_job_id,
            "command": cmd_val,
            "cwd": str(cwd) if target_uri == "local" else "",
            "subdir": subdir,
            "project_id": project_id,
            "project_name": project_name,
            "git_branch": git_branch,
            "git_commit": git_commit,
            "git_dirty": git_dirty,
            "use_slot": use_slot,
            "clean_slot": bool(arguments.get("clean", False)),
            "snapshot_b64": snap_b64,
            "snapshot_ext": snap_ext,
            "shared_links": resolve_shared_links(cfg, target_alias, target_uri),
            "locks": list(preset_cfg.get("locks") or []) + list(arguments.get("locks") or []),
            "setup_cmd": str(env_cfg.get("setup") or ""),
            "verify_import": str(env_cfg.get("verify_import") or ""),
            "artifacts_globs": list(preset_cfg.get("artifacts") or []) + list(arguments.get("artifacts") or []),
            "env_secrets": resolve_env_passthrough(cfg, is_remote=(target_uri != "local")),
            "cpu": int(arg_cpu if arg_cpu is not None else preset_cfg.get("cpu", 1)),
            "mem": arg_mem if arg_mem is not None else preset_cfg.get("mem", "4G"),
            "gpu": int(arg_gpu if arg_gpu is not None else preset_cfg.get("gpu", 0)),
            "gpu_mem": arg_gmem if arg_gmem is not None else preset_cfg.get("gpu_mem", 0),
            "timeout": arg_to if arg_to is not None else preset_cfg.get("timeout", "1h"),
            "preset": preset_name,
            "shield_enabled": shield_pol["enabled"],
            "net_policy": eff_net,
            "net_allow_hosts": list(shield_pol["allow_hosts"]),
            "strict_allowlist": eff_strict,
            "isolate_no_gpu": eff_no_gpu,
            "extra_deny_paths": list(shield_pol["extra_deny_paths"]),
            "isolate_mode": eff_iso,
            "container_image": eff_img,
            "enforce_policy_floor": True,
            "is_local": (target_uri == "local"),
            "clamp_cpu": bool(preset_name and arg_cpu is None),
            "clamp_mem": bool(preset_name and arg_mem is None),
            "wait_s": wait_s,
            "agent_name": ident["agent_name"],
            "agent_id": ident["agent_id"],
            "owner_key": ident["owner_key"],
        }
        record_job_target(client_job_id, target_alias, target_uri)
        res = tr.call("submit", payload, timeout=max(60.0, wait_s + 30.0))
        if res.get("ok") and res.get("job_id") and str(res["job_id"]) != client_job_id:
            record_job_target(str(res["job_id"]), target_alias, target_uri)
        res["repo_root"] = repo_root_str
        res["target_alias"] = target_alias
        return res

    return {"ok": False, "error": f"Unknown tool: {name}"}


def dispatch_jsonrpc(
    req: Dict[str, Any],
    *,
    default_target_uri: str,
    default_target_alias: str = "",
    state_dir: Optional[str] = None,
    ident: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, Any]]:
    if not isinstance(req, dict):
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}}
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params")
    if params is None:
        params = {}
    elif not isinstance(params, dict):
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": "params must be an object"}}

    if method in ("notifications/initialized", "notifications/cancelled"):
        return None
    if method == "initialize":
        client_ver = str(params.get("protocolVersion") or "")
        chosen_ver = client_ver if client_ver in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": chosen_ver,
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
        alias = default_target_alias or ("local" if default_target_uri == "local" else default_target_uri.replace("ssh://", ""))
        eff_ident = ident or detect_agent_identity()
        try:
            res = handle_tool_call(
                tname,
                targs,
                default_target_alias=alias,
                default_target_uri=default_target_uri,
                state_dir=state_dir,
                ident=eff_ident,
            )
            is_err = not bool(res.get("ok", True))
        except (ConfigError, SnapshotError, TransportError, ValueError, Exception) as exc:
            res = {"ok": False, "error": str(exc)}
            is_err = True
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps(res, ensure_ascii=False, separators=(",", ":"))}
                ],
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


def run_mcp_stdio(
    *,
    default_target_uri: str,
    default_target_alias: str = "",
    state_dir: Optional[str] = None,
) -> int:
    ident = detect_agent_identity()
    last_framed = False
    while True:
        try:
            item = _read_message()
        except Exception as exc:
            try:
                _write_message(
                    {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}},
                    framed=last_framed,
                )
            except BrokenPipeError:
                return 0
            continue
        if item is None:
            return 0
        msg, is_framed = item
        last_framed = is_framed
        try:
            resp = dispatch_jsonrpc(
                msg,
                default_target_uri=default_target_uri,
                default_target_alias=default_target_alias,
                state_dir=state_dir,
                ident=ident,
            )
        except Exception as exc:
            resp = {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32603, "message": str(exc)},
            }
        if resp is not None:
            try:
                _write_message(resp, framed=is_framed)
            except BrokenPipeError:
                return 0
