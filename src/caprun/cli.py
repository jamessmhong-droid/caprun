"""Command-line interface for caprun.

Exit codes:
  0   Job succeeded (or explicit --detach accepted)
  1   Job finished with non-zero exit code (or exact command exit code)
  2   CLI usage / config / snapshot validation error
  69  Transport / SSH / remote worker unavailable (EX_UNAVAILABLE)
  75  Still running after --wait / wait --timeout (EX_TEMPFAIL)
"""

from __future__ import annotations

import argparse
import base64
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import __version__
from .config import (
    SAMPLE_CONFIG_TOML,
    ConfigError,
    get_custom_agents,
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
from .worker import (
    TERMINAL_STATES,
    _fchmod_safe,
    _replace_retry,
    flock_exclusive,
    format_bytes,
    funlock,
    parse_bytes,
    parse_duration,
    state_root,
)

EX_USAGE = 2
EX_UNAVAILABLE = 69
EX_TEMPFAIL = 75

CAPRUN_RUN_FLAGS = frozenset(
    {
        "--target",
        "--preset",
        "--cpu",
        "--mem",
        "--gpu",
        "--gpu-mem",
        "--timeout",
        "--detach",
        "--wait",
        "--clean",
        "--no-snapshot",
        "--shield",
        "--no-shield",
        "--net",
        "--allow-host",
        "--strict-allowlist",
        "--no-default-allow",
        "--no-gpu",
        "--isolate",
        "--image",
        "--json",
    }
)


# ---------------------------------------------------------------------------
# Local Job -> Target Index (so `caprun wait <id>` works for remote jobs!)
# ---------------------------------------------------------------------------


def _local_index_dir() -> Path:
    """Always use the LOCAL client state root for job_index.json (never a remote --state-dir!)."""
    return state_root(None)


def record_job_target(job_id: str, alias: str, uri: str) -> None:
    """Flock-locked atomic read-modify-write of local job_id -> target index (never raises)."""
    try:
        idx_dir = _local_index_dir()
        idx_path = idx_dir / "job_index.json"
        lock_path = idx_dir / "job_index.lock"
        import tempfile

        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        locked = False
        try:
            locked = flock_exclusive(fd, blocking=True)
            data: Dict[str, Dict[str, Any]] = {}
            if idx_path.is_file():
                try:
                    loaded = json.loads(idx_path.read_text(encoding="utf-8"))
                    data = loaded if isinstance(loaded, dict) else {}
                except (OSError, ValueError):
                    data = {}
            data[job_id] = {"alias": alias, "uri": uri, "ts": time.time()}
            if len(data) > 200:
                keep = sorted(data.items(), key=lambda kv: kv[1].get("ts", 0), reverse=True)[:200]
                data = dict(keep)
            tfd, tmp_name = tempfile.mkstemp(dir=str(idx_dir), prefix=".job_index.", suffix=".tmp")
            try:
                _fchmod_safe(tfd, 0o600)
                with os.fdopen(tfd, "w", encoding="utf-8") as f:
                    json.dump(data, f, ensure_ascii=True)
                    f.flush()
                _replace_retry(tmp_name, str(idx_path))
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
        finally:
            if locked:
                funlock(fd)
            os.close(fd)
    except (OSError, ValueError, TypeError):
        pass


def find_indexed_job_target(job_id_prefix: str) -> Optional[Tuple[str, str]]:
    """Look up a uniquely matching job_id prefix in the local client job index, or return None."""
    try:
        idx_path = _local_index_dir() / "job_index.json"
        if idx_path.is_file():
            data = json.loads(idx_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return None
            pref = job_id_prefix.strip().lower()
            if not pref:
                return None
            matches = [v for k, v in data.items() if isinstance(k, str) and k.startswith(pref) and isinstance(v, dict)]
            if len(matches) == 1 and "alias" in matches[0] and "uri" in matches[0]:
                return (str(matches[0]["alias"]), str(matches[0]["uri"]))
    except (OSError, ValueError, TypeError):
        pass
    return None


def lookup_job_target(
    job_id_prefix: str,
    target_arg: Optional[str],
    cfg: Dict[str, Any],
) -> Tuple[str, str]:
    if target_arg:
        return resolve_target(target_arg, cfg)
    hit = find_indexed_job_target(job_id_prefix)
    if hit is not None:
        return hit
    return resolve_target(None, cfg)


# ---------------------------------------------------------------------------
# Formatting Helpers
# ---------------------------------------------------------------------------


def _print_json(data: Any) -> None:
    sys.stdout.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    sys.stdout.flush()


def _normalize_job_exit_code(res: Dict[str, Any]) -> int:
    """Map job state + raw exit_code to a safe 0..255 POSIX process exit code (never silently 0 on failure!)."""
    state = str(res.get("state") or "")
    ec = res.get("exit_code")
    if state == "succeeded":
        return 0
    if isinstance(ec, int):
        if 1 <= ec <= 255:
            return ec
        if ec < 0:
            code = 128 + abs(ec)
            return code if 1 <= code <= 255 else 1
        if ec > 255:
            # Windows 32-bit NTSTATUS (e.g. 0xC0000000) can wrap to 0 under modulo 256!
            low = ec & 0xFF
            return low if low != 0 else 1
    return 1


def _print_job_summary(res: Dict[str, Any], target_alias: str) -> None:
    jid = res.get("job_id", "?")
    state = res.get("state", "?")
    ec = res.get("exit_code")
    dur = res.get("duration_s")
    peak = format_bytes(res.get("peak_mem_bytes"))
    dur_s = f"{dur:.1f}s" if isinstance(dur, (int, float)) else "-"
    hdr = (
        f"[caprun] job={jid} target={target_alias} state={state} "
        f"exit={ec if ec is not None else '-'} dur={dur_s} peak_ram={peak}"
    )
    if res.get("slot_id") is not None:
        hdr += f" slot={res['slot_id']}"
    if res.get("assigned_gpus"):
        hdr += f" gpu={res['assigned_gpus']}"
    print(hdr)
    if res.get("wait_reason"):
        print(f"  wait: {res['wait_reason']}")
    if res.get("error_detail"):
        print(f"  error: {res['error_detail']}")
    if res.get("retry_hint"):
        print(f"  hint: {res['retry_hint']}")
    tail = res.get("tail") or []
    if tail:
        print("  --- tail ---")
        for line in tail[-20:]:
            print(f"  {line}")
    if res.get("detached") or (res.get("completed") is False):
        tflag = f"-t {target_alias} " if target_alias != "local" else ""
        print(f"  (still active) caprun logs -f {tflag}{jid[:8]} | caprun wait {tflag}{jid[:8]}")


def _render_status_table(snap: Dict[str, Any], target_label: str) -> str:
    host = snap.get("host") or {}
    snap_ts = float(snap.get("ts") or time.time())
    lines: List[str] = []
    tot_ram = format_bytes(host.get("ram_total_bytes"))
    av_ram = format_bytes(host.get("ram_available_bytes"))
    ext_ram = format_bytes(host.get("ram_external_bytes"))
    cpu_used = sum((host.get("cpu_by_agent") or {}).values())
    lines.append(
        f"caprun target={target_label} ({host.get('hostname', '?')}) "
        f"[{host.get('enforcement', '?')}]"
    )
    lines.append(
        f"  CPU: {cpu_used}/{host.get('cpu_budget', '?')}c (host {host.get('cpu_total', '?')}c, load {host.get('loadavg')})  "
        f"RAM: {av_ram} avail / {tot_ram} total (external {ext_ram})"
    )
    for g in host.get("gpus") or []:
        lines.append(
            f"  GPU {g['index']} ({g['name']}): "
            f"{format_bytes(g['used_bytes'])}/{format_bytes(g['total_bytes'])} used, "
            f"{format_bytes(g['free_bytes'])} free (external {format_bytes(g.get('external_bytes', 0))})"
        )

    detected = snap.get("detected_agents") or []
    detected_llms = snap.get("detected_llms") or []
    running = snap.get("running") or []
    queued = snap.get("queued") or []
    recent = snap.get("recent") or []

    if detected_llms:
        lines.append(f"\nLOCAL LLM SERVERS ({len(detected_llms)} auto-detected):")
        for m in detected_llms:
            model_s = f" · {m['model']}" if m.get("model") else ""
            port_s = f" :{m['port']}" if m.get("port") else ""
            gpu_s = (
                f"  VRAM {format_bytes(m['vram_bytes'])} (GPU {','.join(str(g['index']) for g in m.get('gpus') or [])})"
                if m.get("vram_bytes")
                else ""
            )
            lines.append(
                f"  [{m.get('display_name', m['engine'])}]{model_s}{port_s}  "
                f"RAM {format_bytes(m.get('rss_bytes'))}{gpu_s}  {m.get('cpu_pct', 0):.0f}% CPU"
            )

    if detected:
        cli_det = [a for a in detected if a.get("kind") == "cli"]
        desk_det = [a for a in detected if a.get("kind") != "cli"]
        lines.append(f"\nLIVE AI AGENTS ({len(detected)} auto-detected, no RAM cap):")
        for a in cli_det[:8]:
            proj = f" ({a['project_name']})" if a.get("project_name") else ""
            child = f" -> {a['active_child']}" if a.get("active_child") else ""
            lines.append(
                f"  [{a.get('display_name', a['agent_name'])}]{proj} "
                f"{format_bytes(a.get('rss_bytes'))}  {a.get('cpu_pct', 0):.1f}% CPU  "
                f"({a.get('activity', 'idle')}){child}"
            )
        if desk_det:
            desk_str = ", ".join(
                f"{a.get('display_name', a['agent_name'])} {format_bytes(a.get('rss_bytes'))}" for a in desk_det
            )
            lines.append(f"  Desktop apps: {desk_str}")

    lines.append(f"\nPROTECTED RUNNING ({len(running)}):")
    if not running:
        lines.append("  (none)")
    for j in running:
        elapsed = max(0.0, snap_ts - float(j.get("started_at") or j.get("created_at") or snap_ts))
        gpu_s = f" gpu={j['assigned_gpus']}" if j.get("assigned_gpus") else ""
        proj_s = f" ({j['project_name']}:{j['git_branch']})" if j.get("project_name") else ""
        lines.append(
            f"  {j['job_id'][:8]} [{j['agent_id']}]{proj_s} {elapsed:5.0f}s "
            f"{j['req_cpu']}c {format_bytes(j.get('cur_mem_bytes'))}/{format_bytes(j.get('req_mem_bytes'))}{gpu_s}  "
            f"{j['command_display'][:60]}"
        )

    lines.append(f"\nQUEUED ({len(queued)}):")
    if not queued:
        lines.append("  (none)")
    for j in queued:
        lines.append(
            f"  {j['job_id'][:8]} [{j['agent_id']}] {j['req_cpu']}c/{format_bytes(j.get('req_mem_bytes'))}  "
            f"{j['command_display'][:45]}  -- {j.get('wait_reason') or 'queued'}"
        )

    if recent:
        lines.append(f"\nRECENT ({min(8, len(recent))}):")
        for j in recent[:8]:
            dur = (
                f"{(j['finished_at'] - j['started_at']):.1f}s"
                if j.get("started_at") and j.get("finished_at")
                else "-"
            )
            lines.append(
                f"  {j['job_id'][:8]} [{j['agent_id']}] {j['state']:10s} exit={str(j.get('exit_code')):3s} "
                f"dur={dur:>6s} peak={format_bytes(j.get('peak_mem_bytes')):>6s}  {j['command_display'][:50]}"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------


def cmd_run(args: argparse.Namespace) -> int:
    cwd = Path.cwd()
    _, cfg = load_effective_config(cwd)
    target_alias, target_uri = resolve_target(args.target, cfg)

    raw_cmd = list(args.command or [])
    had_sep = bool(raw_cmd and raw_cmd[0] == "--")
    command = raw_cmd[1:] if had_sep else raw_cmd
    if not command:
        sys.stderr.write("[caprun] usage error: `caprun run` requires a command after --\n")
        return EX_USAGE

    if not had_sep:
        suspicious = [tok for tok in command if tok in CAPRUN_RUN_FLAGS]
        if suspicious:
            sys.stderr.write(
                f"[caprun] warning: {suspicious[0]} came after the command without `--`, "
                f"so it is being passed to `{command[0]}`, not caprun.\n"
            )

    if not args.target and cfg.get("_proj_default_target") and target_uri != "local":
        sys.stderr.write(f"[caprun] using repo default_target={target_alias} ({target_uri})\n")

    presets = get_presets(cfg)
    preset_cfg: Dict[str, Any] = {}
    if args.preset:
        if args.preset not in presets:
            avail = ", ".join(sorted(presets.keys()))
            sys.stderr.write(f"[caprun] unknown preset {args.preset!r}. Available presets: {avail}\n")
            return EX_USAGE
        preset_cfg = presets[args.preset]

    cpu = args.cpu if args.cpu is not None else preset_cfg.get("cpu", 1)
    mem = args.mem if args.mem is not None else preset_cfg.get("mem", "4G")
    gpu = args.gpu if args.gpu is not None else preset_cfg.get("gpu", 0)
    gpu_mem = args.gpu_mem if args.gpu_mem is not None else preset_cfg.get("gpu_mem", 0)
    timeout = args.timeout if args.timeout is not None else preset_cfg.get("timeout", "1h")

    # Validate syntax upfront before snapshotting or opening SSH
    parse_bytes(mem)
    parse_bytes(gpu_mem)
    parse_duration(timeout)

    locks = list(preset_cfg.get("locks") or []) + list(args.lock or [])
    artifacts_globs = list(preset_cfg.get("artifacts") or []) + list(args.artifacts or [])

    env_cfg = cfg.get("env") or {}
    setup_cmd = args.setup if args.setup is not None else str(env_cfg.get("setup") or "")
    verify_import = str(env_cfg.get("verify_import") or "")
    env_secrets = resolve_env_passthrough(cfg, extra_names=args.env_pass, is_remote=(target_uri != "local"))
    shared_links = resolve_shared_links(cfg, target_alias, target_uri)

    snap_cfg = cfg.get("snapshot") or {}
    include_paths = list(snap_cfg.get("include") or [])
    max_untracked_mb = int(snap_cfg.get("max_untracked_mb", 50))

    use_slot = not args.no_snapshot
    snap_b64 = ""
    snap_ext = ""
    project_id = ""
    project_name = cwd.name
    subdir = ""
    git_branch = ""
    git_commit = ""
    git_dirty = False
    exec_cwd_fallback = str(cwd) if target_uri == "local" else ""
    if not use_slot and target_uri != "local":
        sys.stderr.write(
            "[caprun] note: --no-snapshot on remote target runs in an isolated remote scratch dir "
            "(omit --no-snapshot to sync this repo).\n"
        )

    if use_slot:
        snap = build_snapshot(
            cwd,
            include_paths=include_paths,
            max_untracked_mb=max_untracked_mb,
            allow_non_git=(target_uri == "local"),
        )
        if snap.warning:
            sys.stderr.write(f"[caprun] warning: {snap.warning}\n")
        project_name = snap.project_name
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
            exec_cwd_fallback = str(cwd) if target_uri == "local" else ""

    ident = detect_agent_identity(explicit_agent=args.agent)
    wait_s = 0.0 if args.detach else float(args.wait)
    client_job_id = uuid.uuid4().hex[:12]

    shield_pol = get_shield_policy(cfg)
    if getattr(args, "no_shield", False):
        shield_enabled: Optional[bool] = False
    elif getattr(args, "shield", False):
        shield_enabled = True
    else:
        shield_enabled = shield_pol["enabled"]
    net_policy = getattr(args, "net", None) or shield_pol["net"]
    strict_allowlist_flag = bool(getattr(args, "strict_allowlist", False) or getattr(args, "no_default_allow", False))
    strict_allowlist: Optional[bool] = True if strict_allowlist_flag else shield_pol["strict_allowlist"]
    if strict_allowlist_flag and getattr(args, "net", None) in ("monitor", "open"):
        sys.stderr.write("[caprun] usage error: --strict-allowlist requires --net allowlist (cannot combine with monitor/open)\n")
        return EX_USAGE
    if strict_allowlist and not getattr(args, "net", None) and net_policy in (None, "monitor", "open"):
        net_policy = "allowlist"
    isolate_no_gpu: Optional[bool] = True if getattr(args, "no_gpu", False) else shield_pol["isolate_no_gpu"]
    isolate_mode = getattr(args, "isolate", None) or shield_pol["isolate"] or "host"
    container_image = getattr(args, "image", None) or shield_pol["docker_image"] or ""
    allow_hosts = list(shield_pol["allow_hosts"]) + [str(h).strip().lower() for h in (getattr(args, "allow_host", None) or []) if str(h).strip()]

    payload: Dict[str, Any] = {
        "job_id": client_job_id,
        "command": command,
        "cwd": exec_cwd_fallback,
        "subdir": subdir,
        "project_id": project_id,
        "project_name": project_name,
        "git_branch": git_branch,
        "git_commit": git_commit,
        "git_dirty": git_dirty,
        "use_slot": use_slot,
        "clean_slot": bool(args.clean),
        "snapshot_b64": snap_b64,
        "snapshot_ext": snap_ext,
        "shared_links": shared_links,
        "locks": locks,
        "setup_cmd": setup_cmd,
        "verify_import": verify_import,
        "artifacts_globs": artifacts_globs,
        "env_secrets": env_secrets,
        "cpu": int(cpu),
        "mem": mem,
        "gpu": int(gpu),
        "gpu_mem": gpu_mem,
        "gpu_indices": [int(x) for x in (args.gpu_index or [])],
        "timeout": timeout,
        "preset": args.preset or "",
        "shield_enabled": shield_enabled,
        "net_policy": net_policy or "",
        "net_allow_hosts": allow_hosts,
        "strict_allowlist": strict_allowlist,
        "isolate_no_gpu": isolate_no_gpu,
        "extra_deny_paths": list(shield_pol["extra_deny_paths"]),
        "isolate_mode": isolate_mode,
        "container_image": container_image,
        "is_local": (target_uri == "local"),
        "clamp_cpu": bool(args.preset and args.cpu is None),
        "clamp_mem": bool(args.preset and args.mem is None),
        "wait_s": wait_s,
        "agent_name": ident["agent_name"],
        "agent_id": ident["agent_id"],
        "owner_key": ident["owner_key"],
    }

    # Record job_id -> target BEFORE submit so SSH disconnect during inline wait never loses the target
    record_job_target(client_job_id, target_alias, target_uri)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    try:
        res = tr.call("submit", payload, timeout=max(60.0, wait_s + 30.0))
    except (TransportError, subprocess.TimeoutExpired):
        tflag = f"-t {target_alias} " if target_alias != "local" else ""
        sys.stderr.write(
            f"[caprun] connection dropped while submitting/waiting; if accepted remotely, check with:\n"
            f"  caprun wait {tflag}{client_job_id} | caprun logs {tflag}{client_job_id}\n"
        )
        raise

    if res.get("ok") and res.get("job_id") and res["job_id"] != client_job_id:
        record_job_target(res["job_id"], target_alias, target_uri)

    if args.json:
        _print_json({**res, "target_alias": target_alias})
    else:
        if not res.get("ok"):
            sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
            return 1
        if res.get("clamped_notice"):
            sys.stderr.write(f"[caprun] note: preset '{args.preset}' clamped to target budget ({res['clamped_notice']}).\n")
        if res.get("isolate_notice"):
            sys.stderr.write(f"[caprun] note: {res['isolate_notice']}\n")
        _print_job_summary(res, target_alias)

    if not res.get("ok"):
        return 1
    if res.get("detached"):
        if args.detach:
            return 0
        sys.stderr.write(
            f"[caprun] job {res.get('job_id')} is still running after --wait {wait_s:.0f}s "
            f"(exiting {EX_TEMPFAIL}; run `caprun wait {res.get('job_id')[:8]}`).\n"
        )
        return EX_TEMPFAIL
    return _normalize_job_exit_code(res)


def cmd_status(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = resolve_target(args.target, cfg)
    custom_agents = get_custom_agents(cfg) or None
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    if args.watch:
        try:
            for snap in tr.stream_status(interval_s=args.interval, limit=args.limit, custom_agents=custom_agents):
                if args.json:
                    sys.stdout.write(json.dumps(snap, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
                else:
                    sys.stdout.write("\x1b[2J\x1b[H")
                    sys.stdout.write(_render_status_table(snap, target_alias) + "\n")
                    sys.stdout.flush()
        except KeyboardInterrupt:
            return 0
        return 0

    req_s: Dict[str, Any] = {"limit": args.limit, "ensure_dispatch": True}
    if custom_agents:
        req_s["custom_agents"] = custom_agents
    res = tr.call("status", req_s, timeout=20.0)
    if args.json:
        _print_json(res)
    elif not res.get("ok"):
        sys.stderr.write(f"[caprun] error: {res.get('error') or 'status failed'}\n")
        return 1
    else:
        print(_render_status_table(res, target_alias))
    return 0 if res.get("ok") else 1


def cmd_wait(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = lookup_job_target(args.job_id, args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call(
        "wait",
        {"job_id": args.job_id, "timeout_s": float(args.timeout)},
        timeout=float(args.timeout) + 30.0,
    )
    if args.json:
        _print_json({**res, "target_alias": target_alias})
    elif res.get("ok"):
        _print_job_summary(res, target_alias)
    else:
        sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
    if not res.get("ok"):
        return 1
    if not res.get("completed"):
        sys.stderr.write(f"[caprun] job {args.job_id} is still active after {args.timeout:.0f}s (exit {EX_TEMPFAIL}).\n")
        return EX_TEMPFAIL
    return _normalize_job_exit_code(res)


def cmd_logs(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    _, target_uri = lookup_job_target(args.job_id, args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    offset = 0
    first = True
    try:
        while True:
            used_tail = bool(first and args.tail is not None)
            payload: Dict[str, Any] = {"job_id": args.job_id, "offset": offset}
            if used_tail:
                payload["tail"] = args.tail
            res = tr.call("logs", payload, timeout=20.0)
            if not res.get("ok"):
                sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
                return 1
            chunk = res.get("chunk") or ""
            if chunk:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            new_offset = int(res.get("next_offset", offset))
            progressed = new_offset > offset
            offset = new_offset
            first = False
            # Drain all remaining bytes even on terminal jobs (>256KB logs!)
            if res.get("truncated") and progressed and not used_tail:
                continue
            if not args.follow or res.get("state") in TERMINAL_STATES:
                break
            time.sleep(0.6)
    except KeyboardInterrupt:
        return 0
    return 0


def cmd_cancel(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    _, target_uri = lookup_job_target(args.job_id, args.target, cfg)
    ident = detect_agent_identity(explicit_agent=args.agent)
    if args.force and ident.get("is_agent") and os.environ.get("CAPRUN_ALLOW_FORCE") != "1":
        sys.stderr.write(
            "[caprun] refused: `--force` is blocked inside detected AI agent sessions "
            "(accident prevention). Humans can run it directly or set CAPRUN_ALLOW_FORCE=1.\n"
        )
        return 1
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call(
        "cancel",
        {
            "job_id": args.job_id,
            "owner_key": ident["owner_key"],
            "agent_name": ident["agent_name"],
            "force": bool(args.force),
        },
        timeout=20.0,
    )
    if args.json:
        _print_json(res)
    elif res.get("ok"):
        print(f"[caprun] cancel {res.get('job_id')} -> state={res.get('state')}")
    else:
        sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
    return 0 if res.get("ok") else 1


def cmd_pull(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    _, target_uri = lookup_job_target(args.job_id, args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call("tar_artifacts", {"job_id": args.job_id}, timeout=60.0)
    if not res.get("ok"):
        sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
        return 1
    files = res.get("files") or []
    if not files:
        print(f"[caprun] job {res.get('job_id')} has no artifacts.")
        return 0
    out_dir = (
        Path(args.out).expanduser()
        if args.out
        else (Path.home() / ".local" / "share" / "caprun" / "pulled" / res["job_id"])
    ).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_tar = base64.b64decode(res["tar_b64"])
    extracted_cnt = 0
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                continue
            dest = (out_dir / member.name).resolve()
            if not dest.is_relative_to(out_dir):
                continue
            if hasattr(tarfile, "data_filter"):
                tf.extract(member, path=str(out_dir), filter="data")
            else:
                tf.extract(member, path=str(out_dir))
            if member.isfile():
                extracted_cnt += 1
    print(f"[caprun] pulled {extracted_cnt} file(s) into {out_dir}")
    for f in files[:20]:
        print(f"  {f}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call("doctor", {}, timeout=20.0)
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        sys.stderr.write(f"[caprun] error: {res.get('error') or 'doctor failed'}\n")
        return 1
    print(f"caprun doctor — target={target_alias} ({target_uri})")
    print(f"  host:        {res.get('hostname')} ({res.get('platform')})")
    print(f"  python:      {res.get('python')}")
    print(f"  launcher:    {res.get('launcher')} [{res.get('enforcement')}]")
    sh_info = res.get("shield") or {}
    sh_cfg = res.get("shield_config") or {}
    if sh_info:
        print(
            f"  shield:      {sh_info.get('label')} "
            f"(vault={'on' if sh_cfg.get('enabled', True) else 'off'}, "
            f"default_net={sh_cfg.get('net_policy', 'monitor')}, "
            f"strict_allowlist={'on' if sh_cfg.get('strict_allowlist') else 'off'}, "
            f"no_gpu={'on' if sh_cfg.get('isolate_no_gpu') else 'off'})"
        )
    iso_rt = res.get("isolation_runtimes") or {}
    if iso_rt:
        bits = []
        for k in ("docker", "podman", "bwrap"):
            ri = iso_rt.get(k) or {}
            if ri.get("ready"):
                bits.append(f"{k}=ready({ri.get('version') or 'ok'})")
            elif ri.get("installed"):
                bits.append(f"{k}=unavailable")
            else:
                bits.append(f"{k}=no")
        print(f"  isolation:   {'  '.join(bits)}  [recommended={iso_rt.get('recommended', 'host')}]")
    sd = res.get("systemd") or {}
    if res.get("os") == "linux":
        print(f"  systemd:     available={sd.get('available')} controllers={sd.get('controllers')} linger={sd.get('linger')}")
    print(
        f"  CPU:         {res.get('cpu_logical')} logical ({res.get('cpu_physical_groups')} physical groups) "
        f"| budget={res.get('budget', {}).get('max_cpu')}"
    )
    print(
        f"  RAM:         {format_bytes(res.get('ram_available_bytes'))} avail / "
        f"{format_bytes(res.get('ram_total_bytes'))} total "
        f"| budget={format_bytes(res.get('budget', {}).get('max_mem_bytes'))}"
    )
    gpus = res.get("gpus") or []
    if gpus:
        for g in gpus:
            print(
                f"  GPU {g['index']}:       {g['name']} — "
                f"{format_bytes(g['free_bytes'])} free / {format_bytes(g['total_bytes'])} total"
            )
    else:
        print("  GPU:         none detected")
    print(f"  tools:       git={res.get('git_available')} uv={res.get('uv_available')}")
    for w in res.get("warnings") or []:
        print(f"  [warning]    {w}")
    return 0


def cmd_budget(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    _, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call(
        "set_budget",
        {
            "max_cpu": args.max_cpu,
            "max_mem": args.max_mem,
            "ram_reserve": args.ram_reserve,
            "max_slots": args.max_slots,
        },
        timeout=15.0,
    )
    if args.json:
        _print_json(res)
    else:
        b = res.get("budget") or {}
        print(
            f"[caprun] budget updated: max_cpu={b.get('max_cpu')} "
            f"max_mem={format_bytes(b.get('max_mem_bytes'))} "
            f"reserve={format_bytes(b.get('ram_reserve_bytes'))} "
            f"max_slots={b.get('max_slots_per_project')}"
        )
    return 0 if res.get("ok") else 1


def cmd_gc(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    _, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    res = tr.call("gc", {"days": args.days, "clean_slots": bool(args.clean_slots)}, timeout=60.0)
    if args.json:
        _print_json(res)
    else:
        print(
            f"[caprun] gc complete: removed {res.get('removed_jobs', 0)} old job(s), "
            f"{res.get('removed_slots', 0)} idle slot(s)"
        )
    return 0 if res.get("ok") else 1


def cmd_whoami(args: argparse.Namespace) -> int:
    ident = detect_agent_identity(explicit_agent=args.agent)
    if args.json:
        _print_json(ident)
    else:
        print(
            f"agent_name={ident['agent_name']}  agent_id={ident['agent_id']}  "
            f"owner_key={ident['owner_key']}  is_agent={bool(ident['is_agent'])}"
        )
    return 0


def cmd_init(args: argparse.Namespace) -> int:
    dest = Path.cwd() / "caprun.toml"
    if dest.exists() and not args.force:
        sys.stderr.write(f"{dest} already exists (use --force to overwrite).\n")
        return 1
    dest.write_text(SAMPLE_CONFIG_TOML, encoding="utf-8")
    print(f"[caprun] created {dest}")
    return 0


def cmd_ui(args: argparse.Namespace) -> int:
    from .ui_server import run_ui_server

    _, cfg = load_effective_config(Path.cwd())
    raw_targets = args.target or []
    resolved: List[Tuple[str, str]] = []
    if not raw_targets:
        alias, uri = resolve_target(None, cfg)
        resolved.append((alias, uri))
        targets_map = cfg.get("targets") or cfg.get("target") or {}
        if isinstance(targets_map, dict):
            for name in targets_map:
                a2, u2 = resolve_target(name, cfg)
                if all(u != u2 for _, u in resolved):
                    resolved.append((a2, u2))
    else:
        for t in raw_targets:
            resolved.append(resolve_target(t, cfg))

    explicit_port = args.port is not None
    return run_ui_server(
        targets=resolved,
        port=int(args.port) if explicit_port else 7421,
        state_dir=args.state_dir,
        open_browser=(not args.no_open),
        read_only=bool(getattr(args, "read_only", False)),
        auto_port=(not explicit_port),
        custom_agents=get_custom_agents(cfg),
    )


def cmd_demo(args: argparse.Namespace) -> int:
    """Run a 5-second side-by-side OOM containment demo on local or remote SSH target."""
    from .ui_server import DEMO_HEALTHY_CODE, DEMO_RUNAWAY_CODE

    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    if tr.is_remote:
        tr._ensure_remote_worker()
    py_cmd = tr.remote_python if tr.is_remote else sys.executable

    print(f"[caprun demo] Target: {target_alias} ({target_uri})")
    print("  1. Launching `claude` (128M RAM cap) -> healthy 5s work")
    print("  2. Launching `codex`  (64M RAM cap)  -> runaway allocating 150MB")

    good = tr.call(
        "submit",
        {
            "job_id": uuid.uuid4().hex[:12],
            "command": [py_cmd, "-c", DEMO_HEALTHY_CODE],
            "cwd": "",
            "project_name": "caprun-demo",
            "use_slot": False,
            "cpu": 1,
            "mem": "128M",
            "timeout": "30s",
            "preset": "demo",
            "is_local": (target_uri == "local"),
            "wait_s": 0,
            "agent_name": "claude",
            "agent_id": "claude-demo",
            "owner_key": "cli:demo",
        },
        timeout=20.0,
    )
    bad = tr.call(
        "submit",
        {
            "job_id": uuid.uuid4().hex[:12],
            "command": [py_cmd, "-c", DEMO_RUNAWAY_CODE],
            "cwd": "",
            "project_name": "caprun-demo",
            "use_slot": False,
            "cpu": 1,
            "mem": "64M",
            "timeout": "30s",
            "preset": "demo",
            "is_local": (target_uri == "local"),
            "wait_s": 0,
            "agent_name": "codex",
            "agent_id": "codex-demo",
            "owner_key": "cli:demo",
        },
        timeout=20.0,
    )
    if not good.get("ok") or not bad.get("ok"):
        sys.stderr.write(f"[caprun demo] submit failed: {good.get('error') or bad.get('error')}\n")
        return 1

    print("  Waiting for both jobs to finish...")
    wb = tr.call("wait", {"job_id": bad["job_id"], "timeout_s": 25.0}, timeout=35.0)
    wg = tr.call("wait", {"job_id": good["job_id"], "timeout_s": 25.0}, timeout=35.0)

    print("\n--- Result ---")
    print(
        f"  codex  (64M cap):  state={wb.get('state')} exit={wb.get('exit_code')} "
        f"peak={format_bytes(wb.get('peak_mem_bytes'))}"
        + (f"  ({wb['retry_hint']})" if wb.get("retry_hint") else "")
    )
    print(
        f"  claude (128M cap): state={wg.get('state')} exit={wg.get('exit_code')} "
        f"peak={format_bytes(wg.get('peak_mem_bytes'))}"
    )
    if wb.get("state") == "oom_killed" and wg.get("state") == "succeeded":
        print("\n✓ Seatbelt worked: runaway codex was stopped at its RAM cap while claude finished safely!")
        return 0
    return 1


def cmd_setup(args: argparse.Namespace) -> int:
    from .setup_cmd import run_setup

    return run_setup(
        yes=bool(args.yes),
        dry_run=bool(args.dry_run),
        remove=bool(args.remove),
        add_targets=list(args.add_target or []),
    )


def cmd_install_app(args: argparse.Namespace) -> int:
    from .app_installer import IS_LINUX, IS_MAC, IS_WINDOWS, install_app_launcher, uninstall_app_launcher

    if args.remove:
        ok, msg = uninstall_app_launcher()
        print(f"[caprun] {msg}")
        return 0 if ok else 1

    ok, msg = install_app_launcher(also_desktop=bool(args.desktop), pin_dock=bool(args.dock))
    print(f"[caprun] {msg}")
    if ok:
        if IS_MAC and not args.dock:
            print("  Tip: Pass `--dock` to pin automatically, or drag ~/Applications/caprun.app onto your Dock.")
        elif IS_WINDOWS:
            print("  Tip: Search `caprun` in the Start Menu and right-click -> Pin to taskbar.")
        elif IS_LINUX:
            print("  Tip: Launch `caprun` from your Applications menu and pin it to your dock/panel.")
    return 0 if ok else 1


def cmd_launch(args: argparse.Namespace) -> int:
    from .app_installer import launch_or_open_ui

    res = launch_or_open_ui(
        state_dir=args.state_dir,
        port=args.port,
        open_browser=(not args.no_open),
    )
    if args.json:
        _print_json(res)
    elif res.get("ok"):
        mode = "reused running board" if res.get("reused") else "started background board"
        print(f"[caprun] {mode} at {res['url']}")
    else:
        sys.stderr.write(f"[caprun] error: {res.get('error')}\n")
    return 0 if res.get("ok") else 1


def cmd_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import run_mcp_stdio

    _, cfg = load_effective_config(Path.cwd())
    default_alias, default_uri = resolve_target(args.target, cfg)
    return run_mcp_stdio(
        default_target_alias=default_alias,
        default_target_uri=default_uri,
        state_dir=args.state_dir,
    )


def cmd_scan(args: argparse.Namespace) -> int:
    from .inventory import scan_inventory_extensions, scan_inventory_models
    from .scanner import scan_directory

    if getattr(args, "extensions", False):
        res = scan_inventory_extensions()
        res.setdefault("path", "installed IDE extensions (" + (", ".join(res.get("roots") or []) or "none found") + ")")
    elif getattr(args, "models", False):
        res = scan_inventory_models("all")
        res.setdefault("path", "local AI model folders (" + (", ".join(res.get("roots") or []) or "none found") + ")")
    else:
        target_dir = args.path or str(Path.cwd())
        res = scan_directory(target_dir, include_code_audit=bool(getattr(args, "audit", False)))
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        sys.stderr.write(f"[caprun scan] error: {res.get('error')}\n")
        return 1
    counts = res.get("counts") or {}
    mstats = res.get("model_stats") or {}
    model_bits = []
    if mstats.get("gguf"):
        model_bits.append(f"gguf={mstats['gguf']}")
    if mstats.get("ollama_models"):
        model_bits.append(f"ollama={mstats['ollama_models']}")
    if mstats.get("hf_configs"):
        model_bits.append(f"hf_cfg={mstats['hf_configs']}")
    if mstats.get("pickles"):
        model_bits.append(f"pickle={mstats['pickles']}")
    if res.get("scanned_extensions") is not None:
        model_bits.append(f"extensions={res['scanned_extensions']}")
    if res.get("audit_enabled"):
        model_bits.append("audit=on")
    model_suffix = (", " + ", ".join(model_bits)) if model_bits else ""
    print(
        f"[caprun scan] {res['path']} — risk={res['risk_level'].upper()} "
        f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, low={counts.get('low', 0)}, "
        f"files={res.get('scanned_files', 0)}{model_suffix})"
    )
    findings = res.get("findings") or []
    if res.get("truncated"):
        print(
            f"  ! Scan stopped at the {res.get('scanned_files', 0)}-file cap (truncated — large repo not fully scanned)."
        )
    if not findings:
        if res.get("truncated"):
            print("  ✓ No risky patterns detected in the scanned subset (inspect remaining files before trusting).")
        else:
            print("  ✓ No supply-chain, credential-theft, or hidden prompt-injection patterns detected.")
        return 0
    for f in findings[:40]:
        print(f"  [{f['severity'].upper():6s}] {f['file']}:{f['line']} ({f['rule']}) — {f['detail']}")
        if f.get("excerpt"):
            print(f"           > {f['excerpt']}")
    return 1 if counts.get("high", 0) > 0 else 0


def cmd_shield(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    action = args.shield_action or "status"

    if action == "policy":
        req: Dict[str, Any] = {}
        if args.net:
            req["net_policy"] = args.net
        if args.enable:
            req["enabled"] = True
        elif args.disable:
            req["enabled"] = False
        if args.allow_host is not None:
            req["allow_hosts"] = list(args.allow_host)
        if getattr(args, "strict_allowlist", False):
            req["strict_allowlist"] = True
        elif getattr(args, "default_allowlist", False):
            req["strict_allowlist"] = False
        if getattr(args, "isolate_no_gpu", False):
            req["isolate_no_gpu"] = True
        elif getattr(args, "allow_host_gpu", False):
            req["isolate_no_gpu"] = False
        res = tr.call("set_shield_config", req, timeout=15.0)
        if args.json:
            _print_json(res)
        elif res.get("ok"):
            c = res.get("config") or {}
            print(
                f"[caprun shield] target={target_alias} updated: "
                f"vault={'on' if c.get('enabled') else 'off'}, net={c.get('net_policy')}, "
                f"strict_allowlist={'on' if c.get('strict_allowlist') else 'off'}, "
                f"isolate_no_gpu={'on' if c.get('isolate_no_gpu') else 'off'}, "
                f"allow_hosts={c.get('allow_hosts')}"
            )
        else:
            sys.stderr.write(f"[caprun shield] error: {res.get('error')}\n")
        return 0 if res.get("ok") else 1

    if action == "clear":
        res = tr.call("clear_security_events", {}, timeout=15.0)
        if args.json:
            _print_json(res)
        else:
            print(f"[caprun shield] cleared {res.get('removed', 0)} security event(s) on {target_alias}")
        return 0 if res.get("ok") else 1

    if action == "demo":
        from .ui_server import DEMO_SHIELD_CODE

        if tr.is_remote:
            tr._ensure_remote_worker()
        py_cmd = tr.remote_python if tr.is_remote else sys.executable
        print(f"[caprun shield demo] Running 3 simulated exfiltration attacks inside Shield on {target_alias}...")
        sub = tr.call(
            "submit",
            {
                "job_id": uuid.uuid4().hex[:12],
                "command": [py_cmd, "-c", DEMO_SHIELD_CODE],
                "cwd": "",
                "project_name": "caprun-shield-demo",
                "use_slot": False,
                "cpu": 1,
                "mem": "128M",
                "timeout": "20s",
                "preset": "shield-demo",
                "shield_enabled": True,
                "net_policy": "allowlist",
                "is_local": (target_uri == "local"),
                "wait_s": 12.0,
                "agent_name": "rogue-pkg",
                "agent_id": "rogue-pkg-demo",
                "owner_key": "cli:shield-demo",
            },
            timeout=25.0,
        )
        if args.json:
            _print_json(sub)
        else:
            _print_job_summary(sub, target_alias)
        return 0 if sub.get("ok") else 1

    # status / events
    res = tr.call("security_events", {"limit": int(args.limit)}, timeout=15.0)
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        sys.stderr.write(f"[caprun shield] error: {res.get('error')}\n")
        return 1
    enf = res.get("enforcement") or {}
    sc = res.get("config") or {}
    print(f"caprun shield — target={target_alias} [{enf.get('label', '?')}]")
    print(
        f"  default_vault={'on' if sc.get('enabled', True) else 'off'}  "
        f"default_net={sc.get('net_policy', 'monitor')}  "
        f"strict_allowlist={'on' if sc.get('strict_allowlist') else 'off'}  "
        f"isolate_no_gpu={'on' if sc.get('isolate_no_gpu') else 'off'}  "
        f"allow_hosts={sc.get('allow_hosts') or []}"
    )
    evs = res.get("events") or []
    if not evs:
        print("  (no blocked or detected security events yet)")
        return 0
    print(f"\nSECURITY AUDIT LOG ({len(evs)}):")
    for e in evs[:20]:
        ts_s = time.strftime("%H:%M:%S", time.localtime(float(e.get("ts") or 0)))
        who = f"{e.get('agent_name') or '?'} / {e.get('process_name') or 'proc'}" + (
            f" (PID {e['pid']})" if e.get("pid") else ""
        )
        print(f"  [{ts_s}] {str(e.get('action', '')).upper():8s} {who} -> {e.get('target')}")
        print(f"             {e.get('detail')}")
    return 0


def cmd_guard(args: argparse.Namespace) -> int:
    _, cfg = load_effective_config(Path.cwd())
    target_alias, target_uri = resolve_target(args.target, cfg)
    tr = TargetTransport(target_uri, state_dir=args.state_dir)
    action = args.guard_action or "status"

    if action == "policy":
        req: Dict[str, Any] = {}
        if args.enable:
            req["enabled"] = True
        elif args.disable:
            req["enabled"] = False
        if args.auto_pause:
            req["auto_pause"] = True
        elif args.alert_only:
            req["auto_pause"] = False
        if args.session_usd is not None:
            req["session_cost_usd"] = float(args.session_usd)
        if args.hourly_usd is not None:
            req["hourly_cost_usd"] = float(args.hourly_usd)
        if args.max_repeat is not None:
            req["max_repeat_cmd"] = int(args.max_repeat)
        if args.max_rpm is not None:
            req["max_llm_rpm"] = int(args.max_rpm)
        if args.max_output_repeat is not None:
            req["max_output_repeat"] = int(args.max_output_repeat)
        if args.max_error_repeat is not None:
            req["max_error_repeat"] = int(args.max_error_repeat)
        if args.edit_thrash is not None:
            req["edit_thrash_revisits"] = int(args.edit_thrash)
        res = tr.call("set_guard_config", req, timeout=15.0)
        if args.json:
            _print_json(res)
        elif res.get("ok"):
            c = res.get("config") or {}
            print(
                f"[caprun guard] target={target_alias} updated: "
                f"enabled={'on' if c.get('enabled') else 'off'}, "
                f"auto_pause={'on' if c.get('auto_pause') else 'off'}, "
                f"session_cap=${float(c.get('session_cost_usd') or 0):.2f}, "
                f"hourly_cap=${float(c.get('hourly_cost_usd') or 0):.2f}, "
                f"max_repeat={c.get('max_repeat_cmd')}x, max_rpm={c.get('max_llm_rpm')}/m"
            )
        else:
            sys.stderr.write(f"[caprun guard] error: {res.get('error')}\n")
        return 0 if res.get("ok") else 1

    if action == "demo":
        from .ui_server import DEMO_LOOP_CODE

        if tr.is_remote:
            tr._ensure_remote_worker()
        py_cmd = tr.remote_python if tr.is_remote else sys.executable
        print(f"[caprun guard demo] Simulating runaway LLM API burst + infinite retry loop on {target_alias}...")
        sub = tr.call(
            "submit",
            {
                "job_id": uuid.uuid4().hex[:12],
                "command": [py_cmd, "-c", DEMO_LOOP_CODE],
                "cwd": "",
                "project_name": "caprun-loop-demo",
                "use_slot": False,
                "cpu": 1,
                "mem": "128M",
                "timeout": "20s",
                "preset": "loop-demo",
                "shield_enabled": True,
                "net_policy": "monitor",
                "is_local": (target_uri == "local"),
                "wait_s": 10.0,
                "agent_name": "loop-demo",
                "agent_id": "loop-demo-agent",
                "owner_key": "cli:loop-demo",
            },
            timeout=25.0,
        )
        if args.json:
            _print_json(sub)
        else:
            _print_job_summary(sub, target_alias)
        return 0 if sub.get("ok") else 1

    res = tr.call("guard_status", {}, timeout=15.0)
    if args.json:
        _print_json(res)
        return 0 if res.get("ok") else 1
    if not res.get("ok"):
        sys.stderr.write(f"[caprun guard] error: {res.get('error')}\n")
        return 1
    c = res.get("config") or {}
    print(f"caprun guard — target={target_alias} [{'ON' if c.get('enabled') else 'OFF'}]")
    print(
        f"  mode={'auto-pause (SIGSTOP)' if c.get('auto_pause') else 'alert + hook/job brake'}  "
        f"session_cap=${float(c.get('session_cost_usd') or 0):.2f}  "
        f"hourly_cap=${float(c.get('hourly_cost_usd') or 0):.2f}  "
        f"max_repeat={c.get('max_repeat_cmd')}x  max_rpm={c.get('max_llm_rpm')}/m"
    )
    print(
        f"  Est. API spend: today=${float(res.get('today_cost_usd') or 0):.2f}  "
        f"last_1h=${float(res.get('hourly_cost_usd') or 0):.2f}  "
        f"tokens_today={int(res.get('today_tokens') or 0):,}"
    )
    sessions = res.get("active_sessions") or []
    if sessions:
        print(f"\nACTIVE SESSIONS ({len(sessions)}):")
        for s in sessions[:10]:
            flag = f" [{str(s.get('loop_risk')).upper()}]" if s.get("loop_risk") != "ok" else ""
            p_tag = " [PAUSED]" if s.get("paused") else ""
            print(
                f"  - {s.get('agent_name')} ({s.get('project_name') or '-'})  "
                f"est=${float(s.get('cost_usd') or 0):.2f}  10m=${float(s.get('cost_10m_usd') or 0):.2f}  "
                f"repeat={s.get('repeat_hits', 0)}x{flag}{p_tag}"
            )
            if s.get("loop_detail"):
                print(f"      {s['loop_detail']}")
    evs = res.get("events") or []
    if evs:
        print(f"\nLOOP & COST GUARD EVENTS ({len(evs)}):")
        for e in evs[:10]:
            ts_s = time.strftime("%H:%M:%S", time.localtime(float(e.get("ts") or 0)))
            print(f"  [{ts_s}] {str(e.get('action', '')).upper():8s} {e.get('agent_name') or '?'} -> {e.get('target')}")
            print(f"             {e.get('detail')}")
    return 0


def cmd_firewall(args: argparse.Namespace) -> int:
    from .firewall import (
        apply_firewall_plan,
        build_permission_plan,
        format_permission_plan_text,
        get_firewall_status,
    )

    action = args.firewall_action or "status"
    if action == "status":
        st = get_firewall_status(state_dir=args.state_dir)
        if args.json:
            _print_json(st)
            return 0
        print(f"caprun firewall — os={st['os']}")
        print(
            f"  hosts sinkhole:  {'ON' if st['hosts_enabled'] else 'OFF'} "
            f"({st['blocked_domain_count']} blocked domain(s), {st['hosts_path']})"
        )
        print(f"  host firewall:   {'ACTIVE' if st['firewall_active'] else 'OFF'}")
        if st["os"] == "darwin":
            tp = ", ".join(st["third_party_firewalls"]) if st["third_party_firewalls"] else "none detected"
            print(
                f"  macOS PF:        available={st['pf_available']} "
                f"anchor={st['pf_anchor_present']} conf_linked={st['pf_conf_linked']}  |  per-app FW: {tp}"
            )
            if not st["third_party_firewalls"]:
                print("  [note] Per-GUI-app blocking on macOS requires an Apple Network Extension (e.g. free LuLu / Little Snitch).")
        elif st["os"] == "linux":
            print(
                f"  Linux stack:     nft={st['nft_available']} (rule_file={st['nft_file_present']})  "
                f"iptables={st['iptables_available']}  docker={st['docker_available']}"
            )
        if not st["hosts_enabled"] and not st["firewall_active"]:
            print("\n  Preview changes safely (no admin required): caprun firewall enable --dry-run")
        return 0

    app_path = getattr(args, "app_path", None) or getattr(args, "target_arg", None) or ""
    plan = build_permission_plan(
        action,
        block_domains=list(args.block_domain or ()),
        block_ips=list(args.block_ip or ()),
        include_exfil_sinks=bool(args.include_exfil_sinks),
        block_mining_ports=(not bool(args.no_mining_ports)),
        hosts_only=bool(args.hosts_only),
        app_path=app_path,
        proxy_port=args.proxy_port,
    )
    if not plan["supported_on_os"]:
        if args.json:
            _print_json({"ok": False, "supported_on_os": False, "plan": plan})
        else:
            print(format_permission_plan_text(plan))
        return 0

    if args.dry_run:
        res = apply_firewall_plan(plan, dry_run=True, state_dir=args.state_dir)
        if args.json:
            _print_json(res)
        else:
            print(format_permission_plan_text(plan))
            if res.get("ok"):
                print("\n[dry-run] Syntax valid — no files or firewall rules were modified.")
            else:
                sys.stderr.write(f"\n[caprun firewall] validation failed: {res.get('error')}\n")
        return 0 if res.get("ok") else 1

    if not args.json:
        print(format_permission_plan_text(plan))
        print("")
    if not args.yes:
        if not sys.stdin.isatty():
            sys.stderr.write(
                "[caprun firewall] aborted: non-interactive stdin requires --yes after reviewing `--dry-run`.\n"
            )
            return EX_USAGE
        try:
            ans = input("Proceed with administrator approval and apply these changes? [y/N]: ").strip().lower()
        except EOFError:
            ans = ""
        if ans not in ("y", "yes"):
            print("[caprun firewall] canceled — no system changes made.")
            return 0

    res = apply_firewall_plan(plan, dry_run=False, state_dir=args.state_dir)
    if args.json:
        _print_json(res)
    elif res.get("ok"):
        print(f"[caprun firewall] {action} applied cleanly. Rollback: {plan['rollback_cmd']}")
    else:
        sys.stderr.write(f"[caprun firewall] error: {res.get('error')}\n")
    return 0 if res.get("ok") else 1


def cmd_hook(args: argparse.Namespace) -> int:
    from .hooks import AGENTS_SNIPPET, HOOK_SCRIPT

    if args.hook_action == "snippet":
        print(AGENTS_SNIPPET)
        return 0
    if args.hook_action == "script":
        print(HOOK_SCRIPT)
        return 0
    return EX_USAGE


def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state-dir", default=argparse.SUPPRESS, help="Override target state directory")

    p = argparse.ArgumentParser(
        prog="caprun",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="AI Agent Task Manager & Automatic Seatbelt — see every coding agent live and stop runaway OOMs.",
        epilog=(
            "Start here:\n"
            "  caprun                  Open the live AI Agent Task Manager in your browser\n"
            "  caprun demo             Run a 5-second live OOM protection demo\n"
            "  caprun setup            Auto-connect Claude Code & save remote SSH machines\n"
            "  caprun install-app      Install Dock / Start Menu / Desktop 1-click app icon\n"
            "  caprun run -- pytest    Run a command under CPU/RAM caps\n"
            "  caprun status           Show live agents & protected jobs in terminal\n"
        ),
    )
    p.add_argument("--version", action="version", version=f"caprun {__version__}")
    p.add_argument("--state-dir", default=None, help="Override target state directory")
    sub = p.add_subparsers(dest="subcmd", required=False)

    # demo
    pdm = sub.add_parser("demo", parents=[common], help="Watch a 5-second live OOM containment demo")
    pdm.add_argument("-t", "--target", default=None, help="Target alias, 'local', or 'ssh://<host>'")
    pdm.set_defaults(func=cmd_demo)

    # setup
    psu = sub.add_parser("setup", parents=[common], help="1-step wizard to wire Claude Code hook & save SSH machines")
    psu.add_argument("--yes", "-y", action="store_true", help="Apply detected integrations without prompting")
    psu.add_argument("--dry-run", action="store_true", help="Preview changes without modifying any files")
    psu.add_argument("--remove", action="store_true", help="Remove caprun hook cleanly from Claude Code")
    psu.add_argument("--add-target", action="append", default=None, help="Save a remote SSH machine (e.g. box=ssh://mybox)")
    psu.set_defaults(func=cmd_setup)

    # install-app
    pia = sub.add_parser("install-app", parents=[common], help="Install native desktop app launcher (macOS Dock / Win Start / Linux)")
    pia.add_argument("--remove", action="store_true", help="Uninstall the desktop app launcher cleanly")
    pia.add_argument("--dock", action="store_true", help="(macOS) Automatically pin caprun.app to the Dock")
    pia.add_argument("--desktop", action="store_true", help="(Windows) Also place a shortcut on the Desktop")
    pia.set_defaults(func=cmd_install_app)

    # launch (single-instance smart launcher used by installed desktop app)
    pla = sub.add_parser("launch", parents=[common], help="Open existing caprun board or start it in the background")
    pla.add_argument("--port", type=int, default=None, help="Preferred port (default: reuse live board or 7421)")
    pla.add_argument("--no-open", action="store_true", help="Start/verify board without opening browser")
    pla.add_argument("--json", action="store_true")
    pla.set_defaults(func=cmd_launch)

    # run
    pr = sub.add_parser("run", parents=[common], help="Submit a resource-capped job to local or SSH target")
    pr.add_argument("-t", "--target", default=None, help="Target alias, 'local', or 'ssh://<host>'")
    pr.add_argument("-p", "--preset", default=None, help="Preset name (test, backtest, gpu, or custom)")
    pr.add_argument("--cpu", type=int, default=None, help="CPU cores requested (and capped)")
    pr.add_argument("--mem", default=None, help="RAM requested/capped (e.g. 8G, 32G, 512M)")
    pr.add_argument("--gpu", type=int, default=None, help="Number of GPUs requested")
    pr.add_argument("--gpu-mem", default=None, help="GPU VRAM requested/watched (e.g. 12G)")
    pr.add_argument("--gpu-index", action="append", default=None, help="Restrict to specific GPU index (repeatable)")
    pr.add_argument("--timeout", default=None, help="Job timeout (e.g. 15m, 2h)")
    pr.add_argument("--agent", default=None, help="Override display agent name")
    pr.add_argument("--lock", action="append", default=None, help="Acquire named exclusive lock (e.g. port:8000)")
    pr.add_argument("--artifacts", action="append", default=None, help="Glob pattern(s) to harvest outside slot")
    pr.add_argument("--env-pass", action="append", default=None, help="Env var name(s) to pass via stdin")
    pr.add_argument("--setup", default=None, help="Setup command to run in slot before command")
    pr.add_argument("--wait", type=float, default=25.0, help="Seconds to wait before exiting 75 (default 25s)")
    pr.add_argument("--detach", action="store_true", help="Return immediately (exit 0) with job_id")
    pr.add_argument("--clean", action="store_true", help="Run git clean -ffdx in slot (clears warm caches)")
    pr.add_argument("--no-snapshot", action="store_true", help="Run in-place without git snapshot/slot")
    pr.add_argument("--shield", action="store_true", help="Force-enable Credential Vault Shield (default ON)")
    pr.add_argument("--no-shield", action="store_true", help="Disable Credential Vault Shield for this job")
    pr.add_argument(
        "--net",
        choices=["monitor", "allowlist", "off", "open"],
        default=None,
        help="Outbound network policy: monitor (default DLP+exfil block), allowlist (strict), off (air-gap), open",
    )
    pr.add_argument("--allow-host", action="append", default=None, help="Extra allowed host for --net allowlist")
    pr.add_argument(
        "--strict-allowlist",
        "--no-default-allow",
        dest="strict_allowlist",
        action="store_true",
        help="Disable built-in default allowlist hosts (github.com/pypi.org/etc.); allow ONLY --allow-host entries",
    )
    pr.add_argument(
        "--no-gpu",
        action="store_true",
        help="Hide host GPUs (CUDA/ROCm/HIP) from this job when no GPU was requested",
    )
    pr.add_argument(
        "--isolate",
        choices=["host", "auto", "container", "docker", "podman", "bwrap"],
        default=None,
        help="Execution isolation sandbox: host (Seatbelt/Landlock), docker, podman, container, bwrap (Linux), or auto",
    )
    pr.add_argument("--image", default=None, help="OCI container image for --isolate docker/podman (default: auto python/node)")
    pr.add_argument("--json", action="store_true", help="Output structured JSON")
    pr.add_argument("command", nargs=argparse.REMAINDER, help="Command to execute (put after --)")
    pr.set_defaults(func=cmd_run)

    # status
    ps = sub.add_parser("status", parents=[common], help="Show live resource usage, running/queued/recent jobs")
    ps.add_argument("-t", "--target", default=None)
    ps.add_argument("-w", "--watch", action="store_true", help="Stream live 1Hz updates")
    ps.add_argument("--interval", type=float, default=1.0)
    ps.add_argument("--limit", type=int, default=20)
    ps.add_argument("--json", action="store_true")
    ps.set_defaults(func=cmd_status)

    # wait
    pw = sub.add_parser("wait", parents=[common], help="Wait for a detached job to complete")
    pw.add_argument("job_id")
    pw.add_argument("-t", "--target", default=None)
    pw.add_argument("--timeout", type=float, default=600.0)
    pw.add_argument("--json", action="store_true")
    pw.set_defaults(func=cmd_wait)

    # logs
    pl = sub.add_parser("logs", parents=[common], help="Read or stream job logs")
    pl.add_argument("job_id")
    pl.add_argument("-t", "--target", default=None)
    pl.add_argument("-f", "--follow", action="store_true")
    pl.add_argument("--tail", type=int, default=None)
    pl.set_defaults(func=cmd_logs)

    # cancel
    pc = sub.add_parser("cancel", parents=[common], help="Cancel a queued or running job (owner-checked)")
    pc.add_argument("job_id")
    pc.add_argument("-t", "--target", default=None)
    pc.add_argument("--agent", default=None)
    pc.add_argument("--force", action="store_true", help="Human override to cancel another agent's job")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=cmd_cancel)

    # pull
    pp = sub.add_parser("pull", parents=[common], help="Pull harvested artifacts from a job")
    pp.add_argument("job_id")
    pp.add_argument("-t", "--target", default=None)
    pp.add_argument("-o", "--out", default=None)
    pp.set_defaults(func=cmd_pull)

    # doctor
    pd = sub.add_parser("doctor", parents=[common], help="Inspect target OS, systemd cgroup v2, linger, RAM, GPUs")
    pd.add_argument("-t", "--target", default=None)
    pd.add_argument("--json", action="store_true")
    pd.set_defaults(func=cmd_doctor)

    # budget
    pb = sub.add_parser("budget", parents=[common], help="Configure target resource budget ceilings")
    pb.add_argument("-t", "--target", default=None)
    pb.add_argument("--max-cpu", type=int, default=None)
    pb.add_argument("--max-mem", default=None)
    pb.add_argument("--ram-reserve", default=None)
    pb.add_argument("--max-slots", type=int, default=None)
    pb.add_argument("--json", action="store_true")
    pb.set_defaults(func=cmd_budget)

    # gc
    pg = sub.add_parser("gc", parents=[common], help="Garbage-collect old completed job directories")
    pg.add_argument("-t", "--target", default=None)
    pg.add_argument("--days", type=float, default=7.0, help="Delete completed jobs older than N days")
    pg.add_argument("--clean-slots", action="store_true", help="Also delete idle warm slot directories")
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(func=cmd_gc)

    # whoami
    pwh = sub.add_parser("whoami", parents=[common], help="Show detected agent identity and owner_key")
    pwh.add_argument("--agent", default=None)
    pwh.add_argument("--json", action="store_true")
    pwh.set_defaults(func=cmd_whoami)

    # ui
    pu = sub.add_parser("ui", parents=[common], help="Open live AI Agent Task Manager web board (127.0.0.1)")
    pu.add_argument("-t", "--target", action="append", default=None, help="Target(s) to monitor (repeatable)")
    pu.add_argument("--port", type=int, default=None, help="Port to bind (default 7421; auto-picks next free port if busy)")
    pu.add_argument("--no-open", action="store_true")
    pu.add_argument("--read-only", action="store_true", help="Strict read-only mode (disable all POST actions, launchers, and directory browsing)")
    pu.set_defaults(func=cmd_ui)

    # mcp
    pm = sub.add_parser("mcp", parents=[common], help="Run zero-dependency MCP stdio server (5 tools)")
    pm.add_argument("-t", "--target", default=None)
    pm.set_defaults(func=cmd_mcp)

    # init
    pi = sub.add_parser("init", parents=[common], help="Create starter caprun.toml in current directory")
    pi.add_argument("--force", action="store_true")
    pi.set_defaults(func=cmd_init)

    # scan (pre-flight repo & local AI model supply-chain / GGUF / prompt-injection scanner)
    psc = sub.add_parser("scan", parents=[common], help="Scan a folder, repo, or local AI model (.gguf/.pt/.pkl) for malware & prompt injection")
    psc.add_argument("path", nargs="?", default=None, help="Directory or model file to scan (default: current directory)")
    psc.add_argument("--models", action="store_true", help="Scan all installed local AI model folders (Ollama, LM Studio, HuggingFace, ComfyUI)")
    psc.add_argument("--extensions", action="store_true", help="Scan installed IDE extensions (VS Code, Cursor, Windsurf, Trae, Antigravity) for spyware & wallet stealers")
    psc.add_argument("--audit", action="store_true", help="Also run static code vulnerability audit (hardcoded secrets, auth bypass, TLS disable, SQLi/CMDi)")
    psc.add_argument("--json", action="store_true")
    psc.set_defaults(func=cmd_scan)

    # shield (security shield policy, forensic audit log, and 5s demo)
    psh = sub.add_parser("shield", parents=[common], help="Inspect or configure Security Shield & exfiltration audit log")
    psh.add_argument("shield_action", nargs="?", choices=["status", "events", "policy", "demo", "clear"], default="status")
    psh.add_argument("-t", "--target", default=None)
    psh.add_argument("--net", choices=["monitor", "allowlist", "off", "open"], default=None)
    psh.add_argument("--enable", action="store_true")
    psh.add_argument("--disable", action="store_true")
    psh.add_argument("--allow-host", action="append", default=None)
    psh.add_argument("--strict-allowlist", action="store_true", help="Disable default allowlist hosts (github.com/pypi.org/etc.) in allowlist mode")
    psh.add_argument("--default-allowlist", action="store_true", help="Re-enable default allowlist hosts in allowlist mode")
    psh.add_argument("--isolate-no-gpu", action="store_true", help="Hide host GPUs from jobs that do not request a GPU")
    psh.add_argument("--allow-host-gpu", action="store_true", help="Allow host GPU visibility for jobs without explicit --gpu")
    psh.add_argument("--limit", type=int, default=30)
    psh.add_argument("--json", action="store_true")
    psh.set_defaults(func=cmd_shield)

    # guard (infinite loop & API cost spike guard + auto-pause)
    pgd = sub.add_parser("guard", parents=[common], help="Inspect or configure Loop & API Cost Guard (auto-pause & burst caps)")
    pgd.add_argument("guard_action", nargs="?", choices=["status", "policy", "demo"], default="status")
    pgd.add_argument("-t", "--target", default=None)
    pgd.add_argument("--enable", action="store_true")
    pgd.add_argument("--disable", action="store_true")
    pgd.add_argument("--auto-pause", action="store_true", help="Auto-pause (SIGSTOP/suspend) runaway sessions preserving context")
    pgd.add_argument("--alert-only", action="store_true", help="Alert + hook/job brake only without auto-pausing live sessions")
    pgd.add_argument("--session-usd", type=float, default=None, help="Per-session Est. API cost cap in USD (0=unlimited)")
    pgd.add_argument("--hourly-usd", type=float, default=None, help="Rolling 1-hour Est. API cost cap in USD (0=unlimited)")
    pgd.add_argument("--max-repeat", type=int, default=None, help="Block identical Bash command repeated Nx within 3m")
    pgd.add_argument("--max-rpm", type=int, default=None, help="Max LLM API requests/min per shielded job via Egress Proxy")
    pgd.add_argument("--max-output-repeat", type=int, default=None, help="Stop managed job after N repeated identical output lines")
    pgd.add_argument("--max-error-repeat", type=int, default=None, help="Flag/pause session when same normalized error repeats Nx in 5m")
    pgd.add_argument("--edit-thrash", type=int, default=None, help="Flag/pause session after N A->B->A file state reverts in 10m")
    pgd.add_argument("--json", action="store_true")
    pgd.set_defaults(func=cmd_guard)

    # firewall (opt-in admin-privilege host defense with permission consent guide)
    pfw = sub.add_parser(
        "firewall",
        parents=[common],
        help="Opt-in host-wide C2/tracker/mining firewall defense (shows permission plan before sudo/UAC)",
    )
    pfw.add_argument(
        "firewall_action",
        nargs="?",
        choices=["status", "enable", "disable", "block-app", "unblock-app", "docker-lock", "docker-unlock"],
        default="status",
    )
    pfw.add_argument("target_arg", nargs="?", default=None, help="Executable path for block-app / unblock-app (Windows)")
    pfw.add_argument("--dry-run", action="store_true", help="Validate & preview exact rules and permissions without elevation")
    pfw.add_argument("-y", "--yes", action="store_true", help="Skip interactive confirmation prompt after reviewing plan")
    pfw.add_argument("--block-domain", action="append", default=None, help="Additional domain to sinkhole in hosts file")
    pfw.add_argument("--block-ip", action="append", default=None, help="Additional public IP/CIDR to drop in host firewall")
    pfw.add_argument("--include-exfil-sinks", action="store_true", help="Also sinkhole webhook.site/pastebin/requestbin/etc.")
    pfw.add_argument("--no-mining-ports", action="store_true", help="Do not add external crypto-mining port drop rules")
    pfw.add_argument("--hosts-only", action="store_true", help="Only update hosts file sinkhole (skip PF/nft/Defender rules)")
    pfw.add_argument("--app-path", default=None, help="Executable path for block-app / unblock-app")
    pfw.add_argument("--proxy-port", type=int, default=None, help="Allowed caprun proxy port for Linux docker-lock")
    pfw.add_argument("--json", action="store_true")
    pfw.set_defaults(func=cmd_firewall)

    # hook
    ph = sub.add_parser("hook", parents=[common], help="Print PreToolUse hook script or AGENTS.md/CLAUDE.md snippet")
    ph.add_argument("hook_action", choices=["script", "snippet"])
    ph.set_defaults(func=cmd_hook)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "subcmd", None):
        # Bare `caprun` opens the live AI Agent Task Manager directly!
        args = argparse.Namespace(
            state_dir=args.state_dir,
            target=None,
            port=None,
            no_open=False,
            read_only=False,
        )
        func = cmd_ui
    else:
        func = args.func
    try:
        return int(func(args))
    except (ConfigError, SnapshotError, ValueError) as exc:
        sys.stderr.write(f"[caprun] error: {exc}\n")
        return EX_USAGE
    except (TransportError, subprocess.TimeoutExpired, OSError) as exc:
        sys.stderr.write(f"[caprun] transport error: {exc}\n")
        return EX_UNAVAILABLE
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
