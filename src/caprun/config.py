"""TOML configuration loading for caprun (project caprun.toml + user config)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None  # type: ignore


def _parse_toml_fallback(text: str) -> Dict[str, Any]:
    """Minimal pure-Python TOML subset parser for Python 3.10 compatibility."""
    root: Dict[str, Any] = {}
    cur = root
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comment outside quotes
        in_q = False
        q_ch = ""
        cleaned = []
        for ch in line:
            if ch in ('"', "'") and (not in_q or q_ch == ch):
                in_q = not in_q
                q_ch = ch if in_q else ""
            elif ch == "#" and not in_q:
                break
            cleaned.append(ch)
        line = "".join(cleaned).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            path = [p.strip() for p in line[1:-1].split(".")]
            cur = root
            for part in path:
                cur = cur.setdefault(part, {})
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip().strip('"').strip("'")
        v = v.strip()
        cur[k] = _parse_toml_value(v)
    return root


def _parse_toml_value(v: str) -> Any:
    if v.lower() == "true":
        return True
    if v.lower() == "false":
        return False
    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
        return v[1:-1]
    if v.startswith("[") and v.endswith("]"):
        inner = v[1:-1].strip()
        if not inner:
            return []
        items: List[Any] = []
        buf = ""
        in_q = False
        q_ch = ""
        for ch in inner:
            if ch in ('"', "'") and (not in_q or q_ch == ch):
                in_q = not in_q
                q_ch = ch if in_q else ""
                buf += ch
            elif ch == "," and not in_q:
                if buf.strip():
                    items.append(_parse_toml_value(buf.strip()))
                buf = ""
            else:
                buf += ch
        if buf.strip():
            items.append(_parse_toml_value(buf.strip()))
        return items
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    if re.fullmatch(r"-?\d+\.\d+", v):
        return float(v)
    return v


def load_toml_file(path: Path) -> Dict[str, Any]:
    raw = path.read_bytes()
    if tomllib is not None:
        return tomllib.loads(raw.decode("utf-8"))
    return _parse_toml_fallback(raw.decode("utf-8"))


def find_project_config(start_dir: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    cur = start_dir.resolve()
    for candidate_dir in [cur] + list(cur.parents):
        cfg = candidate_dir / "caprun.toml"
        if cfg.is_file():
            return (cfg, load_toml_file(cfg))
    return (None, {})


def load_user_config() -> Dict[str, Any]:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".config")
    cfg = base / "caprun" / "config.toml"
    if cfg.is_file():
        return load_toml_file(cfg)
    return {}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_effective_config(cwd: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    user_cfg = load_user_config()
    proj_path, proj_cfg = find_project_config(cwd)
    merged = _deep_merge(user_cfg, proj_cfg)
    return (proj_path, merged)


def resolve_target(target_arg: Optional[str], cfg: Dict[str, Any]) -> Tuple[str, str]:
    """Return (target_alias, target_uri) where target_uri is 'local' or 'ssh://<host>'."""
    raw = target_arg or os.environ.get("CAPRUN_TARGET") or cfg.get("default_target") or "local"
    targets = cfg.get("targets") or cfg.get("target") or {}
    if isinstance(targets, dict) and raw in targets:
        entry = targets[raw]
        if isinstance(entry, str):
            return (raw, entry)
        if isinstance(entry, dict):
            uri = entry.get("ssh") or entry.get("uri") or entry.get("host") or "local"
            if uri != "local" and not str(uri).startswith("ssh://"):
                uri = f"ssh://{uri}"
            return (raw, str(uri))
    if raw == "local" or raw.startswith("ssh://"):
        alias = "local" if raw == "local" else raw[len("ssh://") :]
        return (alias, raw)
    # Treat bare non-'local' name as an SSH host alias
    return (raw, f"ssh://{raw}")


def resolve_shared_links(
    cfg: Dict[str, Any],
    target_alias: str,
    target_uri: str,
) -> Dict[str, Dict[str, str]]:
    """Resolve [shared.<name>] target_path for the chosen target alias."""
    shared_cfg = cfg.get("shared") or {}
    resolved: Dict[str, Dict[str, str]] = {}
    if not isinstance(shared_cfg, dict):
        return resolved
    for name, spec in shared_cfg.items():
        if not isinstance(spec, dict):
            continue
        rel_path = str(spec.get("path") or name)
        mode = str(spec.get("mode") or "ro")
        target_path = spec.get(target_alias)
        if target_path is None and target_uri.startswith("ssh://"):
            host = target_uri[len("ssh://") :]
            target_path = spec.get(host)
        if target_path is None:
            continue
        resolved[name] = {
            "path": rel_path,
            "target_path": str(target_path),
            "mode": mode,
        }
    return resolved


def resolve_env_passthrough(cfg: Dict[str, Any], extra_names: Optional[List[str]] = None) -> Dict[str, str]:
    """Read declared passthrough secret names from current os.environ (never stored in config)."""
    env_cfg = cfg.get("env") or {}
    names: List[str] = []
    if isinstance(env_cfg, dict) and isinstance(env_cfg.get("passthrough"), list):
        names.extend(str(x) for x in env_cfg["passthrough"])
    if extra_names:
        names.extend(extra_names)
    secrets: Dict[str, str] = {}
    for name in names:
        if name in os.environ:
            secrets[name] = os.environ[name]
    return secrets


SAMPLE_CONFIG_TOML = """# caprun.toml — resource-capped execution config for parallel coding agents
default_target = "local"

# Named remote targets (optional; uses your ~/.ssh/config aliases)
# [targets.box]
# ssh = "ssh://my-linux-box"

[preset.test]
cpu = 4
mem = "8G"
timeout = "15m"

[preset.backtest]
cpu = 16
mem = "48G"
timeout = "2h"

[preset.gpu]
cpu = 8
mem = "32G"
gpu = 1
gpu_mem = "12G"
timeout = "2h"

[env]
# Runs inside the warm slot before your command (e.g. "uv sync --frozen")
setup = ""
# Verify a Python package imports from inside the warm slot (catches editable .pth leaks)
verify_import = ""
# Env var NAMES forwarded via stdin (values are never written to SQLite, logs, or UI)
passthrough = []

[snapshot]
# Force-include gitignored files if needed (.env is always excluded by default)
include = []
# Fail loudly on untracked files larger than this limit (MB)
max_untracked_mb = 50

# Example: share large read-only datasets without copying them into every slot
# [shared.data]
# path = "data"
# local = "~/quant-data"
# box = "/data/quant"
# mode = "ro"   # "ro" or "exclusive" (serializes concurrent jobs via named lock)
"""
