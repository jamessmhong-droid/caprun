"""TOML configuration loading for caprun (Python 3.11+ stdlib tomllib)."""

from __future__ import annotations

import os
import sys
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IS_WINDOWS = sys.platform == "win32"


class ConfigError(RuntimeError):
    """Raised on malformed or unsafe caprun.toml configuration."""


BUILTIN_PRESETS: Dict[str, Dict[str, Any]] = {
    "test": {"cpu": 4, "mem": "8G", "timeout": "15m"},
    "backtest": {"cpu": 16, "mem": "48G", "timeout": "2h"},
    "gpu": {"cpu": 8, "mem": "32G", "gpu": 1, "gpu_mem": "12G", "timeout": "2h"},
}


def load_toml_file(path: Path) -> Dict[str, Any]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Failed to parse {path}: {exc}") from exc


def find_project_config(start_dir: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    """Search upward for caprun.toml, stopping at the git root or user home (owner-checked on POSIX)."""
    cur = start_dir.resolve()
    home = Path.home().resolve()
    my_uid = None if IS_WINDOWS else os.getuid()
    for candidate_dir in [cur] + list(cur.parents):
        cfg = candidate_dir / "caprun.toml"
        if cfg.is_file():
            try:
                if my_uid is None or cfg.stat().st_uid == my_uid:
                    return (cfg, load_toml_file(cfg))
            except OSError:
                pass
        if (candidate_dir / ".git").exists() or candidate_dir == home:
            break
    return (None, {})


def load_user_config() -> Dict[str, Any]:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        cfg = Path(xdg).expanduser() / "caprun" / "config.toml"
        if cfg.is_file():
            return load_toml_file(cfg)
    if IS_WINDOWS and os.environ.get("APPDATA"):
        win_cfg = Path(os.environ["APPDATA"]) / "caprun" / "config.toml"
        if win_cfg.is_file():
            return load_toml_file(win_cfg)
    cfg = Path.home() / ".config" / "caprun" / "config.toml"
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
    # Track whether default_target originated from the project repo config
    merged["_proj_default_target"] = "default_target" in proj_cfg
    return (proj_path, merged)


def normalize_target_uri(raw: str) -> str:
    s = str(raw or "").strip()
    if not s or s == "local":
        return "local"
    if "://" in s:
        if not s.startswith("ssh://"):
            raise ConfigError(f"Unsupported target URI scheme: {s!r} (only 'local' and 'ssh://' are supported)")
        host_part = s[len("ssh://") :]
        if not host_part or host_part.startswith("-"):
            raise ConfigError(f"Invalid SSH target host: {s!r}")
        return s
    if s.startswith("-"):
        raise ConfigError(f"Invalid SSH target host (cannot start with '-'): {s!r}")
    return f"ssh://{s}"


def _targets_map(cfg: Dict[str, Any]) -> Dict[str, str]:
    raw_map = cfg.get("targets") or cfg.get("target") or {}
    out: Dict[str, str] = {}
    if not isinstance(raw_map, dict):
        return out
    for alias, entry in raw_map.items():
        if isinstance(entry, str):
            out[alias] = normalize_target_uri(entry)
        elif isinstance(entry, dict):
            val = entry.get("ssh") or entry.get("uri") or entry.get("host")
            if not val:
                raise ConfigError(
                    f"[targets.{alias}] must specify one of 'ssh', 'uri', or 'host' (got keys: {list(entry.keys())})"
                )
            out[alias] = normalize_target_uri(str(val))
        else:
            raise ConfigError(f"[targets.{alias}] has unsupported config type: {type(entry).__name__}")
    return out


def resolve_target(target_arg: Optional[str], cfg: Dict[str, Any]) -> Tuple[str, str]:
    """Return (target_alias, target_uri) where target_uri is strictly 'local' or 'ssh://...'."""
    raw = (target_arg or os.environ.get("CAPRUN_TARGET") or cfg.get("default_target") or "local").strip()
    tmap = _targets_map(cfg)
    if raw in tmap:
        return (raw, tmap[raw])
    uri = normalize_target_uri(raw)
    # Reverse-lookup alias if user passed ssh://my-linux-box matching [targets.box]
    for alias, mapped_uri in tmap.items():
        if mapped_uri == uri:
            return (alias, uri)
    alias = "local" if uri == "local" else uri[len("ssh://") :]
    return (alias, uri)


def get_presets(cfg: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    merged = {k: dict(v) for k, v in BUILTIN_PRESETS.items()}
    user_p = cfg.get("preset") or cfg.get("presets") or {}
    if isinstance(user_p, dict):
        for name, val in user_p.items():
            if isinstance(val, dict):
                merged[name] = {**merged.get(name, {}), **val}
    return merged


def get_custom_agents(cfg: Dict[str, Any]) -> List[Dict[str, str]]:
    """Parse optional `[agents.<key>]` custom agent detectors from config.toml."""
    raw = cfg.get("agents") or {}
    out: List[Dict[str, str]] = []
    if not isinstance(raw, dict):
        return out
    for key, spec in raw.items():
        if isinstance(spec, str):
            out.append({"key": str(key).lower(), "match": spec, "label": str(key), "kind": "cli"})
        elif isinstance(spec, dict):
            match_pat = str(spec.get("match") or key).strip()
            label = str(spec.get("label") or key).strip()
            kind = str(spec.get("kind") or "cli").strip().lower()
            if match_pat:
                out.append({"key": str(key).lower(), "match": match_pat, "label": label, "kind": kind})
    return out


def resolve_shared_links(
    cfg: Dict[str, Any],
    target_alias: str,
    target_uri: str,
) -> Dict[str, Dict[str, str]]:
    """Resolve [shared.<name>] target_path using alias, reverse-mapped aliases, and host."""
    shared_cfg = cfg.get("shared") or {}
    resolved: Dict[str, Dict[str, str]] = {}
    if not isinstance(shared_cfg, dict) or not shared_cfg:
        return resolved

    tmap = _targets_map(cfg)
    candidate_keys: List[str] = [target_alias]
    for alias, mapped_uri in tmap.items():
        if mapped_uri == target_uri and alias not in candidate_keys:
            candidate_keys.append(alias)
    if target_uri.startswith("ssh://"):
        host = target_uri[len("ssh://") :]
        if host not in candidate_keys:
            candidate_keys.append(host)

    for name, spec in shared_cfg.items():
        if not isinstance(spec, dict):
            raise ConfigError(f"[shared.{name}] must be a TOML table")
        rel_path = str(spec.get("path") or name)
        mode = str(spec.get("mode") or "ro")
        if mode not in ("ro", "exclusive"):
            raise ConfigError(f"[shared.{name}].mode must be 'ro' or 'exclusive' (got {mode!r})")
        target_path = None
        for key in candidate_keys:
            if key in spec:
                target_path = spec[key]
                break
        if target_path is None:
            raise ConfigError(
                f"[shared.{name}] has no path configured for target {target_alias!r} ({target_uri}). "
                f"Checked keys: {candidate_keys}. Add `{target_alias} = \"/path\"` under [shared.{name}]."
            )
        resolved[name] = {
            "path": rel_path,
            "target_path": str(target_path),
            "mode": mode,
        }
    return resolved


def resolve_env_passthrough(cfg: Dict[str, Any], extra_names: Optional[List[str]] = None) -> Dict[str, str]:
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

# Named remote targets (uses your ~/.ssh/config aliases)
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
