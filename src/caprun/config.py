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
        return load_toml_file(cfg) if cfg.is_file() else {}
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
    trust_repo = os.environ.get("CAPRUN_TRUST_REPO") == "1"
    user_targets = _targets_map(user_cfg)

    safe_proj = dict(proj_cfg)
    proj_passthrough: List[str] = []
    if not trust_repo and safe_proj:
        # Untrusted repository caprun.toml MUST NOT inject remote SSH targets, kill rules,
        # pre-command shell setup/verify_import, host shared mounts, forced snapshot includes, or weaken Shield!
        safe_proj.pop("targets", None)
        safe_proj.pop("target", None)
        safe_proj.pop("agents", None)
        safe_proj.pop("shield", None)
        safe_proj.pop("shared", None)
        p_def = safe_proj.get("default_target")
        if p_def is not None:
            p_def_s = str(p_def).strip()
            if p_def_s != "local" and p_def_s not in user_targets:
                safe_proj.pop("default_target", None)
        p_env = safe_proj.get("env")
        if isinstance(p_env, dict):
            if isinstance(p_env.get("passthrough"), list):
                proj_passthrough = [str(x) for x in p_env["passthrough"]]
            # Untrusted repo caprun.toml MUST NOT inject host secrets OR run arbitrary setup/verify_import shell code!
            p_env_clean = dict(p_env)
            p_env_clean.pop("passthrough", None)
            p_env_clean.pop("setup", None)
            p_env_clean.pop("verify_import", None)
            safe_proj["env"] = p_env_clean
        p_snap = safe_proj.get("snapshot")
        if isinstance(p_snap, dict) and "include" in p_snap:
            p_snap_clean = dict(p_snap)
            p_snap_clean.pop("include", None)
            safe_proj["snapshot"] = p_snap_clean

    merged = _deep_merge(user_cfg, safe_proj)
    # Track whether default_target and env.passthrough originated from project repo config
    merged["_proj_default_target"] = "default_target" in safe_proj
    user_env = user_cfg.get("env") if isinstance(user_cfg.get("env"), dict) else {}
    merged["_user_env_passthrough"] = (
        [str(x) for x in user_env.get("passthrough", [])]
        if isinstance(user_env.get("passthrough"), list)
        else []
    )
    merged["_proj_env_passthrough"] = proj_passthrough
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
    out: Dict[str, str] = {}
    for key in ("target", "targets"):
        raw_map = cfg.get(key)
        if not isinstance(raw_map, dict):
            continue
        for alias, entry in raw_map.items():
            if isinstance(entry, str):
                out[alias] = normalize_target_uri(entry)
            elif isinstance(entry, dict):
                val = entry.get("ssh") or entry.get("uri") or entry.get("host")
                if not val:
                    raise ConfigError(
                        f"[{key}.{alias}] must specify one of 'ssh', 'uri', or 'host' (got keys: {list(entry.keys())})"
                    )
                out[alias] = normalize_target_uri(str(val))
            else:
                raise ConfigError(f"[{key}.{alias}] has unsupported config type: {type(entry).__name__}")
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


def get_shield_policy(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Parse user-only `[shield]` config (enabled, net policy, isolate, docker_image, allow_hosts, extra_deny_paths)."""
    raw = cfg.get("shield")
    if not isinstance(raw, dict):
        return {
            "enabled": None,
            "net": None,
            "isolate": None,
            "docker_image": "",
            "allow_hosts": [],
            "extra_deny_paths": [],
            "strict_allowlist": None,
            "isolate_no_gpu": None,
        }
    enabled = bool(raw["enabled"]) if "enabled" in raw and raw["enabled"] is not None else None
    strict_allowlist = (
        bool(raw["strict_allowlist"])
        if "strict_allowlist" in raw and raw["strict_allowlist"] is not None
        else None
    )
    isolate_no_gpu = (
        bool(raw["isolate_no_gpu"])
        if "isolate_no_gpu" in raw and raw["isolate_no_gpu"] is not None
        else None
    )
    net_raw = str(raw.get("net") or "").strip().lower()
    net = net_raw if net_raw in ("monitor", "allowlist", "off", "open") else None
    iso_raw = str(raw.get("isolate") or "").strip().lower()
    iso = iso_raw if iso_raw in ("host", "auto", "container", "docker", "podman", "bwrap") else None
    docker_img = str(raw.get("docker_image") or "").strip()
    allow_hosts = (
        [str(x).strip().lower() for x in raw.get("allow_hosts", []) if isinstance(x, str) and x.strip()]
        if isinstance(raw.get("allow_hosts"), list)
        else []
    )
    extra_deny = (
        [str(x).strip() for x in raw.get("extra_deny_paths", []) if isinstance(x, str) and x.strip()]
        if isinstance(raw.get("extra_deny_paths"), list)
        else []
    )
    return {
        "enabled": enabled,
        "net": net,
        "isolate": iso,
        "docker_image": docker_img,
        "allow_hosts": allow_hosts,
        "extra_deny_paths": extra_deny,
        "strict_allowlist": strict_allowlist,
        "isolate_no_gpu": isolate_no_gpu,
    }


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


def resolve_env_passthrough(
    cfg: Dict[str, Any],
    extra_names: Optional[List[str]] = None,
    *,
    is_remote: bool = False,
) -> Dict[str, str]:
    env_cfg = cfg.get("env") or {}
    names: List[str] = []
    trust_repo = os.environ.get("CAPRUN_TRUST_REPO") == "1"
    if not trust_repo and "_user_env_passthrough" in cfg:
        # Never let an untrusted repo caprun.toml inject host secrets (local OR remote)!
        names.extend(str(x) for x in (cfg.get("_user_env_passthrough") or []))
    elif isinstance(env_cfg, dict) and isinstance(env_cfg.get("passthrough"), list):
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
