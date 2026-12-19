"""Interactive 1-step setup wizard (`caprun setup`) for coding agents and saved machines.

Safety guarantees:
- Read-only discovery first (never modifies global agent settings without explicit confirmation
  or `--yes`, and supports `--dry-run` preview and `--remove` clean uninstall).
- Preserves all existing keys/hooks in `~/.claude/settings.json` and writes a `.bak` backup
  before any modification.
- Saves remote SSH workstations to user config (`~/.config/caprun/config.toml` or
  `%APPDATA%\\caprun\\config.toml`) so bare `caprun` monitors all saved machines automatically.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import tomllib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .app_installer import get_app_launcher_status
from .config import IS_WINDOWS, ConfigError, _targets_map, load_user_config, normalize_target_uri
from .hooks import AGENTS_SNIPPET, HOOK_SCRIPT
from .transport import TransportError, parse_ssh_uri
from .worker import _chmod_safe, _replace_retry, flock_exclusive, funlock

SSH_SKIP_HOSTS = frozenset({"*", "github.com", "gitlab.com", "bitbucket.org", "ssh.github.com"})
HOOK_MARKER = "caprun_pretool.py"


def user_config_path() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg).expanduser() / "caprun" / "config.toml"
    if IS_WINDOWS and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "caprun" / "config.toml"
    return Path.home() / ".config" / "caprun" / "config.toml"


def detect_installed_agents() -> Dict[str, bool]:
    home = Path.home()
    return {
        "claude": bool((home / ".claude").is_dir() or shutil.which("claude")),
        "codex": bool((home / ".codex").is_dir() or shutil.which("codex")),
        "gemini": bool((home / ".gemini").is_dir() or shutil.which("gemini")),
        "cursor": bool((home / ".cursor").is_dir() or shutil.which("cursor")),
    }


def discover_ssh_hosts() -> List[str]:
    cfg_file = Path.home() / ".ssh" / "config"
    if not cfg_file.is_file():
        return []
    hosts: List[str] = []
    seen = set()
    try:
        for raw_line in cfg_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m = re.match(r"^Host\s+(.+)$", line, re.IGNORECASE)
            if not m:
                continue
            for tok in m.group(1).split():
                t = tok.strip()
                if not t or any(ch in t for ch in "*?!") or t.lower() in SSH_SKIP_HOSTS:
                    continue
                if t not in seen:
                    seen.add(t)
                    hosts.append(t)
    except OSError:
        return []
    return hosts


def _atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    # Preserve symlinks in dotfiles setups by writing to resolved target!
    dest = path.resolve() if path.is_symlink() else path
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dest.parent), prefix=f".{dest.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
        _chmod_safe(Path(tmp_name), mode)
        _replace_retry(tmp_name, str(dest))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _claude_hook_command(hook_path: Path) -> str:
    py = "python" if IS_WINDOWS else "python3"
    return f'{py} "{hook_path}"'


def _has_caprun_hook(settings: Dict[str, Any]) -> bool:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return False
    pre = hooks.get("PreToolUse")
    if not isinstance(pre, list):
        return False
    for entry in pre:
        if not isinstance(entry, dict):
            continue
        for h in entry.get("hooks") or []:
            if isinstance(h, dict) and HOOK_MARKER in str(h.get("command") or ""):
                return True
    return False


def install_claude_hook(*, dry_run: bool = False) -> Tuple[bool, str]:
    """Install `~/.claude/hooks/caprun_pretool.py` and merge into `~/.claude/settings.json`."""
    claude_dir = Path.home() / ".claude"
    hook_path = claude_dir / "hooks" / HOOK_MARKER
    settings_path = claude_dir / "settings.json"

    settings: Dict[str, Any] = {}
    if settings_path.is_file():
        try:
            loaded = json.loads(settings_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                return (False, f"{settings_path} is not a JSON object; skipping to avoid data loss")
            settings = loaded
        except (OSError, ValueError) as exc:
            return (False, f"Could not parse {settings_path}: {exc}")

    already = _has_caprun_hook(settings)
    if dry_run:
        status = "already wired (would refresh script)" if already else "would install hook + wire PreToolUse"
        return (True, f"[dry-run] Claude Code: {status} ({hook_path})")

    _atomic_write_text(hook_path, HOOK_SCRIPT, mode=0o755)

    if not already:
        if settings_path.is_file():
            bak = settings_path.with_suffix(".json.caprun.bak")
            shutil.copy2(settings_path, bak)
        hooks_obj = settings.setdefault("hooks", {})
        if not isinstance(hooks_obj, dict):
            return (False, f"{settings_path}: `hooks` is not an object; skipping")
        pre_list = hooks_obj.setdefault("PreToolUse", [])
        if not isinstance(pre_list, list):
            return (False, f"{settings_path}: `hooks.PreToolUse` is not a list; skipping")
        pre_list.append(
            {
                "matcher": "Bash",
                "hooks": [
                    {
                        "type": "command",
                        "command": _claude_hook_command(hook_path),
                    }
                ],
            }
        )
        _atomic_write_text(settings_path, json.dumps(settings, ensure_ascii=False, indent=2) + "\n", mode=0o600)
        return (True, f"Claude Code seatbelt connected ({hook_path} + {settings_path})")

    return (True, f"Claude Code seatbelt refreshed ({hook_path}; already in settings.json)")


def remove_claude_hook(*, dry_run: bool = False) -> Tuple[bool, str]:
    claude_dir = Path.home() / ".claude"
    hook_path = claude_dir / "hooks" / HOOK_MARKER
    settings_path = claude_dir / "settings.json"

    removed_entry = False
    if settings_path.is_file():
        try:
            settings = json.loads(settings_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return (False, f"Could not parse {settings_path}: {exc}")
        if isinstance(settings, dict) and isinstance(settings.get("hooks"), dict):
            pre = settings["hooks"].get("PreToolUse")
            if isinstance(pre, list):
                new_pre = []
                for entry in pre:
                    if not isinstance(entry, dict):
                        new_pre.append(entry)
                        continue
                    hs = entry.get("hooks")
                    if isinstance(hs, list):
                        filtered = [
                            h for h in hs if not (isinstance(h, dict) and HOOK_MARKER in str(h.get("command") or ""))
                        ]
                        if len(filtered) != len(hs):
                            removed_entry = True
                        if filtered:
                            e2 = dict(entry)
                            e2["hooks"] = filtered
                            new_pre.append(e2)
                    else:
                        new_pre.append(entry)
                if removed_entry and not dry_run:
                    shutil.copy2(settings_path, settings_path.with_suffix(".json.caprun.bak"))
                    settings["hooks"]["PreToolUse"] = new_pre
                    _atomic_write_text(
                        settings_path, json.dumps(settings, ensure_ascii=False, indent=2) + "\n", mode=0o600
                    )

    removed_file = False
    if hook_path.exists():
        removed_file = True
        if not dry_run:
            hook_path.unlink()

    if dry_run:
        return (True, f"[dry-run] Would remove hook_entry={removed_entry}, hook_file={removed_file}")
    if removed_entry or removed_file:
        return (True, "Removed caprun seatbelt hook from Claude Code cleanly.")
    return (True, "No caprun hook found in Claude Code.")


def is_claude_hook_installed() -> bool:
    claude_dir = Path.home() / ".claude"
    hook_path = claude_dir / "hooks" / HOOK_MARKER
    settings_path = claude_dir / "settings.json"
    if not hook_path.is_file() or not settings_path.is_file():
        return False
    try:
        loaded = json.loads(settings_path.read_text(encoding="utf-8"))
        return isinstance(loaded, dict) and _has_caprun_hook(loaded)
    except (OSError, ValueError):
        return False


def get_setup_status() -> Dict[str, Any]:
    agents = detect_installed_agents()
    ssh_hosts = discover_ssh_hosts()
    cfg_error = ""
    saved_targets: Dict[str, str] = {}
    try:
        user_cfg = load_user_config()
        saved_targets = _targets_map(user_cfg)
    except ConfigError as exc:
        cfg_error = str(exc)
    return {
        "ok": True,
        "agents": agents,
        "claude_hook_installed": is_claude_hook_installed(),
        "claude_settings_path": str(Path.home() / ".claude" / "settings.json"),
        "ssh_hosts": ssh_hosts,
        "saved_targets": saved_targets,
        "config_path": str(user_config_path()),
        "config_error": cfg_error,
        "agents_snippet": AGENTS_SNIPPET,
        "app_launcher": get_app_launcher_status(),
    }


def _with_config_lock(cfg_path: Path):
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    lock_p = cfg_path.parent / ".config.toml.lock"
    lfd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
    flock_exclusive(lfd, blocking=True)
    return lfd


def save_target_to_user_config(alias: str, raw_target: str, *, dry_run: bool = False) -> Tuple[bool, str]:
    alias_clean = re.sub(r"[^A-Za-z0-9_-]", "", alias.strip())
    if not alias_clean or alias_clean == "local" or alias_clean.startswith("-") or len(alias_clean) > 48:
        raise ConfigError(f"Invalid target alias: {alias!r}")
    uri = normalize_target_uri(raw_target)
    if uri == "local":
        raise ConfigError("Cannot register 'local' as a remote target alias")
    try:
        parse_ssh_uri(uri)
    except TransportError as exc:
        raise ConfigError(str(exc)) from exc

    cfg_path = user_config_path()
    lfd = _with_config_lock(cfg_path)
    try:
        existing_cfg = load_user_config()
        targets_map = _targets_map(existing_cfg)
        if alias_clean in targets_map:
            if targets_map[alias_clean] == uri:
                return (True, f"Target `{alias_clean}` already saved in {cfg_path}")
            raise ConfigError(
                f"Target `{alias_clean}` already points to {targets_map[alias_clean]}; remove it first to change."
            )

        block = f'\n[targets.{alias_clean}]\nssh = "{uri}"\n'
        if dry_run:
            return (True, f"[dry-run] Would add [targets.{alias_clean}] ({uri}) to {cfg_path}")

        if cfg_path.is_file():
            shutil.copy2(cfg_path, cfg_path.with_suffix(".toml.caprun.bak"))
            prev = cfg_path.read_text(encoding="utf-8")
            new_text = prev.rstrip() + "\n" + block
        else:
            new_text = (
                "# caprun user configuration — saved machines open automatically with `caprun`\n"
                'default_target = "local"\n'
                + block
            )
        try:
            tomllib.loads(new_text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Generated invalid TOML for target `{alias_clean}`: {exc}") from exc
        _atomic_write_text(cfg_path, new_text, mode=0o600)
        return (True, f"Saved machine `{alias_clean}` ({uri}) to {cfg_path}")
    finally:
        try:
            funlock(lfd)
        except Exception:
            pass
        try:
            os.close(lfd)
        except Exception:
            pass


def remove_target_from_user_config(alias: str, *, dry_run: bool = False) -> Tuple[bool, str]:
    alias_clean = re.sub(r"[^A-Za-z0-9_-]", "", alias.strip())
    if not alias_clean or alias_clean == "local":
        raise ConfigError(f"Cannot remove target alias: {alias!r}")
    cfg_path = user_config_path()
    if not cfg_path.is_file():
        return (True, f"Target `{alias_clean}` not in {cfg_path}")

    lfd = _with_config_lock(cfg_path)
    try:
        raw_text = cfg_path.read_text(encoding="utf-8")
        lines = raw_text.splitlines(keepends=True)
        out_lines: List[str] = []
        cur_section = ""
        skip_section = False
        removed = False
        # Match BOTH `[table]` and `[[array_of_tables]]` so `[[...]]` is NEVER deleted!
        sec_re = re.compile(r"^\s*\[\[?([^\[\]]+)\]\]?\s*(?:#.*)?$")
        inline_key_re = re.compile(rf"^\s*{re.escape(alias_clean)}\s*=")

        for line in lines:
            m = sec_re.match(line)
            if m:
                sec_name = m.group(1).strip()
                is_array = line.lstrip().startswith("[[")
                cur_section = "" if is_array else sec_name
                if not is_array and sec_name in (f"targets.{alias_clean}", f"target.{alias_clean}"):
                    skip_section = True
                    removed = True
                    continue
                skip_section = False
                out_lines.append(line)
                continue
            if skip_section:
                continue
            if cur_section in ("targets", "target") and inline_key_re.match(line):
                removed = True
                continue
            out_lines.append(line)

        if not removed:
            return (True, f"Target `{alias_clean}` not found in {cfg_path}")

        new_text = re.sub(r"\n{3,}", "\n\n", "".join(out_lines)).rstrip() + "\n"
        try:
            tomllib.loads(new_text)
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"Refusing to write invalid TOML after removing `{alias_clean}`: {exc}") from exc

        if dry_run:
            return (True, f"[dry-run] Would remove `{alias_clean}` from {cfg_path}")
        shutil.copy2(cfg_path, cfg_path.with_suffix(".toml.caprun.bak"))
        _atomic_write_text(cfg_path, new_text, mode=0o600)
        return (True, f"Removed machine `{alias_clean}` from {cfg_path}")
    finally:
        try:
            funlock(lfd)
        except Exception:
            pass
        try:
            os.close(lfd)
        except Exception:
            pass


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    if not sys.stdin.isatty():
        return False
    suffix = " [Y/n]: " if default else " [y/N]: "
    try:
        ans = input(prompt + suffix).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if not ans:
        return default
    return ans in ("y", "yes")


def run_setup(
    *,
    yes: bool = False,
    dry_run: bool = False,
    remove: bool = False,
    add_targets: Optional[List[str]] = None,
) -> int:
    if remove:
        ok, msg = remove_claude_hook(dry_run=dry_run)
        print(f"[caprun setup] {msg}")
        return 0 if ok else 1

    agents = detect_installed_agents()
    ssh_hosts = discover_ssh_hosts()
    cfg_path = user_config_path()
    user_cfg = load_user_config()
    saved_targets = list((user_cfg.get("targets") or {}).keys())

    print("caprun setup — 1-step seatbelt & machine wiring\n")
    found_agents = [k for k, v in agents.items() if v]
    print(f"  Detected AI agents: {', '.join(found_agents) if found_agents else '(none found)'}")
    print(f"  Saved machines:     {', '.join(['local'] + saved_targets)} ({cfg_path})")
    if ssh_hosts:
        print(f"  SSH hosts found:    {', '.join(ssh_hosts[:8])}{' ...' if len(ssh_hosts) > 8 else ''}")
    print()

    # 1. Explicit --add-target ALIAS=HOST (or HOST)
    for spec in add_targets or []:
        if "=" in spec:
            al, target_raw = spec.split("=", 1)
        else:
            target_raw = spec
            al = spec.replace("ssh://", "").split("@")[-1].split(":")[0]
        ok, msg = save_target_to_user_config(al, target_raw, dry_run=dry_run)
        print(f"  {'✓' if ok else '✗'} {msg}")

    # 2. Claude Code seatbelt hook
    if agents.get("claude"):
        do_claude = yes or dry_run or _ask_yes_no("  Connect automatic RAM/CPU seatbelt hook to Claude Code?", default=True)
        if do_claude:
            ok, msg = install_claude_hook(dry_run=dry_run)
            print(f"  {'✓' if ok else '✗'} {msg}")
        else:
            print("  - Skipped Claude Code hook (re-run with `caprun setup --yes` anytime).")

    # 3. Optional SSH host saving (interactive only when not passed via --add-target)
    if ssh_hosts and not add_targets and sys.stdin.isatty() and not yes and not dry_run:
        unsaved = [h for h in ssh_hosts if h not in saved_targets]
        if unsaved:
            print(f"\n  Add a remote SSH machine so plain `caprun` monitors it too?")
            print(f"  Available from ~/.ssh/config: {', '.join(unsaved[:8])}")
            try:
                pick = input("  Enter host alias to add (or Enter to skip): ").strip()
            except (EOFError, KeyboardInterrupt):
                pick = ""
            if pick:
                ok, msg = save_target_to_user_config(pick, f"ssh://{pick}", dry_run=False)
                print(f"  {'✓' if ok else '✗'} {msg}")

    # 4. Crisp next steps for MCP / other agents
    print("\nNext steps:")
    print("  1. Run `caprun`              -> opens the Live AI Agent Task Manager in your browser")
    print("  2. Run `caprun demo`         -> watch a 5-second OOM containment demo")
    if agents.get("claude"):
        print("  3. Optional MCP for Claude:  claude mcp add caprun -- caprun mcp")
    if agents.get("gemini") or agents.get("codex") or agents.get("cursor"):
        print("  4. MCP server command for Gemini/Codex/Cursor: `caprun mcp`")
    print("  (Uninstall hook anytime: `caprun setup --remove`)")
    return 0
