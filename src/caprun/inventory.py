"""Beginner-friendly AI tool & model storage inventory + persistent workspace notes (pure stdlib).

Security & privacy invariants:
- Read-only directory size inspection with `follow_symlinks=False` and strict per-folder
  time budgets so massive model caches never stall the local UI server.
- `open_inventory_folder` ONLY accepts static allowlisted storage keys (never client paths).
- Display paths replace the user home directory prefix with `~` so usernames aren't exposed
  unnecessarily in the UI.
- Workspace notes are stored in `state_root()/workspace-notes.json` with 0600 permissions
  and atomic temp-file replacement.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .extension_scanner import scan_installed_extensions
from .model_scanner import scan_model_directories
from .worker import _chmod_safe, _replace_retry, flock_exclusive, funlock, state_root

IS_MAC = sys.platform == "darwin"
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")

_CACHE_LOCK = threading.Lock()
_NOTES_LOCK = threading.Lock()
_INVENTORY_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_CACHE_TTL_S = 30.0
_MAX_NOTES = 200
_MAX_NOTE_LEN = 120
_MAX_KEY_LEN = 240
_BLOCKED_BUNDLE_SUFFIXES = (".app", ".pkg", ".bundle", ".prefpane", ".action", ".workflow", ".command")


def _expanded_path() -> str:
    cur = os.environ.get("PATH") or ""
    if IS_WINDOWS:
        return cur
    home = str(Path.home())
    extras = [
        f"{home}/.local/bin",
        f"{home}/.local/node/bin",
        f"{home}/.npm-global/bin",
        f"{home}/.volta/bin",
        f"{home}/.bun/bin",
        f"{home}/.cargo/bin",
        "/opt/homebrew/bin",
        "/usr/local/bin",
    ]
    parts = [p for p in cur.split(os.pathsep) if p]
    for ex in extras:
        if ex not in parts and Path(ex).is_dir():
            parts.insert(0, ex)
    return os.pathsep.join(parts)


def _has_cli(exe: str, search_path: str) -> bool:
    return bool(shutil.which(exe, path=search_path))


def _has_mac_app(app_names: Tuple[str, ...], home: Path) -> bool:
    if not IS_MAC:
        return False
    roots = (Path("/Applications"), home / "Applications")
    for root in roots:
        for name in app_names:
            if (root / f"{name}.app").is_dir():
                return True
    return False


def _has_win_app(exe_or_dirs: Tuple[str, ...], home: Path) -> bool:
    if not IS_WINDOWS:
        return False
    local_app = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
    prog_files = Path(os.environ.get("ProgramFiles") or r"C:\Program Files")
    roots = (local_app / "Programs", local_app, prog_files)
    for root in roots:
        for name in exe_or_dirs:
            if (root / name).exists():
                return True
    return False


def _tilde_path(path: Path, home: Path) -> str:
    try:
        rel = path.resolve().relative_to(home.resolve())
        return "~/" + rel.as_posix()
    except Exception:
        try:
            rel2 = path.relative_to(home)
            return "~/" + rel2.as_posix()
        except Exception:
            return path.name or str(path)


def _storage_specs(home: Path) -> List[Tuple[str, str, str, str, List[Path]]]:
    """Return static allowlisted AI model/cache directories: (key, label_ko, label_en, kind, candidates)."""
    xdg_cache = Path(os.environ.get("XDG_CACHE_HOME") or (home / ".cache")).expanduser()
    hf_home_env = (os.environ.get("HF_HOME") or "").strip()
    hf_candidates: List[Path] = []
    if hf_home_env:
        hf_p = Path(hf_home_env).expanduser()
        hf_candidates.extend([hf_p / "hub", hf_p])
    hf_candidates.extend([xdg_cache / "huggingface" / "hub", home / ".cache" / "huggingface" / "hub"])

    uv_candidates = [home / "Library" / "Caches" / "uv", xdg_cache / "uv", home / ".cache" / "uv"]
    pip_candidates = [home / "Library" / "Caches" / "pip", xdg_cache / "pip", home / ".cache" / "pip"]
    if IS_WINDOWS:
        local_app = Path(os.environ.get("LOCALAPPDATA") or (home / "AppData" / "Local"))
        uv_candidates.insert(0, local_app / "uv" / "cache")
        pip_candidates.insert(0, local_app / "pip" / "Cache")

    cursor_cache: List[Path] = []
    if IS_MAC:
        cursor_cache.append(home / "Library" / "Application Support" / "Cursor" / "CachedData")
    elif IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
        cursor_cache.append(appdata / "Cursor" / "CachedData")
    else:
        cursor_cache.append(home / ".config" / "Cursor" / "CachedData")

    return [
        (
            "ollama_models",
            "Ollama 로컬 AI 모델",
            "Ollama Local Models",
            "models",
            [home / ".ollama" / "models"],
        ),
        (
            "hf_cache",
            "HuggingFace AI 모델 캐시",
            "HuggingFace Model Cache",
            "models",
            hf_candidates,
        ),
        (
            "lmstudio_models",
            "LM Studio 로컬 모델",
            "LM Studio Models",
            "models",
            [home / ".lmstudio" / "models", home / ".cache" / "lm-studio" / "models"],
        ),
        (
            "mlx_cache",
            "MLX 애플실리콘 모델 캐시",
            "MLX Model Cache",
            "models",
            [xdg_cache / "mlx", home / ".cache" / "mlx"],
        ),
        (
            "comfyui_models",
            "ComfyUI 이미지·영상 모델",
            "ComfyUI Models",
            "models",
            [home / "ComfyUI" / "models", home / "Documents" / "ComfyUI" / "models"],
        ),
        (
            "jan_models",
            "Jan 로컬 모델",
            "Jan Local Models",
            "models",
            [home / "jan" / "models", home / ".jan" / "models"],
        ),
        (
            "torch_cache",
            "PyTorch 모델 캐시",
            "PyTorch Cache",
            "cache",
            [xdg_cache / "torch", home / ".cache" / "torch"],
        ),
        (
            "claude_sessions",
            "Claude Code 작업 기록",
            "Claude Code Sessions",
            "logs",
            [home / ".claude" / "projects"],
        ),
        (
            "uv_cache",
            "uv 파이썬·AI 패키지 캐시",
            "uv Package Cache",
            "cache",
            uv_candidates,
        ),
        (
            "pip_cache",
            "pip 파이썬 패키지 캐시",
            "pip Package Cache",
            "cache",
            pip_candidates,
        ),
        (
            "cursor_cache",
            "Cursor 앱 캐시",
            "Cursor App Cache",
            "cache",
            cursor_cache,
        ),
    ]


def _is_safe_local_dir(p: Path) -> bool:
    """Verify `p` and its ancestor components under HOME are real local dirs (no symlinks, bundles, or UNC)."""
    try:
        if p.is_symlink():
            return False
        home = Path.home()
        try:
            rel_parts = p.relative_to(home).parts
            cur = home
            for part in rel_parts:
                cur = cur / part
                if cur.is_symlink():
                    return False
        except ValueError:
            pass
        if not p.is_dir():
            return False
        resolved_s = str(p.resolve())
        if resolved_s.startswith("\\\\") or resolved_s.startswith("//"):
            return False
        low = resolved_s.rstrip("/\\").lower()
        if any(low.endswith(suf) for suf in _BLOCKED_BUNDLE_SUFFIXES):
            return False
        return True
    except OSError:
        return False


def _dir_has_entries(p: Path) -> bool:
    try:
        with os.scandir(p) as it:
            return next(it, None) is not None
    except OSError:
        return False


def _resolve_first_dir(candidates: List[Path]) -> Optional[Path]:
    seen = set()
    first_safe: Optional[Path] = None
    for p in candidates:
        s = str(p)
        if s in seen:
            continue
        seen.add(s)
        if _is_safe_local_dir(p):
            if first_safe is None:
                first_safe = p
            if _dir_has_entries(p):
                return p
    return first_safe


def _dir_size_bounded(root: Path, *, deadline: float, max_entries: int = 25000) -> Tuple[int, int, bool]:
    """Sum file bytes inside `root` without following symlinks, bounded by wall-clock deadline."""
    total_bytes = 0
    file_count = 0
    truncated = False
    stack: List[Path] = [root]
    visited_entries = 0

    while stack:
        if time.monotonic() >= deadline or visited_entries >= max_entries:
            truncated = True
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    visited_entries += 1
                    if visited_entries % 256 == 0 and time.monotonic() >= deadline:
                        truncated = True
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            total_bytes += int(st.st_size)
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return (total_bytes, file_count, truncated)


def _discover_installed_tools(home: Path) -> List[Dict[str, Any]]:
    spath = _expanded_path()
    checks: List[Tuple[str, str, str, Callable[[], bool]]] = [
        ("claude", "Claude Code", "coding_agent", lambda: _has_cli("claude", spath) or (home / ".claude").is_dir()),
        ("codex", "Codex CLI", "coding_agent", lambda: _has_cli("codex", spath) or (home / ".codex").is_dir()),
        ("gemini", "Gemini CLI", "coding_agent", lambda: _has_cli("gemini", spath) or (home / ".gemini").is_dir()),
        ("aider", "Aider", "coding_agent", lambda: _has_cli("aider", spath)),
        ("opencode", "OpenCode", "coding_agent", lambda: _has_cli("opencode", spath)),
        ("hermes", "Hermes", "coding_agent", lambda: _has_cli("hermes", spath) or (home / ".hermes").is_dir()),
        ("openclaw", "OpenClaw", "coding_agent", lambda: _has_cli("openclaw", spath)),
        ("goose", "Goose", "coding_agent", lambda: _has_cli("goose", spath)),
        ("qwen", "Qwen Code", "coding_agent", lambda: _has_cli("qwen", spath)),
        ("grok", "Grok CLI", "coding_agent", lambda: _has_cli("grok", spath)),
        (
            "cursor",
            "Cursor",
            "desktop_app",
            lambda: _has_cli("cursor", spath)
            or (home / ".cursor").is_dir()
            or _has_mac_app(("Cursor",), home)
            or _has_win_app(("cursor", "Cursor"), home),
        ),
        (
            "windsurf",
            "Windsurf",
            "desktop_app",
            lambda: _has_cli("windsurf", spath)
            or _has_mac_app(("Windsurf",), home)
            or _has_win_app(("Windsurf",), home),
        ),
        (
            "trae",
            "Trae",
            "desktop_app",
            lambda: _has_cli("trae", spath)
            or (home / ".trae").is_dir()
            or _has_mac_app(("Trae",), home)
            or _has_win_app(("Trae",), home),
        ),
        (
            "claude_desktop",
            "Claude Desktop",
            "desktop_app",
            lambda: _has_mac_app(("Claude",), home) or _has_win_app(("Claude",), home),
        ),
        (
            "chatgpt",
            "ChatGPT App",
            "desktop_app",
            lambda: _has_mac_app(("ChatGPT",), home) or _has_win_app(("ChatGPT",), home),
        ),
        (
            "antigravity",
            "Antigravity",
            "desktop_app",
            lambda: _has_cli("agy", spath)
            or (home / ".gemini" / "antigravity").is_dir()
            or _has_mac_app(("Antigravity",), home),
        ),
        (
            "ollama",
            "Ollama",
            "local_llm",
            lambda: _has_cli("ollama", spath)
            or (home / ".ollama").is_dir()
            or _has_mac_app(("Ollama",), home)
            or _has_win_app(("Ollama",), home),
        ),
        (
            "lmstudio",
            "LM Studio",
            "local_llm",
            lambda: (home / ".lmstudio").is_dir()
            or (home / ".cache" / "lm-studio").is_dir()
            or _has_mac_app(("LM Studio",), home)
            or _has_win_app(("LM Studio",), home),
        ),
        (
            "comfyui",
            "ComfyUI",
            "local_llm",
            lambda: (home / "ComfyUI").is_dir()
            or (home / "Documents" / "ComfyUI").is_dir()
            or _has_mac_app(("ComfyUI",), home)
            or _has_win_app(("ComfyUI",), home),
        ),
        (
            "llamacpp",
            "llama.cpp",
            "local_llm",
            lambda: _has_cli("llama-server", spath) or _has_cli("llama-cli", spath),
        ),
        ("vllm", "vLLM", "local_llm", lambda: _has_cli("vllm", spath)),
        ("mlx", "MLX", "local_llm", lambda: _has_cli("mlx_lm.server", spath) or (home / ".cache" / "mlx").is_dir()),
        (
            "jan",
            "Jan",
            "local_llm",
            lambda: (home / "jan").is_dir() or _has_mac_app(("Jan",), home),
        ),
    ]
    out: List[Dict[str, Any]] = []
    for key, label, category, fn in checks:
        try:
            found = bool(fn())
        except OSError:
            found = False
        if found:
            out.append({"key": key, "label": label, "category": category, "installed": True})
    return out


def scan_ai_inventory(*, force: bool = False, time_budget_s: float = 2.4) -> Dict[str, Any]:
    """Discover installed AI apps/agents and bounded AI model/cache disk usage on this PC."""
    home = Path.home()
    cache_key = str(home)
    now = time.monotonic()
    if not force:
        with _CACHE_LOCK:
            cached = _INVENTORY_CACHE.get(cache_key)
            if cached and (now - cached[0]) < _CACHE_TTL_S:
                return dict(cached[1])

    tools = _discover_installed_tools(home)
    resolved_specs: List[Tuple[str, str, str, str, Path]] = []
    for key, label_ko, label_en, kind, candidates in _storage_specs(home):
        found_dir = _resolve_first_dir(candidates)
        if found_dir is not None:
            resolved_specs.append((key, label_ko, label_en, kind, found_dir))

    overall_deadline = time.monotonic() + max(0.4, float(time_budget_s))
    storage_items: List[Dict[str, Any]] = []
    total_ai_bytes = 0
    any_approx = False

    for idx, (key, label_ko, label_en, kind, found_dir) in enumerate(resolved_specs):
        remaining_dirs = max(1, len(resolved_specs) - idx)
        remaining_s = max(0.12, overall_deadline - time.monotonic())
        per_slice = max(0.12, min(0.55, remaining_s / remaining_dirs))
        per_deadline = time.monotonic() + per_slice
        b_size, f_cnt, approx = _dir_size_bounded(found_dir, deadline=per_deadline)
        if approx:
            any_approx = True
        if b_size <= 0 and f_cnt <= 0 and not approx:
            continue
        total_ai_bytes += b_size
        storage_items.append(
            {
                "key": key,
                "label_ko": label_ko,
                "label_en": label_en,
                "kind": kind,
                "bytes": b_size,
                "file_count": f_cnt,
                "approximate": approx,
                "display_path": _tilde_path(found_dir, home),
                "can_open": True,
            }
        )

    storage_items.sort(key=lambda x: int(x["bytes"]), reverse=True)

    disk: Dict[str, Any] = {}
    try:
        du = shutil.disk_usage(home)
        total_d = int(du.total)
        free_d = int(du.free)
        used_d = max(0, total_d - free_d)
        disk = {
            "total_bytes": total_d,
            "used_bytes": used_d,
            "free_bytes": free_d,
            "used_pct": round((used_d / total_d) * 100.0, 1) if total_d > 0 else 0.0,
        }
    except OSError:
        disk = {}

    result: Dict[str, Any] = {
        "ok": True,
        "scanned_at": time.time(),
        "tools": tools,
        "installed_count": len(tools),
        "storage": storage_items,
        "total_ai_bytes": total_ai_bytes,
        "approximate": any_approx,
        "disk": disk,
    }
    with _CACHE_LOCK:
        _INVENTORY_CACHE[cache_key] = (time.monotonic(), dict(result))
    return result


def open_inventory_folder(key: str) -> Dict[str, Any]:
    """Open an allowlisted AI storage/cache folder in Finder / Explorer / file manager."""
    clean_key = str(key or "").strip()
    if not clean_key:
        return {"ok": False, "error": "Missing storage key"}
    home = Path.home()
    spec_map = {k: cands for k, _ko, _en, _kind, cands in _storage_specs(home)}
    cands = spec_map.get(clean_key)
    if cands is None:
        return {"ok": False, "error": f"Unknown storage key: {clean_key!r}"}
    target_dir = _resolve_first_dir(cands)
    if target_dir is None or not _is_safe_local_dir(target_dir):
        return {"ok": False, "error": f"Folder for {clean_key!r} does not exist or is unsafe to open."}
    try:
        resolved = str(target_dir.resolve())
        if resolved.startswith("\\\\") or resolved.startswith("//"):
            return {"ok": False, "error": "Refusing to open network/UNC path."}
        if IS_MAC:
            # Invoke Finder explicitly so LaunchServices can never execute a bundle
            subprocess.Popen(["open", "-a", "Finder", resolved], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif IS_WINDOWS:
            subprocess.Popen(["explorer.exe", resolved], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            subprocess.Popen(["xdg-open", resolved], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "key": clean_key, "display_path": _tilde_path(target_dir, home)}
    except Exception as exc:
        return {"ok": False, "error": f"Could not open folder: {exc}"}


def scan_inventory_models(key: str = "all") -> Dict[str, Any]:
    """Statically scan allowlisted local AI model storage folders (GGUF, Ollama, HF, Pickle)."""
    clean_key = str(key or "all").strip() or "all"
    home = Path.home()
    specs = _storage_specs(home)
    targets: List[Tuple[str, Path]] = []
    if clean_key == "all":
        for k, _ko, en, kind, cands in specs:
            if kind != "models" and k != "torch_cache":
                continue
            d = _resolve_first_dir(cands)
            if d is not None and _is_safe_local_dir(d):
                targets.append((en, d))
    else:
        matched = next((s for s in specs if s[0] == clean_key), None)
        if matched is None:
            return {"ok": False, "error": f"Unknown storage key: {clean_key!r}"}
        k, _ko, en, _kind, cands = matched
        d = _resolve_first_dir(cands)
        if d is None or not _is_safe_local_dir(d):
            return {"ok": False, "error": f"Folder for {clean_key!r} does not exist or is unsafe to scan."}
        targets.append((en, d))

    res = scan_model_directories(targets)
    res["key"] = clean_key
    return res


def scan_inventory_extensions(home: Optional[Path] = None) -> Dict[str, Any]:
    """Statically scan installed IDE extension directories (VS Code, Cursor, Windsurf, Trae, Antigravity)."""
    return scan_installed_extensions(home=home)


# ---------------------------------------------------------------------------
# Persistent Project / Workspace Notes (`workspace-notes.json`)
# ---------------------------------------------------------------------------


def notes_file(state_dir: Optional[str] = None) -> Path:
    return state_root(state_dir) / "workspace-notes.json"


def _clean_note_key(raw: str) -> str:
    s = str(raw or "").strip().replace("\x00", "")
    if len(s) > _MAX_KEY_LEN:
        s = s[:_MAX_KEY_LEN]
    return s


def _clean_note_text(raw: str) -> str:
    s = " ".join(str(raw or "").replace("\x00", "").split())
    if len(s) > _MAX_NOTE_LEN:
        s = s[:_MAX_NOTE_LEN]
    return s


def _load_raw_notes(path: Path, *, strict: bool = False) -> Dict[str, Dict[str, Any]]:
    if not path.exists():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("workspace-notes.json has invalid top-level structure")
        out: Dict[str, Dict[str, Any]] = {}
        for k, v in parsed.items():
            ck = _clean_note_key(str(k))
            if not ck:
                continue
            if isinstance(v, str):
                txt = _clean_note_text(v)
                if txt:
                    out[ck] = {"note": txt, "updated_at": 0.0}
            elif isinstance(v, dict):
                txt = _clean_note_text(str(v.get("note") or ""))
                if txt:
                    try:
                        ts = float(v.get("updated_at") or 0.0)
                    except (TypeError, ValueError):
                        ts = 0.0
                    out[ck] = {"note": txt, "updated_at": ts}
        return out
    except (OSError, ValueError):
        if strict:
            raise
        return {}


def load_workspace_notes(*, state_dir: Optional[str] = None) -> Dict[str, str]:
    raw = _load_raw_notes(notes_file(state_dir), strict=False)
    return {k: str(v.get("note") or "") for k, v in raw.items() if v.get("note")}


def save_workspace_note(key: str, note: str, *, state_dir: Optional[str] = None) -> Dict[str, Any]:
    clean_k = _clean_note_key(key)
    if not clean_k:
        return {"ok": False, "error": "Missing project key"}
    clean_n = _clean_note_text(note)
    path = notes_file(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_p = path.parent / ".workspace-notes.lock"

    with _NOTES_LOCK:
        lfd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            flock_exclusive(lfd, blocking=True)
            try:
                data = _load_raw_notes(path, strict=True)
            except (OSError, ValueError) as exc:
                return {"ok": False, "error": f"Could not read workspace-notes.json safely (refusing overwrite): {exc}"}
            if not clean_n:
                data.pop(clean_k, None)
            else:
                data[clean_k] = {"note": clean_n, "updated_at": time.time()}
                if len(data) > _MAX_NOTES:
                    ordered = sorted(
                        data.items(), key=lambda kv: float(kv[1].get("updated_at") or 0.0), reverse=True
                    )
                    data = dict(ordered[:_MAX_NOTES])

            serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
            fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".workspace-notes.", suffix=".tmp")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.write(serialized)
                    f.flush()
                _chmod_safe(Path(tmp_name), 0o600)
                _replace_retry(tmp_name, str(path))
            except Exception as exc:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                return {"ok": False, "error": f"Could not save note: {exc}"}
        finally:
            try:
                funlock(lfd)
            except Exception:
                pass
            try:
                os.close(lfd)
            except Exception:
                pass

    return {
        "ok": True,
        "key": clean_k,
        "note": clean_n,
        "notes": {k: str(v.get("note") or "") for k, v in data.items() if v.get("note")},
    }
