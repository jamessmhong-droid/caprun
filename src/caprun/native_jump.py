"""Native OS window/tab jump, project folder opener, and safe whitelisted agent launcher.

Security invariants:
- Strictly local desktop actions (never executes arbitrary client-supplied shell commands).
- `focus_agent_window` & `open_agent_folder` re-verify that `pid` is a currently live,
  same-user AI coding agent (matching `proc_start_time` when provided).
- `open_agent_folder` resolves `cwd_path` from the live PID on the OS (never trusts a
  client-supplied arbitrary path).
- `launch_new_agent` ONLY permits executables from the static `LAUNCHABLE_AGENTS` allowlist
  and validates that the target folder is an existing local directory.
- `open_ssh_terminal` strictly validates SSH URI via `parse_ssh_uri` (blocks option injection).
- Zero string interpolation into AppleScript or PowerShell: all runtime strings pass via argv
  or environment variables.
"""

from __future__ import annotations

import base64
import ctypes
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import worker
from .transport import TransportError, parse_ssh_uri

IS_MAC = sys.platform == "darwin"
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")

_TTY_SAFE_RE = re.compile(r"^(?:ttys?\d+|s\d+|pts/\d+)$")

# Strict static allowlist of coding agents launchable from the UI "+ New Agent" modal
LAUNCHABLE_AGENTS: Tuple[Tuple[str, str, str], ...] = (
    ("claude", "Claude Code", "claude"),
    ("codex", "Codex", "codex"),
    ("gemini", "Gemini CLI", "gemini"),
    ("hermes", "Hermes", "hermes"),
    ("openclaw", "OpenClaw", "openclaw"),
    ("pi", "Pi", "pi"),
    ("grok", "Grok CLI", "grok"),
    ("opencode", "OpenCode", "opencode"),
    ("aider", "Aider", "aider"),
    ("goose", "Goose", "goose"),
    ("amp", "Amp", "amp"),
    ("qwen", "Qwen Code", "qwen"),
    ("shell", "Terminal Shell", ""),
)
_LAUNCHABLE_MAP: Dict[str, Tuple[str, str]] = {k: (lbl, exe) for k, lbl, exe in LAUNCHABLE_AGENTS}


def _expanded_search_path() -> str:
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


def _which_agent(exe_name: str) -> Optional[str]:
    if not exe_name:
        return ""
    return shutil.which(exe_name, path=_expanded_search_path())


def list_launchable_agents() -> List[Dict[str, Any]]:
    """Return launchable agents with installation status on this local machine."""
    out: List[Dict[str, Any]] = []
    for key, label, exe in LAUNCHABLE_AGENTS:
        resolved = _which_agent(exe) if exe else "shell"
        out.append(
            {
                "key": key,
                "label": label,
                "exe": exe,
                "installed": bool(resolved) if exe else True,
            }
        )
    return out


def _verify_live_local_agent(
    pid: int,
    *,
    proc_start_time: str = "",
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[int, Dict[str, Any]]], str]:
    if pid <= 1:
        return (None, None, "Invalid target PID")
    if not worker._pid_owned_by_current_user(pid):
        return (None, None, f"Refusing to access PID {pid} owned by another user")
    procs, children = worker._snapshot_host_processes()
    custom = worker._sanitize_custom_agents(custom_agents)
    detected = worker.detect_live_agents(custom_agents=custom, pre_snap=(procs, children))
    target = next((a for a in detected if int(a["pid"]) == pid), None)
    if target is None:
        return (None, None, f"PID {pid} is not a recognized live AI agent")
    expected = str(proc_start_time or "").strip()
    if expected:
        cur_start = worker.read_proc_start_time(pid)
        if not cur_start or cur_start != expected:
            return (None, None, f"PID {pid} changed or start time unverifiable (process exited or reused)")
    return (target, procs, "")


def _mac_find_gui_ancestor(pid: int, procs: Dict[int, Dict[str, Any]], *, kind: str = "cli") -> Tuple[str, str, int]:
    """Return (app_name, bundle_path, gui_pid) for pid (desktop) or its nearest GUI ancestor (cli)."""
    cur = int(procs[pid].get("ppid") or 0) if (kind == "cli" and pid in procs) else pid
    seen = set()
    for _ in range(16):
        if cur <= 1 or cur in seen or cur not in procs:
            break
        seen.add(cur)
        comm = str(procs[cur].get("comm") or "")
        low = comm.lower()
        if (
            ".app/" in comm
            and "helper" not in low
            and ".framework/" not in low
            and "/library/application support/" not in low
        ):
            bundle = comm.split(".app/", 1)[0] + ".app"
            name = Path(bundle).stem
            if Path(bundle).is_dir():
                return (name, bundle, cur)
            return (name, "", cur)
        nxt = int(procs[cur].get("ppid") or 0)
        if nxt == cur:
            break
        cur = nxt
    return ("", "", 0)


def _mac_run_osascript(script: str, args: Sequence[str] = (), timeout: float = 4.0) -> Tuple[int, str, str]:
    cmd = ["osascript", "-e", script]
    if args:
        cmd.append("--")
        cmd.extend(args)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (p.returncode, p.stdout.strip(), p.stderr.strip())
    except Exception as exc:
        return (1, "", str(exc))


def _mac_try_tmux_select(dev_tty: str) -> Tuple[bool, int, str]:
    """Select matching tmux window/pane and return (matched, client_pid, client_tty)."""
    tmux_bin = shutil.which("tmux", path=_expanded_search_path())
    if not tmux_bin:
        return (False, 0, "")
    try:
        p = subprocess.run(
            [tmux_bin, "list-panes", "-a", "-F", "#{pane_tty}\t#{session_name}\t#{window_id}\t#{pane_id}"],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if p.returncode != 0:
            return (False, 0, "")
        for line in p.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 4 and parts[0].strip() == dev_tty:
                sess_name, win_id, pane_id = parts[1], parts[2], parts[3]
                subprocess.run([tmux_bin, "select-window", "-t", win_id], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
                subprocess.run([tmux_bin, "select-pane", "-t", pane_id], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1.5)
                cp = subprocess.run(
                    [tmux_bin, "list-clients", "-t", sess_name, "-F", "#{client_pid}\t#{client_tty}"],
                    capture_output=True,
                    text=True,
                    timeout=1.5,
                )
                if cp.returncode == 0:
                    for cl in cp.stdout.splitlines():
                        cparts = cl.split("\t")
                        if len(cparts) == 2 and cparts[0].strip().isdigit():
                            return (True, int(cparts[0].strip()), cparts[1].strip())
                return (True, 0, "")
    except Exception:
        return (False, 0, "")
    return (False, 0, "")


def _mac_focus_terminal_tab(app_name: str, dev_tty: str, *, activate_if_missing: bool = True) -> Tuple[bool, str]:
    if app_name == "Terminal":
        fallback_line = '    activate\n    return "app"\n' if activate_if_missing else '    return "miss"\n'
        script = (
            "on run argv\n"
            "  set targetTty to item 1 of argv\n"
            '  tell application "Terminal"\n'
            "    repeat with w in windows\n"
            "      repeat with t in tabs of w\n"
            "        if (tty of t) is targetTty then\n"
            "          set selected of t to true\n"
            "          set index of w to 1\n"
            "          activate\n"
            '          return "tab"\n'
            "        end if\n"
            "      end repeat\n"
            "    end repeat\n"
            + fallback_line
            + "  end tell\n"
            "end run\n"
        )
        rc, out, _ = _mac_run_osascript(script, [dev_tty])
        if rc == 0:
            if out == "miss":
                return (False, "")
            return (True, "Terminal tab focused" if out == "tab" else "Terminal activated")
        if activate_if_missing:
            subprocess.Popen(["open", "-a", "Terminal"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return (True, "Terminal activated (grant Automation permission for exact tab focus)")
        return (False, "")

    if app_name in ("iTerm2", "iTerm"):
        fallback_line = '    activate\n    return "app"\n' if activate_if_missing else '    return "miss"\n'
        script = (
            "on run argv\n"
            "  set targetTty to item 1 of argv\n"
            '  tell application "iTerm2"\n'
            "    repeat with w in windows\n"
            "      repeat with t in tabs of w\n"
            "        repeat with s in sessions of t\n"
            "          if (tty of s) is targetTty then\n"
            "            select s\n"
            "            select t\n"
            "            select w\n"
            "            activate\n"
            '            return "tab"\n'
            "          end if\n"
            "        end repeat\n"
            "      end repeat\n"
            "    end repeat\n"
            + fallback_line
            + "  end tell\n"
            "end run\n"
        )
        rc, out, _ = _mac_run_osascript(script, [dev_tty])
        if rc == 0:
            if out == "miss":
                return (False, "")
            return (True, "iTerm2 tab focused" if out == "tab" else "iTerm2 activated")
        if activate_if_missing:
            subprocess.Popen(["open", "-a", "iTerm"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return (True, "iTerm2 activated")
        return (False, "")
    return (False, "")


def _win_focus_ancestor_window(pid: int, procs: Dict[int, Dict[str, Any]]) -> Tuple[bool, str]:
    if not IS_WINDOWS:
        return (False, "Not Windows")
    ancestors: List[int] = []
    cur = pid
    seen = set()
    for _ in range(16):
        if cur <= 1 or cur in seen:
            break
        seen.add(cur)
        ancestors.append(cur)
        info = procs.get(cur)
        if not info:
            break
        nxt = int(info.get("ppid") or 0)
        if nxt == cur:
            break
        cur = nxt

    try:
        from ctypes import wintypes

        u32 = ctypes.WinDLL("user32", use_last_error=True)
        WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        u32.IsWindowVisible.argtypes = [wintypes.HWND]
        u32.IsWindowVisible.restype = wintypes.BOOL
        u32.IsIconic.argtypes = [wintypes.HWND]
        u32.IsIconic.restype = wintypes.BOOL
        u32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        u32.GetWindowThreadProcessId.restype = wintypes.DWORD
        u32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
        u32.EnumWindows.restype = wintypes.BOOL
        u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        u32.ShowWindow.restype = wintypes.BOOL
        u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        u32.SetForegroundWindow.restype = wintypes.BOOL

        found: Dict[int, int] = {}

        def cb(hwnd: int, _lp: int) -> bool:
            if not u32.IsWindowVisible(hwnd):
                return True
            wpid = wintypes.DWORD(0)
            u32.GetWindowThreadProcessId(hwnd, ctypes.byref(wpid))
            p_i = int(wpid.value)
            if p_i in seen and p_i not in found:
                found[p_i] = int(hwnd)
            return True

        u32.EnumWindows(WNDENUMPROC(cb), 0)
        for cand in ancestors:
            hwnd = found.get(cand)
            if hwnd:
                if u32.IsIconic(hwnd):
                    u32.ShowWindow(hwnd, 9)  # SW_RESTORE only if minimized (preserves maximized state!)
                if u32.SetForegroundWindow(hwnd):
                    return (True, f"Focused window for PID {cand}")
                return (False, f"Windows blocked foreground focus for PID {cand}; bring the window to front manually.")
    except Exception as exc:
        return (False, f"Window focus failed: {exc}")
    return (False, "No visible window found for this agent (may be running headless).")


def focus_agent_window(
    pid: int,
    *,
    proc_start_time: str = "",
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Bring the exact terminal tab or desktop window of a verified live local AI agent to the front."""
    target, procs, err = _verify_live_local_agent(pid, proc_start_time=proc_start_time, custom_agents=custom_agents)
    if target is None or procs is None:
        return {"ok": False, "error": err}

    tty = str(target.get("tty") or "").strip()
    label = str(target.get("display_name") or target.get("agent_name") or f"PID {pid}")

    if IS_MAC:
        kind = str(target.get("kind") or "cli")
        app_name, bundle, gui_pid = _mac_find_gui_ancestor(pid, procs, kind=kind)
        if _TTY_SAFE_RE.fullmatch(tty):
            dev_tty = f"/dev/tty{tty}" if (tty.startswith("s") and tty[1:].isdigit()) else f"/dev/{tty}"
        else:
            dev_tty = ""
        if dev_tty:
            tm_ok, tm_cpid, tm_ctty = _mac_try_tmux_select(dev_tty)
            if tm_ok:
                if tm_ctty:
                    dev_tty = tm_ctty
                if tm_cpid > 1 and not app_name:
                    app_name, bundle, gui_pid = _mac_find_gui_ancestor(tm_cpid, procs, kind="cli")
        if dev_tty and app_name in ("Terminal", "iTerm2", "iTerm"):
            ok, msg = _mac_focus_terminal_tab(app_name, dev_tty)
            if ok:
                return {"ok": True, "message": f"{label}: {msg}", "app": app_name, "tty": dev_tty}
        if bundle:
            subprocess.Popen(["open", "-a", bundle], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "message": f"Focused {app_name or label}", "app": app_name}
        if gui_pid > 1:
            script = (
                "on run argv\n"
                "  set targetPid to (item 1 of argv) as integer\n"
                '  tell application "System Events"\n'
                "    set frontmost of (first process whose unix id is targetPid) to true\n"
                "  end tell\n"
                "end run\n"
            )
            rc, _, _ = _mac_run_osascript(script, [str(gui_pid)])
            if rc == 0:
                return {"ok": True, "message": f"Focused {label} (PID {gui_pid})"}
        if dev_tty:
            # Only activate Terminal/iTerm2 if an actual tab matches dev_tty (never blindly launch Terminal!)
            for cand_app in ("Terminal", "iTerm2"):
                ok, msg = _mac_focus_terminal_tab(cand_app, dev_tty, activate_if_missing=False)
                if ok:
                    return {"ok": True, "message": f"{label}: {msg}"}
        return {
            "ok": False,
            "error": f"{label} (PID {pid}) has no attached terminal or desktop window (background service).",
        }

    if IS_WINDOWS:
        ok, msg = _win_focus_ancestor_window(pid, procs)
        return {"ok": ok, "message": f"{label}: {msg}" if ok else "", "error": "" if ok else msg}

    if IS_LINUX:
        ancestors = []
        cur = pid
        seen = set()
        for _ in range(16):
            if cur <= 1 or cur in seen or cur not in procs:
                break
            seen.add(cur)
            ancestors.append(cur)
            cur = int(procs[cur].get("ppid") or 0)
        if shutil.which("wmctrl"):
            try:
                p = subprocess.run(["wmctrl", "-lp"], capture_output=True, text=True, timeout=2.0)
                if p.returncode == 0:
                    pid_to_wid: Dict[int, str] = {}
                    for line in p.stdout.splitlines():
                        parts = line.split(None, 4)
                        if len(parts) >= 3 and parts[2].isdigit():
                            pid_to_wid[int(parts[2])] = parts[0]
                    for cand in ancestors:
                        wid = pid_to_wid.get(cand)
                        if wid:
                            subprocess.run(["wmctrl", "-i", "-a", wid], timeout=2.0, check=False)
                            return {"ok": True, "message": f"Focused {label}"}
            except Exception:
                pass
        if shutil.which("xdotool"):
            try:
                for cand in ancestors:
                    p = subprocess.run(["xdotool", "search", "--pid", str(cand)], capture_output=True, text=True, timeout=2.0)
                    wids = [w.strip() for w in p.stdout.splitlines() if w.strip()]
                    if wids:
                        subprocess.run(["xdotool", "windowactivate", wids[0]], timeout=2.0, check=False)
                        return {"ok": True, "message": f"Focused {label}"}
            except Exception:
                pass
        return {"ok": False, "error": "Window focus requires wmctrl or xdotool on Linux X11."}

    return {"ok": False, "error": f"Window focus unsupported on {sys.platform}"}


def open_agent_folder(
    pid: int,
    *,
    proc_start_time: str = "",
    custom_agents: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """Open the verified live AI agent's working directory in Finder / Explorer / file manager."""
    target, _procs, err = _verify_live_local_agent(pid, proc_start_time=proc_start_time, custom_agents=custom_agents)
    if target is None:
        return {"ok": False, "error": err}
    cwd_path = str(target.get("cwd_path") or "").strip()
    if not cwd_path or not Path(cwd_path).is_dir():
        return {"ok": False, "error": "Working directory is unavailable for this agent."}
    try:
        if IS_MAC:
            subprocess.Popen(["open", cwd_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif IS_WINDOWS:
            os.startfile(cwd_path)  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", cwd_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return {"ok": True, "path": cwd_path, "message": f"Opened folder: {cwd_path}"}
    except Exception as exc:
        return {"ok": False, "error": f"Could not open folder: {exc}"}


def _open_native_terminal_cmd(shell_cmd: str, folder: str, argv_win: Optional[List[str]] = None) -> Tuple[bool, str]:
    """Open a new local terminal window in `folder` running `shell_cmd` (caller validates allowlist)."""
    if IS_MAC:
        script = (
            "on run argv\n"
            "  set cmdText to item 1 of argv\n"
            '  tell application "Terminal"\n'
            "    do script cmdText\n"
            "    activate\n"
            "  end tell\n"
            "end run\n"
        )
        rc, _, err = _mac_run_osascript(script, [shell_cmd], timeout=5.0)
        if rc == 0:
            return (True, "Opened in Terminal")
        return (False, f"Could not open Terminal ({err or 'grant Automation permission to Terminal'})")

    if IS_WINDOWS:
        # Use a 0600 JSON launch spec + Python launcher so cmd.exe NEVER parses folder/argv as batch syntax
        # (eliminates quote breakout, `%VAR%` expansion, and `&`/`|` metacharacter injection!).
        tmp_dir = worker.state_root() / "launch_tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        try:
            import time as _t

            cutoff = _t.time() - 3600.0
            for old_f in list(tmp_dir.glob("caprun-launch-*.cmd")) + list(tmp_dir.glob("caprun-launch-*.json")):
                if old_f.stat().st_mtime < cutoff:
                    old_f.unlink()
        except OSError:
            pass
        spec_file = tmp_dir / f"caprun-launch-{uuid.uuid4().hex[:10]}.json"
        spec_file.write_text(
            json.dumps({"cwd": str(folder), "argv": list(argv_win or [])}),
            encoding="utf-8",
        )
        worker._chmod_safe(spec_file, 0o600)
        py_boot = (
            "import json,os,subprocess,sys; "
            "p=sys.argv[1]; d=json.loads(open(p,encoding='utf-8').read()); "
            "os.chdir(d['cwd']); "
            "argv=d.get('argv') or ['cmd.exe']; "
            "rc=subprocess.call(argv); "
            "sys.exit(rc)"
        )
        py_argv = [sys.executable, "-c", py_boot, str(spec_file)]

        wt = shutil.which("wt")
        if wt:
            subprocess.Popen(
                [wt, "-d", folder, "--"] + py_argv,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return (True, "Opened in Windows Terminal")
        subprocess.Popen(
            py_argv,
            cwd=folder,
            creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010),
        )
        return (True, "Opened in Command Prompt")

    if IS_LINUX:
        for term, make_args in (
            ("x-terminal-emulator", lambda c: ["x-terminal-emulator", "-e", "sh", "-lc", c]),
            ("gnome-terminal", lambda c: ["gnome-terminal", "--working-directory", folder, "--", "sh", "-lc", c]),
            ("konsole", lambda c: ["konsole", "--workdir", folder, "-e", "sh", "-lc", c]),
            ("alacritty", lambda c: ["alacritty", "--working-directory", folder, "-e", "sh", "-lc", c]),
            ("kitty", lambda c: ["kitty", "--directory", folder, "sh", "-lc", c]),
            ("xterm", lambda c: ["xterm", "-e", "sh", "-lc", c]),
        ):
            if shutil.which(term):
                subprocess.Popen(make_args(shell_cmd), cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return (True, f"Opened in {term}")
        return (False, "No supported Linux terminal emulator found in PATH.")

    return (False, f"Unsupported platform: {sys.platform}")


def launch_new_agent(agent_key: str, folder: str) -> Dict[str, Any]:
    """Safely launch a whitelisted coding agent inside a new native terminal in `folder`."""
    key = str(agent_key or "").strip().lower()
    if key not in _LAUNCHABLE_MAP:
        return {"ok": False, "error": f"Unsupported agent: {agent_key!r}"}
    label, exe_name = _LAUNCHABLE_MAP[key]

    raw_dir = str(folder or "").strip() or str(Path.home())
    try:
        target_dir = Path(raw_dir).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid folder path: {exc}"}
    if not target_dir.is_dir():
        return {"ok": False, "error": f"Folder does not exist: {target_dir}"}

    exe_path = ""
    if exe_name:
        resolved = _which_agent(exe_name)
        if not resolved:
            return {"ok": False, "error": f"{label} (`{exe_name}`) was not found in PATH on this machine."}
        exe_path = resolved

    path_prefix = f"export PATH={shlex.quote(_expanded_search_path())}; " if not IS_WINDOWS else ""
    if exe_path:
        shell_cmd = f"{path_prefix}cd {shlex.quote(str(target_dir))} && {shlex.quote(exe_path)}"
        win_argv = [exe_path]
    else:
        if IS_LINUX:
            shell_cmd = f'{path_prefix}cd {shlex.quote(str(target_dir))} && exec "${{SHELL:-/bin/bash}}" -l'
        else:
            shell_cmd = f"cd {shlex.quote(str(target_dir))}"
        win_argv = []

    ok, msg = _open_native_terminal_cmd(shell_cmd, str(target_dir), argv_win=win_argv)
    if not ok:
        return {"ok": False, "error": msg}
    return {
        "ok": True,
        "agent": key,
        "label": label,
        "folder": str(target_dir),
        "message": f"Launched {label} in {target_dir.name or str(target_dir)}",
    }


def pick_local_folder(initial_dir: str = "") -> Dict[str, Any]:
    """Open native OS folder picker dialog (Finder on macOS, Explorer on Windows, zenity/kdialog on Linux)."""
    init = ""
    if initial_dir:
        try:
            p = Path(initial_dir).expanduser().resolve()
            if p.is_dir():
                init = str(p)
        except (OSError, RuntimeError, ValueError):
            pass
    if not init:
        init = str(Path.home())

    if IS_MAC:
        script = (
            "on run argv\n"
            "  try\n"
            "    if (count of argv) > 0 and (item 1 of argv) is not \"\" then\n"
            '      set chosen to choose folder with prompt "Select project folder" default location (POSIX file (item 1 of argv))\n'
            "    else\n"
            '      set chosen to choose folder with prompt "Select project folder"\n'
            "    end if\n"
            "    return POSIX path of chosen\n"
            "  on error number -128\n"
            '    return "__CANCELLED__"\n'
            "  end try\n"
            "end run\n"
        )
        rc, out, err = _mac_run_osascript(script, [init], timeout=120.0)
        if rc != 0:
            return {"ok": False, "error": f"Folder picker failed: {err or 'cancelled'}"}
        if out == "__CANCELLED__" or not out:
            return {"ok": True, "cancelled": True, "path": ""}
        chosen = out.rstrip("/") or "/"
        return {"ok": True, "cancelled": False, "path": chosen}

    if IS_WINDOWS:
        ps = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "$d = New-Object System.Windows.Forms.FolderBrowserDialog; "
            "$d.Description = 'Select project folder'; "
            "if ($env:CAPRUN_INIT_DIR -and (Test-Path $env:CAPRUN_INIT_DIR)) { $d.SelectedPath = $env:CAPRUN_INIT_DIR }; "
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }"
        )
        env = os.environ.copy()
        env["CAPRUN_INIT_DIR"] = init
        try:
            p = subprocess.run(
                ["powershell", "-NoProfile", "-STA", "-Command", ps],
                env=env,
                capture_output=True,
                text=True,
                timeout=120.0,
            )
            chosen = p.stdout.strip()
            if not chosen:
                return {"ok": True, "cancelled": True, "path": ""}
            return {"ok": True, "cancelled": False, "path": chosen}
        except Exception as exc:
            return {"ok": False, "error": f"Folder picker failed: {exc}"}

    if IS_LINUX:
        for tool, args in (
            ("zenity", ["zenity", "--file-selection", "--directory", f"--filename={init}/"]),
            ("kdialog", ["kdialog", "--getexistingdirectory", init]),
        ):
            if shutil.which(tool):
                try:
                    p = subprocess.run(args, capture_output=True, text=True, timeout=120.0)
                    chosen = p.stdout.strip()
                    if p.returncode != 0 or not chosen:
                        return {"ok": True, "cancelled": True, "path": ""}
                    return {"ok": True, "cancelled": False, "path": chosen.rstrip("/") or "/"}
                except Exception as exc:
                    return {"ok": False, "error": f"Folder picker failed: {exc}"}
        return {"ok": False, "error": "Folder dialog requires zenity or kdialog on Linux."}

    return {"ok": False, "error": f"Folder picker unsupported on {sys.platform}"}


def launch_remote_agent(
    target_alias: str,
    target_uri: str,
    agent_key: str,
    folder: str = "",
    *,
    remote_os: str = "linux",
) -> Dict[str, Any]:
    """Safely open a local native terminal running an allowlisted coding agent on a remote SSH host."""
    key = str(agent_key or "").strip().lower()
    if key not in _LAUNCHABLE_MAP:
        return {"ok": False, "error": f"Unsupported agent: {agent_key!r}"}
    label, exe_name = _LAUNCHABLE_MAP[key]
    try:
        host, port = parse_ssh_uri(target_uri)
    except TransportError as exc:
        return {"ok": False, "error": str(exc)}

    clean_dir = str(folder or "").strip()
    if any(ord(ch) < 32 for ch in clean_dir) or len(clean_dir) > 512:
        return {"ok": False, "error": "Invalid remote folder path"}

    ssh_prefix = ["ssh", "-t"]
    if port is not None:
        ssh_prefix.extend(["-p", str(port)])
    ssh_prefix.extend(["--", host])

    if remote_os == "win32":
        # Strict validation (blocks PowerShell $(), quotes, backticks, cmd metachars!) AND
        # base64-encoded Python launcher so BOTH cmd.exe and PowerShell DefaultShell execute safely!
        if any(ch in clean_dir for ch in "\"'$`&|<>^%;"):
            return {"ok": False, "error": "Remote Windows folder contains unsafe shell characters"}
        if clean_dir or exe_name:
            payload_b64 = base64.b64encode(
                json.dumps({"dir": clean_dir, "exe": exe_name}).encode("utf-8")
            ).decode("ascii")
            py_one = (
                "import base64,json,os,subprocess; "
                f"d=json.loads(base64.b64decode('{payload_b64}').decode('utf-8')); "
                "d['dir'] and os.chdir(d['dir']); "
                "subprocess.call([d['exe']] if d['exe'] else ['cmd.exe'])"
            )
            argv = ssh_prefix + [f'python -c "{py_one}"']
        else:
            argv = ssh_prefix
    else:
        path_line = (
            'export PATH="$HOME/.local/bin:$HOME/.local/node/bin:$HOME/.npm-global/bin:'
            '$HOME/.volta/bin:$HOME/.bun/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$PATH"'
        )
        if clean_dir == "~":
            cd_part = 'cd "$HOME" && '
        elif clean_dir.startswith("~/"):
            cd_part = f'cd "$HOME"/{shlex.quote(clean_dir[2:])} && '
        elif clean_dir:
            cd_part = f"cd {shlex.quote(clean_dir)} && "
        else:
            cd_part = ""
        if exe_name:
            # Drop into interactive shell if agent fails/exits non-zero so errors stay visible
            inner = (
                f"{path_line}; {cd_part}"
                f'{shlex.quote(exe_name)}; rc=$?; if [ "$rc" -ne 0 ]; then exec "${{SHELL:-/bin/bash}}" -l; fi'
            )
        else:
            inner = f'{path_line}; {cd_part}exec "${{SHELL:-/bin/bash}}" -l'
        remote_script = f"sh -c {shlex.quote(inner)}"
        argv = ssh_prefix + [remote_script]

    shell_cmd = " ".join(shlex.quote(x) for x in argv)
    ok, msg = _open_native_terminal_cmd(shell_cmd, str(Path.home()), argv_win=argv)
    if not ok:
        return {"ok": False, "error": msg}
    loc = f"{target_alias}:{clean_dir}" if clean_dir else target_alias
    return {
        "ok": True,
        "target": target_alias,
        "agent": key,
        "label": label,
        "folder": clean_dir,
        "message": f"Opened SSH terminal: {label} on {loc}",
    }


def open_ssh_terminal(target_alias: str, target_uri: str) -> Dict[str, Any]:
    """Open a local native terminal connected via validated `ssh [-p port] -- <host>`."""
    try:
        host, port = parse_ssh_uri(target_uri)
    except TransportError as exc:
        return {"ok": False, "error": str(exc)}
    ssh_args = ["ssh"]
    if port is not None:
        ssh_args.extend(["-p", str(port)])
    ssh_args.extend(["--", host])
    shell_cmd = " ".join(shlex.quote(x) for x in ssh_args)
    ok, msg = _open_native_terminal_cmd(shell_cmd, str(Path.home()), argv_win=ssh_args)
    if not ok:
        return {"ok": False, "error": msg}
    return {"ok": True, "message": f"Opened SSH terminal for {target_alias} ({host})"}
