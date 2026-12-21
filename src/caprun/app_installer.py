"""Cross-platform desktop app launcher & 1-click icon installer (zero external deps).

Installs a native launcher so users can open caprun from macOS Dock/Spotlight,
Windows Start Menu/Taskbar, or Linux Applications menu without opening a terminal:
- macOS:   ~/Applications/caprun.app  (with pure-stdlib .icns icon)
- Windows: Start Menu (and optional Desktop) caprun.lnk using pythonw.exe (no console flash)
- Linux:   ~/.local/share/applications/caprun.desktop + hicolor PNG icon

Clicking the installed app runs `caprun launch`:
- If a caprun web board is already live on 127.0.0.1, opens that exact URL immediately.
- Otherwise starts a detached background board (reading saved machines from config.toml)
  and opens the browser once ready.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import plistlib
import shlex
import shutil
import struct
import subprocess
import sys
import time
import urllib.parse
import webbrowser
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .worker import _chmod_safe, _replace_retry, flock_exclusive, funlock, state_root

IS_MAC = sys.platform == "darwin"
IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform.startswith("linux")
BUNDLE_ID = "io.github.caprun.desktop"


# ---------------------------------------------------------------------------
# Pure-Stdlib Crisp Vector App Icon (PNG / macOS ICNS / Windows ICO)
# ---------------------------------------------------------------------------


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _clamp01(v: float) -> float:
    return 0.0 if v < 0.0 else (1.0 if v > 1.0 else v)


def _sdf_rounded_box(px: float, py: float, bx: float, by: float, r: float) -> float:
    qx = abs(px) - bx + r
    qy = abs(py) - by + r
    return math.hypot(max(qx, 0.0), max(qy, 0.0)) + min(max(qx, qy), 0.0) - r


def _sdf_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    pax, pay = px - ax, py - ay
    bax, bay = bx - ax, by - ay
    denom = bax * bax + bay * bay
    h = _clamp01((pax * bax + pay * bay) / denom) if denom > 0 else 0.0
    return math.hypot(pax - bax * h, pay - bay * h)


def _sdf_shield(px: float, py: float) -> float:
    """Crisp symmetric shield SDF centered at (0, 0), normalized to [-1, 1]."""
    ax = abs(px)
    # Upper body (-0.54..0.06) + tapered lower shield (0.06..0.58)
    if py <= 0.06:
        top_w = 0.44
        return _sdf_rounded_box(px, py + 0.22, top_w, 0.30, 0.08)
    t = _clamp01((py - 0.06) / 0.52)
    half_w = 0.44 * (1.0 - t * t * 0.92)
    d_side = ax - half_w
    d_bot = py - 0.58
    return max(d_side, d_bot)


def render_icon_png(size: int = 256) -> bytes:
    """Render an anti-aliased RGBA PNG icon (dark navy squircle + sky-blue shield & pulse)."""
    rows: List[bytes] = []
    inv = 2.0 / float(size)
    aa = 2.2 / float(size)
    for y in range(size):
        ny = (y + 0.5) * inv - 1.0
        row = bytearray(1 + size * 4)
        row[0] = 0  # PNG filter type: None
        # Subtle vertical navy background gradient
        bg_t = (ny + 1.0) * 0.5
        bg_r = 12.0 + 11.0 * (1.0 - bg_t)
        bg_g = 21.0 + 17.0 * (1.0 - bg_t)
        bg_b = 40.0 + 28.0 * (1.0 - bg_t)
        idx = 1
        for x in range(size):
            nx = (x + 0.5) * inv - 1.0
            d_card = _sdf_rounded_box(nx, ny, 0.86, 0.86, 0.24)
            card_a = _clamp01(0.5 - d_card / aa)
            if card_a <= 0.0:
                idx += 4
                continue

            r, g, b = bg_r, bg_g, bg_b

            # Subtle inner rim highlight
            rim = _clamp01(1.0 - abs(d_card + 0.025) / (aa * 1.4))
            if rim > 0.0:
                r = r * (1.0 - rim * 0.35) + 72.0 * (rim * 0.35)
                g = g * (1.0 - rim * 0.35) + 128.0 * (rim * 0.35)
                b = b * (1.0 - rim * 0.35) + 215.0 * (rim * 0.35)

            # Shield emblem (bright sky-blue to royal-blue gradient)
            d_sh = _sdf_shield(nx, ny)
            sh_a = _clamp01(0.5 - d_sh / aa)
            if sh_a > 0.0:
                st = _clamp01((ny + 0.55) / 1.15)
                sr = 56.0 * (1.0 - st) + 37.0 * st
                sg = 189.0 * (1.0 - st) + 99.0 * st
                sb = 248.0 * (1.0 - st) + 235.0 * st
                # Crisp white seatbelt / heartbeat check pulse inside shield
                d1 = _sdf_segment(nx, ny, -0.22, 0.02, -0.05, 0.19)
                d2 = _sdf_segment(nx, ny, -0.05, 0.19, 0.24, -0.14)
                d_chk = min(d1, d2) - 0.068
                chk_a = _clamp01(0.5 - d_chk / aa)
                if chk_a > 0.0:
                    sr = sr * (1.0 - chk_a) + 244.0 * chk_a
                    sg = sg * (1.0 - chk_a) + 250.0 * chk_a
                    sb = sb * (1.0 - chk_a) + 255.0 * chk_a
                r = r * (1.0 - sh_a) + sr * sh_a
                g = g * (1.0 - sh_a) + sg * sh_a
                b = b * (1.0 - sh_a) + sb * sh_a

            # Subtle green live-status dot at top-right of shield
            d_dot = math.hypot(nx - 0.42, ny + 0.42) - 0.11
            dot_a = _clamp01(0.5 - d_dot / aa)
            if dot_a > 0.0:
                r = r * (1.0 - dot_a) + 34.0 * dot_a
                g = g * (1.0 - dot_a) + 197.0 * dot_a
                b = b * (1.0 - dot_a) + 94.0 * dot_a

            row[idx] = int(min(255, max(0, r)))
            row[idx + 1] = int(min(255, max(0, g)))
            row[idx + 2] = int(min(255, max(0, b)))
            row[idx + 3] = int(min(255, max(0, card_a * 255.0)))
            idx += 4
        rows.append(bytes(row))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(b"".join(rows), level=6)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", idat)
        + _png_chunk(b"IEND", b"")
    )


def build_icns() -> bytes:
    """Build macOS .icns embedding 128x128 (ic07) and 256x256 (ic08) PNGs."""
    chunks: List[bytes] = []
    for tag, sz in ((b"ic07", 128), (b"ic08", 256)):
        png = render_icon_png(sz)
        chunks.append(tag + struct.pack(">I", 8 + len(png)) + png)
    body = b"".join(chunks)
    return b"icns" + struct.pack(">I", 8 + len(body)) + body


def build_ico() -> bytes:
    """Build Windows .ico embedding 32x32, 64x64, and 256x256 PNGs."""
    images = [(sz, render_icon_png(sz)) for sz in (32, 64, 256)]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = 6 + 16 * len(images)
    entries: List[bytes] = []
    payloads: List[bytes] = []
    for sz, png in images:
        dim = 0 if sz >= 256 else sz
        entries.append(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset))
        payloads.append(png)
        offset += len(png)
    return header + b"".join(entries) + b"".join(payloads)


# ---------------------------------------------------------------------------
# Live UI Port Registry & Single-Instance Smart Launcher (`caprun launch`)
# ---------------------------------------------------------------------------


def ui_live_file(state_dir: Optional[str] = None) -> Path:
    return state_root(state_dir) / "ui-live.json"


def register_live_ui(port: int, url: str, *, auth_token: str = "", state_dir: Optional[str] = None) -> Path:
    path = ui_live_file(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    data: Dict[str, Any] = {
        "pid": os.getpid(),
        "port": int(port),
        "url": url,
        "auth_token": auth_token,
        "started_at": time.time(),
    }
    raw_bytes = (json.dumps(data, ensure_ascii=True) + "\n").encode("utf-8")
    fd = os.open(str(tmp), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw_bytes)
    finally:
        os.close(fd)
    _chmod_safe(tmp, 0o600)
    _replace_retry(str(tmp), str(path))
    return path


def unregister_live_ui(state_dir: Optional[str] = None) -> None:
    path = ui_live_file(state_dir)
    try:
        if not path.is_file():
            return
        data = json.loads(path.read_text(encoding="utf-8"))
        if int(data.get("pid") or 0) == os.getpid():
            path.unlink()
    except (OSError, ValueError):
        pass


def _probe_caprun_ui(port: int, *, auth_token: str = "", timeout: float = 0.6) -> Optional[str]:
    if port <= 0 or port > 65535:
        return None
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
        hdrs = {"Host": f"127.0.0.1:{int(port)}"}
        if auth_token:
            hdrs["X-Caprun-Token"] = auth_token
        conn.request("GET", "/api/snapshot", headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        if resp.status == 200 and resp.getheader("X-Caprun-Server") == "1":
            parsed = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(parsed, dict) and isinstance(parsed.get("targets"), dict):
                return f"http://127.0.0.1:{int(port)}"
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return None


def find_running_ui_info(
    state_dir: Optional[str] = None,
    preferred_port: Optional[int] = None,
) -> Optional[Tuple[str, str]]:
    """Return (base_url, auth_token) for a live caprun UI belonging to this user, or None."""
    live_p = ui_live_file(state_dir)
    live_port = 0
    live_tok = ""
    if live_p.is_file():
        try:
            info = json.loads(live_p.read_text(encoding="utf-8"))
            live_port = int(info.get("port") or 0)
            live_tok = str(info.get("auth_token") or "")
        except (OSError, ValueError):
            pass

    candidates: List[Tuple[int, str]] = []
    if preferred_port is not None:
        tok = live_tok if int(preferred_port) == live_port else ""
        candidates.append((int(preferred_port), tok))
    if live_port > 0 and all(p != live_port for p, _ in candidates):
        candidates.append((live_port, live_tok))
    if all(p != 7421 for p, _ in candidates):
        candidates.append((7421, live_tok if live_port == 7421 else ""))
    for p, tok in candidates:
        url = _probe_caprun_ui(p, auth_token=tok)
        if url:
            return (url, tok)
    return None


def find_running_ui_url(state_dir: Optional[str] = None, preferred_port: Optional[int] = None) -> Optional[str]:
    hit = find_running_ui_info(state_dir=state_dir, preferred_port=preferred_port)
    return hit[0] if hit else None


def _open_url_with_token(base_url: str, auth_token: str) -> str:
    if auth_token:
        return f"{base_url}/?token={urllib.parse.quote(auth_token)}"
    return base_url


def _background_python() -> str:
    if IS_WINDOWS:
        pyw = Path(sys.executable).with_name("pythonw.exe")
        if pyw.is_file():
            return str(pyw)
    return sys.executable


def launch_or_open_ui(
    *,
    state_dir: Optional[str] = None,
    port: Optional[int] = None,
    open_browser: bool = True,
    wait_s: float = 6.0,
) -> Dict[str, Any]:
    """Reuse an already-running caprun board, or start one detached in the background (lock-serialized)."""
    root = state_root(state_dir)
    root.mkdir(parents=True, exist_ok=True)
    lock_path = root / "ui-launch.lock"
    lfd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        flock_exclusive(lfd, blocking=True)
        existing = find_running_ui_info(state_dir=state_dir, preferred_port=port)
        if existing:
            base_url, tok = existing
            if open_browser:
                try:
                    webbrowser.open(_open_url_with_token(base_url, tok))
                except Exception:
                    pass
            return {"ok": True, "reused": True, "url": base_url}

        cmd = [_background_python(), "-m", "caprun.cli", "ui", "--no-open"]
        if state_dir:
            cmd.extend(["--state-dir", str(state_dir)])
        if port is not None:
            cmd.extend(["--port", str(int(port))])

        log_path = root / "ui-launcher.log"
        popen_kwargs: Dict[str, Any] = {"stdin": subprocess.DEVNULL, "close_fds": True}
        if IS_WINDOWS:
            # CREATE_NO_WINDOW without DETACHED_PROCESS prevents console flash on Windows!
            popen_kwargs["creationflags"] = (
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
            )
        else:
            popen_kwargs["start_new_session"] = True

        with open(log_path, "ab") as lf:
            _chmod_safe(log_path, 0o600)
            proc = subprocess.Popen(cmd, stdout=lf, stderr=lf, **popen_kwargs)

        deadline = time.monotonic() + max(1.0, float(wait_s))
        hit: Optional[Tuple[str, str]] = None
        while time.monotonic() < deadline:
            hit = find_running_ui_info(state_dir=state_dir, preferred_port=port)
            if hit:
                break
            if proc.poll() is not None:
                break
            time.sleep(0.15)

        if not hit:
            # Clean up unresponsive child process instead of leaving an orphan background UI
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            return {
                "ok": False,
                "error": f"caprun UI did not become ready within {wait_s:.1f}s (see {log_path})",
                "log_path": str(log_path),
            }
        base_url, tok = hit
        if open_browser:
            try:
                webbrowser.open(_open_url_with_token(base_url, tok))
            except Exception:
                pass
        return {"ok": True, "reused": False, "url": base_url, "pid": proc.pid}
    finally:
        try:
            funlock(lfd)
        except Exception:
            pass
        try:
            os.close(lfd)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Native OS App / Shortcut Installer (macOS / Windows / Linux)
# ---------------------------------------------------------------------------


def default_app_path() -> Path:
    home = Path.home()
    if IS_MAC:
        return home / "Applications" / "caprun.app"
    if IS_WINDOWS:
        appdata = Path(os.environ.get("APPDATA") or (home / "AppData" / "Roaming"))
        return appdata / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "caprun.lnk"
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (home / ".local" / "share")).expanduser()
    return xdg_data / "applications" / "caprun.desktop"


def get_app_launcher_status() -> Dict[str, Any]:
    path = default_app_path()
    installed = path.is_dir() if IS_MAC else path.is_file()
    return {
        "installed": installed,
        "path": str(path),
        "platform": sys.platform,
        "supported": bool(IS_MAC or IS_WINDOWS or IS_LINUX),
    }


def _install_macos_app(app_dir: Path) -> Tuple[bool, str]:
    contents = app_dir / "Contents"
    macos_dir = contents / "MacOS"
    res_dir = contents / "Resources"
    macos_dir.mkdir(parents=True, exist_ok=True)
    res_dir.mkdir(parents=True, exist_ok=True)

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>caprun</string>
    <key>CFBundleExecutable</key>
    <string>caprun-launcher</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>{BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>caprun</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>12.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
"""
    (contents / "Info.plist").write_text(plist, encoding="utf-8")
    (res_dir / "AppIcon.icns").write_bytes(build_icns())

    py_quoted = shlex.quote(sys.executable)
    launcher_script = (
        "#!/bin/sh\n"
        'export PATH="$HOME/.local/bin:$HOME/.local/node/bin:$HOME/.npm-global/bin:$HOME/.volta/bin:$HOME/.bun/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"\n'
        f"exec {py_quoted} -m caprun.cli launch\n"
    )
    launcher = macos_dir / "caprun-launcher"
    launcher.write_text(launcher_script, encoding="utf-8")
    os.chmod(launcher, 0o755)

    lsreg = Path(
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/"
        "LaunchServices.framework/Support/lsregister"
    )
    if lsreg.is_file():
        try:
            subprocess.run([str(lsreg), "-f", str(app_dir)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5.0)
        except Exception:
            pass
    return (True, f"Installed macOS app launcher at {app_dir}")


def _create_win_shortcut(lnk_path: Path, target_exe: str, args: str, icon_path: Path) -> None:
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$sc = $ws.CreateShortcut($env:CAPRUN_LNK_PATH); "
        "$sc.TargetPath = $env:CAPRUN_TARGET; "
        "$sc.Arguments = $env:CAPRUN_ARGS; "
        "$sc.IconLocation = $env:CAPRUN_ICON; "
        "$sc.WorkingDirectory = $env:CAPRUN_WORKDIR; "
        "$sc.Description = 'caprun — AI Agent Task Manager & Seatbelt'; "
        "$sc.WindowStyle = 7; "
        "$sc.Save()"
    )
    env = os.environ.copy()
    env["CAPRUN_LNK_PATH"] = str(lnk_path)
    env["CAPRUN_TARGET"] = target_exe
    env["CAPRUN_ARGS"] = args
    env["CAPRUN_ICON"] = f"{icon_path},0"
    env["CAPRUN_WORKDIR"] = str(Path.home())
    run_kwargs: Dict[str, Any] = {
        "env": env,
        "check": True,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "timeout": 15.0,
    }
    if IS_WINDOWS:
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps], **run_kwargs)


def _install_windows_app(lnk_path: Path, *, also_desktop: bool = False) -> Tuple[bool, str]:
    local_app = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    icon_dir = local_app / "caprun"
    icon_dir.mkdir(parents=True, exist_ok=True)
    icon_path = icon_dir / "caprun.ico"
    icon_path.write_bytes(build_ico())

    target_exe = _background_python()
    _create_win_shortcut(lnk_path, target_exe, "-m caprun.cli launch", icon_path)
    extra = ""
    if also_desktop:
        desk_lnk = Path.home() / "Desktop" / "caprun.lnk"
        _create_win_shortcut(desk_lnk, target_exe, "-m caprun.cli launch", icon_path)
        extra = f" and {desk_lnk}"
    return (True, f"Installed Windows shortcut at {lnk_path}{extra}")


def _install_linux_app(desktop_path: Path) -> Tuple[bool, str]:
    xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")).expanduser()
    icon_path = xdg_data / "icons" / "hicolor" / "256x256" / "apps" / "caprun.png"
    icon_path.parent.mkdir(parents=True, exist_ok=True)
    icon_path.write_bytes(render_icon_png(256))

    desktop_path.parent.mkdir(parents=True, exist_ok=True)
    # Freedesktop Exec= escaping: escape \, ", $, `, and % (%%)
    py_escaped = (
        sys.executable.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("`", "\\`")
        .replace("%", "%%")
    )
    entry = (
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=caprun\n"
        "Comment=AI Agent Task Manager & Automatic Seatbelt\n"
        f'Exec="{py_escaped}" -m caprun.cli launch\n'
        f"Icon={icon_path}\n"
        "Terminal=false\n"
        "Categories=Development;System;Monitor;\n"
        "StartupNotify=false\n"
    )
    desktop_path.write_text(entry, encoding="utf-8")
    os.chmod(desktop_path, 0o755)
    return (True, f"Installed Linux desktop launcher at {desktop_path}")


def pin_macos_dock(app_dir: Path) -> Tuple[bool, str]:
    """Idempotently add app_dir to the macOS Dock and reload Dock via launchd (no killall)."""
    if not IS_MAC:
        return (False, "Dock pinning is macOS-only.")
    resolved = app_dir.resolve()
    if not resolved.is_dir():
        return (False, f"{resolved} does not exist.")
    file_url = "file://" + urllib.parse.quote(str(resolved).rstrip("/") + "/")
    try:
        exp = subprocess.run(
            ["defaults", "export", "com.apple.dock", "-"],
            capture_output=True,
            timeout=5.0,
            check=True,
        )
        dock_plist = plistlib.loads(exp.stdout)
        apps = dock_plist.get("persistent-apps") or []
        for entry in apps:
            if not isinstance(entry, dict):
                continue
            fdata = (entry.get("tile-data") or {}).get("file-data") or {}
            cur_url = str(fdata.get("_CFURLString") or "")
            if cur_url.rstrip("/") == file_url.rstrip("/"):
                return (True, f"{resolved.name} is already pinned to your Dock.")

        tile_xml = (
            "<dict>"
            "<key>tile-data</key><dict>"
            "<key>file-data</key><dict>"
            f"<key>_CFURLString</key><string>{file_url}</string>"
            "<key>_CFURLStringType</key><integer>15</integer>"
            "</dict></dict>"
            "<key>tile-type</key><string>file-tile</string>"
            "</dict>"
        )
        subprocess.run(
            ["defaults", "write", "com.apple.dock", "persistent-apps", "-array-add", tile_xml],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=True,
        )
        # Reload Dock officially via launchd (avoids killall)
        kick = subprocess.run(
            ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/com.apple.Dock.agent"],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
        if kick.returncode != 0:
            return (True, f"Added {resolved.name} to Dock plist (log out/in or restart Dock to refresh).")
        return (True, f"Pinned {resolved.name} to your macOS Dock.")
    except Exception as exc:
        return (False, f"Could not pin to Dock automatically: {exc}")


def unpin_macos_dock(app_dir: Path) -> None:
    """Remove app_dir from macOS Dock persistent-apps cleanly on uninstall (avoids '?' icon)."""
    if not IS_MAC:
        return
    file_url = "file://" + urllib.parse.quote(str(app_dir.resolve()).rstrip("/") + "/")
    try:
        exp = subprocess.run(["defaults", "export", "com.apple.dock", "-"], capture_output=True, timeout=5.0, check=True)
        dock_plist = plistlib.loads(exp.stdout)
        apps = dock_plist.get("persistent-apps") or []
        kept = []
        changed = False
        for entry in apps:
            fdata = ((entry.get("tile-data") or {}).get("file-data") or {}) if isinstance(entry, dict) else {}
            cur_url = str(fdata.get("_CFURLString") or "")
            if cur_url.rstrip("/") == file_url.rstrip("/"):
                changed = True
                continue
            kept.append(entry)
        if changed:
            dock_plist["persistent-apps"] = kept
            new_xml = plistlib.dumps(dock_plist)
            subprocess.run(["defaults", "import", "com.apple.dock", "-"], input=new_xml, timeout=5.0, check=True)
            subprocess.run(
                ["launchctl", "kickstart", "-k", f"gui/{os.getuid()}/com.apple.Dock.agent"],
                capture_output=True,
                timeout=5.0,
                check=False,
            )
    except Exception:
        pass


def install_app_launcher(*, also_desktop: bool = False, pin_dock: bool = False) -> Tuple[bool, str]:
    path = default_app_path()
    try:
        if IS_MAC:
            ok, msg = _install_macos_app(path)
            if ok and pin_dock:
                dok, dmsg = pin_macos_dock(path)
                msg = f"{msg} ({dmsg})"
                return (dok, msg)
            return (ok, msg)
        if IS_WINDOWS:
            return _install_windows_app(path, also_desktop=also_desktop)
        if IS_LINUX:
            return _install_linux_app(path)
        return (False, f"Unsupported platform for desktop app launcher: {sys.platform}")
    except Exception as exc:
        return (False, f"Failed to install desktop launcher: {exc}")


def uninstall_app_launcher() -> Tuple[bool, str]:
    path = default_app_path()
    try:
        if IS_MAC:
            if not path.exists():
                return (True, "caprun.app is not installed.")
            plist = path / "Contents" / "Info.plist"
            if not plist.is_file() or BUNDLE_ID not in plist.read_text(encoding="utf-8", errors="replace"):
                return (False, f"Refusing to remove {path}: bundle ID does not match {BUNDLE_ID}")
            unpin_macos_dock(path)
            shutil.rmtree(path)
            return (True, f"Removed {path}")
        if IS_WINDOWS:
            removed = False
            for p in (path, Path.home() / "Desktop" / "caprun.lnk"):
                if p.is_file():
                    p.unlink()
                    removed = True
            icon = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "caprun" / "caprun.ico"
            if icon.is_file():
                icon.unlink()
            return (True, f"Removed Windows shortcut ({path})" if removed else "caprun shortcut is not installed.")
        if IS_LINUX:
            removed = False
            if path.is_file():
                path.unlink()
                removed = True
            xdg_data = Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")).expanduser()
            icon = xdg_data / "icons" / "hicolor" / "256x256" / "apps" / "caprun.png"
            if icon.is_file():
                icon.unlink()
            return (True, f"Removed {path}" if removed else "caprun desktop entry is not installed.")
        return (False, f"Unsupported platform: {sys.platform}")
    except Exception as exc:
        return (False, f"Failed to remove desktop launcher: {exc}")
