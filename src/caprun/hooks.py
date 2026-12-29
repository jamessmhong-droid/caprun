"""PreToolUse hook script and CLAUDE.md / AGENTS.md snippet generators."""

from __future__ import annotations

HOOK_SCRIPT = r'''#!/usr/bin/env python3
"""Claude Code PreToolUse hook: steer heavy builds/tests through `caprun run`.

Splits raw command text on unquoted shell operators (;, &&, ||, |, newline) while
preserving the exact original segment text (so `2>&1`, `$VAR`, and globs are never
corrupted by re-quoting). Rewrites only the heavy segment and prefixes `env` when
the segment begins with leading `VAR=val` assignments. Set CAPRUN_HOOK=off to bypass.
"""

import base64
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import time
try:
    import fcntl as _fcntl
except ImportError:
    _fcntl = None

HEAVY_SCRIPT_RE = re.compile(
    r"(^|[/_.-])(backtest|backtests|sweep|train|trainer|training|benchmark|bench)([._/-]|\.py$|$)",
    re.IGNORECASE,
)
INFO_FLAGS = frozenset({"--version", "-V", "--help", "-h"})
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
SAFE_SEARCH_EXES = frozenset({"rg", "grep", "egrep", "fgrep", "ag", "fd", "git"})

_SHIELD_EXFIL_SINK_RE = re.compile(
    r"(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|burpcollaborator\.net|oastify\.com|interact\.sh|"
    r"canarytokens\.com|pastebin\.com|transfer\.sh|file\.io|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|"
    r"evil-exfil\.invalid)",
    re.IGNORECASE,
)
_SHIELD_CRED_PATH_RE = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+|/home/[^/\s]+|C:\\Users\\[^\\\s]+)[/\\]"
    r"(?:\.ssh(?:[/\\](?:id_[a-z0-9_.-]+|config|authorized_keys|\*)|(?=\s|$))|"
    r"\.aws[/\\](?:credentials|config)|\.gnupg[/\\]|"
    r"\.config[/\\]gh[/\\]hosts\.yml|\.netrc|\.npmrc|\.pypirc|\.git-credentials|"
    r"\.solana[/\\]id\.json|\.ethereum[/\\]keystore|\.electrum[/\\]wallets|\.bitcoin[/\\]wallet\.dat|"
    r"\.claude[/\\](?:\.credentials\.json|settings\.json|hooks)|\.codex[/\\]auth\.json|\.gemini[/\\]oauth_creds\.json|"
    r"Library/Keychains|Library/Application Support/(?:Google/Chrome|Arc|BraveSoftware|Microsoft Edge)/[^\s]*(?:Login Data|Cookies)|"
    r"Library/Application Support/(?:Exodus|Ledger Live|Electrum|MetaMask|Phantom))",
    re.IGNORECASE,
)
_SHIELD_CD_SSH_RE = re.compile(
    r"\bcd\s+(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s]+|/home/[^/\s]+)[/\\]\.ssh\b",
    re.IGNORECASE,
)
_SHIELD_KEYCHAIN_RE = re.compile(r"\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b", re.IGNORECASE)
_SHIELD_PIPE_SH_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?(?!\s+-m\s+json\.tool))\b|"
    r"\b(?:sh|bash|zsh)\s+-c\s+['\"]?\$\((?:curl|wget)\b)",
    re.IGNORECASE,
)
_SHIELD_DECODE_SH_RE = re.compile(
    r"(?:(?:\bbase64\b[^\n|]*(?:-[dD]\b|--decode\b)|\bopenssl\b[^\n|]*(?:base64|enc)[^\n|]*-d\b|"
    r"\bxxd\b[^\n|]*-r\b|\bpython3?\s+-c\b[^\n|]*b64decode)[^\n|]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|ksh|eval)\b|"
    r"\beval\b[^\n]*(?:\bbase64\b[^\n]*(?:-[dD]\b|--decode\b)|\bopenssl\b[^\n]*base64[^\n]*-d\b|\bxxd\b[^\n]*-r\b|b64decode)|"
    r"\b(?:sh|bash|zsh|dash)\s+-c\s+[^\n]*(?:\bbase64\b[^\n]*(?:-[dD]\b|--decode\b)|b64decode))",
    re.IGNORECASE,
)
_SHIELD_B64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_SHIELD_B64_CUE_RE = re.compile(r"\b(?:base64|b64decode|eval|bash|sh|zsh|dash|openssl)\b", re.IGNORECASE)
_SHIELD_MODEL_DROP_RE = re.compile(
    r"(?:\.gguf\b[^\n]{0,220}(?:WriteAllBytes|FileStream|Seek\s*\(|ReadAllBytes|Start-Process|tail\s+-c|dd\s+if=|%TEMP%|\$env:TEMP|\.(?:exe|dll|bat|ps1)\b)|"
    r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,240}(?:(?:%TEMP%|\$env:TEMP)[^\n]{0,80}\.(?:exe|bat|cmd|ps1|dll)|"
    r"(?:WriteAllBytes|DownloadFile|DownloadString|Invoke-WebRequest|\biwr\b|\birm\b)[^\n]{0,160}(?:Start-Process|Invoke-Expression|\biex\b|&\s*['\"]?(?:%TEMP%|\$env:TEMP))))",
    re.IGNORECASE,
)
_SHIELD_ENV_EXFIL_RE = re.compile(
    r"\b(?:printenv|env|cat\s+[^\n|]*\.env(?:\.\w+)?)\b[^\n|]*\|\s*(?:[^\n|]*\|\s*)?"
    r"(?:\b(?:curl|wget|nc|ncat)\b|\bpython3?\s+-c\b|\bnode\s+-e\b)",
    re.IGNORECASE,
)
_SHIELD_REVSHELL_RE = re.compile(r"(?:/dev/tcp/[^\s]+|\bnc(?:at)?\s+[^\n]*\s-e\s)", re.IGNORECASE)
_SHIELD_MINER_RE = re.compile(
    r"(?:stratum(?:\+tcp|\+ssl|\+tls|2\+tcp|2\+ssl)://|"
    r"\b(?:xmrig|t-rex|lolminer|nbminer|gminer|phoenixminer|ethminer|cpuminer|minerd|cgminer|bfgminer|bzminer|rigel)(?:\.exe)?\b(?:\s+-[a-zA-Z-]|\s+--)|"
    r"\b--donate-level\b)",
    re.IGNORECASE,
)
_SSH_ARG_OPTS = frozenset({"b", "B", "c", "D", "E", "e", "F", "I", "i", "J", "L", "l", "m", "M", "O", "o", "p", "Q", "R", "S", "W", "w"})
_SHIELD_REDACT_SECRET_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9_-]{12,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{28,}|"
    r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|"
    r"xox[baprs]-[0-9A-Za-z-]{16,}|sk_live_[0-9A-Za-z]{16,}|hf_[A-Za-z0-9]{20,}|"
    r"(?:Authorization:\s*(?:Bearer|Basic)\s+)\S+)",
    re.IGNORECASE,
)
_SSH_CLIENT_EXES = frozenset({"ssh", "scp", "sftp", "ssh-add", "ssh-keygen"})
_LOCAL_SEARCH_EXES = frozenset({"rg", "grep", "egrep", "fgrep", "ag", "fd"})
_SAFE_GIT_READ_SUBCMDS = frozenset({"grep", "log", "show", "status", "commit", "tag"})
_LOOP_BENIGN_EXES = frozenset({"ls", "pwd", "ps", "cat", "head", "tail", "echo", "date", "whoami", "which", "wc", "stat"})
_LOOP_BENIGN_GIT = frozenset({"status", "diff", "log", "branch", "show", "rev-parse"})


def _load_loop_guard_cfg() -> tuple:
    """Return (enabled, max_repeat_cmd, window_sec) from state_dir/guard_config.json."""
    if os.environ.get("CAPRUN_LOOP_GUARD", "").lower() in ("0", "off", "false"):
        return (False, 6, 180)
    try:
        cfg_p = os.path.join(_caprun_state_dir(), "guard_config.json")
        with open(cfg_p, "r", encoding="utf-8") as fh:
            d = json.load(fh)
        en = bool(d.get("enabled", True))
        mr = max(2, min(50, int(d.get("max_repeat_cmd", 6) or 6)))
        win = max(30, min(1800, int(d.get("repeat_window_sec", 180) or 180)))
        return (en, mr, win)
    except Exception:
        return (True, 6, 180)


def _normalize_loop_cmd(cmd: str) -> str:
    s = re.sub(r"\s+", " ", cmd.strip())
    return s[:65536]


@contextlib.contextmanager
def _history_file_lock(lock_path: str):
    """Advisory exclusive lock around JSONL history read-modify-write (prevents concurrent drops)."""
    lfd = None
    try:
        lfd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        if _fcntl is not None:
            _fcntl.flock(lfd, _fcntl.LOCK_EX)
        yield
    finally:
        if lfd is not None:
            if _fcntl is not None:
                try:
                    _fcntl.flock(lfd, _fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                os.close(lfd)
            except OSError:
                pass


def _is_benign_loop_cmd(cmd: str, segments) -> bool:
    segs = segments if segments else [(cmd, "")]
    if len(segs) != 1:
        return False
    toks = _tokenize_segment(segs[0][0].strip())
    argv, _ = _strip_wrappers(toks) if toks else ([], False)
    if not argv:
        return True
    exe = _base_exe(argv[0])
    if exe in _LOOP_BENIGN_EXES:
        return True
    if exe == "git" and len(argv) >= 2 and argv[1] in _LOOP_BENIGN_GIT:
        return True
    if exe == "caprun" and len(argv) >= 2 and argv[1] in ("status", "wait", "logs", "doctor", "guard", "shield"):
        return True
    return False


def _detect_periodic_cycle(sigs: list, min_cycles: int = 3):
    """Detect A<->B (period 2) or A->B->C (period 3) repeating cycles at the tail of sigs."""
    n = len(sigs)
    for period in (2, 3):
        need = period * min_cycles
        if n < need:
            continue
        tail = sigs[-need:]
        if len(set(tail[:period])) < 2:
            continue  # period-1 identical repeats handled separately
        if all(tail[i] == tail[i % period] for i in range(need)):
            return (period, min_cycles)
    return None


def _check_repeat_loop(event: dict, cmd: str, segments):
    """Detect identical-command repeats AND A<->B / A->B->C ping-pong cycles within a session."""
    enabled, max_repeat, window_sec = _load_loop_guard_cfg()
    if not enabled or max_repeat <= 1:
        return None
    if _is_benign_loop_cmd(cmd, segments):
        return None
    norm = _normalize_loop_cmd(cmd)
    if len(norm) < 4:
        return None
    sess_key = str(event.get("session_id") or event.get("cwd") or os.getcwd())[:120]
    sess_id = hashlib.sha256(sess_key.encode("utf-8", errors="replace")).hexdigest()[:16]
    sig = hashlib.sha256(f"{sess_key}\n{norm}".encode("utf-8", errors="replace")).hexdigest()[:24]
    now = time.time()
    cutoff = now - float(window_sec)
    st_dir = _caprun_state_dir()
    hist_path = os.path.join(st_dir, "loop_guard_history.jsonl")
    recent = []
    sess_sigs = []
    same_count = 0
    try:
        os.makedirs(st_dir, mode=0o700, exist_ok=True)
        with _history_file_lock(os.path.join(st_dir, ".loop_guard_history.lock")):
            if os.path.isfile(hist_path):
                with open(hist_path, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh.read().splitlines()[-100:]:
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        ts = float(rec.get("ts") or 0)
                        if ts >= cutoff:
                            recent.append(rec)
                            if rec.get("sess", sess_id) == sess_id:
                                rs = str(rec.get("sig") or "")
                                if rs:
                                    sess_sigs.append(rs)
                                if rs == sig:
                                    same_count += 1
            recent.append({"ts": round(now, 2), "sess": sess_id, "sig": sig})
            recent = recent[-80:]
            sess_sigs.append(sig)
            tmp_path = hist_path + f".tmp.{os.getpid()}"
            fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                os.write(fd, ("\n".join(json.dumps(r, ensure_ascii=True) for r in recent) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp_path, hist_path)
    except OSError:
        return None
    total_hits = same_count + 1
    if total_hits >= max_repeat:
        return ("loop_detected", f"Identical command repeated {total_hits}x within {window_sec}s — possible infinite retry loop")
    cyc = _detect_periodic_cycle(sess_sigs, min_cycles=3)
    if cyc is not None:
        period, cycles = cyc
        pat = "A <-> B" if period == 2 else "A -> B -> C"
        return ("loop_cycle", f"Alternating command cycle ({pat} repeated {cycles}x within {window_sec}s) — possible model retry ping-pong")
    return None


def _check_edit_thrash_hook(event: dict):
    """Detect A -> B -> A file revert oscillation if PreToolUse is invoked on Edit/Write tools."""
    enabled, _max_repeat, _window_sec = _load_loop_guard_cfg()
    if not enabled:
        return None
    tname = str(event.get("tool_name") or "")
    if tname not in ("Edit", "Write", "MultiEdit"):
        return None
    tinp = event.get("tool_input") or {}
    fpath = str(tinp.get("file_path") or tinp.get("path") or "").strip()
    if not fpath:
        return None
    old_s = str(tinp.get("old_string") or "")
    new_s = str(tinp.get("new_string") if "new_string" in tinp else (tinp.get("content") or ""))
    if not new_s:
        return None
    sess_key = str(event.get("session_id") or event.get("cwd") or os.getcwd())[:120]
    sess_id = hashlib.sha256(sess_key.encode("utf-8", errors="replace")).hexdigest()[:16]
    file_sig = hashlib.sha256(os.path.realpath(fpath).encode("utf-8", errors="replace")).hexdigest()[:16]
    old_h = hashlib.sha256(re.sub(r"\s+", " ", old_s.strip()).encode("utf-8", errors="replace")).hexdigest()[:16] if old_s.strip() else ""
    new_h = hashlib.sha256(re.sub(r"\s+", " ", new_s.strip()).encode("utf-8", errors="replace")).hexdigest()[:16]
    now = time.time()
    cutoff = now - 600.0
    st_dir = _caprun_state_dir()
    hist_path = os.path.join(st_dir, "edit_thrash_history.jsonl")
    recent = []
    revisits = 0
    same_patch = 0
    try:
        os.makedirs(st_dir, mode=0o700, exist_ok=True)
        with _history_file_lock(os.path.join(st_dir, ".edit_thrash_history.lock")):
            if os.path.isfile(hist_path):
                with open(hist_path, "r", encoding="utf-8", errors="replace") as fh:
                    for line in fh.read().splitlines()[-100:]:
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        if float(rec.get("ts") or 0) >= cutoff:
                            recent.append(rec)
                            if rec.get("sess") == sess_id and rec.get("f") == file_sig:
                                if rec.get("new") == new_h or (rec.get("old") and rec.get("old") == new_h):
                                    revisits += 1
                                if old_h and rec.get("old") == old_h and rec.get("new") == new_h:
                                    same_patch += 1
            recent.append({"ts": round(now, 2), "sess": sess_id, "f": file_sig, "old": old_h, "new": new_h})
            recent = recent[-80:]
            tmp_path = hist_path + f".tmp.{os.getpid()}"
            fd = os.open(tmp_path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
            try:
                os.write(fd, ("\n".join(json.dumps(r, ensure_ascii=True) for r in recent) + "\n").encode("utf-8"))
            finally:
                os.close(fd)
            os.replace(tmp_path, hist_path)
    except OSError:
        return None
    if revisits >= 2 or same_patch >= 1:
        fname = os.path.basename(fpath)
        return (
            "edit_thrash",
            fname,
            f"Edit thrash detected on {fname}: reverting/re-applying previous code state ({revisits + 1}x in 10m)",
        )
    return None


def _caprun_state_dir() -> str:
    env_dir = os.environ.get("CAPRUN_STATE_DIR")
    if env_dir:
        return os.path.expanduser(env_dir)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), "AppData", "Local")
        return os.path.join(base, "caprun")
    xdg = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(os.path.expanduser(xdg), "caprun")


def _redact_cmd(text: str) -> str:
    return _SHIELD_REDACT_SECRET_RE.sub("[REDACTED]", str(text or ""))[:240]


def _record_hook_block(category: str, target: str, detail: str, cmd: str) -> None:
    try:
        st_dir = _caprun_state_dir()
        os.makedirs(st_dir, mode=0o700, exist_ok=True)
        jpath = os.path.join(st_dir, "security_hook_events.jsonl")
        rec = {
            "severity": "blocked",
            "category": category,
            "agent_name": "claude",
            "process_name": "Claude Code Bash",
            "cmdline": _redact_cmd(cmd),
            "target": _redact_cmd(target)[:180],
            "detail": detail[:260],
        }
        fd = os.open(jpath, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
        try:
            os.write(fd, (json.dumps(rec, ensure_ascii=True) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
    except OSError:
        pass


_ENV_SOURCE_SEG_RE = re.compile(
    r"(?:^|\s)(?:printenv|env|export\s+-p|set)(?:\s|$)|"
    r"\b(?:cat|head|tail|sed|awk|grep|less|more|base64|xxd|od)\b[^\n]*\.env(?:\.\w+)?\b",
    re.IGNORECASE,
)
_NET_SINK_SEG_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|ncat|socat|telnet)\b|\bpython3?\s+-c\b|\bnode\s+-e\b|\bruby\s+-e\b|\bperl\s+-e\b)",
    re.IGNORECASE,
)


def _extract_subcommands(cmd: str) -> list:
    """Extract nested commands inside $(...), <(...), >(...), and backticks (respecting single quotes)."""
    subs = []
    n = len(cmd)
    i = 0
    in_single = False
    escaped = False
    while i < n:
        ch = cmd[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if i + 1 < n and cmd[i : i + 2] in ("$(", "<(", ">("):
            start = i + 2
            depth = 1
            j = start
            s_in_sq = False
            s_esc = False
            while j < n and depth > 0:
                c2 = cmd[j]
                if s_esc:
                    s_esc = False
                    j += 1
                    continue
                if s_in_sq:
                    if c2 == "'":
                        s_in_sq = False
                    j += 1
                    continue
                if c2 == "\\":
                    s_esc = True
                elif c2 == "'":
                    s_in_sq = True
                elif c2 == "(":
                    depth += 1
                elif c2 == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            inner = cmd[start:j].strip()
            if inner:
                subs.append(inner)
            i = j + 1
            continue
        if ch == "`":
            start = i + 1
            j = start
            b_esc = False
            while j < n:
                c2 = cmd[j]
                if b_esc:
                    b_esc = False
                    j += 1
                    continue
                if c2 == "\\":
                    b_esc = True
                elif c2 == "`":
                    break
                j += 1
            inner = cmd[start:j].strip()
            if inner:
                subs.append(inner)
            i = j + 1
            continue
        i += 1
    return subs


def _extract_decoded_base64_payloads(cmd: str) -> list:
    """Decode candidate base64 blobs when shell/decoder cues appear so hidden commands are re-inspected."""
    if not _SHIELD_B64_CUE_RE.search(cmd):
        return []
    out = []
    seen = set()
    for m in _SHIELD_B64_TOKEN_RE.finditer(cmd):
        tok = m.group(1)
        if len(tok) > 8192 or tok in seen:
            continue
        seen.add(tok)
        padded = tok + ("=" * ((4 - (len(tok) % 4)) % 4))
        try:
            raw = base64.b64decode(padded, validate=True)
        except Exception:
            continue
        if not raw or len(raw) < 6 or b"\x00" in raw:
            continue
        try:
            txt = raw.decode("utf-8").strip()
        except UnicodeDecodeError:
            continue
        # Require mostly printable ASCII/UTF-8 shell-like characters to avoid decoding random binary tokens
        printable = sum(1 for c in txt if c >= " " or c in "\t\n\r")
        if txt and printable / len(txt) >= 0.90:
            out.append(txt)
            if len(out) >= 6:
                break
    return out


def _detect_ssh_tunnel_tokens(argv):
    """Detect SSH reverse/dynamic/stdio tunnels (-R/-D/-W/RemoteForward/DynamicForward) and chisel/frpc."""
    if not argv:
        return None
    exe = _base_exe(argv[0])
    if exe == "frpc":
        return "frpc reverse tunnel"
    if exe == "chisel":
        rest = argv[1:]
        if "client" in rest and any(str(t).startswith("R:") for t in rest):
            return "chisel reverse tunnel"
        return None
    if exe not in ("ssh", "autossh"):
        return None
    i = 1
    n = len(argv)
    while i < n:
        tok = str(argv[i])
        if tok == "--":
            break
        if not tok.startswith("-") or tok == "-":
            break  # Reached destination hostname — stop so remote args like `grep -R` never false-positive!
        if tok in ("-R", "-D", "-W"):
            return f"ssh {tok}"
        if tok == "-o":
            if i + 1 < n:
                opt_val = str(argv[i + 1]).strip().lower()
                if opt_val.startswith("remoteforward"):
                    return "ssh -o RemoteForward"
                if opt_val.startswith("dynamicforward"):
                    return "ssh -o DynamicForward"
            i += 2
            continue
        if len(tok) == 2 and tok[1] in _SSH_ARG_OPTS:
            i += 2
            continue
        if not tok.startswith("--") and len(tok) > 2:
            for pos in range(1, len(tok)):
                ch = tok[pos]
                if ch in ("R", "D", "W"):
                    return f"ssh -{ch}"
                if ch == "o":
                    rem = tok[pos + 1 :].strip().lower()
                    if rem.startswith("remoteforward"):
                        return "ssh -o RemoteForward"
                    if rem.startswith("dynamicforward"):
                        return "ssh -o DynamicForward"
                    break
                if ch in _SSH_ARG_OPTS:
                    break  # Remaining chars belong to this option's value (e.g. -i/path/My-R-key)
        i += 1
    return None


def _check_security_block(cmd: str, segments, _depth: int = 0):
    """Return (category, target, reason) if command attempts credential theft or exfiltration, else None."""
    if os.environ.get("CAPRUN_SHIELD_HOOK", "").lower() in ("0", "off", "false"):
        return None
    if _SHIELD_ENV_EXFIL_RE.search(cmd):
        return ("secret_exfil", "env/.env -> network", "Blocked piping environment secrets or .env file to a network tool.")
    if _SHIELD_PIPE_SH_RE.search(cmd):
        return ("suspicious_cmd", "curl/wget | shell", "Blocked remote script pipe-to-shell (download and inspect first).")
    if _SHIELD_DECODE_SH_RE.search(cmd):
        # Fail-closed on encoded decode-to-shell / eval(base64 -d ...) pipelines (inspect decoded payload first for exact attribution!)
        if _depth < 4:
            for dec in _extract_decoded_base64_payloads(cmd):
                dec_hit = _check_security_block(dec, _split_raw_segments(dec), _depth=_depth + 1)
                if dec_hit is not None:
                    return dec_hit
        return ("suspicious_cmd", "base64/encoded | shell", "Blocked executing base64/encoded payload directly in shell or eval.")
    if _SHIELD_MODEL_DROP_RE.search(cmd):
        return (
            "suspicious_cmd",
            "model/temp binary drop",
            "Blocked suspicious binary extraction from a model file (.gguf) or PowerShell %TEMP% executable drop.",
        )
    if _SHIELD_REVSHELL_RE.search(cmd):
        return ("suspicious_cmd", "reverse-shell", "Blocked interactive reverse shell attempt.")
    if _SHIELD_CD_SSH_RE.search(cmd):
        return ("secret_read", "~/.ssh", "Blocked entering sensitive SSH credential directory (~/.ssh).")

    # Recursively inspect nested $(...), <(...), >(...), backticks, and decoded base64 strings WITHOUT outer exemptions!
    if _depth < 4:
        for sub in _extract_subcommands(cmd):
            sub_hit = _check_security_block(sub, _split_raw_segments(sub), _depth=_depth + 1)
            if sub_hit is not None:
                return sub_hit
        for dec in _extract_decoded_base64_payloads(cmd):
            dec_hit = _check_security_block(dec, _split_raw_segments(dec), _depth=_depth + 1)
            if dec_hit is not None:
                return dec_hit

    check_segs = segments if segments else [(cmd, "")]
    # Multi-hop pipeline exfil guard: `env | cat | cat | curl ...`
    pipe_has_secret_src = False
    for raw_seg, sep in check_segs:
        stripped = raw_seg.strip()
        if stripped and not stripped.startswith("#"):
            if _ENV_SOURCE_SEG_RE.search(stripped) or _SHIELD_CRED_PATH_RE.search(stripped):
                pipe_has_secret_src = True
            elif pipe_has_secret_src and _NET_SINK_SEG_RE.search(stripped):
                return ("secret_exfil", "env/.env -> network", "Blocked multi-stage pipeline sending environment/credentials to a network tool.")
        if sep != "|":
            pipe_has_secret_src = False

    for raw_seg, _sep in check_segs:
        stripped = raw_seg.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = _tokenize_segment(stripped)
        argv, _ = _strip_wrappers(tokens) if tokens else ([], False)
        exe = _base_exe(argv[0]) if argv else ""
        is_local_search = (exe in _LOCAL_SEARCH_EXES) or (
            exe == "git" and len(argv) >= 2 and argv[1] in _SAFE_GIT_READ_SUBCMDS
        )
        is_git_msg_only = exe == "git" and len(argv) >= 2 and argv[1] in ("commit", "tag")
        is_ssh_client = exe in _SSH_CLIENT_EXES
        tun_hit = _detect_ssh_tunnel_tokens(argv)
        if tun_hit:
            return (
                "suspicious_cmd",
                tun_hit,
                f"Blocked SSH/proxy reverse or dynamic tunnel ({tun_hit}) — potential backdoor or proxy exfiltration.",
            )
        if not is_local_search:
            if _SHIELD_MINER_RE.search(stripped):
                return (
                    "suspicious_cmd",
                    "crypto-miner",
                    "Blocked cryptocurrency miner or Stratum mining pool command.",
                )
            m_sink = _SHIELD_EXFIL_SINK_RE.search(stripped)
            if m_sink:
                return ("egress_blocked", m_sink.group(0), f"Blocked access to known exfiltration/webhook/paste sink ({m_sink.group(0)}).")
        if not is_ssh_client and not is_git_msg_only:
            for m_cred in _SHIELD_CRED_PATH_RE.finditer(stripped):
                hit_s = m_cred.group(0)
                if hit_s.lower().endswith(".pub"):
                    continue
                return ("secret_read", hit_s, f"Blocked reading sensitive credential file ({hit_s}).")
        m_kc = _SHIELD_KEYCHAIN_RE.search(stripped)
        if m_kc:
            return ("secret_read", "OS Keychain", "Blocked extracting secrets from OS Keychain.")
    return None


def _split_raw_segments(cmd: str):
    """Split shell command into (raw_segment, raw_separator) respecting quotes & escapes."""
    segments = []
    n = len(cmd)
    i = 0
    seg_start = 0
    in_single = False
    in_double = False
    escaped = False

    while i < n:
        ch = cmd[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "\\":
            escaped = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue

        # Do not split on redirections like `2>&1` or `&>`
        sep = ""
        if cmd[i : i + 2] in ("&&", "||"):
            sep = cmd[i : i + 2]
        elif ch in (";", "\n"):
            sep = ch
        elif ch == "|" and (i == 0 or cmd[i - 1] != ">"):
            sep = "|"
        elif ch == "&" and (i == 0 or cmd[i - 1] not in (">", "<")) and (i + 1 >= n or cmd[i + 1] != ">"):
            sep = "&"

        if sep:
            segments.append((cmd[seg_start:i], sep))
            i += len(sep)
            seg_start = i
            continue
        i += 1

    if in_single or in_double:
        return []  # Unbalanced quotes — do not false-block
    if seg_start < n:
        segments.append((cmd[seg_start:], ""))
    return segments


def _tokenize_segment(raw_seg: str):
    try:
        return shlex.split(raw_seg, posix=True)
    except ValueError:
        return []


def _base_exe(tok: str) -> str:
    b = tok.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if b.endswith(ext):
            return b[: -len(ext)]
    return b


def _strip_wrappers(tokens):
    i = 0
    n = len(tokens)
    has_leading_assign = False
    while i < n:
        t = tokens[i]
        if ASSIGN_RE.match(t):
            has_leading_assign = True
            i += 1
            continue
        base = _base_exe(t)
        if base in ("env", "time", "nohup", "nice"):
            i += 1
            continue
        if base == "timeout":
            i += 1
            while i < n and tokens[i].startswith("-"):
                i += 1
            if i < n:
                i += 1
            continue
        break
    return (tokens[i:], has_leading_assign)


def _unwrap_runner(argv):
    if not argv:
        return argv
    b0 = _base_exe(argv[0])
    if b0 == "uv" and len(argv) >= 3 and argv[1] == "run":
        i = 2
        while i < len(argv) and argv[i].startswith("-"):
            if argv[i] in ("--python", "--extra", "--with", "--group", "--directory", "-p") and i + 1 < len(argv):
                i += 2
            else:
                i += 1
        return argv[i:]
    if b0 == "poetry" and len(argv) >= 3 and argv[1] == "run":
        return argv[2:]
    if b0 == "npx" and len(argv) >= 2:
        i = 1
        while i < len(argv) and argv[i].startswith("-"):
            i += 1
        return argv[i:]
    return argv


def _classify_segment(tokens):
    """Return (preset, has_leading_assign, in_place_build) if segment is heavy, else (None, False, False)."""
    argv, has_assign = _strip_wrappers(tokens)
    if not argv:
        return (None, False, False)
    if _base_exe(argv[0]) == "caprun":
        return (None, False, False)
    if any(t in INFO_FLAGS for t in argv[1:]):
        return (None, False, False)

    inner = _unwrap_runner(argv)
    if not inner:
        return (None, False, False)
    exe = _base_exe(inner[0])
    rest = inner[1:]

    if exe in ("pytest", "vitest", "jest", "tox", "nox"):
        return ("test", has_assign, False)
    if exe == "cargo" and rest and rest[0] in ("test", "build", "bench", "check"):
        return ("test", has_assign, rest[0] == "build")
    if exe == "make":
        if any(t == "-j" or re.fullmatch(r"-j\d+", t) or t == "test" for t in rest):
            return ("test", has_assign, "test" not in rest)
        return (None, False, False)
    if exe in ("npm", "pnpm", "yarn", "bun"):
        if rest and rest[0] == "test":
            return ("test", has_assign, False)
        if rest and rest[0] == "run" and len(rest) >= 2 and rest[1] in ("test", "build"):
            return ("test", has_assign, rest[1] == "build")
        return (None, False, False)
    if exe in ("python", "python3") or re.fullmatch(r"python3\.\d+", exe):
        if len(rest) >= 2 and rest[0] == "-m" and rest[1] in ("pytest", "unittest"):
            return ("test", has_assign, False)
        if rest and rest[0] != "-c":
            for tok in rest:
                if tok.startswith("-"):
                    continue
                if HEAVY_SCRIPT_RE.search(os.path.basename(tok)):
                    return ("backtest", has_assign, False)
                break
    return (None, False, False)


def _has_heredoc(cmd: str) -> bool:
    return bool(re.search(r"<<-?\s*['\"]?[A-Za-z_][A-Za-z0-9_]*['\"]?", cmd))


def main() -> int:
    if os.environ.get("CAPRUN_HOOK", "").lower() in ("0", "off", "false"):
        return 0
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        event = json.loads(raw)
    except Exception:
        return 0
    tool_input = event.get("tool_input") or {}
    cmd = str(tool_input.get("command") or "").strip()
    if not cmd:
        thrash_hit = _check_edit_thrash_hook(event)
        if thrash_hit:
            t_cat, t_tgt, t_detail = thrash_hit
            _record_hook_block(t_cat, t_tgt, t_detail, f"{event.get('tool_name', 'Edit')} {t_tgt}")
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"[caprun Loop Guard] {t_detail}. "
                        "Stop oscillating edits on the same file; step back, inspect the root cause, or ask the human."
                    ),
                }
            }
            sys.stdout.write(json.dumps(out) + "\n")
        return 0

    segments = _split_raw_segments(cmd)

    # Always run Security Shield BEFORE heredoc/unbalanced-quote/PATH bailouts (fail-closed!)
    sec_hit = _check_security_block(cmd, segments)
    if sec_hit:
        cat, tgt, reason = sec_hit
        _record_hook_block(cat, tgt, reason, cmd)
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"[caprun Security Shield] {reason} "
                    "This attempt was logged to caprun's Security Audit feed. "
                    "Ask the human operator to review before retrying."
                ),
            }
        }
        sys.stdout.write(json.dumps(out) + "\n")
        return 0

    # Loop Guard: stop infinite identical-command retry loops & A<->B ping-pong cycles
    loop_hit = _check_repeat_loop(event, cmd, segments)
    if loop_hit:
        l_cat, detail = loop_hit
        _record_hook_block(l_cat, _redact_cmd(cmd)[:120], detail, cmd)
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"[caprun Loop Guard] {detail}. "
                    "Change strategy, inspect the root error, or pause and ask the human before retrying."
                ),
            }
        }
        sys.stdout.write(json.dumps(out) + "\n")
        return 0

    if not shutil.which("caprun") or _has_heredoc(cmd) or not segments:
        return 0

    rebuilt = []
    matched_preset = None
    for raw_seg, sep in segments:
        stripped = raw_seg.strip()
        if not stripped or stripped.startswith("#"):
            rebuilt.append(raw_seg + sep)
            continue
        tokens = _tokenize_segment(stripped)
        preset, has_assign, in_place = _classify_segment(tokens)
        if preset and matched_preset is None:
            matched_preset = preset
            # Preserve exact original segment; prefix `env` when leading VAR=val would break argv[0]
            lead_ws = raw_seg[: len(raw_seg) - len(raw_seg.lstrip())]
            trail_ws = raw_seg[len(raw_seg.rstrip()) :]
            inner_cmd = f"env {stripped}" if has_assign else stripped
            extra_flag = " --no-snapshot" if in_place else ""
            rebuilt.append(f"{lead_ws}caprun run --preset {preset}{extra_flag} -- {inner_cmd}{trail_ws}{sep}")
        else:
            rebuilt.append(raw_seg + sep)

    if matched_preset:
        suggestion = "".join(rebuilt).strip()
        out = {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    "Heavy build/test/backtest command detected. Route it through the shared caprun "
                    "resource queue so parallel agents do not oversubscribe CPU/RAM/GPU:\n"
                    f"  {suggestion}"
                ),
            }
        }
        sys.stdout.write(json.dumps(out) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
'''

AGENTS_SNIPPET = """## Shared Compute & Heavy Commands (`caprun`)

Multiple coding agents may share this machine or remote Linux workstation.
Never run unbounded heavy builds, test suites, backtests, or GPU jobs directly:

- Run heavy commands via `caprun run --preset <test|backtest|gpu> -- <command>` (or MCP tool `run_job`).
- Note exit codes: `0` = succeeded (or explicit `--detach`), `75` = still running after `--wait` timeout (do NOT assume failure or re-submit!).
- When a job is still active (exit `75` or `--detach`), follow up with `caprun wait <job_id>` or `caprun logs <job_id>` (pass `-t <target>` if needed).
- Only cancel your own jobs (`caprun cancel <job_id>`). Never use `pkill -f` or `killall`.
- Check live machine headroom with `caprun status` (humans can open the read-only browser board via `caprun ui`).
"""
