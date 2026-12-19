"""PreToolUse hook script and CLAUDE.md / AGENTS.md snippet generators."""

from __future__ import annotations

HOOK_SCRIPT = r'''#!/usr/bin/env python3
"""Claude Code PreToolUse hook: steer heavy builds/tests through `caprun run`.

Splits raw command text on unquoted shell operators (;, &&, ||, |, newline) while
preserving the exact original segment text (so `2>&1`, `$VAR`, and globs are never
corrupted by re-quoting). Rewrites only the heavy segment and prefixes `env` when
the segment begins with leading `VAR=val` assignments. Set CAPRUN_HOOK=off to bypass.
"""

import json
import os
import re
import shlex
import shutil
import sys

HEAVY_SCRIPT_RE = re.compile(
    r"(^|[/_.-])(backtest|backtests|sweep|train|trainer|training|benchmark|bench)([._/-]|\.py$|$)",
    re.IGNORECASE,
)
INFO_FLAGS = frozenset({"--version", "-V", "--help", "-h"})
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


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
    if not shutil.which("caprun"):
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
    if not cmd or _has_heredoc(cmd):
        return 0

    segments = _split_raw_segments(cmd)
    if not segments:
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
