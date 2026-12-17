#!/usr/bin/env python3
"""Claude Code PreToolUse hook: steer heavy builds/tests through `caprun run`.

Add to ~/.claude/settings.json under hooks.PreToolUse (matcher: "Bash"):
  {"type": "command", "command": "python3 /path/to/claude_pretool.py"}
"""

import json
import re
import sys

HEAVY_PATTERNS = [
    (r"(^|[;&|]\s*)(uv\s+run\s+)?pytest\b", "test"),
    (r"(^|[;&|]\s*)cargo\s+(test|build|bench)\b", "test"),
    (r"(^|[;&|]\s*)make\b.*-j", "test"),
    (r"(^|[;&|]\s*)(npm|pnpm|yarn|bun)\s+(test|run\s+build)\b", "test"),
    (r"(^|[;&|]\s*)(python3?|uv\s+run)\b.*(backtest|sweep|train|benchmark)", "backtest"),
]


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        event = json.loads(raw)
    except Exception:
        return 0
    tool_input = event.get("tool_input") or {}
    cmd = str(tool_input.get("command") or "").strip()
    if not cmd or "caprun " in cmd:
        return 0
    for pat, preset in HEAVY_PATTERNS:
        if re.search(pat, cmd):
            out = {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": (
                        f"Heavy command detected. Route it through the shared caprun resource queue "
                        f"so parallel agents do not oversubscribe CPU/RAM/GPU:\n"
                        f"  caprun run --preset {preset} -- {cmd}"
                    ),
                }
            }
            sys.stdout.write(json.dumps(out) + "\n")
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
