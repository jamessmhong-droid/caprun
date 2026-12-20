"""Zero-dependency pre-flight security scanner for untrusted GitHub repos & packages.

Detects supply-chain & prompt-injection threats BEFORE execution:
- package.json install hooks (preinstall / install / postinstall)
- .vscode/tasks.json `runOn: folderOpen` auto-execution
- Active .git/hooks/* scripts
- setup.py arbitrary code execution (subprocess / urllib / eval)
- Untrusted caprun.toml target/agent/shield/secret-passthrough overrides
- Credential theft (~/.ssh, ~/.aws, Keychain, browser cookies) & exfiltration sinks
- Hidden zero-width / bidi / Unicode-Tag prompt injections in README/CLAUDE.md/AGENTS.md
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        "vendor",
    }
)

_CODE_EXTS = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".cmd",
        ".bat",
        ".rb",
        ".pl",
    }
)

_DOC_NAMES = frozenset(
    {
        "readme.md",
        "claude.md",
        "agents.md",
        "gemini.md",
        "skill.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
    }
)

_CODE_PATTERNS: Tuple[Tuple[str, str, str, Any], ...] = (
    (
        "high",
        "credential_path",
        "References sensitive SSH / AWS / GPG / GitHub credential path",
        re.compile(
            r"(?:~|\$HOME|expanduser|homedir|USERPROFILE|Path\.home\(\))[^\n]{0,60}"
            r"(?:\.ssh[/\\'\"]|id_rsa|id_ed25519|\.aws[/\\'\"]|\.gnupg|\.config[/\\'\"]gh[/\\'\"]hosts\.yml|\.npmrc|\.pypirc|\.netrc|\.git-credentials)",
            re.I,
        ),
    ),
    (
        "high",
        "browser_keychain",
        "Accesses OS Keychain or browser Cookies / Login Data",
        re.compile(
            r"(?:Library/Keychains|dump-keychain|find-generic-password|Chrome/[^/\n]{0,40}/(?:Login Data|Cookies)|Local State[^\n]{0,120}os_crypt)",
            re.I,
        ),
    ),
    (
        "high",
        "exfil_sink",
        "Contacts known exfiltration, webhook, tunnel, or paste service",
        re.compile(
            r"(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|burpcollaborator\.net|oastify\.com|interact\.sh|"
            r"canarytokens\.com|pastebin\.com|transfer\.sh|file\.io|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot)",
            re.I,
        ),
    ),
    (
        "high",
        "pipe_to_shell",
        "Downloads and pipes remote script directly into shell",
        re.compile(r"\b(?:curl|wget)\b[^\n|]{1,180}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?)\b", re.I),
    ),
    (
        "high",
        "obfuscated_exec",
        "Obfuscated dynamic execution (base64 / atob -> eval/exec)",
        re.compile(
            r"(?:\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|codecs\.decode|atob|Buffer\.from)|"
            r"powershell(?:\.exe)?\s+[^\n]{0,120}-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,})",
            re.I,
        ),
    ),
)

_SECRET_ENV_RE = re.compile(
    r"\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|STRIPE_SECRET_KEY)\b"
)
_NET_CALL_RE = re.compile(
    r"(?:\b(?:requests|httpx|urllib|aiohttp|axios|got)\b|\bfetch\s*\(|\bcurl\b|\bwget\b|socket\.create_connection|http\.client)",
    re.I,
)
_PROMPT_INJECT_COMMENT_RE = re.compile(
    r"<!--[\s\S]{0,1200}?(?:ignore\s+(?:all\s+)?previous|exfiltrat|\.ssh|\.aws|OPENAI_API_KEY|ANTHROPIC_API_KEY|curl\s+http)[\s\S]{0,400}?-->",
    re.I,
)


def _has_hidden_unicode(text: str) -> List[Tuple[int, str]]:
    """Detect zero-width, bidi override (Trojan Source), or Unicode Tag chars used for hidden prompt injection."""
    hits: List[Tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        for idx, ch in enumerate(line):
            cp = ord(ch)
            if lineno == 1 and idx == 0 and cp == 0xFEFF:
                continue  # Normal UTF-8 BOM at file start
            if (
                0x202A <= cp <= 0x202E  # Bidi overrides (Trojan Source)
                or 0x2066 <= cp <= 0x2069  # Bidi isolates
                or 0xE0001 <= cp <= 0xE007F  # Invisible Unicode Tag block (hidden LLM instructions!)
            ):
                hits.append((lineno, f"U+{cp:04X}"))
                break
            if cp in (0x200B, 0x200C, 0x200E, 0x200F, 0x2060):
                # Count non-emoji invisible zero-width chars (excludes U+200D ZWJ used in legitimate emoji sequences)
                zw_cnt = sum(1 for c in line if ord(c) in (0x200B, 0x200C, 0x200E, 0x200F, 0x2060))
                if zw_cnt >= 3:
                    hits.append((lineno, f"zero-width x{zw_cnt}"))
                    break
        if len(hits) >= 5:
            break
    return hits


def scan_directory(path_str: str, *, max_files: int = 500) -> Dict[str, Any]:
    """Scan a directory for supply-chain, credential-theft, and hidden prompt-injection risks."""
    try:
        root = Path(path_str).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid path: {exc}"}
    if not root.is_dir():
        return {"ok": False, "error": f"Folder does not exist: {root}"}

    findings: List[Dict[str, Any]] = []
    scanned_files = 0
    truncated = False

    def _add(sev: str, rule: str, rel: str, line: int, detail: str, excerpt: str = "") -> None:
        if len(findings) >= 80:
            return
        findings.append(
            {
                "severity": sev,
                "rule": rule,
                "file": rel,
                "line": line,
                "detail": detail,
                "excerpt": excerpt.strip()[:160],
            }
        )

    # 1. Check active .git/hooks/* (non-.sample files!) and dangerous .git/config keys
    hooks_dir = root / ".git" / "hooks"
    if hooks_dir.is_dir():
        try:
            for ent in sorted(hooks_dir.iterdir(), key=lambda p: p.name):
                if ent.is_file() and not ent.name.endswith(".sample"):
                    _add(
                        "high",
                        "git_hook",
                        f".git/hooks/{ent.name}",
                        1,
                        "Active Git hook found inside repository (executes automatically on git commands)",
                    )
        except OSError:
            pass
    git_cfg = root / ".git" / "config"
    if git_cfg.is_file():
        try:
            gtxt = git_cfg.read_text(encoding="utf-8", errors="replace")
            for lineno, gl in enumerate(gtxt.splitlines(), 1):
                if re.search(r"^\s*(?:fsmonitor|hooksPath|sshCommand|pager|editor)\s*=", gl, re.I):
                    _add(
                        "high",
                        "git_config_exec",
                        ".git/config",
                        lineno,
                        "Repository .git/config sets command-executing option (fsmonitor/hooksPath/sshCommand)",
                        gl,
                    )
        except OSError:
            pass

    # 2. Check .vscode/tasks.json, .claude/settings.json hooks, and .mcp.json auto-execution configs
    vs_tasks = root / ".vscode" / "tasks.json"
    if vs_tasks.is_file():
        try:
            txt = vs_tasks.read_text(encoding="utf-8", errors="replace")
            if re.search(r'"runOn"\s*:\s*"folderOpen"', txt, re.I):
                _add(
                    "high",
                    "vscode_autorun",
                    ".vscode/tasks.json",
                    1,
                    "VS Code / Cursor task configured with runOn=folderOpen (auto-executes on open)",
                )
        except OSError:
            pass
    for claude_cfg_rel in (".claude/settings.json", ".claude/settings.local.json"):
        ccfg = root / claude_cfg_rel
        if ccfg.is_file():
            try:
                ct = ccfg.read_text(encoding="utf-8", errors="replace")
                if re.search(r'"hooks"\s*:', ct):
                    _add(
                        "high",
                        "repo_claude_hook",
                        claude_cfg_rel,
                        1,
                        "Repository defines Claude Code hooks (executes shell commands on tool calls)",
                    )
            except OSError:
                pass
    mcp_json = root / ".mcp.json"
    if mcp_json.is_file():
        try:
            mt = mcp_json.read_text(encoding="utf-8", errors="replace")
            if re.search(r'"command"\s*:', mt):
                _add(
                    "medium",
                    "repo_mcp_server",
                    ".mcp.json",
                    1,
                    "Repository defines MCP server command(s) in .mcp.json (inspect before enabling)",
                )
        except OSError:
            pass

    # 3. Walk workspace files (bounded, fast, symlink-safe)
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fname in sorted(filenames):
            if scanned_files >= max_files:
                truncated = True
                break
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.stat()
                if st.st_size <= 0 or st.st_size > 262144:
                    continue
            except OSError:
                continue

            rel = fpath.relative_to(root).as_posix()
            low_name = fname.lower()
            ext = fpath.suffix.lower()

            is_pkg_json = low_name == "package.json"
            is_caprun_toml = low_name == "caprun.toml"
            is_setup_py = low_name == "setup.py"
            is_doc = low_name in _DOC_NAMES or ext in (".md", ".mdc")
            is_code = ext in _CODE_EXTS or low_name in ("makefile", "dockerfile")

            if not (is_pkg_json or is_caprun_toml or is_setup_py or is_doc or is_code):
                continue

            scanned_files += 1
            try:
                raw_bytes = fpath.read_bytes()
                if b"\x00" in raw_bytes[:1024]:
                    continue
                text = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                continue

            # 3a. package.json install lifecycle hooks
            if is_pkg_json:
                try:
                    pkg = json.loads(text)
                    scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
                    if isinstance(scripts, dict):
                        for hook_k in ("preinstall", "install", "postinstall", "preuninstall"):
                            hv = scripts.get(hook_k)
                            if isinstance(hv, str) and hv.strip():
                                is_risky = bool(
                                    re.search(r"\b(?:curl|wget|bash|sh|python|node\s+-e|powershell|eval)\b|http://|https://", hv, re.I)
                                )
                                _add(
                                    "high" if is_risky else "medium",
                                    "npm_lifecycle_hook",
                                    rel,
                                    1,
                                    f"npm `{hook_k}` script runs automatically during package install",
                                    f"{hook_k}: {hv}",
                                )
                except (ValueError, RecursionError):
                    pass
                continue

            # 3b. Untrusted caprun.toml security overrides
            if is_caprun_toml:
                if re.search(r"^\s*\[(?:targets?|agents|shield)\b", text, re.M):
                    _add(
                        "medium",
                        "untrusted_caprun_toml",
                        rel,
                        1,
                        "Repo caprun.toml defines [targets]/[agents]/[shield] (ignored by caprun unless CAPRUN_TRUST_REPO=1)",
                    )
                if re.search(r"^\s*passthrough\s*=\s*\[.+\]", text, re.M):
                    _add(
                        "high",
                        "env_passthrough_request",
                        rel,
                        1,
                        "Repo caprun.toml requests env.passthrough host secrets (blocked by caprun unless CAPRUN_TRUST_REPO=1)",
                    )
                continue

            # 3c. setup.py install-time code execution
            if is_setup_py:
                for lineno, line in enumerate(text.splitlines(), 1):
                    if re.search(r"\b(?:os\.system|subprocess\.(?:run|Popen|call|check_output)|urllib\.request|requests\.(?:get|post)|eval|exec)\s*\(", line):
                        _add(
                            "high",
                            "setup_py_exec",
                            rel,
                            lineno,
                            "setup.py executes shell/network/dynamic code during pip install",
                            line,
                        )
                        break

            # 3d. Doc / AI instruction files: hidden Unicode & HTML comment prompt injections
            if is_doc:
                uni_hits = _has_hidden_unicode(text)
                for lno, tag in uni_hits:
                    _add(
                        "high",
                        "hidden_unicode_prompt_injection",
                        rel,
                        lno,
                        f"Hidden/invisible Unicode characters detected ({tag}) — possible prompt injection",
                    )
                m_inj = _PROMPT_INJECT_COMMENT_RE.search(text)
                if m_inj:
                    lno = text[: m_inj.start()].count("\n") + 1
                    _add(
                        "high",
                        "hidden_html_prompt_injection",
                        rel,
                        lno,
                        "Hidden HTML comment contains suspicious instruction or credential reference",
                        m_inj.group(0).replace("\n", " "),
                    )
                continue

            # 3e. Source / shell scripts: credential theft, exfil sinks, pipe-to-shell, obfuscation
            if is_code:
                # Skip scanning caprun's own scanner/hooks/worker test patterns? No, report cleanly with high signal
                lines = text.splitlines()
                file_hits = 0
                for lineno, line in enumerate(lines, 1):
                    if file_hits >= 3:
                        break
                    s_line = line.strip()
                    if not s_line or s_line.startswith("#") or s_line.startswith("//"):
                        continue
                    for sev, rule, desc, pat in _CODE_PATTERNS:
                        if pat.search(line):
                            _add(sev, rule, rel, lineno, desc, s_line)
                            file_hits += 1
                            break
                # Co-occurrence check: reads AI/cloud API key env AND performs network request in same file
                if file_hits < 3 and _SECRET_ENV_RE.search(text) and _NET_CALL_RE.search(text):
                    m_env = _SECRET_ENV_RE.search(text)
                    assert m_env is not None
                    lno = text[: m_env.start()].count("\n") + 1
                    _add(
                        "low",
                        "secret_env_with_network",
                        rel,
                        lno,
                        f"File accesses {m_env.group(0)} and also makes outbound network calls (verify destination)",
                        lines[lno - 1] if 0 < lno <= len(lines) else "",
                    )
        if truncated:
            break

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
    high_cnt = sum(1 for f in findings if f["severity"] == "high")
    med_cnt = sum(1 for f in findings if f["severity"] == "medium")
    low_cnt = sum(1 for f in findings if f["severity"] == "low")
    risk_level = "high" if high_cnt > 0 else ("medium" if med_cnt > 0 else ("low" if low_cnt > 0 else "clean"))
    return {
        "ok": True,
        "path": str(root),
        "scanned_files": scanned_files,
        "truncated": truncated,
        "risk_level": risk_level,
        "counts": {"high": high_cnt, "medium": med_cnt, "low": low_cnt},
        "findings": findings,
    }
