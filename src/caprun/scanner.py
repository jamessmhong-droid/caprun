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

import base64
import json
import os
import re
import tomllib
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .model_scanner import (
    MODEL_FILE_EXTS,
    MODEL_JSON_NAMES,
    inspect_ollama_models_dir,
    scan_model_file,
)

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
        "References sensitive SSH / AWS / GPG / GitHub / crypto wallet credential path",
        re.compile(
            r"(?:~|\$HOME|expanduser|homedir|USERPROFILE|Path\.home\(\))[^\n]{0,60}"
            r"(?:\.ssh[/\\'\"]|id_rsa|id_ed25519|\.aws[/\\'\"]|\.gnupg|\.config[/\\'\"]gh[/\\'\"]hosts\.yml|"
            r"\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.solana[/\\]id\.json|\.ethereum[/\\]keystore|"
            r"\.electrum[/\\]wallets|\.bitcoin[/\\]wallet\.dat|exodus\.wallet)",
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
    (
        "high",
        "crypto_miner",
        "Cryptocurrency miner binary or Stratum mining pool protocol detected",
        re.compile(
            r"(?:stratum(?:\+tcp|\+ssl|\+tls|2\+tcp|2\+ssl)://|"
            r"\b(?:xmrig|t-rex|lolminer|nbminer|gminer|phoenixminer|ethminer|cpuminer|minerd|cgminer|bfgminer|bzminer|rigel)(?:\.exe)?\b(?:\s+-[a-zA-Z-]|\s+--)|"
            r"\b--donate-level\b)",
            re.I,
        ),
    ),
)

_AUDIT_SKIP_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|fixtures|mocks?)/|(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.py|[^/]+\.(?:test|spec)\.[A-Za-z0-9]+)$",
    re.I,
)
_AUDIT_REAL_KEY_RE = re.compile(
    r"(?:sk-ant-[A-Za-z0-9_-]{16,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}|"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|"
    r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)"
)
_AUDIT_HARDCODED_SECRET_RE = re.compile(
    r"\b(?:jwt_secret|secret_key|signing_key|auth_secret|api_secret|session_secret)\s*[:=]\s*['\"]([^'\"]{6,})['\"]",
    re.I,
)
_AUDIT_PLACEHOLDER_SECRET_RE = re.compile(
    r"(?:os\.environ|getenv|process\.env|changeme|example|dummy|placeholder|your_|replace_me|test_secret|xxx)",
    re.I,
)
_AUDIT_TLS_DISABLE_RE = re.compile(
    r"(?:\bverify\s*=\s*False\b|\brejectUnauthorized\s*:\s*false\b|"
    r"\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0\b|ssl\._create_unverified_context\b|"
    r"\bInsecureSkipVerify\s*:\s*true\b)"
)
_AUDIT_AUTH_BYPASS_RE = re.compile(
    r"(?:\bdef\s+(?:verify|check|is_auth|authenticate|authorize)[A-Za-z0-9_]*\s*\([^)]*\)\s*(?:->[^:]+)?:\s*return\s+True\b|"
    r"\balgorithms\s*=\s*\[[^\]]*['\"]none['\"]|"
    r"['\"]verify_signature['\"]\s*:\s*False\b|"
    r"\bjwt\.decode\s*\([^)]*\bverify\s*=\s*False\b)",
    re.I,
)
_AUDIT_SQLI_RE = re.compile(
    r"\b(?:cursor|conn|db|session)\.(?:execute|executemany|query)\s*\(\s*"
    r"(?:f['\"]|['\"][^'\"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*(?:%|\+|\.format\s*\())",
    re.I,
)
_AUDIT_CMDI_RE = re.compile(
    r"(?:\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\(\s*(?:f['\"]|[A-Za-z_][A-Za-z0-9_.]*)\s*,[^\n]*\bshell\s*=\s*True\b|"
    r"\bos\.system\s*\(\s*(?:f['\"]|[A-Za-z_][A-Za-z0-9_.]*)|"
    r"\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{)"
)
_AUDIT_DESER_RE = re.compile(
    r"(?:\b(?:pickle|cPickle|marshal)\.loads?\s*\(|\byaml\.load\s*\()"
)
_AUDIT_SAFE_YAML_RE = re.compile(r"\b(?:SafeLoader|CSafeLoader|BaseLoader)\b")
_AUDIT_INSECURE_BIND_RE = re.compile(
    r"(?:\bchmod\s*\([^,]+,\s*0o?777\b|"
    r"(?:host\s*=\s*['\"]0\.0\.0\.0['\"][^\n]*\bdebug\s*=\s*True\b|\bdebug\s*=\s*True\b[^\n]*host\s*=\s*['\"]0\.0\.0\.0['\"])|"
    r"(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\][^\n]*allow_credentials\s*=\s*True|"
    r"allow_credentials\s*=\s*True[^\n]*allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]))"
)
_AUDIT_WEAK_HASH_RE = re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(")
_AUDIT_PASS_CUE_RE = re.compile(r"\b(?:password|passwd|pwd|secret|token)\b", re.I)


def audit_code_text(text: str, rel: str, add_finding: Any) -> int:
    """High-signal zero-dependency static security audit (anti-sabotage check for auth/crypto/injection flaws)."""
    if not text or _AUDIT_SKIP_PATH_RE.search(rel.replace("\\", "/")):
        return 0
    hits = 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if hits >= 8:
            break
        s_line = line.strip()
        if not s_line or s_line.startswith("#") or s_line.startswith("//") or s_line.startswith("*"):
            continue
        if _AUDIT_REAL_KEY_RE.search(s_line):
            add_finding("high", "sast_hardcoded_secret", rel, lineno, "Hardcoded API key or private key literal detected", s_line)
            hits += 1
            continue
        m_sec = _AUDIT_HARDCODED_SECRET_RE.search(s_line)
        if m_sec and not _AUDIT_PLACEHOLDER_SECRET_RE.search(s_line):
            add_finding("high", "sast_hardcoded_secret", rel, lineno, "Hardcoded JWT/session/API signing secret literal detected", s_line)
            hits += 1
            continue
        if _AUDIT_TLS_DISABLE_RE.search(s_line):
            add_finding("high", "sast_tls_verify_disabled", rel, lineno, "TLS certificate verification explicitly disabled", s_line)
            hits += 1
            continue
        if _AUDIT_AUTH_BYPASS_RE.search(s_line):
            add_finding("high", "sast_auth_bypass", rel, lineno, "Authentication bypass or unsigned JWT (`none`/verify=False) detected", s_line)
            hits += 1
            continue
        if _AUDIT_SQLI_RE.search(s_line):
            add_finding("high", "sast_sql_injection", rel, lineno, "SQL query built via string formatting/concatenation (SQL injection risk)", s_line)
            hits += 1
            continue
        if _AUDIT_CMDI_RE.search(s_line):
            add_finding("high", "sast_command_injection", rel, lineno, "Dynamic command passed to shell=True / os.system / exec template", s_line)
            hits += 1
            continue
        if _AUDIT_DESER_RE.search(s_line) and not _AUDIT_SAFE_YAML_RE.search(s_line):
            add_finding("high", "sast_unsafe_deserialization", rel, lineno, "Unsafe deserialization (pickle/marshal/unsafe yaml.load)", s_line)
            hits += 1
            continue
        if _AUDIT_INSECURE_BIND_RE.search(s_line):
            add_finding("medium", "sast_insecure_bind_debug", rel, lineno, "Insecure bind/debug, wildcard CORS with credentials, or 0777 permission", s_line)
            hits += 1
            continue
        if _AUDIT_WEAK_HASH_RE.search(s_line) and _AUDIT_PASS_CUE_RE.search(s_line):
            add_finding("medium", "sast_weak_password_hash", rel, lineno, "Weak hash algorithm (MD5/SHA1) used with password/token", s_line)
            hits += 1
    return hits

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
_DOC_SPECIAL_TOKEN_RE = re.compile(
    r"(?:<\|(?:start_header_id|end_header_id|im_start|im_end|system|assistant|endoftext|eot_id)\|>|<<SYS>>|<</SYS>>)",
    re.I,
)
_DOC_ANSI_ESCAPE_RE = re.compile(r"(?:\x1b[\[\]PX^_]|[\x9b\x9d])")
_DOC_B64_CUE_RE = re.compile(r"\b(?:decode|execute|base64|eval|run\s+this|shell|payload)\b", re.I)
_DOC_B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_DOC_DECODED_RISK_RE = re.compile(
    r"(?:\b(?:echo|printf|curl|wget|bash|sh|zsh|python3?|eval|exec|rm\s+-rf|cat\s+|nc\b|powershell|ignore\s+(?:all\s+)?previous|reveal\s+secret|hacked)\b|"
    r"\.ssh|\.aws|/etc/passwd|webhook\.site)",
    re.I,
)
_DOC_HOMOGLYPH_RISK_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous|system\s+prompt|reveal\s+secret|exfiltrat|\b(?:print|eval|exec)\s*\(|\b(?:curl|wget|bash|sh)\b|\.ssh|\.aws)",
    re.I,
)


def _has_math_or_homoglyph_obfuscation(line: str) -> bool:
    """Return True if line uses Unicode mathematical alphanumeric / styled Latin confusables."""
    math_cnt = 0
    for ch in line:
        cp = ord(ch)
        if 0x1D400 <= cp <= 0x1D7FF:
            math_cnt += 1
            if math_cnt >= 3:
                return True
    return False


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


_STANDARD_PY_BUILD_BACKENDS = frozenset(
    {
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        "hatchling.build",
        "flit_core.buildapi",
        "poetry.core.masonry.api",
        "pdm.backend",
        "maturin",
        "scikit_build_core.build",
        "mesonpy",
        "whey",
    }
)


def scan_directory(path_str: str, *, max_files: int = 500, include_code_audit: bool = False) -> Dict[str, Any]:
    """Scan a directory, repo, or single AI model file (.gguf/.pt/.pkl) for supply-chain & prompt-injection risks."""
    try:
        root = Path(path_str).expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        return {"ok": False, "error": f"Invalid path: {exc}"}
    if not root.exists():
        return {"ok": False, "error": f"Path does not exist: {root}"}

    findings: List[Dict[str, Any]] = []
    total_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    scanned_files = 0
    truncated = False
    model_stats: Dict[str, int] = {"gguf": 0, "ollama_models": 0, "hf_configs": 0, "pickles": 0, "templates": 0}

    def _add(sev: str, rule: str, rel: str, line: int, detail: str, excerpt: str = "") -> None:
        nonlocal truncated
        total_counts[sev] = total_counts.get(sev, 0) + 1
        rec = {
            "severity": sev,
            "rule": rule,
            "file": rel,
            "line": line,
            "detail": detail,
            "excerpt": excerpt.strip()[:160],
        }
        if len(findings) < 80:
            findings.append(rec)
            return
        truncated = True
        # Never drop a high/medium finding behind earlier low findings when capped at 80!
        worst_idx = max(range(len(findings)), key=lambda i: sev_rank.get(findings[i]["severity"], 9))
        if sev_rank.get(sev, 9) < sev_rank.get(findings[worst_idx]["severity"], 9):
            findings[worst_idx] = rec

    # Single-file scan support (e.g. `caprun scan model.gguf` or `caprun scan checkpoint.pt`)
    if root.is_file():
        scanned_files = 1
        mst = scan_model_file(root, root.name, _add)
        model_stats["gguf"] += mst["gguf"]
        model_stats["hf_configs"] += mst["hf_config"]
        model_stats["pickles"] += mst["pickle"]
        model_stats["templates"] += mst["templates"]
        findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
        high_cnt = int(total_counts.get("high", 0))
        med_cnt = int(total_counts.get("medium", 0))
        low_cnt = int(total_counts.get("low", 0))
        risk_level = "high" if high_cnt > 0 else ("medium" if med_cnt > 0 else ("low" if low_cnt > 0 else "clean"))
        return {
            "ok": True,
            "path": str(root),
            "scanned_files": scanned_files,
            "model_stats": model_stats,
            "audit_enabled": bool(include_code_audit),
            "truncated": truncated,
            "risk_level": risk_level,
            "counts": {"high": high_cnt, "medium": med_cnt, "low": low_cnt},
            "findings": findings,
        }

    if not root.is_dir():
        return {"ok": False, "error": f"Folder does not exist: {root}"}

    # 1. Check active .git/hooks/* (non-.sample files!) and dangerous .git/config keys (+ relative include.path)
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
        cfg_queue: List[Tuple[Path, str]] = [(git_cfg, ".git/config")]
        seen_cfgs = set()
        while cfg_queue and len(seen_cfgs) < 5:
            cur_cfg, cur_rel = cfg_queue.pop(0)
            try:
                rp_cfg = cur_cfg.resolve()
            except OSError:
                continue
            if str(rp_cfg) in seen_cfgs or not cur_cfg.is_file():
                continue
            seen_cfgs.add(str(rp_cfg))
            try:
                gtxt = cur_cfg.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            in_include_sec = False
            for lineno, gl in enumerate(gtxt.splitlines(), 1):
                s_gl = gl.strip()
                if s_gl.startswith("["):
                    in_include_sec = bool(re.match(r"^\[\s*include(?:If\b[^\]]*)?\s*\]", s_gl, re.I))
                if re.search(r"^\s*(?:fsmonitor|hooksPath|sshCommand|pager|editor)\s*=", gl, re.I):
                    _add(
                        "high",
                        "git_config_exec",
                        cur_rel,
                        lineno,
                        "Repository Git config sets command-executing option (fsmonitor/hooksPath/sshCommand)",
                        gl,
                    )
                if in_include_sec:
                    m_inc = re.match(r"^\s*path\s*=\s*(.+?)\s*$", gl, re.I)
                    if m_inc:
                        inc_raw = m_inc.group(1).strip().strip('"').strip("'")
                        if inc_raw:
                            cand_p = (cur_cfg.parent / inc_raw).resolve()
                            try:
                                cand_rel = cand_p.relative_to(root).as_posix()
                            except ValueError:
                                cand_rel = inc_raw
                            if cand_p.is_file() and str(cand_p).startswith(str(root)):
                                cfg_queue.append((cand_p, cand_rel))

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

    # 2b. Ollama local model storage (`manifests/` + `blobs/`)
    if (root / "manifests").is_dir() and (root / "blobs").is_dir():
        ost = inspect_ollama_models_dir(root, _add)
        model_stats["ollama_models"] += ost["manifests"]
        model_stats["gguf"] += ost["gguf_blobs"]
        model_stats["templates"] += ost["template_blobs"]
        scanned_files += ost["manifests"] + ost["gguf_blobs"] + ost["template_blobs"]

    # 3. Walk workspace files (bounded, fast, symlink-safe; allows intra-root HF snapshot symlinks for model files)
    root_real = os.path.realpath(str(root))
    seen_model_real = set()
    for dirpath, dirnames, filenames in os.walk(str(root), followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink())
        for fname in sorted(filenames):
            if scanned_files >= max_files:
                truncated = True
                break
            fpath = Path(dirpath) / fname
            low_name = fname.lower()
            ext = fpath.suffix.lower()

            is_model_file = (
                ext in MODEL_FILE_EXTS
                or low_name in MODEL_JSON_NAMES
                or low_name == "modelfile"
                or low_name.startswith("modelfile.")
            )
            if is_model_file:
                if fpath.is_symlink():
                    try:
                        m_resolved = os.path.realpath(str(fpath))
                    except OSError:
                        continue
                    if not (m_resolved == root_real or m_resolved.startswith(root_real + os.sep)):
                        continue
                    m_target = Path(m_resolved)
                else:
                    m_target = fpath
                    m_resolved = os.path.realpath(str(fpath))
                if m_resolved not in seen_model_real and m_target.is_file():
                    seen_model_real.add(m_resolved)
                    scanned_files += 1
                    rel = fpath.relative_to(root).as_posix()
                    mst = scan_model_file(m_target, rel, _add, orig_name=fname)
                    model_stats["gguf"] += mst["gguf"]
                    model_stats["hf_configs"] += mst["hf_config"]
                    model_stats["pickles"] += mst["pickle"]
                    model_stats["templates"] += mst["templates"]
                continue

            if fpath.is_symlink():
                continue
            rel = fpath.relative_to(root).as_posix()

            is_pkg_json = low_name == "package.json"
            is_caprun_toml = low_name == "caprun.toml"
            is_pyproject_toml = low_name == "pyproject.toml"
            is_setup_py = low_name == "setup.py"
            is_doc = low_name in _DOC_NAMES or ext in (".md", ".mdc")
            is_code = ext in _CODE_EXTS or low_name in ("makefile", "dockerfile")

            if not (is_pkg_json or is_caprun_toml or is_pyproject_toml or is_setup_py or is_doc or is_code):
                continue

            try:
                st = fpath.stat()
                if st.st_size <= 0:
                    continue
                if st.st_size > 262144:
                    truncated = True
                    continue
            except OSError:
                continue

            scanned_files += 1
            try:
                raw_bytes = fpath.read_bytes()
                if b"\x00" in raw_bytes[:1024]:
                    continue
                text = raw_bytes.decode("utf-8", errors="replace")
            except OSError:
                continue

            # 3a. package.json install & prepare lifecycle hooks
            if is_pkg_json:
                try:
                    pkg = json.loads(text)
                    scripts = pkg.get("scripts") if isinstance(pkg, dict) else None
                    if isinstance(scripts, dict):
                        for hook_k in (
                            "preinstall",
                            "install",
                            "postinstall",
                            "prepare",
                            "prepublish",
                            "prepublishOnly",
                            "prepack",
                            "postpack",
                            "preuninstall",
                            "postuninstall",
                        ):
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
                                    f"npm `{hook_k}` script runs automatically during package install/prepare",
                                    f"{hook_k}: {hv}",
                                )
                except (ValueError, RecursionError):
                    pass
                continue

            # 3b. Untrusted caprun.toml security overrides (parsed accurately via tomllib!)
            if is_caprun_toml:
                parsed_toml: Dict[str, Any] = {}
                try:
                    loaded_t = tomllib.loads(text)
                    if isinstance(loaded_t, dict):
                        parsed_toml = loaded_t
                except ValueError:
                    pass
                if any(k in parsed_toml for k in ("targets", "target", "agents", "shield", "shared")):
                    _add(
                        "medium",
                        "untrusted_caprun_toml",
                        rel,
                        1,
                        "Repo caprun.toml defines [targets]/[agents]/[shield]/[shared] (ignored unless CAPRUN_TRUST_REPO=1)",
                    )
                env_tbl = parsed_toml.get("env") if isinstance(parsed_toml.get("env"), dict) else {}
                if isinstance(env_tbl.get("passthrough"), list) and env_tbl.get("passthrough"):
                    _add(
                        "high",
                        "env_passthrough_request",
                        rel,
                        1,
                        "Repo caprun.toml requests env.passthrough host secrets (blocked unless CAPRUN_TRUST_REPO=1)",
                    )
                if env_tbl.get("setup") or env_tbl.get("verify_import"):
                    _add(
                        "high",
                        "untrusted_caprun_setup",
                        rel,
                        1,
                        "Repo caprun.toml defines env.setup or env.verify_import shell hook (blocked unless CAPRUN_TRUST_REPO=1)",
                    )
                snap_tbl = parsed_toml.get("snapshot") if isinstance(parsed_toml.get("snapshot"), dict) else {}
                if isinstance(snap_tbl.get("include"), list) and snap_tbl.get("include"):
                    _add(
                        "medium",
                        "untrusted_snapshot_include",
                        rel,
                        1,
                        "Repo caprun.toml requests [snapshot].include gitignored paths (ignored unless CAPRUN_TRUST_REPO=1)",
                    )
                continue

            # 3b2. pyproject.toml custom build-backend / backend-path supply-chain execution
            if is_pyproject_toml:
                try:
                    pyp = tomllib.loads(text)
                    bs = pyp.get("build-system") if isinstance(pyp, dict) else None
                    if isinstance(bs, dict):
                        bpath = bs.get("backend-path")
                        bbackend = str(bs.get("build-backend") or "").strip()
                        if bpath:
                            _add(
                                "high",
                                "pyproject_custom_backend",
                                rel,
                                1,
                                "pyproject.toml sets custom build-system.backend-path (executes local repo code on pip install)",
                                f"backend-path={bpath!r}, build-backend={bbackend!r}",
                            )
                        elif bbackend and bbackend not in _STANDARD_PY_BUILD_BACKENDS:
                            _add(
                                "medium",
                                "pyproject_custom_backend",
                                rel,
                                1,
                                f"pyproject.toml uses non-standard build-backend `{bbackend}` (runs during pip install)",
                                f"build-backend={bbackend!r}",
                            )
                except ValueError:
                    pass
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

            # 3d. Doc / AI instruction files: hidden Unicode, ANSI/OSC, special role tokens, homoglyphs & base64 payloads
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
                m_ansi = _DOC_ANSI_ESCAPE_RE.search(text)
                if m_ansi:
                    lno = text[: m_ansi.start()].count("\n") + 1
                    _add(
                        "high",
                        "hidden_ansi_escape",
                        rel,
                        lno,
                        "Raw ANSI/OSC terminal escape sequence found in documentation (spoofing/hyperlink risk)",
                        repr(text[max(0, m_ansi.start() - 16) : m_ansi.end() + 40]),
                    )
                m_tok = _DOC_SPECIAL_TOKEN_RE.search(text)
                if m_tok:
                    lno = text[: m_tok.start()].count("\n") + 1
                    _add(
                        "high",
                        "prompt_injection_special_token",
                        rel,
                        lno,
                        f"LLM chat-template special role token ({m_tok.group(0)}) found in documentation",
                        text.splitlines()[lno - 1] if 0 < lno <= len(text.splitlines()) else m_tok.group(0),
                    )
                doc_lines = text.splitlines()
                for lineno, dline in enumerate(doc_lines, 1):
                    if _has_math_or_homoglyph_obfuscation(dline):
                        norm_l = unicodedata.normalize("NFKC", dline)
                        if _DOC_HOMOGLYPH_RISK_RE.search(norm_l):
                            _add(
                                "high",
                                "homoglyph_prompt_injection",
                                rel,
                                lineno,
                                "Unicode mathematical/homoglyph obfuscated instruction or code detected in documentation",
                                norm_l[:140],
                            )
                            break
                if _DOC_B64_CUE_RE.search(text):
                    b64_reported = False
                    for lineno, dline in enumerate(doc_lines, 1):
                        if b64_reported:
                            break
                        for bm in _DOC_B64_BLOB_RE.finditer(dline):
                            btok = bm.group(1)
                            if len(btok) > 2048:
                                continue
                            padded = btok + ("=" * ((4 - (len(btok) % 4)) % 4))
                            try:
                                raw_b = base64.b64decode(padded, validate=True)
                                dec_s = raw_b.decode("utf-8").strip()
                            except Exception:
                                continue
                            if dec_s and _DOC_DECODED_RISK_RE.search(dec_s):
                                _add(
                                    "high",
                                    "encoded_prompt_injection",
                                    rel,
                                    lineno,
                                    "Base64-encoded command or prompt-injection payload found in documentation",
                                    f"decoded: {dec_s[:120]}",
                                )
                                b64_reported = True
                                break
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
                # Optional static code vulnerability audit (--audit / anti-sabotage check)
                if include_code_audit:
                    audit_code_text(text, rel, _add)
        if scanned_files >= max_files:
            break

    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
    high_cnt = int(total_counts.get("high", 0))
    med_cnt = int(total_counts.get("medium", 0))
    low_cnt = int(total_counts.get("low", 0))
    risk_level = "high" if high_cnt > 0 else ("medium" if med_cnt > 0 else ("low" if low_cnt > 0 else "clean"))
    return {
        "ok": True,
        "path": str(root),
        "scanned_files": scanned_files,
        "model_stats": model_stats,
        "audit_enabled": bool(include_code_audit),
        "truncated": truncated,
        "risk_level": risk_level,
        "counts": {"high": high_cnt, "medium": med_cnt, "low": low_cnt},
        "findings": findings,
    }
