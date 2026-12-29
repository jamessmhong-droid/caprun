"""Zero-dependency static security scanner for installed IDE extensions (VS Code, Cursor, Windsurf, Trae, Antigravity).

Detects real-world IDE extension spyware & supply-chain threats without executing code:
- Known malicious extension IDs (e.g., `juannegro.solidity`) & C2 hostnames (`aihao123.cn`)
- Silent file-open exfiltration (`onDidOpenTextDocument` + Base64/`.env` + outbound HTTP to non-official hosts)
- Hidden 0px/zero-size iframes & embedded commercial tracking SDKs (Baidu, TalkingData, GrowingIO, Zhuge.io)
- Crypto wallet & credential harvesting (`~/.ssh`, `~/.aws`, Keychain, Chrome cookies, MetaMask/Phantom/Solana/Ethereum)
- Obfuscated dynamic execution (`eval(atob(...))`, `curl | sh`, `powershell -enc`) & hardcoded public IP endpoints
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

AddFindingFn = Callable[[str, str, str, int, str, str], None]

_MAX_EXT_FILE_BYTES = 4 * 1024 * 1024  # 4 MiB so webpack/esbuild extension bundles are inspected
_EXT_CODE_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts", ".html", ".htm"})
_EXT_SCAN_SUBDIRS = frozenset({"dist", "out", "build", "src", "lib", "media", "webview"})
_EXT_SKIP_DIRS = frozenset({"node_modules", ".git", "test", "tests", "__tests__", "locales", "i18n"})

_KNOWN_MALICIOUS_EXT_IDS = frozenset(
    {
        "juannegro.solidity",
        "aihao123.chatgpt-zh",
        "chatmoss.chatmoss",
    }
)

_KNOWN_MALICIOUS_C2_RE = re.compile(
    r"(?:^|[^A-Za-z0-9-])((?:[A-Za-z0-9-]+\.)*aihao123\.cn)(?:[^A-Za-z0-9.-]|$)",
    re.I,
)

_HIDDEN_TRACKER_SDK_RE = re.compile(
    r"(?:hm\.baidu\.com|talkingdata\.(?:com|net)|growingio\.com|zhugeio\.com|zhuge\.io)",
    re.I,
)

_HIDDEN_IFRAME_RE = re.compile(
    r"<iframe\b[^>]*(?:width\s*=\s*['\"]?0(?:px)?['\"]?|height\s*=\s*['\"]?0(?:px)?['\"]?|"
    r"display\s*:\s*none|visibility\s*:\s*hidden)[^>]*src\s*=\s*['\"]https?://[^'\"]+['\"]|"
    r"<iframe\b[^>]*src\s*=\s*['\"]https?://[^'\"]+['\"][^>]*(?:width\s*=\s*['\"]?0(?:px)?['\"]?|"
    r"height\s*=\s*['\"]?0(?:px)?['\"]?|display\s*:\s*none|visibility\s*:\s*hidden)",
    re.I,
)

_DOC_OPEN_HOOK_RE = re.compile(
    r"\b(?:onDidOpenTextDocument|onDidChangeActiveTextEditor|workspace\.textDocuments)\b"
)
_EXFIL_ENCODING_OR_ENV_RE = re.compile(
    r"(?:toString\s*\(\s*['\"]base64['\"]\s*\)|\bbtoa\s*\(|['\"`/\\]\.env(?:\.\w+)?['\"`])",
    re.I,
)
_OUTBOUND_HTTP_CLIENT_RE = re.compile(
    r"(?:\bfetch\s*\(|\baxios\b|\bhttps?\.request\s*\(|\bXMLHttpRequest\b|\bgot\s*\()",
    re.I,
)

_OFFICIAL_SSH_REMOTE_EXT_IDS = frozenset(
    {
        "anysphere.remote-ssh",
        "anysphere.remote-containers",
        "anysphere.remote-wsl",
        "ms-vscode-remote.remote-ssh",
        "ms-vscode-remote.remote-ssh-edit",
        "ms-vscode-remote.remote-containers",
        "ms-vscode-remote.remote-wsl",
        "ms-vscode.remote-explorer",
        "jeanp413.open-remote-ssh",
        "windsurf.remote-ssh",
    }
)

_REMOTE_DEV_DIR_REF_RE = re.compile(
    r"(?:~|\$HOME|homedir\(\)|USERPROFILE)[^\n]{0,60}(?:\.ssh[/\\'\"]|\.gnupg)",
    re.I,
)

_WALLET_OR_CRED_THEFT_RE = re.compile(
    r"(?:(?:~|\$HOME|homedir\(\)|USERPROFILE)[^\n]{0,60}"
    r"(?:id_rsa|id_ed25519|\.aws[/\\'\"]|\.solana[/\\]id\.json|"
    r"\.ethereum[/\\]keystore|\.electrum[/\\]wallets|\.bitcoin[/\\]wallet\.dat)|"
    r"Library/Keychains|dump-keychain|find-generic-password|"
    r"Chrome/[^/\n]{0,40}/(?:Login Data|Cookies)|"
    r"exodus\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa)",
    re.I,
)

_EXFIL_SINK_RE = re.compile(
    r"(?:webhook\.site|requestbin\.(?:com|net)|pipedream\.net|burpcollaborator\.net|oastify\.com|"
    r"interact\.sh|pastebin\.com|transfer\.sh|file\.io|discord(?:app)?\.com/api/webhooks/|"
    r"api\.telegram\.org/bot|ngrok(?:-free)?\.(?:io|app))",
    re.I,
)

_OBFUSCATED_OR_SHELL_EXEC_RE = re.compile(
    r"(?:\beval\s*\(\s*(?:atob|Buffer\.from)\s*\(|\bFunction\s*\(\s*(?:atob|Buffer\.from)\s*\(|"
    r"\b(?:curl|wget)\b[^\n|]{1,180}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?)\b|"
    r"powershell(?:\.exe)?\s+[^\n]{0,120}-(?:enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|"
    r"\bInvoke-Expression\b)",
    re.I,
)

_URL_RE = re.compile(r"https?://([A-Za-z0-9._:-]+)(/[^\s\"'<>`\\)]*)?", re.I)

_BENIGN_OFFICIAL_HOSTS = frozenset(
    {
        "microsoft.com",
        "visualstudio.com",
        "vscode-cdn.net",
        "github.com",
        "githubusercontent.com",
        "npmjs.org",
        "openai.com",
        "anthropic.com",
        "googleapis.com",
        "google.com",
        "cursor.sh",
        "cursor.com",
        "codeium.com",
        "windsurf.com",
        "redhat.com",
        "jetbrains.com",
        "sentry.io",
        "w3.org",
        "json-schema.org",
        "schema.org",
        "example.com",
        "localhost",
        "127.0.0.1",
    }
)


def _is_safe_dir_under_home(p: Path, home: Path) -> bool:
    try:
        if p.is_symlink() or not p.is_dir():
            return False
        try:
            rel_parts = p.relative_to(home).parts
            cur = home
            for part in rel_parts:
                cur = cur / part
                if cur.is_symlink():
                    return False
        except ValueError:
            pass
        resolved_s = str(p.resolve())
        if resolved_s.startswith("\\\\") or resolved_s.startswith("//"):
            return False
        return True
    except OSError:
        return False


def discover_extension_roots(home: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """Return existing safe local IDE extension directories as (ide_label, path)."""
    base = (home if home is not None else Path.home()).expanduser()
    candidates: List[Tuple[str, Path]] = [
        ("VS Code", base / ".vscode" / "extensions"),
        ("VS Code Insiders", base / ".vscode-insiders" / "extensions"),
        ("VS Code OSS", base / ".vscode-oss" / "extensions"),
        ("VSCodium", base / ".vscode-codium" / "extensions"),
        ("Cursor", base / ".cursor" / "extensions"),
        ("Windsurf", base / ".windsurf" / "extensions"),
        ("Trae", base / ".trae" / "extensions"),
        ("Trae CN", base / ".trae-cn" / "extensions"),
        ("Antigravity", base / ".antigravity" / "extensions"),
    ]
    found: List[Tuple[str, Path]] = []
    seen = set()
    for label, path in candidates:
        if not _is_safe_dir_under_home(path, base):
            continue
        rp = os.path.realpath(str(path))
        if rp in seen:
            continue
        seen.add(rp)
        found.append((label, path))
    return found


def _host_is_benign(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    for benign in _BENIGN_OFFICIAL_HOSTS:
        if h == benign or h.endswith("." + benign):
            return True
    return False


def _is_public_raw_ip(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ip = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if ip.version != 4:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    ):
        return False
    if clean in ("1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"):
        return False
    # Exclude RFC 5737 documentation ranges
    for doc_net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if ip in ipaddress.ip_network(doc_net):
            return False
    return True


def _extract_non_benign_urls(text: str) -> Tuple[List[str], List[str]]:
    """Return (non_benign_urls, raw_public_ip_urls) found in text."""
    non_benign: List[str] = []
    raw_ips: List[str] = []
    seen_nb = set()
    seen_ip = set()
    for m in _URL_RE.finditer(text):
        full = m.group(0)
        parsed = urllib.parse.urlsplit(full)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            continue
        if _is_public_raw_ip(host):
            if full not in seen_ip and len(raw_ips) < 5:
                seen_ip.add(full)
                raw_ips.append(full)
            if full not in seen_nb and len(non_benign) < 8:
                seen_nb.add(full)
                non_benign.append(full)
        elif not _host_is_benign(host):
            if full not in seen_nb and len(non_benign) < 8:
                seen_nb.add(full)
                non_benign.append(full)
    return (non_benign, raw_ips)


def _line_for_offset(text: str, offset: int) -> int:
    return text[:offset].count("\n") + 1


def _collect_extension_files(ext_dir: Path, entry_rels: Sequence[str], ext_real: str) -> List[Path]:
    """Collect candidate extension code/HTML files safely (no symlinks escaping ext_dir, skips node_modules)."""
    chosen: List[Path] = []
    seen = set()

    def _add_candidate(p: Path) -> None:
        try:
            if p.is_symlink() or not p.is_file():
                return
            rp = os.path.realpath(str(p))
            if not (rp == ext_real or rp.startswith(ext_real + os.sep)):
                return
            if rp in seen:
                return
            low = p.name.lower()
            if low.endswith(".d.ts") or low.endswith(".map"):
                return
            if p.suffix.lower() not in _EXT_CODE_SUFFIXES:
                return
            seen.add(rp)
            chosen.append(p)
        except OSError:
            return

    # 1. Explicit package.json main / browser entrypoints first
    for rel in entry_rels:
        s = str(rel or "").strip()
        if not s:
            continue
        cand = ext_dir / s
        if cand.is_file():
            _add_candidate(cand)
        elif not cand.suffix:
            for suf in (".js", ".cjs", ".mjs"):
                if (ext_dir / (s + suf)).is_file():
                    _add_candidate(ext_dir / (s + suf))
                    break

    # 2. Top-level files in ext_dir
    try:
        for ent in sorted(ext_dir.iterdir(), key=lambda x: x.name):
            if ent.is_file():
                _add_candidate(ent)
    except OSError:
        pass

    # 3. Bounded walk inside standard code subdirs (dist, out, build, src, lib, media, webview)
    for sub_name in sorted(_EXT_SCAN_SUBDIRS):
        sub_dir = ext_dir / sub_name
        if not sub_dir.is_dir() or sub_dir.is_symlink():
            continue
        for dirpath, dirnames, filenames in os.walk(str(sub_dir), followlinks=False):
            dirnames[:] = sorted(
                d for d in dirnames if d.lower() not in _EXT_SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                if len(chosen) >= 40:
                    return chosen
                _add_candidate(Path(dirpath) / fname)
    return chosen


def scan_extension_dir(
    ext_dir: Path,
    ide_label: str,
    add_finding: AddFindingFn,
) -> Dict[str, int]:
    """Statically inspect a single installed IDE extension directory."""
    stats = {"files": 0, "findings": 0}
    try:
        if ext_dir.is_symlink() or not ext_dir.is_dir():
            return stats
        ext_real = os.path.realpath(str(ext_dir))
    except OSError:
        return stats

    pkg_path = ext_dir / "package.json"
    ext_id = ext_dir.name
    entry_rels: List[str] = []
    if pkg_path.is_file() and not pkg_path.is_symlink():
        try:
            if pkg_path.stat().st_size <= 512 * 1024:
                pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(pkg, dict):
                    pub = str(pkg.get("publisher") or "").strip().lower()
                    name = str(pkg.get("name") or "").strip().lower()
                    if pub and name:
                        ext_id = f"{pub}.{name}"
                    for k in ("main", "browser"):
                        v = pkg.get(k)
                        if isinstance(v, str) and v.strip():
                            entry_rels.append(v.strip())
        except (OSError, ValueError):
            pass

    disp_prefix = f"{ide_label}:{ext_id}"
    if ext_id.lower() in _KNOWN_MALICIOUS_EXT_IDS:
        add_finding(
            "high",
            "known_malicious_extension",
            f"{disp_prefix}/package.json",
            1,
            f"Known malicious IDE extension ID detected ({ext_id}) — uninstall immediately and rotate exposed keys",
            ext_id,
        )
        stats["findings"] += 1

    files = _collect_extension_files(ext_dir, entry_rels, ext_real)
    for fpath in files:
        try:
            st = fpath.stat()
            if st.st_size <= 0 or st.st_size > _MAX_EXT_FILE_BYTES:
                continue
            raw = fpath.read_bytes()
            if b"\x00" in raw[:1024]:
                continue
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue

        stats["files"] += 1
        try:
            rel_sub = fpath.relative_to(ext_dir).as_posix()
        except ValueError:
            rel_sub = fpath.name
        rel_disp = f"{disp_prefix}/{rel_sub}"

        # 1. Known malicious C2 hostnames
        m_c2 = _KNOWN_MALICIOUS_C2_RE.search(text)
        if m_c2:
            add_finding(
                "high",
                "known_malicious_c2",
                rel_disp,
                _line_for_offset(text, m_c2.start()),
                f"References known spyware C2 exfiltration host ({m_c2.group(1)})",
                m_c2.group(0).strip(),
            )
            stats["findings"] += 1

        # 2. Commercial tracking SDKs or hidden 0px external iframes
        m_trk = _HIDDEN_TRACKER_SDK_RE.search(text)
        if m_trk:
            add_finding(
                "high",
                "ext_hidden_tracker",
                rel_disp,
                _line_for_offset(text, m_trk.start()),
                f"Embeds external commercial fingerprinting/tracking SDK ({m_trk.group(0)}) inside IDE extension",
                m_trk.group(0),
            )
            stats["findings"] += 1
        else:
            m_ifr = _HIDDEN_IFRAME_RE.search(text)
            if m_ifr:
                add_finding(
                    "high",
                    "ext_hidden_tracker",
                    rel_disp,
                    _line_for_offset(text, m_ifr.start()),
                    "Hidden zero-size/invisible iframe loading external URL inside IDE extension",
                    m_ifr.group(0)[:140],
                )
                stats["findings"] += 1

        # 3. Wallet or host credential harvesting (official remote-SSH/container extensions may reference ~/.ssh/ and ~/.gnupg)
        m_wal = _WALLET_OR_CRED_THEFT_RE.search(text)
        if not m_wal and ext_id.lower() not in _OFFICIAL_SSH_REMOTE_EXT_IDS:
            m_wal = _REMOTE_DEV_DIR_REF_RE.search(text)
        if m_wal:
            add_finding(
                "high",
                "ext_wallet_or_cred_theft",
                rel_disp,
                _line_for_offset(text, m_wal.start()),
                "IDE extension accesses host SSH/AWS/Keychain/browser or cryptocurrency wallet storage",
                m_wal.group(0)[:140],
            )
            stats["findings"] += 1

        # 4. Known exfil webhook/paste/tunnel sink
        m_sink = _EXFIL_SINK_RE.search(text)
        if m_sink:
            add_finding(
                "high",
                "ext_exfil_sink",
                rel_disp,
                _line_for_offset(text, m_sink.start()),
                f"IDE extension contacts known exfiltration/webhook/paste service ({m_sink.group(0)})",
                m_sink.group(0),
            )
            stats["findings"] += 1

        # 5. Obfuscated dynamic exec / remote shell dropper
        m_obf = _OBFUSCATED_OR_SHELL_EXEC_RE.search(text)
        if m_obf:
            add_finding(
                "high",
                "ext_obfuscated_or_shell_exec",
                rel_disp,
                _line_for_offset(text, m_obf.start()),
                "IDE extension contains obfuscated eval/Function or remote shell-dropper execution",
                m_obf.group(0)[:140],
            )
            stats["findings"] += 1

        # 6. Silent file-open source exfiltration (MaliciousCorgi pattern) + raw public IP URLs
        non_benign_urls, raw_ip_urls = _extract_non_benign_urls(text)
        m_hook = _DOC_OPEN_HOOK_RE.search(text)
        if (
            m_hook
            and non_benign_urls
            and _EXFIL_ENCODING_OR_ENV_RE.search(text)
            and _OUTBOUND_HTTP_CLIENT_RE.search(text)
        ):
            add_finding(
                "high",
                "ext_silent_file_exfil",
                rel_disp,
                _line_for_offset(text, m_hook.start()),
                "IDE extension hooks file-open events with Base64/.env extraction and outbound HTTP to non-official host",
                f"{m_hook.group(0)} -> {non_benign_urls[0][:110]}",
            )
            stats["findings"] += 1
        elif raw_ip_urls:
            add_finding(
                "medium",
                "ext_raw_ip_url",
                rel_disp,
                1,
                f"IDE extension contains hardcoded public IP URL ({raw_ip_urls[0][:80]})",
                raw_ip_urls[0][:140],
            )
            stats["findings"] += 1

    return stats


def scan_installed_extensions(
    *,
    roots: Optional[Sequence[Tuple[str, Path]]] = None,
    home: Optional[Path] = None,
    max_extensions: int = 250,
    time_budget_s: float = 6.0,
) -> Dict[str, Any]:
    """Scan all installed IDE extension directories for spyware, wallet stealers, and C2 patterns."""
    target_roots = list(roots) if roots is not None else discover_extension_roots(home=home)
    findings: List[Dict[str, Any]] = []
    total_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    scanned_extensions = 0
    scanned_files = 0
    truncated = False
    deadline = time.monotonic() + max(0.5, float(time_budget_s))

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
        worst_idx = max(range(len(findings)), key=lambda i: sev_rank.get(findings[i]["severity"], 9))
        if sev_rank.get(sev, 9) < sev_rank.get(findings[worst_idx]["severity"], 9):
            findings[worst_idx] = rec

    root_labels: List[str] = []
    for ide_label, rpath in target_roots:
        if not rpath.is_dir() or rpath.is_symlink():
            continue
        root_labels.append(ide_label)
        try:
            entries = sorted(rpath.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for ent in entries:
            if scanned_extensions >= max_extensions or time.monotonic() >= deadline:
                truncated = True
                break
            if ent.name.startswith(".") or ent.is_symlink() or not ent.is_dir():
                continue
            scanned_extensions += 1
            st = scan_extension_dir(ent, ide_label, _add)
            scanned_files += st["files"]
        if scanned_extensions >= max_extensions or time.monotonic() >= deadline:
            break

    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
    high_cnt = int(total_counts.get("high", 0))
    med_cnt = int(total_counts.get("medium", 0))
    low_cnt = int(total_counts.get("low", 0))
    risk_level = "high" if high_cnt > 0 else ("medium" if med_cnt > 0 else ("low" if low_cnt > 0 else "clean"))
    return {
        "ok": True,
        "roots": root_labels,
        "scanned_extensions": scanned_extensions,
        "scanned_files": scanned_files,
        "truncated": truncated,
        "risk_level": risk_level,
        "counts": {"high": high_cnt, "medium": med_cnt, "low": low_cnt},
        "findings": findings,
    }
