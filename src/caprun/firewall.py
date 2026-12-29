"""Opt-in OS Administrator-Privilege Defense Layer (`caprun firewall`) with transparent permission consent.

Design & safety invariants:
- Pure Python 3.11+ stdlib (zero external dependencies).
- NEVER runs automatically and NEVER invokes `sudo`/UAC from the Web UI.
- Always builds a human-readable Permission Consent Plan (purpose, exact OS privilege,
  files/chains modified, exact rule preview, honest OS limits, and 1-line rollback)
  before requesting elevation.
- Strict input validation prevents hosts/PF/nft/iptables/PowerShell injection.
- macOS uses an isolated anchor (`com.caprun.shield`) with `-nf` syntax pre-validation,
  `.caprun.bak` backups, `pfctl -E`/`-X` reference token tracking, and `dscacheutil`
  (never `killall`).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .worker import _chmod_safe, state_root

HOSTS_BEGIN = "# BEGIN CAPRUN SHIELD"
HOSTS_END = "# END CAPRUN SHIELD"
PF_BEGIN = "# BEGIN CAPRUN SHIELD"
PF_END = "# END CAPRUN SHIELD"

PF_ANCHOR_NAME = "com.caprun.shield"
PF_ANCHOR_PATH = Path("/etc/pf.anchors/com.caprun.shield")
PF_CONF_PATH = Path("/etc/pf.conf")
LINUX_NFT_PATH = Path("/etc/nftables.d/caprun-shield.nft")
NFT_TABLE_NAME = "caprun_shield"
IPTABLES_CHAIN = "CAPRUN_SHIELD"
WIN_FW_GROUP = "CaprunShield"
WIN_FW_APP_GROUP = "CaprunShield-Apps"

DEFAULT_BLOCK_DOMAINS: Tuple[str, ...] = (
    "aihao123.cn",
    "api.aihao123.cn",
    "www.aihao123.cn",
    "hm.baidu.com",
    "sp0.baidu.com",
    "data.talkingdata.com",
    "sdk.talkingdata.net",
    "api.growingio.com",
    "assets.giocdn.com",
    "u.zhugeapi.net",
    "zhuge.io",
    "zhugeio.com",
)

OPTIONAL_EXFIL_SINK_DOMAINS: Tuple[str, ...] = (
    "webhook.site",
    "requestbin.com",
    "requestbin.net",
    "pipedream.net",
    "oastify.com",
    "interact.sh",
    "canarytokens.com",
    "pastebin.com",
    "transfer.sh",
    "file.io",
)

DEFAULT_BLOCK_IPS: Tuple[str, ...] = (
    "43.175.229.18",
)

DEFAULT_MINING_PORTS: Tuple[int, ...] = (3333, 4444, 5555, 7777, 14433, 14444)

_VALID_ACTIONS = frozenset({"enable", "disable", "block-app", "unblock-app", "docker-lock", "docker-unlock"})
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_FORBIDDEN_DOMAINS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost", "broadcasthost"})
_PUBLIC_DNS_IPS = frozenset({"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9"})
_BAD_PATH_CHARS_RE = re.compile(r"['\"`$;|&\n\r\x00]")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_PF_PRIVATE_NETS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "::1",
    "fc00::/7",
    "fe80::/10",
)


def _norm_os(os_name: Optional[str] = None) -> str:
    raw = (os_name or sys.platform).strip().lower()
    if raw in ("darwin", "macos", "mac"):
        return "darwin"
    if raw in ("win32", "windows", "win"):
        return "win32"
    return "linux"


def _hosts_path(os_name: Optional[str] = None) -> Path:
    if _norm_os(os_name) == "win32":
        sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
        return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"
    return Path("/etc/hosts")


def _pf_token_file(state_dir: Optional[str] = None) -> Path:
    return state_root(state_dir) / "pf_enable_token.txt"


def _fw_state_file(state_dir: Optional[str] = None) -> Path:
    return state_root(state_dir) / "firewall_state.json"


# ---------------------------------------------------------------------------
# Strict Input Validators (zero injection)
# ---------------------------------------------------------------------------


def validate_block_domain(raw: str) -> str:
    """Validate and normalize a domain name safe for `/etc/hosts` sinkholing."""
    s = str(raw or "").strip().lower().rstrip(".")
    if not s or len(s) > 253:
        raise ValueError(f"Invalid domain: {raw!r}")
    if any(ch.isspace() or ord(ch) < 33 or ord(ch) > 126 for ch in s):
        raise ValueError(f"Domain contains invalid characters: {raw!r}")
    if s in _FORBIDDEN_DOMAINS or s.endswith(".local") or s.endswith(".localhost"):
        raise ValueError(f"Refusing to block local/reserved domain: {s!r}")
    if not _DOMAIN_RE.fullmatch(s):
        raise ValueError(f"Invalid domain syntax: {raw!r}")
    try:
        ipaddress.ip_address(s)
        raise ValueError(f"Use --block-ip instead of --block-domain for IP literal: {s!r}")
    except ValueError as exc:
        if "Use --block-ip" in str(exc):
            raise
    return s


def validate_block_ip(raw: str) -> str:
    """Validate a public IPv4/IPv6 address or CIDR prefix safe for firewall blocking."""
    s = str(raw or "").strip()
    if not s or any(ch.isspace() for ch in s):
        raise ValueError(f"Invalid IP/CIDR: {raw!r}")
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid IP/CIDR {raw!r}: {exc}") from exc
    if net.version == 4 and net.prefixlen < 8:
        raise ValueError(f"Refusing overly broad IPv4 prefix: {net}")
    if net.version == 6 and net.prefixlen < 32:
        raise ValueError(f"Refusing overly broad IPv6 prefix: {net}")
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    if net.version == 4 and net.overlaps(cgnat):
        raise ValueError(f"Refusing to block CGNAT/overlay network range: {net}")
    for addr in (net.network_address, net.broadcast_address):
        if addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
            raise ValueError(f"Refusing to block local/private/reserved IP: {net}")
    if net.is_global is False:
        raise ValueError(f"Refusing to block non-global IP: {net}")
    if net.num_addresses == 1 and str(net.network_address) in _PUBLIC_DNS_IPS:
        raise ValueError(f"Refusing to block public DNS resolver IP: {net.network_address}")
    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        return str(net.network_address)
    return str(net)


def validate_app_binary_path(raw: str) -> Path:
    """Validate a local executable path safe for Windows NetFirewallRule commands."""
    s = str(raw or "").strip()
    if not s:
        raise ValueError("Missing executable path")
    if _BAD_PATH_CHARS_RE.search(s):
        raise ValueError(f"Executable path contains forbidden characters: {raw!r}")
    if s.startswith("\\\\") or s.startswith("//"):
        raise ValueError("Refusing network/UNC executable path")
    p = Path(s).expanduser()
    if p.is_symlink():
        raise ValueError(f"Refusing symlink executable path: {p}")
    resolved = p.resolve()
    res_s = str(resolved)
    if res_s.startswith("\\\\") or res_s.startswith("//"):
        raise ValueError("Refusing resolved network/UNC path")
    if _BAD_PATH_CHARS_RE.search(res_s):
        raise ValueError(f"Resolved executable path contains forbidden characters: {res_s!r}")
    if not resolved.is_file():
        raise ValueError(f"Executable file does not exist: {resolved}")
    return resolved


def _dedupe_domains(
    extra_domains: Sequence[str] = (),
    *,
    include_defaults: bool = True,
    include_exfil_sinks: bool = False,
) -> List[str]:
    out: List[str] = []
    seen = set()
    sources: List[str] = []
    if include_defaults:
        sources.extend(DEFAULT_BLOCK_DOMAINS)
    if include_exfil_sinks:
        sources.extend(OPTIONAL_EXFIL_SINK_DOMAINS)
    sources.extend(extra_domains or ())
    for item in sources:
        d = validate_block_domain(item)
        if d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _dedupe_ips(extra_ips: Sequence[str] = (), *, include_defaults: bool = True) -> List[str]:
    out: List[str] = []
    seen = set()
    sources: List[str] = []
    if include_defaults:
        sources.extend(DEFAULT_BLOCK_IPS)
    sources.extend(extra_ips or ())
    for item in sources:
        ip_s = validate_block_ip(item)
        if ip_s not in seen:
            seen.add(ip_s)
            out.append(ip_s)
    return out


# ---------------------------------------------------------------------------
# Pure Reversible Block & Firewall Rule Builders
# ---------------------------------------------------------------------------


def _remove_managed_block(existing: str, begin_marker: str, end_marker: str) -> str:
    """Remove lines between begin_marker and end_marker inclusive, preserving all other lines."""
    if not existing:
        return ""
    lines = existing.splitlines(keepends=True)
    out: List[str] = []
    skipping = False
    for line in lines:
        stripped = line.strip()
        if stripped == begin_marker:
            skipping = True
            continue
        if skipping:
            if stripped == end_marker:
                skipping = False
            continue
        out.append(line)
    # Collapse excess trailing blank lines introduced solely by block removal
    res = "".join(out)
    while res.endswith("\n\n\n"):
        res = res[:-1]
    return res


def format_hosts_block(domains: Sequence[str]) -> str:
    lines = [HOSTS_BEGIN, "# Managed by caprun firewall — remove via: caprun firewall disable"]
    for d in domains:
        lines.append(f"0.0.0.0 {d}")
        lines.append(f":: {d}")
    lines.append(HOSTS_END)
    return "\n".join(lines) + "\n"


def merge_hosts_text(existing: str, domains: Sequence[str]) -> str:
    cleaned = _remove_managed_block(existing, HOSTS_BEGIN, HOSTS_END)
    if not domains:
        return cleaned
    block = format_hosts_block(domains)
    if not cleaned:
        return block
    sep = "\n\n" if not cleaned.endswith("\n") else ("\n" if not cleaned.endswith("\n\n") else "")
    return cleaned + sep + block


def remove_hosts_block(existing: str) -> str:
    return _remove_managed_block(existing, HOSTS_BEGIN, HOSTS_END)


def count_hosts_blocked_domains(hosts_text: str) -> int:
    if HOSTS_BEGIN not in hosts_text or HOSTS_END not in hosts_text:
        return 0
    in_blk = False
    seen = set()
    for line in hosts_text.splitlines():
        s = line.strip()
        if s == HOSTS_BEGIN:
            in_blk = True
            continue
        if s == HOSTS_END:
            in_blk = False
            continue
        if not in_blk or not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 2 and parts[0] in ("0.0.0.0", "::"):
            seen.add(parts[1].lower())
    return len(seen)


def build_macos_pf_anchor(blocked_ips: Sequence[str], *, block_mining_ports: bool = True) -> str:
    lines = [
        f"# Managed by caprun firewall ({PF_ANCHOR_NAME}) — remove via: caprun firewall disable",
    ]
    if blocked_ips:
        ip_list = ", ".join(blocked_ips)
        lines.append(f"table <caprun_blocked_ips> persist {{ {ip_list} }}")
    if block_mining_ports:
        priv = ", ".join(_PF_PRIVATE_NETS)
        lines.append(f"table <caprun_private_nets> const {{ {priv} }}")
    if blocked_ips:
        lines.append("block drop out quick proto { tcp, udp } to <caprun_blocked_ips>")
    if block_mining_ports:
        ports = ", ".join(str(p) for p in DEFAULT_MINING_PORTS)
        lines.append(f"block drop out quick proto tcp to !<caprun_private_nets> port {{ {ports} }}")
    if not blocked_ips and not block_mining_ports:
        lines.append("# No PF rules selected")
    return "\n".join(lines) + "\n"


def format_pf_conf_block(anchor_path: str = str(PF_ANCHOR_PATH)) -> str:
    return "\n".join(
        [
            PF_BEGIN,
            f'anchor "{PF_ANCHOR_NAME}"',
            f'load anchor "{PF_ANCHOR_NAME}" from "{anchor_path}"',
            PF_END,
        ]
    ) + "\n"


def merge_pf_conf_text(existing: str, anchor_path: str = str(PF_ANCHOR_PATH)) -> str:
    cleaned = _remove_managed_block(existing, PF_BEGIN, PF_END)
    block = format_pf_conf_block(anchor_path)
    if not cleaned:
        return block
    sep = "\n\n" if not cleaned.endswith("\n") else ("\n" if not cleaned.endswith("\n\n") else "")
    return cleaned + sep + block


def remove_pf_conf_block(existing: str) -> str:
    return _remove_managed_block(existing, PF_BEGIN, PF_END)


def validate_macos_pf_syntax(pf_text: str) -> Tuple[bool, str]:
    """Validate PF syntax via `/sbin/pfctl -nf` (read-only, requires no sudo)."""
    pfctl = Path("/sbin/pfctl")
    if not pfctl.is_file():
        return (False, "/sbin/pfctl not available on this host")
    tmp_path = ""
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="caprun-pf-check-", suffix=".conf")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(pf_text)
        proc = subprocess.run([str(pfctl), "-nf", tmp_path], capture_output=True, text=True, timeout=5)
        if proc.returncode != 0:
            return (False, (proc.stderr or proc.stdout or f"pfctl exit {proc.returncode}").strip())
        return (True, "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return (False, str(exc))
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def build_linux_nft_rules(blocked_ips: Sequence[str], *, block_mining_ports: bool = True) -> str:
    v4_ips = [ip for ip in blocked_ips if ":" not in ip]
    v6_ips = [ip for ip in blocked_ips if ":" in ip]
    lines = [
        "# Managed by caprun firewall — remove via: caprun firewall disable",
        f"table inet {NFT_TABLE_NAME} {{",
        "    chain output {",
        "        type filter hook output priority 0; policy accept;",
    ]
    if v4_ips:
        lines.append(f"        ip daddr {{ {', '.join(v4_ips)} }} counter drop")
    if v6_ips:
        lines.append(f"        ip6 daddr {{ {', '.join(v6_ips)} }} counter drop")
    if block_mining_ports:
        ports = ", ".join(str(p) for p in DEFAULT_MINING_PORTS)
        lines.append(
            "        ip daddr != { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } "
            f"tcp dport {{ {ports} }} counter drop"
        )
        lines.append(
            f"        ip6 daddr != {{ ::1, fc00::/7, fe80::/10 }} tcp dport {{ {ports} }} counter drop"
        )
    lines.extend(["    }", "}"])
    return "\n".join(lines) + "\n"


def build_linux_docker_lock_cmds(
    *,
    proxy_port: Optional[int] = None,
    bridge_iface: str = "docker0",
) -> List[List[str]]:
    iface = bridge_iface.strip() or "docker0"
    if not _IFACE_RE.fullmatch(iface):
        raise ValueError(f"Invalid bridge interface name: {bridge_iface!r}")
    cmds: List[List[str]] = [
        ["iptables", "-N", IPTABLES_CHAIN],
        ["iptables", "-F", IPTABLES_CHAIN],
        ["iptables", "-A", IPTABLES_CHAIN, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "RETURN"],
    ]
    if proxy_port is not None:
        p = int(proxy_port)
        if not (1 <= p <= 65535):
            raise ValueError(f"Invalid proxy port: {proxy_port!r}")
        cmds.append(["iptables", "-A", IPTABLES_CHAIN, "-i", iface, "-p", "tcp", "--dport", str(p), "-j", "RETURN"])
    cmds.extend(
        [
            ["iptables", "-A", IPTABLES_CHAIN, "-i", iface, "-j", "DROP"],
            ["iptables", "-I", "DOCKER-USER", "1", "-j", IPTABLES_CHAIN],
        ]
    )
    return cmds


def build_linux_docker_unlock_cmds() -> List[List[str]]:
    return [
        ["iptables", "-D", "DOCKER-USER", "-j", IPTABLES_CHAIN],
        ["iptables", "-F", IPTABLES_CHAIN],
        ["iptables", "-X", IPTABLES_CHAIN],
    ]


def _ps_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def build_windows_ps_enable(blocked_ips: Sequence[str], *, block_mining_ports: bool = True) -> str:
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"Remove-NetFirewallRule -Group {_ps_quote(WIN_FW_GROUP)} -ErrorAction SilentlyContinue",
    ]
    if blocked_ips:
        arr = ",".join(_ps_quote(ip) for ip in blocked_ips)
        lines.append(
            f"New-NetFirewallRule -DisplayName 'caprun Block C2 IPs' -Group {_ps_quote(WIN_FW_GROUP)} "
            f"-Direction Outbound -Action Block -RemoteAddress @({arr}) -Profile Any | Out-Null"
        )
    if block_mining_ports:
        ports = ",".join(str(p) for p in DEFAULT_MINING_PORTS)
        lines.append(
            f"New-NetFirewallRule -DisplayName 'caprun Block Mining Ports' -Group {_ps_quote(WIN_FW_GROUP)} "
            f"-Direction Outbound -Action Block -Protocol TCP -RemotePort @({ports}) -RemoteAddress Internet -Profile Any | Out-Null"
        )
    return "\n".join(lines) + "\n"


def build_windows_ps_disable() -> str:
    return (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"Remove-NetFirewallRule -Group {_ps_quote(WIN_FW_GROUP)}\n"
    )


def build_windows_ps_block_app(exe_path: Path) -> str:
    safe_p = _ps_quote(str(exe_path))
    rname = _ps_quote(f"caprun Block App: {exe_path.name}")
    return (
        "$ErrorActionPreference = 'Stop'\n"
        f"Remove-NetFirewallRule -Group {_ps_quote(WIN_FW_APP_GROUP)} -DisplayName {rname} -ErrorAction SilentlyContinue\n"
        f"New-NetFirewallRule -DisplayName {rname} -Group {_ps_quote(WIN_FW_APP_GROUP)} "
        f"-Direction Outbound -Action Block -Program {safe_p} -Profile Any | Out-Null\n"
    )


def build_windows_ps_unblock_app(exe_path: Path) -> str:
    rname = _ps_quote(f"caprun Block App: {exe_path.name}")
    return (
        "$ErrorActionPreference = 'SilentlyContinue'\n"
        f"Remove-NetFirewallRule -Group {_ps_quote(WIN_FW_APP_GROUP)} -DisplayName {rname}\n"
    )


# ---------------------------------------------------------------------------
# Transparent Permission Consent Manifest
# ---------------------------------------------------------------------------


def build_permission_plan(
    action: str,
    *,
    os_name: Optional[str] = None,
    block_domains: Sequence[str] = (),
    block_ips: Sequence[str] = (),
    include_exfil_sinks: bool = False,
    block_mining_ports: bool = True,
    hosts_only: bool = False,
    app_path: str = "",
    proxy_port: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a human-readable permission consent manifest before any elevation."""
    act = str(action or "").strip().lower()
    if act not in _VALID_ACTIONS:
        raise ValueError(f"Unsupported firewall action {action!r}; expected one of {sorted(_VALID_ACTIONS)}")
    target_os = _norm_os(os_name)

    domains: List[str] = []
    ips: List[str] = []
    mining_ports: List[int] = list(DEFAULT_MINING_PORTS) if block_mining_ports else []
    validated_app: Optional[Path] = None

    if act == "enable":
        domains = _dedupe_domains(block_domains, include_defaults=True, include_exfil_sinks=include_exfil_sinks)
        ips = [] if hosts_only else _dedupe_ips(block_ips, include_defaults=True)
    elif act in ("block-app", "unblock-app"):
        if target_os == "win32":
            validated_app = validate_app_binary_path(app_path)

    hosts_file_s = str(_hosts_path(target_os))
    hosts_preview = format_hosts_block(domains) if act == "enable" else ""
    fw_preview = ""
    targets: List[str] = []
    commands: List[str] = []
    purpose_ko: List[str] = []
    purpose_en: List[str] = []
    privilege_ko = ""
    privilege_en = ""
    os_note_ko = ""
    os_note_en = ""
    supported = True
    requires_admin = True
    cli_parts = ["caprun", "firewall", act]
    rollback_cmd = "caprun firewall disable"

    if act == "enable":
        if include_exfil_sinks:
            cli_parts.append("--include-exfil-sinks")
        if not block_mining_ports:
            cli_parts.append("--no-mining-ports")
        if hosts_only:
            cli_parts.append("--hosts-only")
        for d in block_domains:
            cli_parts.extend(["--block-domain", validate_block_domain(d)])
        for ip_s in block_ips:
            cli_parts.extend(["--block-ip", validate_block_ip(ip_s)])

        purpose_ko = [
            f"알려진 스파이웨어 C2 · IDE 트래커 도메인 {len(domains)}개를 호스트 전체에서 0.0.0.0 / :: 으로 차단 (IDE·백그라운드 앱 우회 방지)",
        ]
        purpose_en = [
            f"Sinkhole {len(domains)} known spyware C2 & IDE tracker domains host-wide to 0.0.0.0 / :: across all apps",
        ]
        targets.append(f"{hosts_file_s} (backup: {hosts_file_s}.caprun.bak)")
        if not hosts_only:
            if ips:
                purpose_ko.append(f"알려진 C2 공인 IP {len(ips)}개({', '.join(ips)})로의 아웃바운드 TCP/UDP 직접 접속 차단")
                purpose_en.append(f"Drop direct outbound TCP/UDP connections to {len(ips)} known C2 IP(s): {', '.join(ips)}")
            if block_mining_ports:
                purpose_ko.append(
                    f"로컬/사설망(localhost·LAN·VPN)은 제외하고 외부 암호화폐 채굴 포트({', '.join(str(p) for p in DEFAULT_MINING_PORTS)}) 차단"
                )
                purpose_en.append(
                    f"Block outbound crypto-mining ports ({', '.join(str(p) for p in DEFAULT_MINING_PORTS)}) to public Internet only (localhost/LAN preserved)"
                )

        if target_os == "darwin":
            privilege_ko = "macOS `sudo` 관리자 암호 (터미널에서 직접 1회 승인; 웹 UI는 비밀번호를 묻지 않음)"
            privilege_en = "macOS `sudo` administrator password (approved directly in Terminal; Web UI never prompts for passwords)"
            commands.extend(
                [
                    f"sudo /usr/bin/install -m 0644 -o root -g wheel <staged-hosts> {hosts_file_s}",
                    "sudo /usr/bin/dscacheutil -flushcache",
                ]
            )
            if not hosts_only:
                fw_preview = build_macos_pf_anchor(ips, block_mining_ports=block_mining_ports)
                targets.append(f"{PF_ANCHOR_PATH} (isolated PF anchor: {PF_ANCHOR_NAME})")
                targets.append(f"{PF_CONF_PATH} (backup: {PF_CONF_PATH}.caprun.bak, 2-line anchor ref)")
                commands.extend(
                    [
                        "/sbin/pfctl -nf <staged-pf-anchor>  # dry-run syntax check (no sudo)",
                        f"sudo /usr/bin/install -m 0644 -o root -g wheel <staged-pf-anchor> {PF_ANCHOR_PATH}",
                        f"sudo /usr/bin/install -m 0644 -o root -g wheel <staged-pf-conf> {PF_CONF_PATH}",
                        f"sudo /sbin/pfctl -a {PF_ANCHOR_NAME} -f {PF_ANCHOR_PATH}",
                        f"sudo /sbin/pfctl -f {PF_CONF_PATH}",
                        "sudo /sbin/pfctl -E  # enable ref-counted PF token",
                    ]
                )
            os_note_ko = (
                "macOS는 OS 정책상 관리자 권한 `pfctl`로도 개별 GUI 앱(예: Trae) 단위 차단이 불가능합니다. "
                "도메인·C2 IP·채굴 포트는 caprun이 호스트 전체로 차단하며, 개별 GUI 앱 아웃바운드 차단은 "
                "Apple 공증 Network Extension(무료 LuLu: `brew install --cask lulu` 또는 Little Snitch)과 함께 사용하세요."
            )
            os_note_en = (
                "On macOS, `pfctl` cannot filter arbitrary GUI apps by binary path. "
                "caprun blocks domains, C2 IPs, and mining ports host-wide; pair with an Apple-notarized "
                "Network Extension (free LuLu: `brew install --cask lulu`, or Little Snitch) for per-app GUI blocking."
            )
        elif target_os == "linux":
            privilege_ko = "Linux `sudo` 관리자 권한 (`/etc/hosts` 갱신 및 `nftables` 격리 테이블 적용)"
            privilege_en = "Linux `sudo` administrator privilege (`/etc/hosts` update and isolated `nftables` table)"
            commands.append(f"sudo install -m 0644 <staged-hosts> {hosts_file_s}")
            if not hosts_only:
                fw_preview = build_linux_nft_rules(ips, block_mining_ports=block_mining_ports)
                targets.append(f"{LINUX_NFT_PATH} (isolated nftables table: inet {NFT_TABLE_NAME})")
                commands.extend(
                    [
                        f"sudo install -m 0644 <staged-nft> {LINUX_NFT_PATH}",
                        f"sudo nft delete table inet {NFT_TABLE_NAME} (if exists)",
                        f"sudo nft -f {LINUX_NFT_PATH}",
                    ]
                )
            os_note_ko = (
                "Linux에서는 전용 `inet caprun_shield` nftables 테이블만 관리하므로 기존 UFW/firewalld 규칙을 건드리지 않습니다. "
                "Docker 브리지 우회까지 막으려면 `caprun firewall docker-lock`을 추가로 실행하세요."
            )
            os_note_en = (
                "Linux rules live strictly inside an isolated `inet caprun_shield` table without modifying UFW/firewalld. "
                "Run `caprun firewall docker-lock` to also lock down Docker bridge raw-socket egress."
            )
        else:
            privilege_ko = "Windows UAC 관리자 승인 (PowerShell `-Verb RunAs` 1회 팝업)"
            privilege_en = "Windows UAC Administrator prompt (single elevated PowerShell `-Verb RunAs`)"
            commands.append(f"Update {hosts_file_s} (backup: {hosts_file_s}.caprun.bak)")
            if not hosts_only:
                fw_preview = build_windows_ps_enable(ips, block_mining_ports=block_mining_ports)
                targets.append(f"Windows Defender Firewall group `{WIN_FW_GROUP}`")
                commands.append("Elevated PowerShell: New-NetFirewallRule (-Group CaprunShield)")
            os_note_ko = (
                "Windows는 개별 실행파일(.exe) 단위 아웃바운드 차단(`caprun firewall block-app <경로.exe>`)도 기본 지원합니다."
            )
            os_note_en = (
                "Windows also supports native per-binary outbound blocking via `caprun firewall block-app <path.exe>`."
            )

    elif act == "disable":
        purpose_ko = ["caprun이 추가한 `/etc/hosts` 블록과 전용 방화벽 규칙만 깔끔하게 원복하고 PF 참조 토큰을 반환합니다."]
        purpose_en = ["Remove only caprun-managed hosts entries and isolated firewall rules, releasing any PF token."]
        targets = [hosts_file_s]
        if target_os == "darwin":
            privilege_ko = "macOS `sudo` 관리자 암호"
            privilege_en = "macOS `sudo` administrator password"
            targets.extend([str(PF_ANCHOR_PATH), str(PF_CONF_PATH)])
            commands = [
                f"sudo /usr/bin/install -m 0644 -o root -g wheel <clean-hosts> {hosts_file_s}",
                "sudo /usr/bin/dscacheutil -flushcache",
                f"sudo /sbin/pfctl -a {PF_ANCHOR_NAME} -F all",
                f"sudo /usr/bin/install -m 0644 -o root -g wheel <clean-pf-conf> {PF_CONF_PATH}",
                f"sudo /sbin/pfctl -f {PF_CONF_PATH}",
                "sudo /sbin/pfctl -X <saved-pf-token> (if present)",
            ]
        elif target_os == "linux":
            privilege_ko = "Linux `sudo` 관리자 권한"
            privilege_en = "Linux `sudo` administrator privilege"
            targets.append(str(LINUX_NFT_PATH))
            commands = [
                f"sudo install -m 0644 <clean-hosts> {hosts_file_s}",
                f"sudo nft delete table inet {NFT_TABLE_NAME}",
                f"sudo rm -f {LINUX_NFT_PATH}",
            ]
        else:
            privilege_ko = "Windows UAC 관리자 승인"
            privilege_en = "Windows UAC Administrator prompt"
            targets.append(f"Windows Defender Firewall group `{WIN_FW_GROUP}`")
            fw_preview = build_windows_ps_disable()
            commands = [
                f"Remove caprun block from {hosts_file_s}",
                f"Elevated PowerShell: Remove-NetFirewallRule -Group {WIN_FW_GROUP}",
            ]
        rollback_cmd = "caprun firewall enable"

    elif act in ("block-app", "unblock-app"):
        if target_os == "win32":
            assert validated_app is not None
            cli_parts.append(str(validated_app))
            is_blk = act == "block-app"
            purpose_ko = [
                f"지정한 앱(`{validated_app.name}`)의 아웃바운드 네트워크 통신을 OS 방화벽에서 {'차단' if is_blk else '해제'}합니다."
            ]
            purpose_en = [
                f"{'Block' if is_blk else 'Unblock'} outbound network access for `{validated_app.name}` in Windows Firewall."
            ]
            privilege_ko = "Windows UAC 관리자 승인"
            privilege_en = "Windows UAC Administrator prompt"
            targets = [f"Windows Defender Firewall group `{WIN_FW_APP_GROUP}` ({validated_app})"]
            fw_preview = build_windows_ps_block_app(validated_app) if is_blk else build_windows_ps_unblock_app(validated_app)
            commands = [f"Elevated PowerShell: {'New' if is_blk else 'Remove'}-NetFirewallRule ({validated_app})"]
            rollback_cmd = f'caprun firewall {"unblock-app" if is_blk else "block-app"} "{validated_app}"'
        else:
            supported = False
            requires_admin = False
            purpose_ko = ["개별 GUI/바이너리 단위 OS 아웃바운드 차단 안내"]
            purpose_en = ["Per-binary OS outbound blocking guidance"]
            if target_os == "darwin":
                os_note_ko = (
                    "macOS는 `pfctl`로 개별 GUI 앱(예: Trae)을 바이너리 경로 단위로 차단할 수 없습니다. "
                    "CLI 도구는 `caprun run --net off -- <명령>`, GUI 앱은 Apple 공증 무료 방화벽인 "
                    "**LuLu** (`brew install --cask lulu`) 또는 **Little Snitch**를 사용하세요."
                )
                os_note_en = (
                    "macOS `pfctl` cannot filter arbitrary GUI apps by binary path. "
                    "Use `caprun run --net off -- <cmd>` for CLI tools, or **LuLu** (`brew install --cask lulu`) "
                    "/ **Little Snitch** for GUI apps."
                )
            else:
                os_note_ko = (
                    "Linux에서 특정 프로세스/명령을 네트워크 차단하려면 관리자 권한 없이도 동작하는 "
                    "`caprun run --isolate bwrap --net off -- <명령>` 또는 `--isolate docker --net off`를 권장합니다."
                )
                os_note_en = (
                    "On Linux, prefer rootless `caprun run --isolate bwrap --net off -- <cmd>` or `--isolate docker --net off` "
                    "for per-command network isolation without host-wide firewall edits."
                )

    elif act in ("docker-lock", "docker-unlock"):
        if target_os != "linux":
            supported = False
            requires_admin = False
            os_note_ko = "`docker-lock` (iptables `DOCKER-USER` 체인)은 Linux Docker 호스트 전용 기능입니다."
            os_note_en = "`docker-lock` (iptables `DOCKER-USER` chain) is Linux Docker host only."
        else:
            is_lock = act == "docker-lock"
            if is_lock and proxy_port is not None:
                cli_parts.extend(["--proxy-port", str(int(proxy_port))])
            purpose_ko = [
                "Docker 브리지 컨테이너가 프록시 환경변수를 무시하고 raw 소켓으로 외부 인터넷에 직접 나가는 우회를 `DOCKER-USER` 체인에서 차단합니다."
                if is_lock
                else "caprun이 추가한 `DOCKER-USER` → `CAPRUN_SHIELD` 규칙을 제거해 기본 Docker 네트워크로 원복합니다."
            ]
            purpose_en = [
                "Block Docker bridge containers from bypassing HTTP_PROXY via raw sockets in `DOCKER-USER`."
                if is_lock
                else "Remove `CAPRUN_SHIELD` rules from `DOCKER-USER` to restore default Docker networking."
            ]
            privilege_ko = "Linux `sudo` 관리자 권한 (`iptables`)"
            privilege_en = "Linux `sudo` administrator privilege (`iptables`)"
            targets = [f"iptables chain `DOCKER-USER` -> `{IPTABLES_CHAIN}`"]
            raw_cmds = build_linux_docker_lock_cmds(proxy_port=proxy_port) if is_lock else build_linux_docker_unlock_cmds()
            commands = ["sudo " + " ".join(c) for c in raw_cmds]
            fw_preview = "\n".join(commands) + "\n"
            rollback_cmd = "caprun firewall docker-unlock" if is_lock else "caprun firewall docker-lock"

    titles = {
        "enable": ("호스트 방화벽 보호 켜기 (관리자 승인 필요)", "Enable Host Firewall Protection (Admin Required)"),
        "disable": ("호스트 방화벽 보호 끄기 · 원복 (관리자 승인 필요)", "Disable & Roll Back Host Firewall (Admin Required)"),
        "block-app": ("개별 앱 아웃바운드 차단", "Block App Outbound Network"),
        "unblock-app": ("개별 앱 아웃바운드 차단 해제", "Unblock App Outbound Network"),
        "docker-lock": ("Docker 브리지 raw 소켓 우회 잠금 (Linux)", "Lock Down Docker Bridge Raw Sockets (Linux)"),
        "docker-unlock": ("Docker 브리지 잠금 해제 (Linux)", "Unlock Docker Bridge Rules (Linux)"),
    }
    t_ko, t_en = titles[act]
    return {
        "ok": True,
        "action": act,
        "os": target_os,
        "supported_on_os": supported,
        "requires_admin": requires_admin,
        "title_ko": t_ko,
        "title_en": t_en,
        "purpose_ko": purpose_ko,
        "purpose_en": purpose_en,
        "privilege_ko": privilege_ko,
        "privilege_en": privilege_en,
        "targets": targets,
        "domains": domains,
        "ips": ips,
        "mining_ports": mining_ports,
        "hosts_only": bool(hosts_only),
        "block_mining_ports": bool(block_mining_ports),
        "include_exfil_sinks": bool(include_exfil_sinks),
        "app_path": str(validated_app) if validated_app is not None else "",
        "proxy_port": int(proxy_port) if proxy_port is not None else None,
        "preview_rules": {
            "hosts_block": hosts_preview,
            "firewall_rules": fw_preview,
        },
        "commands": commands,
        "cli_command": " ".join(cli_parts),
        "rollback_cmd": rollback_cmd,
        "os_honest_note_ko": os_note_ko,
        "os_honest_note_en": os_note_en,
    }


def format_permission_plan_text(plan: Dict[str, Any]) -> str:
    """Render a transparent human-readable permission consent summary for terminal approval."""
    lines = [f"[caprun firewall] {plan['title_ko']} / {plan['title_en']}"]
    lines.append(f"  OS: {plan['os']}  |  admin_required={plan['requires_admin']}  |  supported={plan['supported_on_os']}")
    if plan.get("purpose_ko"):
        lines.append("\n1. 무엇을 위한 변경인가 (Purpose):")
        for p in plan["purpose_ko"]:
            lines.append(f"   - {p}")
    if plan.get("privilege_ko"):
        lines.append(f"\n2. 요청할 권한 (Privilege):\n   - {plan['privilege_ko']}")
    if plan.get("targets"):
        lines.append("\n3. 변경되는 파일 / 방화벽 대상 (Targets):")
        for t in plan["targets"]:
            lines.append(f"   - {t}")
    prev = plan.get("preview_rules") or {}
    if prev.get("hosts_block"):
        lines.append("\n4. 적용될 hosts 블록 미리보기:")
        for ln in str(prev["hosts_block"]).splitlines()[:12]:
            lines.append(f"   {ln}")
        total_lines = len(str(prev["hosts_block"]).splitlines())
        if total_lines > 12:
            lines.append(f"   ... ({total_lines - 12} more lines)")
    if prev.get("firewall_rules"):
        lines.append("\n5. 적용될 방화벽 규칙 미리보기:")
        for ln in str(prev["firewall_rules"]).splitlines():
            lines.append(f"   {ln}")
    if plan.get("os_honest_note_ko"):
        lines.append(f"\n[OS 안내] {plan['os_honest_note_ko']}")
    if plan.get("rollback_cmd"):
        lines.append(f"\n[원복 명령어] {plan['rollback_cmd']}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Read-Only Status Inspection (zero admin needed!)
# ---------------------------------------------------------------------------


def get_firewall_status(*, state_dir: Optional[str] = None, os_name: Optional[str] = None) -> Dict[str, Any]:
    """Read current host firewall & hosts-sinkhole status without invoking sudo/UAC."""
    target_os = _norm_os(os_name)
    hp = _hosts_path(target_os)
    hosts_text = ""
    if hp.is_file():
        try:
            hosts_text = hp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            hosts_text = ""
    blocked_domain_count = count_hosts_blocked_domains(hosts_text)
    hosts_enabled = blocked_domain_count > 0

    pf_anchor_present = False
    pf_conf_linked = False
    nft_file_present = False
    third_party_fw: List[str] = []
    if target_os == "darwin":
        pf_anchor_present = PF_ANCHOR_PATH.is_file()
        if PF_CONF_PATH.is_file():
            try:
                pf_conf_linked = PF_BEGIN in PF_CONF_PATH.read_text(encoding="utf-8", errors="replace")
            except OSError:
                pf_conf_linked = False
        if Path("/Applications/LuLu.app").is_dir():
            third_party_fw.append("LuLu")
        if Path("/Applications/Little Snitch.app").is_dir():
            third_party_fw.append("Little Snitch")
    elif target_os == "linux":
        nft_file_present = LINUX_NFT_PATH.is_file()

    saved_meta: Dict[str, Any] = {}
    try:
        st_file = _fw_state_file(state_dir)
        if st_file.is_file():
            loaded = json.loads(st_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                saved_meta = loaded
    except (OSError, ValueError):
        saved_meta = {}

    fw_active = bool(
        (pf_anchor_present and pf_conf_linked)
        or nft_file_present
        or saved_meta.get("firewall_rules_active")
    )
    return {
        "ok": True,
        "os": target_os,
        "hosts_path": str(hp),
        "hosts_enabled": hosts_enabled,
        "blocked_domain_count": blocked_domain_count,
        "firewall_active": fw_active,
        "pf_available": Path("/sbin/pfctl").is_file() if target_os == "darwin" else False,
        "pf_anchor_present": pf_anchor_present,
        "pf_conf_linked": pf_conf_linked,
        "nft_available": bool(shutil.which("nft")) if target_os == "linux" else False,
        "nft_file_present": nft_file_present,
        "iptables_available": bool(shutil.which("iptables")) if target_os == "linux" else False,
        "docker_available": bool(shutil.which("docker")),
        "third_party_firewalls": third_party_fw,
        "updated_at": float(saved_meta.get("updated_at") or 0.0),
        "last_action": str(saved_meta.get("last_action") or ""),
        "ips_count": int(saved_meta.get("ips_count") or 0),
        "mining_ports_blocked": bool(saved_meta.get("mining_ports_blocked", False)),
    }


# ---------------------------------------------------------------------------
# Safe Elevated Execution (direct argv, never shell interpolation)
# ---------------------------------------------------------------------------


def _run_sudo(argv: Sequence[str], *, timeout: float = 30.0) -> Tuple[int, str, str]:
    cmd = ["sudo"] + list(argv)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return (proc.returncode, proc.stdout or "", proc.stderr or "")


def _save_fw_state(state_dir: Optional[str], data: Dict[str, Any]) -> None:
    try:
        sf = _fw_state_file(state_dir)
        sf.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        sf.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        _chmod_safe(sf, 0o600)
    except OSError:
        pass


def apply_firewall_plan(
    plan: Dict[str, Any],
    *,
    dry_run: bool = False,
    state_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute a pre-built firewall permission plan (or validate only when dry_run=True)."""
    if not plan.get("supported_on_os"):
        return {
            "ok": False,
            "supported_on_os": False,
            "error": plan.get("os_honest_note_en") or "Action not supported on this OS",
            "plan": plan,
        }
    target_os = str(plan["os"])
    act = str(plan["action"])
    hosts_only = bool(plan.get("hosts_only", False))
    prev = plan.get("preview_rules") or {}

    if target_os == "darwin" and act == "enable" and not hosts_only:
        ok_a, err_a = validate_macos_pf_syntax(str(prev.get("firewall_rules") or ""))
        if not ok_a:
            return {"ok": False, "error": f"PF anchor syntax validation failed: {err_a}", "plan": plan}
        if PF_CONF_PATH.is_file():
            existing_pf = PF_CONF_PATH.read_text(encoding="utf-8", errors="replace")
            merged_pf_check = merge_pf_conf_text(existing_pf, str(PF_ANCHOR_PATH))
            # pfctl -nf checks main conf; if anchor file doesn't exist yet on disk, validate syntax with temp path
            with tempfile.NamedTemporaryFile("w", suffix=".pf", delete=False, encoding="utf-8") as tf:
                tf.write(str(prev.get("firewall_rules") or ""))
                tmp_anc = tf.name
            try:
                ok_m, err_m = validate_macos_pf_syntax(merge_pf_conf_text(existing_pf, tmp_anc))
            finally:
                try:
                    os.unlink(tmp_anc)
                except OSError:
                    pass
            if not ok_m:
                return {"ok": False, "error": f"Merged pf.conf syntax validation failed: {err_m}", "plan": plan}
            del merged_pf_check

    if dry_run:
        return {"ok": True, "dry_run": True, "plan": plan}

    if target_os == "darwin":
        return _apply_macos(plan, state_dir=state_dir)
    if target_os == "linux":
        return _apply_linux(plan, state_dir=state_dir)
    return _apply_windows(plan, state_dir=state_dir)


def _apply_macos(plan: Dict[str, Any], *, state_dir: Optional[str] = None) -> Dict[str, Any]:
    act = str(plan["action"])
    hosts_only = bool(plan.get("hosts_only", False))
    hp = _hosts_path("darwin")
    existing_hosts = hp.read_text(encoding="utf-8", errors="replace") if hp.is_file() else ""
    existing_pf = PF_CONF_PATH.read_text(encoding="utf-8", errors="replace") if PF_CONF_PATH.is_file() else ""

    with tempfile.TemporaryDirectory(prefix="caprun-fw-") as td:
        os.chmod(td, 0o700)
        td_p = Path(td)
        if act == "enable":
            new_hosts = merge_hosts_text(existing_hosts, plan.get("domains") or ())
            staged_hosts = td_p / "hosts"
            staged_hosts.write_text(new_hosts, encoding="utf-8")
            if not Path(f"{hp}.caprun.bak").exists() and hp.is_file():
                rc, _, err = _run_sudo(["/bin/cp", "-p", str(hp), f"{hp}.caprun.bak"])
                if rc != 0:
                    return {"ok": False, "error": f"Failed to back up {hp}: {err.strip()}"}
            rc, _, err = _run_sudo(["/usr/bin/install", "-m", "0644", "-o", "root", "-g", "wheel", str(staged_hosts), str(hp)])
            if rc != 0:
                return {"ok": False, "error": f"Failed to update {hp}: {err.strip()}"}
            _run_sudo(["/usr/bin/dscacheutil", "-flushcache"])

            fw_active = False
            if not hosts_only:
                anchor_txt = str((plan.get("preview_rules") or {}).get("firewall_rules") or "")
                staged_anchor = td_p / "com.caprun.shield"
                staged_anchor.write_text(anchor_txt, encoding="utf-8")
                staged_pf = td_p / "pf.conf"
                staged_pf.write_text(merge_pf_conf_text(existing_pf, str(PF_ANCHOR_PATH)), encoding="utf-8")
                if not Path(f"{PF_CONF_PATH}.caprun.bak").exists() and PF_CONF_PATH.is_file():
                    rc, _, err = _run_sudo(["/bin/cp", "-p", str(PF_CONF_PATH), f"{PF_CONF_PATH}.caprun.bak"])
                    if rc != 0:
                        return {"ok": False, "error": f"Failed to back up {PF_CONF_PATH}: {err.strip()}"}
                rc, _, err = _run_sudo(
                    ["/usr/bin/install", "-m", "0644", "-o", "root", "-g", "wheel", str(staged_anchor), str(PF_ANCHOR_PATH)]
                )
                if rc != 0:
                    return {"ok": False, "error": f"Failed to install {PF_ANCHOR_PATH}: {err.strip()}"}
                rc, _, err = _run_sudo(
                    ["/usr/bin/install", "-m", "0644", "-o", "root", "-g", "wheel", str(staged_pf), str(PF_CONF_PATH)]
                )
                if rc != 0:
                    return {"ok": False, "error": f"Failed to update {PF_CONF_PATH}: {err.strip()}"}
                rc, _, err = _run_sudo(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-f", str(PF_ANCHOR_PATH)])
                if rc != 0:
                    return {"ok": False, "error": f"Failed to load PF anchor: {err.strip()}"}
                _run_sudo(["/sbin/pfctl", "-f", str(PF_CONF_PATH)])
                rc_e, out_e, err_e = _run_sudo(["/sbin/pfctl", "-E"])
                tok_m = re.search(r"Token\s*:\s*(\d+)", f"{out_e}\n{err_e}")
                if tok_m:
                    tp = _pf_token_file(state_dir)
                    tp.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    tp.write_text(tok_m.group(1) + "\n", encoding="utf-8")
                    _chmod_safe(tp, 0o600)
                if rc_e != 0 and "already enabled" not in f"{out_e}\n{err_e}".lower():
                    return {"ok": False, "error": f"pfctl -E failed: {(err_e or out_e).strip()}"}
                fw_active = True

            _save_fw_state(
                state_dir,
                {
                    "updated_at": time.time(),
                    "last_action": "enable",
                    "firewall_rules_active": fw_active,
                    "ips_count": len(plan.get("ips") or ()),
                    "mining_ports_blocked": bool(plan.get("block_mining_ports") and not hosts_only),
                },
            )
            return {"ok": True, "action": "enable", "hosts_updated": True, "firewall_active": fw_active}

        # disable
        clean_hosts = remove_hosts_block(existing_hosts)
        staged_hosts = td_p / "hosts"
        staged_hosts.write_text(clean_hosts, encoding="utf-8")
        rc, _, err = _run_sudo(["/usr/bin/install", "-m", "0644", "-o", "root", "-g", "wheel", str(staged_hosts), str(hp)])
        if rc != 0:
            return {"ok": False, "error": f"Failed to clean {hp}: {err.strip()}"}
        _run_sudo(["/usr/bin/dscacheutil", "-flushcache"])
        _run_sudo(["/sbin/pfctl", "-a", PF_ANCHOR_NAME, "-F", "all"])
        if PF_CONF_PATH.is_file() and PF_BEGIN in existing_pf:
            staged_pf = td_p / "pf.conf"
            staged_pf.write_text(remove_pf_conf_block(existing_pf), encoding="utf-8")
            _run_sudo(["/usr/bin/install", "-m", "0644", "-o", "root", "-g", "wheel", str(staged_pf), str(PF_CONF_PATH)])
            _run_sudo(["/sbin/pfctl", "-f", str(PF_CONF_PATH)])
        if PF_ANCHOR_PATH.exists():
            _run_sudo(["/bin/rm", "-f", str(PF_ANCHOR_PATH)])
        tp = _pf_token_file(state_dir)
        if tp.is_file():
            tok = tp.read_text(encoding="utf-8", errors="replace").strip()
            if tok.isdigit():
                _run_sudo(["/sbin/pfctl", "-X", tok])
            try:
                tp.unlink()
            except OSError:
                pass
        _save_fw_state(
            state_dir,
            {
                "updated_at": time.time(),
                "last_action": "disable",
                "firewall_rules_active": False,
                "ips_count": 0,
                "mining_ports_blocked": False,
            },
        )
        return {"ok": True, "action": "disable", "hosts_updated": True, "firewall_active": False}


def _apply_linux(plan: Dict[str, Any], *, state_dir: Optional[str] = None) -> Dict[str, Any]:
    act = str(plan["action"])
    hosts_only = bool(plan.get("hosts_only", False))
    hp = _hosts_path("linux")

    if act == "docker-lock":
        for cmd in build_linux_docker_lock_cmds(proxy_port=plan.get("proxy_port")):
            rc, _, err = _run_sudo(cmd)
            if rc != 0 and cmd[1] != "-N":
                return {"ok": False, "error": f"iptables failed ({' '.join(cmd)}): {err.strip()}"}
        return {"ok": True, "action": "docker-lock"}
    if act == "docker-unlock":
        for cmd in build_linux_docker_unlock_cmds():
            _run_sudo(cmd)
        return {"ok": True, "action": "docker-unlock"}

    existing_hosts = hp.read_text(encoding="utf-8", errors="replace") if hp.is_file() else ""
    with tempfile.TemporaryDirectory(prefix="caprun-fw-") as td:
        os.chmod(td, 0o700)
        td_p = Path(td)
        if act == "enable":
            staged_hosts = td_p / "hosts"
            staged_hosts.write_text(merge_hosts_text(existing_hosts, plan.get("domains") or ()), encoding="utf-8")
            if not Path(f"{hp}.caprun.bak").exists() and hp.is_file():
                _run_sudo(["cp", "-p", str(hp), f"{hp}.caprun.bak"])
            rc, _, err = _run_sudo(["install", "-m", "0644", str(staged_hosts), str(hp)])
            if rc != 0:
                return {"ok": False, "error": f"Failed to update {hp}: {err.strip()}"}
            fw_active = False
            if not hosts_only and shutil.which("nft"):
                staged_nft = td_p / "caprun-shield.nft"
                staged_nft.write_text(str((plan.get("preview_rules") or {}).get("firewall_rules") or ""), encoding="utf-8")
                _run_sudo(["mkdir", "-p", str(LINUX_NFT_PATH.parent)])
                rc, _, err = _run_sudo(["install", "-m", "0644", str(staged_nft), str(LINUX_NFT_PATH)])
                if rc != 0:
                    return {"ok": False, "error": f"Failed to install {LINUX_NFT_PATH}: {err.strip()}"}
                _run_sudo(["nft", "delete", "table", "inet", NFT_TABLE_NAME])
                rc, _, err = _run_sudo(["nft", "-f", str(LINUX_NFT_PATH)])
                if rc != 0:
                    return {"ok": False, "error": f"nft -f failed: {err.strip()}"}
                fw_active = True
            _save_fw_state(
                state_dir,
                {
                    "updated_at": time.time(),
                    "last_action": "enable",
                    "firewall_rules_active": fw_active,
                    "ips_count": len(plan.get("ips") or ()),
                    "mining_ports_blocked": bool(plan.get("block_mining_ports") and not hosts_only),
                },
            )
            return {"ok": True, "action": "enable", "hosts_updated": True, "firewall_active": fw_active}

        # disable
        staged_hosts = td_p / "hosts"
        staged_hosts.write_text(remove_hosts_block(existing_hosts), encoding="utf-8")
        rc, _, err = _run_sudo(["install", "-m", "0644", str(staged_hosts), str(hp)])
        if rc != 0:
            return {"ok": False, "error": f"Failed to clean {hp}: {err.strip()}"}
        if shutil.which("nft"):
            _run_sudo(["nft", "delete", "table", "inet", NFT_TABLE_NAME])
        if LINUX_NFT_PATH.exists():
            _run_sudo(["rm", "-f", str(LINUX_NFT_PATH)])
        _save_fw_state(
            state_dir,
            {
                "updated_at": time.time(),
                "last_action": "disable",
                "firewall_rules_active": False,
                "ips_count": 0,
                "mining_ports_blocked": False,
            },
        )
        return {"ok": True, "action": "disable", "hosts_updated": True, "firewall_active": False}


def _apply_windows(plan: Dict[str, Any], *, state_dir: Optional[str] = None) -> Dict[str, Any]:
    act = str(plan["action"])
    hp = _hosts_path("win32")
    ps_parts: List[str] = []
    if act in ("enable", "disable"):
        existing_hosts = hp.read_text(encoding="utf-8", errors="replace") if hp.is_file() else ""
        new_hosts = (
            merge_hosts_text(existing_hosts, plan.get("domains") or ())
            if act == "enable"
            else remove_hosts_block(existing_hosts)
        )
        fd_h, tmp_hosts = tempfile.mkstemp(prefix="caprun-hosts-", suffix=".txt")
        with os.fdopen(fd_h, "w", encoding="utf-8") as fh:
            fh.write(new_hosts)
        if act == "enable":
            ps_parts.append(
                f"if (!(Test-Path {_ps_quote(str(hp) + '.caprun.bak')})) {{ Copy-Item -LiteralPath {_ps_quote(str(hp))} -Destination {_ps_quote(str(hp) + '.caprun.bak')} }}"
            )
        ps_parts.append(f"Copy-Item -Force -LiteralPath {_ps_quote(tmp_hosts)} -Destination {_ps_quote(str(hp))}")
    fw_ps = str((plan.get("preview_rules") or {}).get("firewall_rules") or "")
    if fw_ps:
        ps_parts.append(fw_ps)
    ps_script = "\n".join(ps_parts) + "\n"
    fd_ps, tmp_ps = tempfile.mkstemp(prefix="caprun-fw-", suffix=".ps1")
    with os.fdopen(fd_ps, "w", encoding="utf-8") as fps:
        fps.write(ps_script)
    elevate_cmd = (
        f"$p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{_ps_quote(tmp_ps)}) "
        "-Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    )
    proc = subprocess.run(["powershell.exe", "-NoProfile", "-Command", elevate_cmd], capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or proc.stdout or f"UAC/PowerShell exit {proc.returncode}").strip()}
    if act in ("enable", "disable"):
        _save_fw_state(
            state_dir,
            {
                "updated_at": time.time(),
                "last_action": act,
                "firewall_rules_active": (act == "enable" and not bool(plan.get("hosts_only"))),
                "ips_count": len(plan.get("ips") or ()) if act == "enable" else 0,
                "mining_ports_blocked": bool(act == "enable" and plan.get("block_mining_ports") and not plan.get("hosts_only")),
            },
        )
    return {"ok": True, "action": act}
