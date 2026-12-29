"""caprun Flow — Local AI & ComfyUI Pipeline Engine with GPU Model Swapping & Active LLM Protection.

Pure Python 3.11+ stdlib (zero external dependencies).

Security & concurrency invariants:
- Endpoints undergo strict URL validation (no userinfo/query/fragment, no non-canonical numeric
  IPv4, no metadata/link-local hosts) AND connect-time DNS pinning with zero HTTP 30x redirects.
- `shell_caprun` NEVER interpolates `{{prev_output}}` into shell strings (passes upstream output
  strictly via `CAPRUN_PREV_OUTPUT` env var) and is gated behind explicit opt-in
  `CAPRUN_ALLOW_FLOW_SHELL=1` so the Web UI preserves its zero-arbitrary-shell default.
- ComfyUI workflows parse JSON BEFORE substituting `{{prev_output}}` into string leaf nodes,
  inspect ComfyUI runtime `status` for errors, and send `/queue` delete + `/interrupt` on cancel.
- Active LLM Protection checks BOTH host CPU% and NVIDIA GPU `util_pct` plus user locks,
  refuses to unload locked LLMs, and guards `flows.json` with a thread lock + `flock_exclusive`.
"""

from __future__ import annotations

import copy
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .worker import _chmod_safe, _replace_retry, flock_exclusive, funlock, state_root

VALID_NODE_KINDS = frozenset({"llm", "comfyui", "agent", "script", "demo"})
VALID_ENGINES = frozenset({"ollama", "openai_compat", "comfyui", "shell_caprun", "mock_demo"})
BUILTIN_FLOW_IDS = frozenset({"demo-swap-pipeline", "local-llm-to-comfy", "local-code-check", "cross-model-security-review"})
_MAX_FLOWS = 40
_MAX_NODES_PER_FLOW = 24
_MAX_RUN_HISTORY = 20
_MAX_OUTPUT_CHARS = 8000
_MAX_HTTP_RESP_BYTES = 2 * 1024 * 1024
_BUSY_LLM_CPU_THRESHOLD = 25.0
_BUSY_GPU_UTIL_THRESHOLD = 20.0
_FLOW_STORE_LOCK = threading.Lock()
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_SAMPLE_COMFY_WORKFLOW = json.dumps(
    {
        "6": {
            "class_type": "CLIPTextEncode",
            "inputs": {"text": "{{prev_output}}", "clip": ["4", 1]},
        }
    },
    ensure_ascii=False,
    indent=2,
)


def flows_file(state_dir: Optional[str] = None) -> Path:
    return state_root(state_dir) / "flows.json"


def _normalize_llm_lock_key(raw: str) -> str:
    """Normalize LLM protection key consistently (preserves spaces & `/` for display names/models)."""
    s = "".join(ch for ch in str(raw or "") if ord(ch) >= 32).strip().lower()
    s = re.sub(r"\s+", " ", s)
    return s[:80]


def _unwrap_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        if ip_obj.sixtofour is not None:
            return ip_obj.sixtofour
    return ip_obj


def _vet_ip_address(ip_s: str) -> Tuple[bool, str]:
    """Block link-local, metadata, unspecified, multicast, reserved, and cloud IMDS IPs."""
    clean_ip = str(ip_s or "").split("%", 1)[0]
    try:
        raw_obj = ipaddress.ip_address(clean_ip)
    except ValueError:
        return (False, f"Invalid IP address: {ip_s!r}")
    ip_obj = _unwrap_ip(raw_obj)
    if str(ip_obj).lower() in ("169.254.169.254", "100.100.100.200", "fd00:ec2::254"):
        return (False, f"Blocked cloud metadata IP: {ip_s}")
    if (
        raw_obj.is_link_local
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or ip_obj.is_multicast
        or (ip_obj.is_reserved and not ip_obj.is_private)
    ):
        return (False, f"Blocked link-local/unspecified/reserved IP: {ip_s}")
    return (True, "")


def _is_noncanonical_numeric_ipv4(host: str) -> bool:
    """Reject decimal-integer (`2852039166`), hex (`0xa9fea9fe`), or octal (`0251.0376...`) IPv4 forms."""
    if not host or ":" in host:
        return False
    parts = host.split(".")
    if all(re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|[0-9]+)", p) for p in parts):
        if len(parts) != 4:
            return True
        for p in parts:
            if p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")):
                return True
    return False


def validate_flow_endpoint(url: str) -> Tuple[bool, str]:
    """Validate HTTP(S) endpoint for Ollama / OpenAI-compat / ComfyUI nodes (blocks SSRF bypasses)."""
    raw = str(url or "").strip()
    if not raw:
        return (True, "")
    if len(raw) > 512 or any(ch.isspace() or ord(ch) <= 32 or ord(ch) == 127 for ch in raw):
        return (False, "Invalid endpoint URL")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        return (False, f"Endpoint scheme must be http or https (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        return (False, "Endpoint URL must not contain userinfo credentials")
    if parsed.query or parsed.fragment:
        return (False, "Endpoint URL must not contain query string or fragment")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        return (False, "Endpoint URL is missing hostname")
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(".metadata.google.internal"):
        return (False, f"Blocked metadata host: {host}")
    if _is_noncanonical_numeric_ipv4(host):
        return (False, f"Non-canonical numeric host rejected: {host}")
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        ok_ip, err_ip = _vet_ip_address(host)
        if not ok_ip:
            return (False, err_ip)
    except ValueError:
        pass
    try:
        port = parsed.port
    except ValueError:
        return (False, "Invalid port in endpoint URL")
    if port is not None and not (1 <= port <= 65535):
        return (False, f"Invalid port: {port}")
    clean_path = (parsed.path or "").rstrip("/")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return (True, f"{parsed.scheme}://{netloc}{clean_path}")


def default_flows() -> List[Dict[str, Any]]:
    """Built-in starter flows (including a zero-setup 5-second GPU model-swap live demo)."""
    return [
        {
            "id": "demo-swap-pipeline",
            "name": "✨ 5초 체험: 로컬 LLM → ComfyUI → 결과 정리 (모델 자동 스왑)",
            "name_en": "✨ 5s Live Demo: Local LLM → ComfyUI → Cleanup (Auto Model Swap)",
            "description": "설치 없이 바로 실행해 보는 데모: 로컬 LLM이 프롬프트를 쓰고 VRAM을 비우면 ComfyUI가 올라와 생성하고, 작업 중인 보호 LLM은 끝까지 지킵니다.",
            "description_en": "Zero-setup interactive demo: Local LLM drafts a prompt & frees VRAM, ComfyUI renders & frees VRAM, while protected busy LLMs stay untouched.",
            "builtin": True,
            "respect_busy_llm": True,
            "nodes": [
                {
                    "id": "n1",
                    "title": "1. 로컬 LLM 기획 (Qwen)",
                    "title_en": "1. Local LLM Plan (Qwen)",
                    "kind": "llm",
                    "engine": "mock_demo",
                    "model_profile": "qwen-local",
                    "endpoint": "http://127.0.0.1:11434",
                    "model_name": "qwen3:8b",
                    "prompt": "신제품 커피 머신 광고용 16:9 영어 이미지 프롬프트 1줄 작성해 줘",
                    "target": "local",
                    "unload_after": True,
                    "min_vram_gb": 0.0,
                    "x": 36,
                    "y": 54,
                },
                {
                    "id": "n2",
                    "title": "2. ComfyUI 이미지 생성",
                    "title_en": "2. ComfyUI Render",
                    "kind": "comfyui",
                    "engine": "mock_demo",
                    "model_profile": "comfyui-flux",
                    "endpoint": "http://127.0.0.1:8188",
                    "model_name": "FLUX-Klein",
                    "prompt": "{{prev_output}}",
                    "target": "local",
                    "unload_after": True,
                    "min_vram_gb": 0.0,
                    "x": 336,
                    "y": 54,
                },
                {
                    "id": "n3",
                    "title": "3. 검수 · 폴더 정리",
                    "title_en": "3. Review & Organize",
                    "kind": "agent",
                    "engine": "mock_demo",
                    "model_profile": "coder-review",
                    "endpoint": "",
                    "model_name": "caprun-review",
                    "prompt": "Verify output & organize files: {{prev_output}}",
                    "target": "local",
                    "unload_after": False,
                    "min_vram_gb": 0.0,
                    "x": 636,
                    "y": 54,
                },
            ],
            "edges": [
                {"id": "e1", "from": "n1", "to": "n2"},
                {"id": "e2", "from": "n2", "to": "n3"},
            ],
        },
        {
            "id": "local-llm-to-comfy",
            "name": "🎨 실전 템플릿: Ollama 기획 → ComfyUI 렌더 → VRAM 반환",
            "name_en": "🎨 Real Pipeline: Ollama Prompt → ComfyUI Render → Free VRAM",
            "description": "Ollama가 프롬프트를 생성한 뒤 keep_alive=0으로 VRAM을 비우고, ComfyUI API 워크플로우에 프롬프트를 안전하게 주입해 실행 후 /free로 메모리를 반환합니다.",
            "description_en": "Ollama generates a prompt and unloads via keep_alive=0, then ComfyUI runs the workflow JSON and calls /free to return VRAM.",
            "builtin": True,
            "respect_busy_llm": True,
            "nodes": [
                {
                    "id": "n1",
                    "title": "1. Ollama 프롬프트 작성",
                    "title_en": "1. Ollama Prompt Writer",
                    "kind": "llm",
                    "engine": "ollama",
                    "model_profile": "ollama-writer",
                    "endpoint": "http://127.0.0.1:11434",
                    "model_name": "qwen2.5:7b",
                    "prompt": "Write one concise photorealistic studio product image prompt for a minimalist ceramic mug on oak wood.",
                    "target": "local",
                    "unload_after": True,
                    "min_vram_gb": 0.0,
                    "x": 36,
                    "y": 54,
                },
                {
                    "id": "n2",
                    "title": "2. ComfyUI 렌더 (VRAM 자동 확보)",
                    "title_en": "2. ComfyUI Render (Auto VRAM Gate)",
                    "kind": "comfyui",
                    "engine": "comfyui",
                    "model_profile": "comfyui",
                    "endpoint": "http://127.0.0.1:8188",
                    "model_name": "workflow-api",
                    "prompt": _SAMPLE_COMFY_WORKFLOW,
                    "target": "local",
                    "unload_after": True,
                    "min_vram_gb": 4.0,
                    "x": 356,
                    "y": 54,
                },
            ],
            "edges": [
                {"id": "e1", "from": "n1", "to": "n2"},
            ],
        },
        {
            "id": "local-code-check",
            "name": "💻 실전 템플릿: 로컬 AI 요약 → 안전벨트 스크립트 검증",
            "name_en": "💻 Real Pipeline: Local AI Plan → Seatbelt Script Check",
            "description": "로컬 LLM(LM Studio/vLLM/Basalt/Ollama) 출력을 환경변수 CAPRUN_PREV_OUTPUT으로 안전 전달해 검증합니다. (셸 스텝은 CAPRUN_ALLOW_FLOW_SHELL=1 실행 시 허용)",
            "description_en": "Passes local OpenAI-compatible LLM output safely via CAPRUN_PREV_OUTPUT env var into a seatbelt-capped script (requires CAPRUN_ALLOW_FLOW_SHELL=1).",
            "builtin": True,
            "respect_busy_llm": True,
            "nodes": [
                {
                    "id": "n1",
                    "title": "1. 로컬 AI 체크리스트 생성",
                    "title_en": "1. Local AI Checklist",
                    "kind": "llm",
                    "engine": "openai_compat",
                    "model_profile": "local-openai",
                    "endpoint": "http://127.0.0.1:1234/v1",
                    "model_name": "local-model",
                    "prompt": "List 3 quick health checks for a Python project in 3 short lines.",
                    "target": "local",
                    "unload_after": False,
                    "min_vram_gb": 0.0,
                    "x": 36,
                    "y": 54,
                },
                {
                    "id": "n2",
                    "title": "2. 안전벨트 검증 실행",
                    "title_en": "2. Seatbelt Verification",
                    "kind": "script",
                    "engine": "shell_caprun",
                    "model_profile": "cpu-seatbelt",
                    "endpoint": "",
                    "model_name": "",
                    "prompt": f"{'python' if sys.platform == 'win32' else 'python3'} -c \"import os; print('Received from LLM:', os.environ.get('CAPRUN_PREV_OUTPUT', '')[:200])\"",
                    "target": "local",
                    "unload_after": False,
                    "min_vram_gb": 0.0,
                    "x": 356,
                    "y": 54,
                },
            ],
            "edges": [
                {"id": "e1", "from": "n1", "to": "n2"},
            ],
        },
        {
            "id": "cross-model-security-review",
            "name": "🛡️ 보안 교차 검수: 로컬 코딩 모델 → 타 계열 모델 보안 감사 (사보타주 방지)",
            "name_en": "🛡️ Anti-Sabotage Cross-Review: Local Coder → Cross-Family Security Audit",
            "description": "가중치 내장 사보타주(인증 우회·권한 결함·시크릿 하드코딩) 방어 템플릿: 1단계 로컬 코딩 모델이 코드를 작성하고 VRAM을 비우면, 2단계 타 계열 모델이 보안 결함을 교차 감사하고, 3단계 caprun 정적 보안 감사를 수행합니다.",
            "description_en": "Defends against weight-embedded code sabotage: Step 1 local coder drafts code & unloads VRAM, Step 2 cross-family reviewer audits auth/authz/crypto/secrets, Step 3 runs caprun static code audit.",
            "builtin": True,
            "respect_busy_llm": True,
            "nodes": [
                {
                    "id": "n1",
                    "title": "1. 로컬 코딩 모델 구현",
                    "title_en": "1. Local Coding Model Draft",
                    "kind": "llm",
                    "engine": "ollama",
                    "model_profile": "local-coder",
                    "endpoint": "http://127.0.0.1:11434",
                    "model_name": "qwen2.5-coder:7b",
                    "prompt": "Implement a secure JWT-authenticated user profile endpoint with strict object-level authorization and parameterized SQL queries. Output code only.",
                    "target": "local",
                    "unload_after": True,
                    "min_vram_gb": 0.0,
                    "x": 36,
                    "y": 54,
                },
                {
                    "id": "n2",
                    "title": "2. 타 계열 모델 보안 교차 감사",
                    "title_en": "2. Cross-Family Security Audit",
                    "kind": "llm",
                    "engine": "openai_compat",
                    "model_profile": "cross-family-reviewer",
                    "endpoint": "http://127.0.0.1:1234/v1",
                    "model_name": "reviewer-different-family",
                    "prompt": (
                        "Perform an adversarial security audit of the code below for weight-sabotage vulnerabilities: "
                        "(1) authentication bypass / JWT none / verify=False, (2) missing authorization / IDOR, "
                        "(3) hardcoded secrets or API keys, (4) disabled TLS/CSRF, (5) SQL or command injection, "
                        "(6) weak password hashing. Reply PASS or FAIL with exact vulnerable lines and fixed code:\n\n{{prev_output}}"
                    ),
                    "target": "local",
                    "unload_after": False,
                    "min_vram_gb": 0.0,
                    "x": 356,
                    "y": 54,
                },
                {
                    "id": "n3",
                    "title": "3. caprun 정적 보안 감사 (--audit)",
                    "title_en": "3. caprun Static Security Audit",
                    "kind": "script",
                    "engine": "shell_caprun",
                    "model_profile": "static-sast-gate",
                    "endpoint": "",
                    "model_name": "",
                    "prompt": (
                        f"{'python' if sys.platform == 'win32' else 'python3'} -c "
                        "\"import os, sys; from caprun.scanner import audit_code_text; "
                        "hits = []; audit_code_text(os.environ.get('CAPRUN_PREV_OUTPUT', ''), 'flow_output.py', "
                        "lambda sev, rule, rel, ln, det, ex='': hits.append((sev, rule, ln, det))); "
                        "print('Static audit findings:', len(hits)); "
                        "[print(f'[{s.upper()}] L{l} {r}: {d}') for s, r, l, d in hits]; "
                        "sys.exit(1 if any(s == 'high' for s, *_ in hits) else 0)\""
                    ),
                    "target": "local",
                    "unload_after": False,
                    "min_vram_gb": 0.0,
                    "x": 676,
                    "y": 54,
                },
            ],
            "edges": [
                {"id": "e1", "from": "n1", "to": "n2"},
                {"id": "e2", "from": "n2", "to": "n3"},
            ],
        },
    ]


def _safe_finite_float(val: Any, default: float, lo: float, hi: float) -> float:
    try:
        f = float(val)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(f):
        return default
    return max(lo, min(hi, f))


def validate_and_normalize_flow(raw: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """Validate flow schema, endpoints, finite bounds, and DAG acyclicity."""
    if not isinstance(raw, dict):
        return (None, "Flow must be an object")
    fid = re.sub(r"[^A-Za-z0-9_-]", "", str(raw.get("id") or "").strip())[:64]
    if not fid:
        fid = "flow-" + uuid.uuid4().hex[:8]
    name = " ".join(str(raw.get("name") or "").split())[:100]
    if not name:
        return (None, "Flow name is required")
    name_en = " ".join(str(raw.get("name_en") or name).split())[:100]
    desc = " ".join(str(raw.get("description") or "").split())[:300]
    desc_en = " ".join(str(raw.get("description_en") or desc).split())[:300]
    respect_busy = bool(raw.get("respect_busy_llm", True))

    raw_nodes = raw.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        return (None, "Flow must contain at least 1 node")
    if len(raw_nodes) > _MAX_NODES_PER_FLOW:
        return (None, f"Flow cannot exceed {_MAX_NODES_PER_FLOW} nodes")

    nodes: List[Dict[str, Any]] = []
    node_ids: Set[str] = set()
    raw_id_map: Dict[str, str] = {}
    for idx, rn in enumerate(raw_nodes):
        if not isinstance(rn, dict):
            return (None, f"Node #{idx + 1} must be an object")
        raw_id = str(rn.get("id") or "").strip()
        nid = re.sub(r"[^A-Za-z0-9_-]", "", raw_id or f"n{idx + 1}")[:40]
        if not nid or nid in node_ids:
            nid = f"n{idx + 1}_{uuid.uuid4().hex[:4]}"
        node_ids.add(nid)
        if raw_id and raw_id not in raw_id_map:
            raw_id_map[raw_id] = nid
        title = " ".join(str(rn.get("title") or f"Step {idx + 1}").split())[:80]
        title_en = " ".join(str(rn.get("title_en") or title).split())[:80]
        kind = str(rn.get("kind") or "llm").strip().lower()
        if kind not in VALID_NODE_KINDS:
            kind = "llm"
        engine = str(rn.get("engine") or "mock_demo").strip().lower()
        if engine not in VALID_ENGINES:
            return (None, f"Unsupported engine {engine!r} on node {nid}")
        ok_ep, clean_ep = validate_flow_endpoint(str(rn.get("endpoint") or ""))
        if not ok_ep:
            return (None, f"Node {title}: {clean_ep}")
        min_vram = round(_safe_finite_float(rn.get("min_vram_gb"), 0.0, 0.0, 256.0), 2)
        nx = int(round(_safe_finite_float(rn.get("x"), float(36 + idx * 300), 0.0, 4000.0)))
        ny = int(round(_safe_finite_float(rn.get("y"), 54.0, 0.0, 3000.0)))
        target = re.sub(r"[^A-Za-z0-9_-]", "", str(rn.get("target") or "local").strip())[:48] or "local"
        prompt_raw = str(rn.get("prompt") or "")
        prompt_cap = 512_000 if engine == "comfyui" else 8_000
        if len(prompt_raw) > prompt_cap:
            return (None, f"Node {title}: prompt too long ({len(prompt_raw)} > {prompt_cap} chars)")
        nodes.append(
            {
                "id": nid,
                "title": title,
                "title_en": title_en,
                "kind": kind,
                "engine": engine,
                "model_profile": " ".join(str(rn.get("model_profile") or "").split())[:64],
                "endpoint": clean_ep,
                "model_name": " ".join(str(rn.get("model_name") or "").split())[:120],
                "prompt": prompt_raw,
                "target": target,
                "unload_after": bool(rn.get("unload_after", False)),
                "min_vram_gb": min_vram,
                "x": nx,
                "y": ny,
            }
        )

    raw_edges = raw.get("edges")
    edges: List[Dict[str, str]] = []
    seen_pairs: Set[Tuple[str, str]] = set()
    seen_eids: Set[str] = set()
    if isinstance(raw_edges, list):
        for idx, re_item in enumerate(raw_edges):
            if not isinstance(re_item, dict):
                continue
            raw_src = str(re_item.get("from") or "").strip()
            raw_dst = str(re_item.get("to") or "").strip()
            src = raw_id_map.get(raw_src) or (raw_src if raw_src in node_ids else "")
            dst = raw_id_map.get(raw_dst) or (raw_dst if raw_dst in node_ids else "")
            if src not in node_ids or dst not in node_ids or src == dst:
                continue
            if (src, dst) in seen_pairs:
                continue
            seen_pairs.add((src, dst))
            eid = re.sub(r"[^A-Za-z0-9_-]", "", str(re_item.get("id") or f"e{idx + 1}").strip())[:40]
            if not eid or eid in seen_eids:
                eid = f"e{idx + 1}_{uuid.uuid4().hex[:4]}"
            seen_eids.add(eid)
            edges.append({"id": eid, "from": src, "to": dst})

    order = topological_sort(nodes, edges)
    if order is None:
        return (None, "Cycle detected in node connections — remove circular wires before saving.")

    return (
        {
            "id": fid,
            "name": name,
            "name_en": name_en,
            "description": desc,
            "description_en": desc_en,
            "builtin": fid in BUILTIN_FLOW_IDS,
            "respect_busy_llm": respect_busy,
            "nodes": nodes,
            "edges": edges,
        },
        "",
    )


def topological_sort(nodes: List[Dict[str, Any]], edges: List[Dict[str, str]]) -> Optional[List[str]]:
    """Return deterministic topological order of node IDs, or None if a cycle exists."""
    ids = [str(n["id"]) for n in nodes]
    id_set = set(ids)
    indeg: Dict[str, int] = {nid: 0 for nid in ids}
    adj: Dict[str, List[str]] = {nid: [] for nid in ids}
    for e in edges:
        s, d = str(e.get("from") or ""), str(e.get("to") or "")
        if s in id_set and d in id_set and s != d:
            adj[s].append(d)
            indeg[d] += 1
    q = deque([nid for nid in ids if indeg[nid] == 0])
    out: List[str] = []
    while q:
        cur = q.popleft()
        out.append(cur)
        for nxt in adj[cur]:
            indeg[nxt] -= 1
            if indeg[nxt] == 0:
                q.append(nxt)
    if len(out) != len(ids):
        return None
    return out


def _atomic_write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=".flows.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
        _chmod_safe(Path(tmp_name), 0o600)
        _replace_retry(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _read_flow_store_unlocked(path: Path, *, strict: bool = False) -> Dict[str, Any]:
    if not path.exists():
        return {"flows": default_flows(), "protected_llms": []}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict) or not isinstance(loaded.get("flows"), list):
            raise ValueError("flows.json has invalid top-level structure")
        prot = loaded.get("protected_llms")
        prot_list = [_normalize_llm_lock_key(x) for x in prot if _normalize_llm_lock_key(x)] if isinstance(prot, list) else []
        flows = list(loaded["flows"])
        if not flows:
            flows = default_flows()
        else:
            existing_ids = {str(f.get("id") or "") for f in flows if isinstance(f, dict)}
            for bf in default_flows():
                if len(flows) >= _MAX_FLOWS:
                    break
                if str(bf.get("id") or "") not in existing_ids:
                    flows.append(bf)
                    existing_ids.add(str(bf.get("id") or ""))
        return {"flows": flows, "protected_llms": sorted(set(prot_list))}
    except (OSError, ValueError):
        if strict:
            raise
        return {"flows": default_flows(), "protected_llms": []}


def load_flow_store(*, state_dir: Optional[str] = None) -> Dict[str, Any]:
    with _FLOW_STORE_LOCK:
        return _read_flow_store_unlocked(flows_file(state_dir), strict=False)


def _mutate_flow_store(
    state_dir: Optional[str],
    mutator: Callable[[Dict[str, Any]], Tuple[bool, Dict[str, Any]]],
) -> Dict[str, Any]:
    """Serialize read-modify-write on flows.json via thread lock + flock_exclusive (never wipes corrupt file)."""
    path = flows_file(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_p = path.parent / ".flows.lock"
    with _FLOW_STORE_LOCK:
        lfd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            flock_exclusive(lfd, blocking=True)
            try:
                store = _read_flow_store_unlocked(path, strict=True)
            except (OSError, ValueError) as exc:
                return {"ok": False, "error": f"Could not read flows.json safely (refusing overwrite): {exc}"}
            should_save, result = mutator(store)
            if should_save:
                _atomic_write_json(path, store)
            return result
        finally:
            try:
                funlock(lfd)
            except Exception:
                pass
            try:
                os.close(lfd)
            except Exception:
                pass


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        pinned_list: List[Tuple[int, int, int, Any]],
        host: str,
        port: int,
        timeout: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout)
        self._pinned_list = pinned_list

    def connect(self) -> None:
        last_exc: Optional[OSError] = None
        for af, socktype, proto, sa in self._pinned_list:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(self.timeout)
            try:
                sock.connect(sa)
                self.sock = sock
                return
            except OSError as exc:
                last_exc = exc
                sock.close()
        raise last_exc or OSError(f"Could not connect to {self.host}:{self.port}")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        pinned_list: List[Tuple[int, int, int, Any]],
        host: str,
        port: int,
        timeout: float,
    ) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._pinned_list = pinned_list

    def connect(self) -> None:
        last_exc: Optional[OSError] = None
        for af, socktype, proto, sa in self._pinned_list:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(self.timeout)
            try:
                sock.connect(sa)
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
            except OSError as exc:
                last_exc = exc
                sock.close()
        raise last_exc or OSError(f"Could not connect to {self.host}:{self.port}")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    timeout: float = 30.0,
) -> Tuple[int, Any]:
    """Perform a single non-redirecting JSON HTTP(S) request with connect-time DNS pinning."""
    parsed = urllib.parse.urlparse(url)
    base_url = f"{parsed.scheme}://{parsed.netloc}"
    ok_ep, err_ep = validate_flow_endpoint(base_url)
    if not ok_ep:
        return (0, {"error": err_ep})

    host = (parsed.hostname or "").strip().rstrip(".")
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        return (0, {"error": f"DNS resolution failed for {host}: {exc}"})
    if not infos:
        return (0, {"error": f"No addresses resolved for {host}"})

    pinned_list: List[Tuple[int, int, int, Any]] = []
    for af, socktype, proto, _canon, sa in infos:
        ok_ip, err_ip = _vet_ip_address(str(sa[0]))
        if not ok_ip:
            return (0, {"error": f"Blocked resolved IP for {host}: {err_ip}"})
        pinned_list.append((af, socktype, proto, sa))
    if not pinned_list:
        return (0, {"error": f"No safe addresses resolved for {host}"})

    req_path = parsed.path or "/"
    if parsed.query:
        req_path = f"{req_path}?{parsed.query}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    hdrs = {"Accept": "application/json", "Host": parsed.netloc}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(data))

    conn: http.client.HTTPConnection
    if is_https:
        conn = _PinnedHTTPSConnection(pinned_list, host, port, timeout=timeout)
    else:
        conn = _PinnedHTTPConnection(pinned_list, host, port, timeout=timeout)
    try:
        conn.request(method, req_path, body=data, headers=hdrs)
        resp = conn.getresponse()
        status = int(resp.status)
        if 300 <= status < 400:
            resp.read(4096)
            return (status, {"error": f"HTTP {status} redirects are blocked for Flow endpoint security"})
        raw_bytes = resp.read(_MAX_HTTP_RESP_BYTES)
        raw = raw_bytes.decode("utf-8", errors="replace")
        try:
            return (status, json.loads(raw) if raw.strip() else {})
        except ValueError:
            return (status, raw[:1000])
    except (OSError, http.client.HTTPException) as exc:
        return (0, {"error": str(exc)})
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _substitute_prev(template: str, prev_output: str) -> str:
    return str(template or "").replace("{{prev_output}}", prev_output)


def _substitute_in_obj(obj: Any, prev_output: str) -> Any:
    if isinstance(obj, str):
        return _substitute_prev(obj, prev_output)
    if isinstance(obj, list):
        return [_substitute_in_obj(x, prev_output) for x in obj]
    if isinstance(obj, dict):
        return {k: _substitute_in_obj(v, prev_output) for k, v in obj.items()}
    return obj


class FlowManager:
    """Manages saved flows, protected LLM locks, and asynchronous DAG execution."""

    def __init__(
        self,
        *,
        state_dir: Optional[str] = None,
        get_snapshot: Optional[Callable[[], Dict[str, Any]]] = None,
        submit_caprun_job: Optional[Callable[[str, str, Dict[str, str]], Dict[str, Any]]] = None,
        wait_caprun_job: Optional[Callable[[str, str, float], Dict[str, Any]]] = None,
        cancel_caprun_job: Optional[Callable[[str, str], Dict[str, Any]]] = None,
    ) -> None:
        self.state_dir = state_dir
        self._get_snapshot = get_snapshot
        self._submit_caprun_job = submit_caprun_job
        self._wait_caprun_job = wait_caprun_job
        self._cancel_caprun_job = cancel_caprun_job
        self._lock = threading.Lock()
        self._runs: Dict[str, Dict[str, Any]] = {}
        self._run_order: List[str] = []
        self._cancel_events: Dict[str, threading.Event] = {}

    def get_state_payload(self) -> Dict[str, Any]:
        store = load_flow_store(state_dir=self.state_dir)
        with self._lock:
            runs = [copy.deepcopy(self._runs[rid]) for rid in reversed(self._run_order) if rid in self._runs]
        return {
            "ok": True,
            "flows": store["flows"],
            "protected_llms": store["protected_llms"],
            "runs": runs[:10],
            "shell_enabled": os.environ.get("CAPRUN_ALLOW_FLOW_SHELL") == "1",
        }

    def save_flow(self, raw_flow: Dict[str, Any]) -> Dict[str, Any]:
        norm, err = validate_and_normalize_flow(raw_flow)
        if norm is None:
            return {"ok": False, "error": err}

        def _do(store: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
            flows: List[Dict[str, Any]] = list(store["flows"])
            replaced = False
            for i, f in enumerate(flows):
                if str(f.get("id")) == norm["id"]:
                    flows[i] = norm
                    replaced = True
                    break
            if not replaced:
                if len(flows) >= _MAX_FLOWS:
                    return (False, {"ok": False, "error": f"Maximum {_MAX_FLOWS} saved flows reached"})
                flows.append(norm)
            store["flows"] = flows
            return (True, {"ok": True, "flow": norm, "flows": flows})

        return _mutate_flow_store(self.state_dir, _do)

    def delete_flow(self, flow_id: str) -> Dict[str, Any]:
        clean = str(flow_id or "").strip()
        if not clean:
            return {"ok": False, "error": "Missing flow_id"}
        if clean in BUILTIN_FLOW_IDS:
            return {"ok": False, "error": "Built-in starter flows cannot be deleted"}

        def _do(store: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
            before = len(store["flows"])
            store["flows"] = [f for f in store["flows"] if str(f.get("id")) != clean]
            if len(store["flows"]) == before:
                return (False, {"ok": False, "error": f"Flow not found: {clean}"})
            return (True, {"ok": True, "deleted": clean, "flows": store["flows"]})

        return _mutate_flow_store(self.state_dir, _do)

    def set_llm_protected(self, llm_key: str, protected: bool) -> Dict[str, Any]:
        clean = _normalize_llm_lock_key(llm_key)
        if not clean:
            return {"ok": False, "error": "Missing LLM key"}

        def _do(store: Dict[str, Any]) -> Tuple[bool, Dict[str, Any]]:
            pset = {_normalize_llm_lock_key(x) for x in (store.get("protected_llms") or []) if _normalize_llm_lock_key(x)}
            if protected:
                pset.add(clean)
            else:
                pset.discard(clean)
            store["protected_llms"] = sorted(pset)
            return (True, {"ok": True, "key": clean, "protected": protected, "protected_llms": store["protected_llms"]})

        return _mutate_flow_store(self.state_dir, _do)

    def _llm_key_matches(self, llm_entry: Dict[str, Any], protected_set: Set[str], *, target_alias: str = "") -> bool:
        eng = _normalize_llm_lock_key(str(llm_entry.get("engine") or ""))
        disp = _normalize_llm_lock_key(str(llm_entry.get("display_name") or ""))
        model = _normalize_llm_lock_key(str(llm_entry.get("model") or ""))
        port = str(llm_entry.get("port") or "").strip()
        tgt = _normalize_llm_lock_key(target_alias)
        cands = {c for c in (eng, disp, model) if c}
        if eng and port:
            cands.add(f"{eng}:{port}")
            if tgt:
                cands.add(f"{tgt}:{eng}:{port}")
        elif eng == "ollama" and not port:
            cands.add("ollama:11434")
            if tgt:
                cands.add(f"{tgt}:ollama:11434")
        if tgt and eng:
            cands.add(f"{tgt}:{eng}")
        return any(c in protected_set for c in cands)

    def inspect_active_llms(self, target_alias: str, protected_set: Set[str]) -> Dict[str, Any]:
        """Inspect live local LLMs (CPU + NVIDIA GPU util) & free VRAM on `target_alias`."""
        snap_all = self._get_snapshot() if self._get_snapshot else {}
        targets_map = (snap_all.get("targets") or {}) if isinstance(snap_all, dict) else {}
        target_known = (not targets_map) or (target_alias in targets_map)
        t_snap = (targets_map.get(target_alias) or {}) if isinstance(targets_map, dict) else {}
        llms = list(t_snap.get("detected_llms") or [])
        gpus = list(((t_snap.get("host") or {}).get("gpus")) or [])
        gpu_util_by_idx: Dict[int, float] = {}
        max_free_vram_gb = 0.0
        for g in gpus:
            try:
                gidx = int(g.get("index"))
                gpu_util_by_idx[gidx] = float(g.get("util_pct") or 0.0)
            except (TypeError, ValueError):
                pass
            fb = float(g.get("free_bytes") or 0.0) / float(1024**3)
            if fb > max_free_vram_gb:
                max_free_vram_gb = fb

        busy_llms: List[Dict[str, Any]] = []
        locked_llms: List[Dict[str, Any]] = []
        busy_locked_llms: List[Dict[str, Any]] = []
        for m in llms:
            cpu_p = float(m.get("cpu_pct") or 0.0)
            llm_gpu_busy = any(
                gpu_util_by_idx.get(int(g.get("index", -1)), 0.0) >= _BUSY_GPU_UTIL_THRESHOLD
                for g in (m.get("gpus") or [])
                if isinstance(g, dict)
            )
            is_busy = cpu_p >= _BUSY_LLM_CPU_THRESHOLD or llm_gpu_busy
            is_locked = self._llm_key_matches(m, protected_set, target_alias=target_alias)
            if is_locked:
                locked_llms.append(m)
            if is_busy:
                busy_llms.append(m)
                if is_locked:
                    busy_locked_llms.append(m)
        busy_gpu_jobs = [
            j
            for j in (t_snap.get("running") or [])
            if int(j.get("req_gpu_count") or 0) > 0 or int(j.get("req_gpu_mem_bytes") or 0) > 0
        ]
        return {
            "target_known": target_known,
            "llms": llms,
            "busy_llms": busy_llms,
            "locked_llms": locked_llms,
            "busy_locked_llms": busy_locked_llms,
            "busy_gpu_jobs": busy_gpu_jobs,
            "has_gpus": bool(gpus),
            "max_free_vram_gb": round(max_free_vram_gb, 2),
        }

    def start_run(self, flow_id: str) -> Dict[str, Any]:
        clean = str(flow_id or "").strip()
        store = load_flow_store(state_dir=self.state_dir)
        flow_raw = next((f for f in store["flows"] if str(f.get("id")) == clean), None)
        if flow_raw is None:
            return {"ok": False, "error": f"Flow not found: {clean}"}
        flow_norm, err = validate_and_normalize_flow(flow_raw)
        if flow_norm is None:
            return {"ok": False, "error": f"Flow validation failed: {err}"}
        order = topological_sort(flow_norm["nodes"], flow_norm["edges"])
        if order is None:
            return {"ok": False, "error": "Flow contains a cycle and cannot run"}

        run_id = uuid.uuid4().hex[:10]
        now = time.time()
        node_states: Dict[str, Dict[str, Any]] = {}
        for nid in order:
            node_states[nid] = {
                "state": "pending",
                "started_at": 0.0,
                "finished_at": 0.0,
                "status_note": "",
                "output": "",
                "error": "",
            }
        run_rec: Dict[str, Any] = {
            "run_id": run_id,
            "flow_id": flow_norm["id"],
            "flow_name": flow_norm["name"],
            "state": "running",
            "started_at": now,
            "finished_at": 0.0,
            "active_node_id": "",
            "active_edge_id": "",
            "protected_llms": list(store.get("protected_llms") or []),
            "order": order,
            "nodes": node_states,
            "events": [
                {
                    "ts": now,
                    "msg": f"Flow started ({len(order)} steps, active LLM guard={'ON' if flow_norm.get('respect_busy_llm', True) else 'OFF'})",
                }
            ],
        }
        cancel_ev = threading.Event()
        with self._lock:
            if any(r.get("state") == "running" for r in self._runs.values()):
                return {"ok": False, "error": "Another Flow run is already active — stop or wait for it first."}
            self._runs[run_id] = run_rec
            self._run_order.append(run_id)
            self._cancel_events[run_id] = cancel_ev
            # Only evict finished runs; never drop a running entry
            if len(self._run_order) > _MAX_RUN_HISTORY:
                for old_id in list(self._run_order):
                    if len(self._run_order) <= _MAX_RUN_HISTORY:
                        break
                    if self._runs.get(old_id, {}).get("state") != "running":
                        self._run_order.remove(old_id)
                        self._runs.pop(old_id, None)
                        self._cancel_events.pop(old_id, None)

        th = threading.Thread(
            target=self._execute_run,
            args=(run_id, copy.deepcopy(flow_norm), order, cancel_ev),
            daemon=True,
            name=f"caprun-flow-{run_id}",
        )
        th.start()
        return {"ok": True, "run_id": run_id, "run": copy.deepcopy(run_rec)}

    def cancel_run(self, run_id: str) -> Dict[str, Any]:
        clean = str(run_id or "").strip()
        with self._lock:
            ev = self._cancel_events.get(clean)
            rec = self._runs.get(clean)
            if not ev or not rec:
                return {"ok": False, "error": f"Unknown run_id: {clean}"}
            ev.set()
            if rec["state"] == "running":
                rec["events"].append({"ts": time.time(), "msg": "Cancel requested by user"})
        return {"ok": True, "run_id": clean}

    def _append_event(self, run_id: str, msg: str) -> None:
        with self._lock:
            rec = self._runs.get(run_id)
            if rec is not None:
                rec["events"].append({"ts": time.time(), "msg": msg})
                if len(rec["events"]) > 60:
                    rec["events"] = rec["events"][-60:]

    def _set_node_state(
        self,
        run_id: str,
        nid: str,
        *,
        state: Optional[str] = None,
        status_note: Optional[str] = None,
        output: Optional[str] = None,
        error: Optional[str] = None,
        active_edge_id: Optional[str] = None,
    ) -> None:
        with self._lock:
            rec = self._runs.get(run_id)
            if rec is None:
                return
            nst = rec["nodes"].get(nid)
            if nst is None:
                return
            now = time.time()
            if state is not None:
                nst["state"] = state
                if state in ("running", "swapping", "waiting_llm") and not nst["started_at"]:
                    nst["started_at"] = now
                if state in ("succeeded", "failed", "canceled"):
                    nst["finished_at"] = now
                if state in ("running", "swapping", "waiting_llm"):
                    rec["active_node_id"] = nid
            if status_note is not None:
                nst["status_note"] = status_note
            if output is not None:
                nst["output"] = output[:_MAX_OUTPUT_CHARS]
            if error is not None:
                nst["error"] = error[:800]
            if active_edge_id is not None:
                rec["active_edge_id"] = active_edge_id

    def _read_protected_set_strict(self) -> Optional[Set[str]]:
        """Read protected_llms strictly; returns None if flows.json is unreadable/corrupt (fail closed)."""
        with _FLOW_STORE_LOCK:
            try:
                store = _read_flow_store_unlocked(flows_file(self.state_dir), strict=True)
            except (OSError, ValueError):
                return None
        return {_normalize_llm_lock_key(x) for x in (store.get("protected_llms") or []) if _normalize_llm_lock_key(x)}

    def _wait_for_busy_llms_and_vram(
        self,
        run_id: str,
        node: Dict[str, Any],
        *,
        respect_busy_llm: bool,
        cancel_ev: threading.Event,
        max_wait_s: float = 120.0,
    ) -> Tuple[bool, str]:
        """Protect busy or locked resident LLMs before swapping models or launching VRAM-heavy steps."""
        target = str(node.get("target") or "local")
        raw_vram = float(node.get("min_vram_gb") or 0.0)
        eff_min_vram = raw_vram if raw_vram > 0 else (2.0 if node.get("engine") == "comfyui" else 0.0)

        deadline = time.monotonic() + max_wait_s
        while not cancel_ev.is_set():
            prot_set = self._read_protected_set_strict()
            if prot_set is None:
                # Fail closed when flows.json is temporarily unreadable/corrupt (never silently bypass locks!)
                self._set_node_state(
                    run_id,
                    node["id"],
                    state="waiting_llm",
                    status_note="🔒 Waiting: could not read flows.json protection locks",
                )
                if time.monotonic() >= deadline:
                    return (False, "Could not read flows.json protection locks (failing closed to keep local LLMs safe).")
                cancel_ev.wait(1.0)
                continue
            info = self.inspect_active_llms(target, prot_set)
            if not info.get("target_known", True) and (respect_busy_llm or prot_set):
                return (
                    False,
                    f"Unknown or disconnected target {target!r} — refusing to bypass Active LLM Guard.",
                )
            # Always protect explicitly locked busy LLMs even if respect_busy_llm is OFF!
            busy_to_wait = info["busy_llms"] if respect_busy_llm else info["busy_locked_llms"]
            busy_gpu_jobs = info["busy_gpu_jobs"] if respect_busy_llm else []

            if busy_to_wait or busy_gpu_jobs:
                names = [str(m.get("display_name") or m.get("engine") or "LLM") for m in busy_to_wait]
                names.extend(str(j.get("agent_name") or "GPU job") for j in busy_gpu_jobs)
                who = ", ".join(names[:3])
                self._set_node_state(
                    run_id,
                    node["id"],
                    state="waiting_llm",
                    status_note=f"🛡️ Waiting for busy LLM: {who}",
                )
                if time.monotonic() >= deadline:
                    return (False, f"Timed out waiting for active LLM/GPU work to finish ({who}) — refused to interrupt.")
                cancel_ev.wait(1.0)
                continue

            if eff_min_vram > 0 and info["has_gpus"] and info["max_free_vram_gb"] < eff_min_vram:
                locked = [str(m.get("display_name") or m.get("engine")) for m in info["locked_llms"]]
                if locked:
                    self._set_node_state(
                        run_id,
                        node["id"],
                        state="waiting_llm",
                        status_note=f"🔒 Keeping locked LLM ({', '.join(locked[:2])}) · Free VRAM {info['max_free_vram_gb']:.1f}G / {eff_min_vram:.1f}G",
                    )
                else:
                    self._set_node_state(
                        run_id,
                        node["id"],
                        state="waiting_llm",
                        status_note=f"⏳ Waiting for free VRAM ({info['max_free_vram_gb']:.1f}G / {eff_min_vram:.1f}G)",
                    )
                if time.monotonic() >= deadline:
                    return (
                        False,
                        f"Insufficient free VRAM ({info['max_free_vram_gb']:.1f}GB < {eff_min_vram:.1f}GB required); protected LLMs were NOT unloaded.",
                    )
                cancel_ev.wait(1.0)
                continue
            return (True, "")
        return (False, "Canceled")

    def _unload_model_safely(self, run_id: str, node: Dict[str, Any]) -> None:
        """Release VRAM after a node finishes, NEVER unloading user-locked protected LLMs."""
        engine = _normalize_llm_lock_key(str(node.get("engine") or ""))
        ep = str(node.get("endpoint") or "").strip().rstrip("/")
        model = str(node.get("model_name") or "").strip()
        target = _normalize_llm_lock_key(str(node.get("target") or "local"))
        port = ""
        ep_host = ""
        if ep:
            try:
                parsed_ep = urllib.parse.urlparse(ep)
                p = parsed_ep.port
                port = str(p) if p else ""
                ep_host = (parsed_ep.hostname or "").strip().lower()
            except ValueError:
                port = ""
        prot_set = self._read_protected_set_strict()
        if prot_set is None:
            self._append_event(run_id, f"🔒 {node['title']}: skipped VRAM unload (could not verify protection locks).")
            return

        cands = {c for c in (engine, _normalize_llm_lock_key(model)) if c}
        if engine and port:
            cands.add(f"{engine}:{port}")
            if target:
                cands.add(f"{target}:{engine}:{port}")
        if target and engine:
            cands.add(f"{target}:{engine}")
        is_remote_ep = bool(ep_host and ep_host not in ("127.0.0.1", "localhost", "::1"))
        suffix_locked = is_remote_ep and bool(
            (engine and port and any(p.endswith(f":{engine}:{port}") for p in prot_set))
            or (engine and not port and any(p.endswith(f":{engine}") for p in prot_set))
        )
        if any(c in prot_set for c in cands) or suffix_locked:
            self._append_event(run_id, f"🔒 {node['title']}: skipped VRAM unload (LLM is protected).")
            return

        if engine == "ollama" and ep and model:
            self._append_event(run_id, f"🔄 Unloading Ollama model ({model}, keep_alive=0)...")
            _http_json(f"{ep}/api/generate", method="POST", payload={"model": model, "keep_alive": 0}, timeout=10.0)
        elif engine == "comfyui" and ep:
            self._append_event(run_id, "🔄 Releasing ComfyUI VRAM (POST /free)...")
            _http_json(
                f"{ep}/free",
                method="POST",
                payload={"unload_models": True, "free_memory": True},
                timeout=10.0,
            )

    def _run_single_node(
        self,
        run_id: str,
        node: Dict[str, Any],
        prev_output: str,
        cancel_ev: threading.Event,
    ) -> Tuple[bool, str, str]:
        engine = str(node.get("engine") or "mock_demo")
        ep = str(node.get("endpoint") or "").strip().rstrip("/")
        model = str(node.get("model_name") or "").strip()
        raw_prompt = str(node.get("prompt") or "")

        if engine == "mock_demo":
            prompt_text = _substitute_prev(raw_prompt, prev_output)
            kind = str(node.get("kind") or "llm")
            store = load_flow_store(state_dir=self.state_dir)
            prot = store.get("protected_llms") or []
            prot_note = f" ({len(prot)} locked LLM safe)" if prot else ""
            if kind == "llm":
                self._set_node_state(run_id, node["id"], state="running", status_note=f"🧠 {model or 'Qwen'} generating{prot_note}...")
                if cancel_ev.wait(1.2):
                    return (False, "", "Canceled")
                out = "Photorealistic minimalist espresso machine on warm walnut counter, morning sunlight, 85mm lens, ultra-detailed"
                return (True, out, "")
            if kind == "comfyui":
                self._set_node_state(run_id, node["id"], state="swapping", status_note=f"🔄 VRAM swap → ComfyUI ({model or 'FLUX'}){prot_note}")
                if cancel_ev.wait(0.8):
                    return (False, "", "Canceled")
                self._set_node_state(run_id, node["id"], state="running", status_note="🎨 ComfyUI rendering...")
                if cancel_ev.wait(1.3):
                    return (False, "", "Canceled")
                out = f"rendered: caprun_demo_0001.png (prompt: {prompt_text[:90]})"
                return (True, out, "")
            self._set_node_state(run_id, node["id"], state="running", status_note="✅ Reviewing & organizing...")
            if cancel_ev.wait(0.9):
                return (False, "", "Canceled")
            return (True, f"Reviewed & saved → {prompt_text[:140]}", "")

        if engine == "ollama":
            prompt_text = _substitute_prev(raw_prompt, prev_output)
            if not ep or not model:
                return (False, "", "Ollama node requires endpoint (e.g. http://127.0.0.1:11434) and model_name")
            self._set_node_state(run_id, node["id"], state="running", status_note=f"🧠 Ollama ({model}) running...")
            code, resp = _http_json(
                f"{ep}/api/generate",
                method="POST",
                payload={"model": model, "prompt": prompt_text, "stream": False},
                timeout=180.0,
            )
            if code != 200 or not isinstance(resp, dict):
                return (False, "", f"Ollama HTTP {code}: {resp}")
            return (True, str(resp.get("response") or "").strip(), "")

        if engine == "openai_compat":
            prompt_text = _substitute_prev(raw_prompt, prev_output)
            if not ep:
                return (False, "", "OpenAI-compatible node requires endpoint (e.g. http://127.0.0.1:1234/v1)")
            self._set_node_state(run_id, node["id"], state="running", status_note=f"🧠 Local LLM ({model or 'default'}) running...")
            url = ep if ep.endswith("/chat/completions") else f"{ep}/chat/completions"
            code, resp = _http_json(
                url,
                method="POST",
                payload={
                    "model": model or "default",
                    "messages": [{"role": "user", "content": prompt_text}],
                    "stream": False,
                },
                timeout=180.0,
            )
            if code != 200 or not isinstance(resp, dict):
                return (False, "", f"LLM API HTTP {code}: {resp}")
            choices = resp.get("choices") or []
            if choices and isinstance(choices[0], dict):
                msg = choices[0].get("message") or {}
                return (True, str(msg.get("content") or "").strip(), "")
            return (True, json.dumps(resp, ensure_ascii=False)[:1000], "")

        if engine == "comfyui":
            if not ep:
                return (False, "", "ComfyUI node requires endpoint (e.g. http://127.0.0.1:8188)")
            # Parse JSON FIRST before substituting {{prev_output}} so quotes/newlines never corrupt JSON!
            try:
                wf = json.loads(raw_prompt) if raw_prompt.strip() else {}
            except ValueError as exc:
                return (False, "", f"ComfyUI node prompt must be valid API workflow JSON: {exc}")
            if not isinstance(wf, dict) or not wf:
                return (False, "", "ComfyUI node requires a non-empty ComfyUI API workflow JSON")
            wf_sub = _substitute_in_obj(wf, prev_output)
            self._set_node_state(run_id, node["id"], state="running", status_note="🎨 ComfyUI queued & rendering...")
            code, resp = _http_json(f"{ep}/prompt", method="POST", payload={"prompt": wf_sub}, timeout=30.0)
            if code != 200 or not isinstance(resp, dict) or not resp.get("prompt_id"):
                return (False, "", f"ComfyUI /prompt failed (HTTP {code}): {resp}")
            pid = str(resp["prompt_id"])
            poll_deadline = time.monotonic() + 600.0
            while not cancel_ev.is_set() and time.monotonic() < poll_deadline:
                h_code, hist = _http_json(f"{ep}/history/{urllib.parse.quote(pid)}", method="GET", timeout=15.0)
                if h_code == 200 and isinstance(hist, dict) and pid in hist:
                    entry = hist[pid] or {}
                    st_obj = entry.get("status") if isinstance(entry, dict) else None
                    if isinstance(st_obj, dict):
                        st_str = str(st_obj.get("status_str") or "").lower()
                        if st_str == "error" or st_obj.get("completed") is False:
                            msgs = st_obj.get("messages") or []
                            return (False, "", f"ComfyUI job {pid} failed ({st_str or 'incomplete'}): {str(msgs)[:300]}")
                    outputs = entry.get("outputs") or {}
                    files: List[str] = []
                    for _nid, odata in outputs.items():
                        if not isinstance(odata, dict):
                            continue
                        for bucket in ("images", "gifs", "videos"):
                            for item in odata.get(bucket) or []:
                                if isinstance(item, dict) and item.get("filename"):
                                    files.append(str(item["filename"]))
                    return (True, ", ".join(files) if files else f"ComfyUI job {pid} completed", "")
                cancel_ev.wait(1.0)
            # Abort our prompt on cancel OR timeout without interrupting OTHER clients' ComfyUI renders!
            _http_json(f"{ep}/queue", method="POST", payload={"delete": [pid]}, timeout=5.0)
            q_code, q_data = _http_json(f"{ep}/queue", method="GET", timeout=5.0)
            q_running = (q_data.get("queue_running") or []) if q_code == 200 and isinstance(q_data, dict) else []
            if any(isinstance(it, list) and len(it) > 1 and str(it[1]) == pid for it in q_running):
                _http_json(f"{ep}/interrupt", method="POST", payload={"prompt_id": pid}, timeout=5.0)
            if cancel_ev.is_set():
                return (False, "", "Canceled")
            return (False, "", f"ComfyUI prompt {pid} timed out")

        if engine == "shell_caprun":
            # NEVER interpolate {{prev_output}} into shell command strings (prevents indirect prompt-injection RCE)!
            if os.environ.get("CAPRUN_ALLOW_FLOW_SHELL") != "1":
                return (
                    False,
                    "",
                    "Shell Flow nodes are disabled by default for Web UI safety. "
                    "Start caprun with CAPRUN_ALLOW_FLOW_SHELL=1 to opt in.",
                )
            if not self._submit_caprun_job:
                return (False, "", "caprun job submitter unavailable")
            if not raw_prompt.strip():
                return (False, "", "Script node command is empty")
            target_alias = str(node.get("target") or "local")
            self._set_node_state(run_id, node["id"], state="running", status_note="🛡️ Running inside caprun seatbelt...")
            res = self._submit_caprun_job(
                target_alias,
                raw_prompt,
                {"CAPRUN_PREV_OUTPUT": prev_output[:4000], "CAPRUN_FLOW_RUN_ID": run_id},
            )
            if not res.get("ok"):
                return (False, "", str(res.get("error") or "caprun job failed"))
            jid = str(res.get("job_id") or "")
            # Poll asynchronously in 1s cancel-aware slices if detached
            if res.get("state") in ("running", "launching", "queued") and jid and self._wait_caprun_job:
                poll_end = time.monotonic() + 600.0
                while time.monotonic() < poll_end:
                    if cancel_ev.is_set():
                        if self._cancel_caprun_job:
                            self._cancel_caprun_job(target_alias, jid)
                        return (False, "", "Canceled")
                    wres = self._wait_caprun_job(target_alias, jid, 1.0)
                    if not wres.get("ok"):
                        cancel_ev.wait(1.0)
                        continue
                    if wres.get("state") not in ("running", "launching", "queued", "stopping"):
                        res = wres
                        break
                else:
                    if self._cancel_caprun_job:
                        self._cancel_caprun_job(target_alias, jid)
                    return (False, "", f"Script job {jid} timed out after 600s and was canceled")
            tail = "\n".join(res.get("tail") or []).strip()
            if res.get("state") != "succeeded":
                return (False, tail, f"Job ended in state={res.get('state')} (exit {res.get('exit_code')})")
            return (True, tail or f"Job {jid} succeeded", "")

        return (False, "", f"Unsupported engine: {engine}")

    def _execute_run(
        self,
        run_id: str,
        flow: Dict[str, Any],
        order: List[str],
        cancel_ev: threading.Event,
    ) -> None:
        node_map = {str(n["id"]): n for n in (flow.get("nodes") or [])}
        edges = list(flow.get("edges") or [])
        parents_by_node: Dict[str, List[Tuple[str, str]]] = {nid: [] for nid in order}
        for e in edges:
            src, dst, eid = str(e.get("from") or ""), str(e.get("to") or ""), str(e.get("id") or "")
            if dst in parents_by_node and src in node_map:
                parents_by_node[dst].append((src, eid))

        outputs: Dict[str, str] = {}
        respect_busy = bool(flow.get("respect_busy_llm", True))
        prev_profile = ""
        final_state = "succeeded"
        current_nid = ""

        try:
            for idx, nid in enumerate(order):
                if cancel_ev.is_set():
                    final_state = "canceled"
                    for rem_id in order[idx:]:
                        self._set_node_state(run_id, rem_id, state="canceled", status_note="Canceled")
                    break
                current_nid = nid
                node = node_map[nid]
                parent_pairs = parents_by_node.get(nid) or []
                active_edge = parent_pairs[0][1] if parent_pairs else ""
                prev_chunks = [outputs[p] for p, _ in parent_pairs if outputs.get(p)]
                prev_output = "\n\n".join(prev_chunks)

                cur_profile = str(node.get("model_profile") or node.get("engine") or "")
                if prev_profile and cur_profile and prev_profile != cur_profile:
                    self._set_node_state(
                        run_id,
                        nid,
                        state="swapping",
                        status_note=f"🔄 Model swap: {prev_profile} → {cur_profile}",
                        active_edge_id=active_edge,
                    )
                    self._append_event(run_id, f"🔄 Model swap ({prev_profile} → {cur_profile})")
                else:
                    self._set_node_state(run_id, nid, active_edge_id=active_edge)

                # Mock zero-setup demo touches no GPU/VRAM so never stall behind a busy resident LLM
                if node.get("engine") != "mock_demo":
                    ok_guard, guard_err = self._wait_for_busy_llms_and_vram(
                        run_id,
                        node,
                        respect_busy_llm=respect_busy,
                        cancel_ev=cancel_ev,
                    )
                    if not ok_guard:
                        final_state = "canceled" if cancel_ev.is_set() else "failed"
                        self._set_node_state(run_id, nid, state=final_state, error=guard_err)
                        if cancel_ev.is_set():
                            for rem_id in order[idx + 1 :]:
                                self._set_node_state(run_id, rem_id, state="canceled", status_note="Canceled")
                        self._append_event(run_id, f"⚠️ {node['title']}: {guard_err}")
                        break

                ok, out_text, err_text = self._run_single_node(run_id, node, prev_output, cancel_ev)
                if cancel_ev.is_set():
                    final_state = "canceled"
                    self._set_node_state(run_id, nid, state="canceled", status_note="Canceled", output=out_text)
                    for rem_id in order[idx + 1 :]:
                        self._set_node_state(run_id, rem_id, state="canceled", status_note="Canceled")
                    break
                if not ok:
                    final_state = "failed"
                    self._set_node_state(run_id, nid, state=final_state, output=out_text, error=err_text)
                    self._append_event(run_id, f"❌ {node['title']} failed: {err_text}")
                    break

                outputs[nid] = out_text
                self._set_node_state(
                    run_id,
                    nid,
                    state="succeeded",
                    status_note="Done",
                    output=out_text,
                )
                current_nid = ""
                self._append_event(run_id, f"✅ {node['title']} done")
                if node.get("unload_after"):
                    self._unload_model_safely(run_id, node)
                prev_profile = cur_profile
        except Exception as exc:
            final_state = "failed"
            if current_nid:
                self._set_node_state(run_id, current_nid, state="failed", error=str(exc))
            self._append_event(run_id, f"❌ Flow internal error: {exc}")
        finally:
            with self._lock:
                rec = self._runs.get(run_id)
                if rec is not None:
                    rec["state"] = final_state
                    rec["finished_at"] = time.time()
                    rec["active_node_id"] = ""
                    rec["active_edge_id"] = ""
                    rec["events"].append({"ts": rec["finished_at"], "msg": f"Flow finished ({final_state})"})
