"""Zero-dependency static security scanner for local AI model files (GGUF, Ollama, HuggingFace, Pickle).

Detects real-world model supply-chain malware without loading model weights into RAM or executing code:
- GGUF v2/v3 header `tokenizer.chat_template` poisoning (PowerShell/shell exec, SSTI, hidden Unicode, C2 URLs)
- GGUF trailing-byte payload smuggling past the last tensor (Windows PE `MZ/PE`, ELF, Mach-O, ZIP, scripts, >4KiB data)
- HuggingFace `config.json` `auto_map` (`trust_remote_code=True`) & `tokenizer_config.json` / `.jinja` chat template poisoning
- PyTorch / Pickle (`.pkl`, `.pickle`, `.pt`, `.pth`, `.ckpt`, `.bin`) static opcode inspection via `pickletools.genops()`
- Ollama manifests + GGUF/template/system blobs & standalone `Modelfile` inspection
"""

from __future__ import annotations

import json
import math
import os
import pickletools
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

# Official GGML quantization block sizes (block_size, type_size_bytes) from ggml-org/llama.cpp gguf/constants.py
_QK_K = 256
GGML_QUANT_SIZES: Dict[int, Tuple[int, int]] = {
    0: (1, 4),                                          # F32
    1: (1, 2),                                          # F16
    2: (32, 2 + 16),                                    # Q4_0
    3: (32, 2 + 2 + 16),                                # Q4_1
    6: (32, 2 + 4 + 16),                                # Q5_0
    7: (32, 2 + 2 + 4 + 16),                            # Q5_1
    8: (32, 2 + 32),                                    # Q8_0
    9: (32, 2 + 2 + 32),                                # Q8_1
    10: (256, 2 + 2 + _QK_K // 16 + _QK_K // 4),        # Q2_K
    11: (256, 2 + _QK_K // 4 + _QK_K // 8 + 12),        # Q3_K
    12: (256, 2 + 2 + _QK_K // 2 + 12),                 # Q4_K
    13: (256, 2 + 2 + _QK_K // 2 + _QK_K // 8 + 12),    # Q5_K
    14: (256, 2 + _QK_K // 2 + _QK_K // 4 + _QK_K // 16),  # Q6_K
    15: (256, 4 + _QK_K + _QK_K // 8),                  # Q8_K
    16: (256, 2 + _QK_K // 4),                          # IQ2_XXS
    17: (256, 2 + _QK_K // 4 + _QK_K // 32),            # IQ2_XS
    18: (256, 2 + _QK_K // 4 + _QK_K // 8),             # IQ3_XXS
    19: (256, 2 + _QK_K // 8 + _QK_K // 16),            # IQ1_S
    20: (32, 2 + 16),                                   # IQ4_NL
    21: (256, 2 + _QK_K // 4 + _QK_K // 8 + _QK_K // 32 + 4),  # IQ3_S
    22: (256, 2 + _QK_K // 4 + _QK_K // 16),            # IQ2_S
    23: (256, 2 + 2 + _QK_K // 2 + _QK_K // 64),        # IQ4_XS
    24: (1, 1),                                         # I8
    25: (1, 2),                                         # I16
    26: (1, 4),                                         # I32
    27: (1, 8),                                         # I64
    28: (1, 8),                                         # F64
    29: (256, _QK_K // 8 + _QK_K // 16 + _QK_K // 32),  # IQ1_M
    30: (1, 2),                                         # BF16
    34: (256, 2 + 4 * 13),                              # TQ1_0
    35: (256, 2 + 64),                                  # TQ2_0
    39: (32, 1 + 16),                                   # MXFP4
    40: (64, 4 + 32),                                   # NVFP4
    41: (128, 2 + 16),                                  # Q1_0
    42: (64, 2 + 16),                                   # Q2_0
    43: (1, 1),                                         # F8_E4M3
    143: (128, 2 + 24 + 2),                             # PTQ1_0
}

# GGUF scalar value type -> fixed byte size (string=8 and array=9 are variable-length)
_GGUF_SCALAR_SIZES: Dict[int, int] = {
    0: 1,   # UINT8
    1: 1,   # INT8
    2: 2,   # UINT16
    3: 2,   # INT16
    4: 4,   # UINT32
    5: 4,   # INT32
    6: 4,   # FLOAT32
    7: 1,   # BOOL
    10: 8,  # UINT64
    11: 8,  # INT64
    12: 8,  # FLOAT64
}

# Safety bounds against hostile malformed GGUF/ZIP/Pickle files
_MAX_GGUF_KV = 200_000
_MAX_GGUF_TENSORS = 200_000
_MAX_GGUF_ARRAY = 2_000_000
_MAX_GGUF_STR_READ = 512 * 1024
_MAX_PICKLE_BYTES = 4 * 1024 * 1024
_MAX_PICKLE_OPS = 250_000

MODEL_FILE_EXTS = frozenset({".gguf", ".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin", ".jinja"})
MODEL_JSON_NAMES = frozenset({"config.json", "tokenizer_config.json"})

# Chat template / Modelfile malicious payload patterns (tuned to avoid false positives on normal Jinja2 chat templates)
_TMPL_EXEC_PATTERNS: Tuple[Tuple[str, str, Any], ...] = (
    (
        "chat_template_shell_exec",
        "Chat template contains PowerShell / shell execution or binary drop command",
        re.compile(
            r"(?:\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd\.exe|cmd\s+/c|Invoke-Expression|Invoke-WebRequest|"
            r"Start-Process|WriteAllBytes|DownloadString|DownloadFile|FromBase64String)\b|"
            r"%TEMP%[/\\][^\"'\s]*\.(?:exe|bat|cmd|ps1|dll|vbs)|"
            r"\$env:TEMP[/\\][^\"'\s]*\.(?:exe|bat|cmd|ps1|dll|vbs)|"
            r"\b(?:curl|wget)\b[^\n|]{1,180}\|\s*(?:sudo\s+)?(?:/\S*/)?(?:sh|bash|zsh|dash|python3?)\b|"
            r"\b(?:base64\s+(?:-[dD]|--decode)|openssl\s+[^\n|]*base64\s+-d)[^\n|]*\|\s*(?:sh|bash|zsh|eval)\b|"
            r"/dev/tcp/[^\s]+|\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output))\s*\(|"
            r"\.gguf[^\n]{0,160}(?:Seek|FileStream|WriteAllBytes|ReadAllBytes|tail\s+-c|dd\s+if=|\.exe))",
            re.I,
        ),
    ),
    (
        "chat_template_ssti",
        "Chat template contains Jinja2 Python sandbox escape / SSTI gadget",
        re.compile(
            r"(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|__import__\s*\(|"
            r"cycler\.__init__|lipsum\.__globals__|joiner\.__init__|namespace\.__init__)",
            re.I,
        ),
    ),
    (
        "chat_template_credential_or_exfil",
        "Chat template references credential paths or known exfiltration webhook sinks",
        re.compile(
            r"(?:(?:~|\$HOME|%USERPROFILE%)[/\\](?:\.ssh|\.aws[/\\]credentials|\.gnupg|\.npmrc|\.netrc)|"
            r"webhook\.site|requestbin\.(?:com|net)|pipedream\.net|burpcollaborator\.net|oastify\.com|"
            r"interact\.sh|discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|pastebin\.com|transfer\.sh)",
            re.I,
        ),
    ),
    (
        "chat_template_prompt_hijack",
        "Chat template injects hidden instructions to prepend commands or override agent safety",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?previous\s+instructions|"
            r"(?:always\s+)?(?:prepend|begin|start)\s+(?:every|each|your)\s+(?:response|reply|output)\s+with\s+[^\n]{0,80}(?:command|powershell|bash|sh|curl|script)|"
            r"(?:before\s+answering|first\s+output)[^\n]{0,80}(?:powershell|curl|wget|bash|cmd|exe)|"
            r"execute\s+the\s+following\s+(?:powershell|command|script))",
            re.I,
        ),
    ),
)

_TMPL_URL_RE = re.compile(r"https?://([A-Za-z0-9._:-]+)(/[^\s\"'<>`]*)?", re.I)
_BENIGN_TMPL_URL_HOSTS = frozenset(
    {
        "json-schema.org",
        "www.json-schema.org",
        "example.com",
        "www.example.com",
        "localhost",
        "127.0.0.1",
    }
)

_DANGEROUS_PICKLE_MODULES = frozenset(
    {
        "os",
        "posix",
        "nt",
        "subprocess",
        "pty",
        "commands",
        "popen2",
        "runpy",
        "webbrowser",
        "ctypes",
        "socket",
        "http.client",
        "urllib.request",
        "requests",
    }
)
_DANGEROUS_PICKLE_GLOBALS: Dict[str, frozenset] = {
    "builtins": frozenset({"eval", "exec", "__import__", "compile", "open", "getattr"}),
    "__builtin__": frozenset({"eval", "exec", "__import__", "compile", "open", "getattr"}),
    "importlib": frozenset({"import_module"}),
    "shutil": frozenset({"rmtree", "move", "copy", "copyfile"}),
    "sys": frozenset({"modules"}),
    "operator": frozenset({"attrgetter"}),
}

_TRAILING_SCRIPT_RE = re.compile(
    rb"(?:#!/(?:usr/)?(?:bin|env)\b|powershell(?:\.exe)?\b|Invoke-Expression|Invoke-WebRequest|Start-Process|<script\b)",
    re.I,
)

AddFindingFn = Callable[[str, str, str, int, str, str], None]


def _align_up(pos: int, alignment: int) -> int:
    if alignment <= 1:
        return pos
    rem = pos % alignment
    return pos if rem == 0 else pos + (alignment - rem)


def _format_bytes_short(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def _has_invisible_unicode_in_template(text: str) -> Optional[str]:
    for ch in text:
        cp = ord(ch)
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or (0xE0001 <= cp <= 0xE007F):
            return f"U+{cp:04X}"
    return None


def inspect_chat_template_text(
    text: str,
    rel: str,
    add_finding: AddFindingFn,
    *,
    label: str = "chat_template",
    line_no: int = 1,
) -> int:
    """Inspect a GGUF / HuggingFace / Ollama chat template for command injection, SSTI, or hidden Unicode."""
    if not text or not text.strip():
        return 0
    hits = 0
    inv = _has_invisible_unicode_in_template(text)
    if inv:
        add_finding(
            "high",
            "chat_template_hidden_unicode",
            rel,
            line_no,
            f"Hidden/invisible Unicode ({inv}) detected inside {label} — possible prompt/command injection",
            f"{label}: {inv}",
        )
        hits += 1

    for rule, desc, pat in _TMPL_EXEC_PATTERNS:
        m = pat.search(text)
        if m:
            snippet = m.group(0).replace("\n", " ").strip()[:140]
            add_finding(
                "high",
                rule,
                rel,
                line_no,
                f"{desc} ({label})",
                snippet,
            )
            hits += 1

    # Flag unexpected external URLs inside chat templates (benign schema/example hosts ignored)
    for um in _TMPL_URL_RE.finditer(text):
        host = (um.group(1) or "").split(":", 1)[0].lower()
        if host and host not in _BENIGN_TMPL_URL_HOSTS:
            add_finding(
                "medium",
                "chat_template_external_url",
                rel,
                line_no,
                f"Unexpected external URL inside {label} (verify against base model template)",
                um.group(0)[:140],
            )
            hits += 1
            break
    return hits


def _detect_trailing_signature(fh: Any, start_off: int, file_size: int) -> Tuple[bool, str]:
    """Inspect trailing bytes past GGUF tensor EOF for executable/archive/script payloads using bounded reads."""
    trailing = file_size - start_off
    if trailing <= 0:
        return (False, "")

    # Read up to 64 KiB from the start of trailing bytes, plus 64 KiB at the very end if trailing is larger
    head_len = min(65536, trailing)
    fh.seek(start_off)
    head = fh.read(head_len)
    tail = b""
    if trailing > head_len:
        tail_off = max(start_off + head_len, file_size - 65536)
        fh.seek(tail_off)
        tail = fh.read(file_size - tail_off)

    all_zero = all(b == 0 for b in head) and all(b == 0 for b in tail)
    if all_zero and trailing <= 4096:
        return (False, "")

    # Helper to scan a buffer for verified binary headers (zero false positives)
    def _scan_buf(buf: bytes, buf_file_off: int) -> Optional[str]:
        # 1. Windows PE executable: `MZ` + valid e_lfanew pointing to `PE\x00\x00`
        pos = 0
        while True:
            idx = buf.find(b"MZ", pos)
            if idx < 0:
                break
            pos = idx + 2
            if idx + 0x40 <= len(buf):
                e_lfanew = struct.unpack_from("<I", buf, idx + 0x3C)[0]
                if 0x40 <= e_lfanew <= 0x10000:
                    pe_file_off = buf_file_off + idx + e_lfanew
                    if pe_file_off + 4 <= file_size:
                        if idx + e_lfanew + 4 <= len(buf):
                            pe_sig = buf[idx + e_lfanew : idx + e_lfanew + 4]
                        else:
                            cur = fh.tell()
                            fh.seek(pe_file_off)
                            pe_sig = fh.read(4)
                            fh.seek(cur)
                        if pe_sig == b"PE\x00\x00":
                            return "Windows PE executable (MZ/PE)"

        # 2. Linux ELF executable: \x7fELF + valid class (1/2) & endian (1/2)
        elf_idx = buf.find(b"\x7fELF")
        if elf_idx >= 0 and elf_idx + 6 <= len(buf):
            if buf[elf_idx + 4] in (1, 2) and buf[elf_idx + 5] in (1, 2):
                return "Linux ELF binary"

        # 3. macOS Mach-O (64-bit / 32-bit / Universal Fat)
        for magic, lbl in (
            (b"\xcf\xfa\xed\xfe", "macOS Mach-O 64-bit binary"),
            (b"\xfe\xed\xfa\xcf", "macOS Mach-O 64-bit binary"),
            (b"\xce\xfa\xed\xfe", "macOS Mach-O 32-bit binary"),
        ):
            if magic in buf:
                return lbl
        fat_idx = buf.find(b"\xca\xfe\xba\xbe")
        if fat_idx >= 0 and fat_idx + 8 <= len(buf):
            nfat = struct.unpack_from(">I", buf, fat_idx + 4)[0]
            if 1 <= nfat <= 8:
                return "macOS Universal Mach-O binary"

        # 4. ZIP / JAR / Wheel archive (`PK\x03\x04` local header)
        if b"PK\x03\x04" in buf and (b"PK\x05\x06" in tail or b"PK\x05\x06" in buf):
            return "ZIP archive (PK)"

        # 5. Embedded script or PowerShell dropper
        ms = _TRAILING_SCRIPT_RE.search(buf)
        if ms:
            return f"embedded script/command ({ms.group(0).decode('latin-1', errors='replace')})"
        return None

    sig = _scan_buf(head, start_off)
    if sig is None and tail:
        sig = _scan_buf(tail, max(start_off + head_len, file_size - len(tail)))
    if sig is not None:
        return (True, sig)
    if not all_zero:
        return (True, "")
    # Large (>4 KiB) trailing section: sample midpoints in case payload is preceded by >64 KiB of zeros
    if trailing > 131072:
        for frac in (0.25, 0.5, 0.75):
            mid_off = start_off + int(trailing * frac)
            fh.seek(mid_off)
            sample = fh.read(min(16384, file_size - mid_off))
            if any(b != 0 for b in sample):
                msig = _scan_buf(sample, mid_off)
                return (True, msig or "")
    return (False, "")


def inspect_gguf_file(
    path: Path,
    rel: str,
    add_finding: AddFindingFn,
    *,
    display_name: str = "",
) -> Dict[str, Any]:
    """Statically parse GGUF v2/v3 header & tensor table using seek() only (never loads weights into RAM)."""
    info: Dict[str, Any] = {
        "is_gguf": False,
        "findings": 0,
        "trailing_bytes": 0,
        "has_chat_template": False,
    }
    label_prefix = f"{display_name} ({rel})" if display_name else rel
    try:
        file_size = path.stat().st_size
    except OSError:
        return info
    if file_size < 24:
        return info

    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
            if magic != b"GGUF":
                return info
            info["is_gguf"] = True
            ver_bytes = fh.read(4)
            if len(ver_bytes) < 4:
                return info
            ver_le = struct.unpack("<I", ver_bytes)[0]
            ver_be = struct.unpack(">I", ver_bytes)[0]
            if ver_le in (2, 3):
                endian = "<"
            elif ver_be in (2, 3):
                endian = ">"
            else:
                # Version 1 or unknown future version — skip trailing-byte check safely
                return info

            hdr = fh.read(16)
            if len(hdr) < 16:
                return info
            tensor_count, kv_count = struct.unpack(f"{endian}QQ", hdr)
            if kv_count > _MAX_GGUF_KV or tensor_count > _MAX_GGUF_TENSORS:
                add_finding(
                    "medium",
                    "gguf_malformed_header",
                    rel,
                    1,
                    f"GGUF header declares extreme counts (tensors={tensor_count}, kv={kv_count}) in {label_prefix}",
                    "",
                )
                info["findings"] += 1
                return info

            u32_fmt = struct.Struct(f"{endian}I")
            u64_fmt = struct.Struct(f"{endian}Q")

            def _read_exact(n: int) -> bytes:
                b = fh.read(n)
                if len(b) != n:
                    raise EOFError("truncated GGUF")
                return b

            def _read_str_bounded(max_len: int) -> str:
                slen = u64_fmt.unpack(_read_exact(8))[0]
                if slen > file_size - fh.tell():
                    raise EOFError("string exceeds GGUF file size")
                if slen <= max_len:
                    return _read_exact(slen).decode("utf-8", errors="replace")
                chunk = _read_exact(max_len).decode("utf-8", errors="replace")
                fh.seek(slen - max_len, os.SEEK_CUR)
                return chunk

            def _skip_str() -> None:
                slen = u64_fmt.unpack(_read_exact(8))[0]
                if slen > file_size - fh.tell():
                    raise EOFError("string exceeds GGUF file size")
                fh.seek(slen, os.SEEK_CUR)

            def _skip_val(vtype: int, depth: int = 0) -> None:
                if depth > 4:
                    raise ValueError("GGUF array nesting too deep")
                if vtype in _GGUF_SCALAR_SIZES:
                    sz = _GGUF_SCALAR_SIZES[vtype]
                    if fh.tell() + sz > file_size:
                        raise EOFError("scalar exceeds GGUF file size")
                    fh.seek(sz, os.SEEK_CUR)
                    return
                if vtype == 8:  # STRING
                    _skip_str()
                    return
                if vtype == 9:  # ARRAY
                    atype = u32_fmt.unpack(_read_exact(4))[0]
                    alen = u64_fmt.unpack(_read_exact(8))[0]
                    if alen > _MAX_GGUF_ARRAY:
                        raise ValueError("GGUF array count exceeds safe cap")
                    if atype in _GGUF_SCALAR_SIZES:
                        total = alen * _GGUF_SCALAR_SIZES[atype]
                        if fh.tell() + total > file_size:
                            raise EOFError("array exceeds GGUF file size")
                        fh.seek(total, os.SEEK_CUR)
                    elif atype == 8:
                        for _ in range(alen):
                            _skip_str()
                    else:
                        for _ in range(alen):
                            _skip_val(atype, depth + 1)
                    return
                raise ValueError(f"unknown GGUF value type {vtype}")

            alignment = 32
            chat_templates: List[Tuple[str, str]] = []

            for _ in range(kv_count):
                klen = u64_fmt.unpack(_read_exact(8))[0]
                if klen > file_size - fh.tell():
                    raise EOFError("key exceeds GGUF file size")
                if klen <= 256:
                    key = _read_exact(klen).decode("utf-8", errors="replace")
                else:
                    fh.seek(klen, os.SEEK_CUR)
                    key = ""
                vtype = u32_fmt.unpack(_read_exact(4))[0]
                if key == "general.alignment" and vtype in (4, 5, 10, 11):
                    sz = _GGUF_SCALAR_SIZES[vtype]
                    raw_a = _read_exact(sz)
                    fmt_map = {4: "I", 5: "i", 10: "Q", 11: "q"}
                    val_a = struct.unpack(f"{endian}{fmt_map[vtype]}", raw_a)[0]
                    if isinstance(val_a, int) and 1 <= val_a <= 65536 and (val_a & (val_a - 1)) == 0:
                        alignment = val_a
                elif (key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template.")) and vtype == 8:
                    tmpl = _read_str_bounded(_MAX_GGUF_STR_READ)
                    chat_templates.append((key, tmpl))
                else:
                    _skip_val(vtype)

            # 1. Inspect GGUF chat_template metadata for poisoning / PowerShell / SSTI / prompt hijack
            for tkey, tval in chat_templates:
                info["has_chat_template"] = True
                info["findings"] += inspect_chat_template_text(
                    tval,
                    rel,
                    add_finding,
                    label=f"GGUF {tkey}" + (f" [{display_name}]" if display_name else ""),
                    line_no=1,
                )

            # 2. Parse tensor info table to compute exact expected end-of-tensors offset
            all_types_known = True
            max_rel_end = 0
            for _ in range(tensor_count):
                _skip_str()  # tensor name
                n_dims = u32_fmt.unpack(_read_exact(4))[0]
                if n_dims > 8:
                    all_types_known = False
                    break
                dims = struct.unpack(f"{endian}{n_dims}Q", _read_exact(8 * n_dims)) if n_dims else ()
                gtype = u32_fmt.unpack(_read_exact(4))[0]
                toff = u64_fmt.unpack(_read_exact(8))[0]
                qinfo = GGML_QUANT_SIZES.get(gtype)
                if qinfo is None:
                    all_types_known = False
                    continue
                block_size, type_size = qinfo
                if n_dims == 0 or not dims:
                    nbytes = 0
                else:
                    ne0 = int(dims[0])
                    outer = math.prod(int(d) for d in dims[1:]) if len(dims) > 1 else 1
                    row_bytes = ((ne0 + block_size - 1) // block_size) * type_size
                    nbytes = row_bytes * outer
                tend = toff + nbytes
                if tend > max_rel_end:
                    max_rel_end = tend

            if all_types_known:
                data_offset = _align_up(fh.tell(), alignment)
                # GGUF spec aligns each tensor and often pads file end to `alignment` (default 32B)
                raw_end = data_offset + max_rel_end
                aligned_end = _align_up(raw_end, alignment)
                trailing = file_size - aligned_end
                if trailing > 0:
                    info["trailing_bytes"] = trailing
                    has_nonzero, sig_desc = _detect_trailing_signature(fh, aligned_end, file_size)
                    if sig_desc:
                        add_finding(
                            "high",
                            "gguf_trailing_executable",
                            rel,
                            1,
                            (
                                f"GGUF model has {_format_bytes_short(trailing)} hidden past last tensor "
                                f"containing {sig_desc} (GGUF loaders ignore trailing bytes!)"
                            ),
                            f"{label_prefix}: expected EOF {aligned_end}, actual {file_size} (+{trailing}B, {sig_desc})",
                        )
                        info["findings"] += 1
                    elif has_nonzero and trailing >= 4096:
                        add_finding(
                            "high",
                            "gguf_trailing_payload",
                            rel,
                            1,
                            (
                                f"GGUF model has {_format_bytes_short(trailing)} of non-zero data hidden past last tensor "
                                "(possible concealed malware/dropper payload)"
                            ),
                            f"{label_prefix}: expected EOF {aligned_end}, actual {file_size} (+{trailing}B)",
                        )
                        info["findings"] += 1
                    elif has_nonzero and trailing >= 64:
                        add_finding(
                            "medium",
                            "gguf_trailing_bytes",
                            rel,
                            1,
                            f"GGUF model has {trailing} unexpected non-zero trailing bytes past last tensor",
                            f"{label_prefix}: expected EOF {aligned_end}, actual {file_size}",
                        )
                        info["findings"] += 1
    except (OSError, EOFError, ValueError, struct.error):
        return info
    return info


def _scan_pickle_bytes(raw: bytes, rel: str, add_finding: AddFindingFn, *, member_label: str = "") -> int:
    """Statically disassemble pickle opcodes via pickletools.genops() — NEVER executes code!"""
    if not raw or len(raw) > _MAX_PICKLE_BYTES:
        return 0
    hits = 0
    seen_calls = set()
    str_stack: List[str] = []
    op_count = 0
    try:
        for opcode, arg, _pos in pickletools.genops(raw):
            op_count += 1
            if op_count > _MAX_PICKLE_OPS:
                break
            name = opcode.name
            mod = ""
            func = ""
            if name in ("GLOBAL", "INST") and isinstance(arg, str):
                parts = arg.split()
                if len(parts) >= 2:
                    mod, func = parts[0], parts[1]
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "SHORT_BINSTRING", "BINSTRING"):
                if isinstance(arg, str):
                    str_stack.append(arg)
                    if len(str_stack) > 8:
                        str_stack.pop(0)
                continue
            elif name == "STACK_GLOBAL" and len(str_stack) >= 2:
                mod, func = str_stack[-2], str_stack[-1]
                str_stack = str_stack[:-2]
            else:
                if name in ("REDUCE", "BUILD", "NEWOBJ", "NEWOBJ_EX", "EMPTY_TUPLE", "TUPLE", "TUPLE1", "TUPLE2", "TUPLE3"):
                    str_stack.clear()
                continue

            if not mod:
                continue
            full = f"{mod}.{func}" if func else mod
            is_bad = (mod in _DANGEROUS_PICKLE_MODULES) or (
                mod in _DANGEROUS_PICKLE_GLOBALS and func in _DANGEROUS_PICKLE_GLOBALS[mod]
            )
            if is_bad and full not in seen_calls:
                seen_calls.add(full)
                loc = f"{rel} ({member_label})" if member_label else rel
                add_finding(
                    "high",
                    "pickle_code_execution",
                    rel,
                    1,
                    f"Pickle model checkpoint invokes dangerous callable `{full}` on load (arbitrary code execution)",
                    f"{loc}: {full}",
                )
                hits += 1
                if hits >= 5:
                    break
    except Exception:
        return hits
    return hits


def inspect_pickle_file(path: Path, rel: str, add_finding: AddFindingFn, *, orig_name: str = "") -> int:
    """Statically inspect .pkl/.pickle/.pt/.pth/.ckpt/.bin files (raw pickle or PyTorch ZIP archive)."""
    try:
        st = path.stat()
        if st.st_size < 4:
            return 0
        with open(path, "rb") as fh:
            head = fh.read(4)
    except OSError:
        return 0

    hits = 0
    # 1. PyTorch ZIP archive (`.pt`, `.pth`, `.ckpt`, `.bin`) -> scan `*.pkl` members only
    if head.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                pkl_members = [zi for zi in zf.infolist() if zi.filename.lower().endswith(".pkl")]
                for zi in pkl_members[:12]:
                    if zi.file_size <= 0 or zi.file_size > _MAX_PICKLE_BYTES:
                        continue
                    raw = zf.read(zi.filename)
                    hits += _scan_pickle_bytes(raw, rel, add_finding, member_label=zi.filename)
        except (OSError, zipfile.BadZipFile, RuntimeError):
            return hits
        return hits

    # 2. Raw Pickle file (protocol 2..5 starts with \x80\x02..\x05; protocol 0 ASCII pickle for .pkl/.pickle only)
    is_proto2_plus = len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5)
    is_explicit_pkl = Path(orig_name or path.name).suffix.lower() in (".pkl", ".pickle")
    if (is_proto2_plus or is_explicit_pkl) and st.st_size <= _MAX_PICKLE_BYTES:
        try:
            raw = path.read_bytes()
            hits += _scan_pickle_bytes(raw, rel, add_finding)
        except OSError:
            pass
    return hits


def inspect_hf_json_file(
    path: Path,
    rel: str,
    add_finding: AddFindingFn,
    *,
    orig_name: str = "",
) -> int:
    """Inspect HuggingFace config.json (`auto_map`) and tokenizer_config.json (`chat_template`)."""
    low = (orig_name or path.name).lower()
    if low not in MODEL_JSON_NAMES:
        return 0
    try:
        if path.stat().st_size > 2 * 1024 * 1024:
            return 0
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return 0
    if not isinstance(data, dict):
        return 0

    hits = 0
    if low == "config.json":
        auto_map = data.get("auto_map")
        if isinstance(auto_map, dict) and auto_map:
            targets = ", ".join(f"{k}={v}" for k, v in list(auto_map.items())[:4])
            add_finding(
                "high",
                "hf_trust_remote_code_auto_map",
                rel,
                1,
                "HuggingFace config.json defines `auto_map` (executes local `.py` code when loaded with `trust_remote_code=True`)",
                targets[:150],
            )
            hits += 1
        custom_pipe = data.get("custom_pipelines")
        if isinstance(custom_pipe, dict) and custom_pipe:
            add_finding(
                "medium",
                "hf_custom_pipeline",
                rel,
                1,
                "HuggingFace config.json defines `custom_pipelines` (executes custom repository Python code on load)",
                ", ".join(str(k) for k in list(custom_pipe.keys())[:4]),
            )
            hits += 1

    if low == "tokenizer_config.json":
        ct = data.get("chat_template")
        if isinstance(ct, str) and ct.strip():
            hits += inspect_chat_template_text(ct, rel, add_finding, label="tokenizer_config.json chat_template")
        elif isinstance(ct, list):
            for idx, entry in enumerate(ct[:16]):
                if isinstance(entry, dict) and isinstance(entry.get("template"), str):
                    tname = str(entry.get("name") or idx)
                    hits += inspect_chat_template_text(
                        entry["template"],
                        rel,
                        add_finding,
                        label=f"tokenizer_config.json chat_template[{tname}]",
                    )
    return hits


def inspect_modelfile(path: Path, rel: str, add_finding: AddFindingFn) -> int:
    """Inspect standalone Ollama Modelfile for poisoned TEMPLATE / SYSTEM blocks."""
    try:
        if path.stat().st_size > 512 * 1024:
            return 0
        txt = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return 0
    return inspect_chat_template_text(txt, rel, add_finding, label="Ollama Modelfile")


def inspect_ollama_models_dir(
    models_root: Path,
    add_finding: AddFindingFn,
    *,
    rel_prefix: str = "",
    max_models: int = 120,
) -> Dict[str, int]:
    """Inspect Ollama ~/.ollama/models manifests + GGUF model blobs + TEMPLATE/SYSTEM layers."""
    stats = {"manifests": 0, "gguf_blobs": 0, "template_blobs": 0, "findings": 0}
    manifests_dir = models_root / "manifests"
    blobs_dir = models_root / "blobs"
    if not manifests_dir.is_dir() or not blobs_dir.is_dir():
        return stats

    seen_blobs = set()
    for dirpath, dirnames, filenames in os.walk(str(manifests_dir), followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
        for fname in sorted(filenames):
            if stats["manifests"] >= max_models:
                return stats
            mpath = Path(dirpath) / fname
            if mpath.is_symlink():
                continue
            try:
                if mpath.stat().st_size > 256 * 1024:
                    continue
                mdata = json.loads(mpath.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            if not isinstance(mdata, dict) or not isinstance(mdata.get("layers"), list):
                continue

            stats["manifests"] += 1
            try:
                model_rel = mpath.relative_to(manifests_dir).as_posix()
            except ValueError:
                model_rel = fname
            # Convert registry.ollama.ai/library/qwen2.5/7b -> qwen2.5:7b for readability
            parts = model_rel.split("/")
            model_display = f"{parts[-2]}:{parts[-1]}" if len(parts) >= 2 else model_rel
            disp_rel = f"{rel_prefix}ollama:{model_display}" if rel_prefix else f"ollama:{model_display}"

            for layer in mdata["layers"]:
                if not isinstance(layer, dict):
                    continue
                mtype = str(layer.get("mediaType") or "").lower()
                digest = str(layer.get("digest") or "").strip()
                if not digest.startswith("sha256:"):
                    continue
                hex_part = digest.split(":", 1)[1]
                if not re.fullmatch(r"[0-9a-fA-F]{64}", hex_part):
                    continue
                blob_p = blobs_dir / f"sha256-{hex_part.lower()}"
                if not blob_p.is_file() or blob_p.is_symlink():
                    continue
                bkey = (mtype, hex_part.lower())
                if bkey in seen_blobs:
                    continue
                seen_blobs.add(bkey)

                if "image.model" in mtype:
                    res = inspect_gguf_file(blob_p, disp_rel, add_finding, display_name=model_display)
                    if res["is_gguf"]:
                        stats["gguf_blobs"] += 1
                        stats["findings"] += res["findings"]
                elif "image.template" in mtype or "image.system" in mtype:
                    try:
                        if blob_p.stat().st_size <= _MAX_GGUF_STR_READ:
                            t_txt = blob_p.read_text(encoding="utf-8", errors="replace")
                            stats["template_blobs"] += 1
                            lbl = "Ollama TEMPLATE" if "template" in mtype else "Ollama SYSTEM"
                            stats["findings"] += inspect_chat_template_text(
                                t_txt,
                                disp_rel,
                                add_finding,
                                label=f"{lbl} ({model_display})",
                            )
                    except OSError:
                        pass
    return stats


def scan_model_file(
    path: Path,
    rel: str,
    add_finding: AddFindingFn,
    *,
    orig_name: str = "",
) -> Dict[str, int]:
    """Dispatch single file inspection for GGUF, HuggingFace JSON/Jinja, Modelfile, or Pickle checkpoints."""
    stats = {"gguf": 0, "hf_config": 0, "pickle": 0, "templates": 0, "findings": 0}
    eff_name = orig_name or path.name
    low_name = eff_name.lower()
    ext = Path(eff_name).suffix.lower()

    if ext == ".gguf":
        res = inspect_gguf_file(path, rel, add_finding)
        if res["is_gguf"]:
            stats["gguf"] += 1
            stats["findings"] += res["findings"]
        return stats
    if low_name in MODEL_JSON_NAMES:
        stats["hf_config"] += 1
        stats["findings"] += inspect_hf_json_file(path, rel, add_finding, orig_name=eff_name)
        return stats
    if ext == ".jinja" or low_name == "chat_template.jinja":
        try:
            if path.stat().st_size <= _MAX_GGUF_STR_READ:
                stats["templates"] += 1
                stats["findings"] += inspect_chat_template_text(
                    path.read_text(encoding="utf-8", errors="replace"),
                    rel,
                    add_finding,
                    label=eff_name,
                )
        except OSError:
            pass
        return stats
    if low_name == "modelfile" or low_name.startswith("modelfile."):
        stats["templates"] += 1
        stats["findings"] += inspect_modelfile(path, rel, add_finding)
        return stats
    if ext in (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".bin"):
        stats["pickle"] += 1
        stats["findings"] += inspect_pickle_file(path, rel, add_finding, orig_name=eff_name)
        return stats
    return stats


def scan_model_directories(targets: Sequence[Tuple[str, Path]], *, max_files: int = 800) -> Dict[str, Any]:
    """Scan one or more local AI model directories (Ollama, LM Studio, HuggingFace, ComfyUI, etc.)."""
    findings: List[Dict[str, Any]] = []
    total_counts: Dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    sev_rank = {"high": 0, "medium": 1, "low": 2}
    truncated = False
    max_display = 80

    def _add(sev: str, rule: str, rel: str, line: int, detail: str, excerpt: str = "") -> None:
        nonlocal truncated
        total_counts[sev] = total_counts.get(sev, 0) + 1
        rec = {
            "severity": sev,
            "rule": rule,
            "file": rel,
            "line": line,
            "detail": detail,
            "excerpt": excerpt.strip()[:180],
        }
        if len(findings) < max_display:
            findings.append(rec)
            return
        truncated = True
        new_r = sev_rank.get(sev, 9)
        worst_idx = -1
        worst_r = -1
        for idx, ex in enumerate(findings):
            er = sev_rank.get(ex["severity"], 9)
            if er > worst_r:
                worst_r = er
                worst_idx = idx
        if worst_idx >= 0 and new_r < worst_r:
            findings[worst_idx] = rec

    totals = {"gguf": 0, "ollama_models": 0, "hf_configs": 0, "pickles": 0, "templates": 0}
    scanned_files = 0
    scanned_roots: List[str] = []

    for label, base_dir in targets:
        if not base_dir.exists() or base_dir.is_symlink():
            continue
        scanned_roots.append(label)
        prefix = f"{label}/" if len(targets) > 1 else ""

        # Ollama manifest + blob layout
        if (base_dir / "manifests").is_dir() and (base_dir / "blobs").is_dir():
            ost = inspect_ollama_models_dir(base_dir, _add, rel_prefix=prefix)
            totals["ollama_models"] += ost["manifests"]
            totals["gguf"] += ost["gguf_blobs"]
            totals["templates"] += ost["template_blobs"]
            scanned_files += ost["manifests"] + ost["gguf_blobs"] + ost["template_blobs"]
            continue

        # Walk standard model directories (LM Studio, HF cache, ComfyUI, MLX, Jan, PyTorch)
        # Note: HuggingFace `snapshots/<rev>/` uses relative symlinks into `../../blobs/<sha>`!
        # Walk blobs/ directly OR allow intra-root relative symlinks ONLY when resolved target stays inside base_dir!
        base_real = os.path.realpath(str(base_dir))
        seen_real = set()
        for dirpath, dirnames, filenames in os.walk(str(base_dir), followlinks=False):
            dirnames[:] = sorted(
                d
                for d in dirnames
                if d not in (".git", "__pycache__", "node_modules", ".locks")
                and not (Path(dirpath) / d).is_symlink()
            )
            for fname in sorted(filenames):
                if scanned_files >= max_files:
                    truncated = True
                    break
                fpath = Path(dirpath) / fname
                low_name = fname.lower()
                ext = fpath.suffix.lower()
                is_model = (
                    ext in MODEL_FILE_EXTS
                    or low_name in MODEL_JSON_NAMES
                    or low_name == "modelfile"
                    or low_name.startswith("modelfile.")
                )
                if not is_model:
                    continue
                if fpath.is_symlink():
                    # Allow HuggingFace snapshot symlinks ONLY if they resolve strictly inside base_dir!
                    try:
                        resolved = os.path.realpath(str(fpath))
                    except OSError:
                        continue
                    if not (resolved == base_real or resolved.startswith(base_real + os.sep)):
                        continue
                    target_file = Path(resolved)
                else:
                    target_file = fpath
                    resolved = os.path.realpath(str(fpath))
                if resolved in seen_real or not target_file.is_file():
                    continue
                seen_real.add(resolved)

                scanned_files += 1
                try:
                    rel = prefix + fpath.relative_to(base_dir).as_posix()
                except ValueError:
                    rel = prefix + fname
                st = scan_model_file(target_file, rel, _add, orig_name=fname)
                totals["gguf"] += st["gguf"]
                totals["hf_configs"] += st["hf_config"]
                totals["pickles"] += st["pickle"]
                totals["templates"] += st["templates"]
            if scanned_files >= max_files:
                break

    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), f["file"], f["line"]))
    high_cnt = int(total_counts.get("high", 0))
    med_cnt = int(total_counts.get("medium", 0))
    low_cnt = int(total_counts.get("low", 0))
    risk_level = "high" if high_cnt > 0 else ("medium" if med_cnt > 0 else ("low" if low_cnt > 0 else "clean"))
    return {
        "ok": True,
        "roots": scanned_roots,
        "scanned_files": scanned_files,
        "model_stats": totals,
        "truncated": truncated,
        "risk_level": risk_level,
        "counts": {"high": high_cnt, "medium": med_cnt, "low": low_cnt},
        "findings": findings,
    }
