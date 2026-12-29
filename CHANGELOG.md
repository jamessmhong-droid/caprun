# Changelog

All notable changes to `caprun` are documented in this file.

## 2026-12-29 — Opt-In Administrator Host Firewall (`caprun firewall`)

- Added zero-dependency `src/caprun/firewall.py` and `caprun firewall [status|enable|disable|block-app|unblock-app|docker-lock|docker-unlock]` with **transparent Permission Consent Plans** (explaining purpose, exact OS privilege requested, modified files/anchors, rule preview, honest OS limits, and 1-command rollback before requesting `sudo`/UAC).
- **macOS**: `/etc/hosts` sinkhole (with `.caprun.bak` backup + `dscacheutil -flushcache`, never `killall`) + isolated `com.caprun.shield` PF anchor pre-validated via `/sbin/pfctl -nf` + `pfctl -E`/`-X` token tracking + LuLu/Little Snitch detection.
- **Linux**: `/etc/hosts` sinkhole + isolated `inet caprun_shield` `nftables` table + `docker-lock`/`docker-unlock` (`iptables` `DOCKER-USER` chain).
- **Windows**: `hosts` sinkhole + `CaprunShield` outbound rules + per-binary `block-app`/`unblock-app` via single elevated PowerShell UAC prompt.
- **Web UI**: Read-only `GET /api/firewall` + CSRF-guarded `POST /api/action/firewall_preview` + interactive Permission Consent Guide panel (never silently invokes `sudo`/UAC or asks for passwords over HTTP).
- **Extension Scanner Precision (`b252f7a`) & macOS LuLu Companion Guide**: Eliminated false positives on official remote-SSH/container extensions (`anysphere.remote-ssh`, `anysphere.remote-containers`, `ms-vscode-remote.*`) for benign `.ssh/` and `.gnupg` directory references while keeping private key, wallet, and non-SSH credential theft detection intact; added `brew install --cask lulu` companion guidance to macOS firewall plans and bilingual READMEs.

## 2026-12-29 — Anti-Spyware, Anti-Sabotage & Sandbox Hardening

- **IDE Extension Static Security Scanner (`caprun scan --extensions` & Web UI)**:
  - Added zero-dependency `extension_scanner.py` scanning installed VS Code, VS Code Insiders, VS Code OSS, VSCodium, Cursor, Windsurf, Trae, and Antigravity extension folders (up to 4 MiB per bundled JS file, symlink-safe).
  - Detects known malicious extension IDs (`juannegro.solidity`, etc.), spyware C2 domains (`aihao123.cn`), silent file-open Base64/`.env` exfiltration (`onDidOpenTextDocument` + outbound HTTP to non-official hosts), hidden 0px iframes & commercial tracking SDKs (Baidu, TalkingData, GrowingIO, Zhuge.io), wallet/credential harvesting, obfuscated execution, and hardcoded public IP URLs.
  - Added `Trae` detection to AI Inventory and live process classification, plus `POST /api/action/scan_extensions` and 1-click `🧩 Scan IDE Extensions` button in the Web UI.
- **Reverse SSH Tunnel & Crypto-Miner Defense (PreToolUse Hook + Live Watchdog)**:
  - Option-aware SSH tunnel detection blocks `ssh -R`, `-fNR`, `-D`, `-W`, `-o RemoteForward`/`DynamicForward`, `autossh -R`, `chisel client ... R:`, and `frpc` in Claude `PreToolUse` hook and flags them in the live watchdog — without false positives on benign commands like `ssh host "grep -R foo ."` or `ssh -L`.
  - Added cryptocurrency miner & Stratum protocol detection (`xmrig`, `lolminer`, `t-rex`, `stratum+tcp://`, `stratum+ssl://`, `--donate-level`) across hooks, live watchdog, and repo scanner.
- **Strict Allowlist Mode (`--strict-allowlist` / `--no-default-allow`)**:
  - Disables built-in default allowlist hosts (`github.com`, `pypi.org`, `registry.npmjs.org`, `huggingface.co`, etc.) so `--net allowlist` permits ONLY explicitly configured `--allow-host` entries.
  - Wired across CLI (`caprun run`, `caprun shield policy`), `caprun.toml` (`[shield]`), MCP `run_job`, SQLite `SCHEMA_VERSION = 5` (with monotonic DB policy floor), and Web UI Security Shield toolbar.
- **Host GPU Hiding (`--no-gpu`) & Expanded Crypto Wallet Vault**:
  - Wired `--no-gpu` / `isolate_no_gpu` to inject `CUDA_VISIBLE_DEVICES=""`, `ROCR_VISIBLE_DEVICES=""`, and `HIP_VISIBLE_DEVICES=""` for jobs requesting 0 GPUs.
  - Added cryptocurrency wallet paths (`~/.solana`, `~/.ethereum`, `~/.electrum`, `~/.bitcoin`, Exodus, Ledger Live, MetaMask, Phantom) to the kernel Credential Vault (Seatbelt/Landlock), `PreToolUse` hook, live watchdog, and repo scanner.
- **Static Code Security Audit (`caprun scan --audit`) & Anti-Sabotage Cross-Review Flow**:
  - Added opt-in static vulnerability audit (`caprun scan --audit` + Web UI toggle) catching hardcoded secrets/JWT keys, disabled TLS verification (`verify=False`), always-true auth stubs & JWT `none`, SQL/command injection, unsafe deserialization (`pickle.loads`/`yaml.load`), and insecure debug/CORS/hash patterns (skips test files; keeps default `caprun scan` noise-free).
  - Added built-in `caprun Flow` template `cross-model-security-review` (Local Coding Model → Cross-Family Security Audit → `caprun` static audit gate) with non-destructive auto-merge into existing `flows.json`.

## 2026-12-28 — Agent Path & Live Watchdog Precision Fix (`8256e0d`)

- Fixed misclassification of agent binaries whose paths contain spaces.
- Eliminated live Security Shield watchdog false positives on benign native Keychain self-auth calls and multi-line shell/rsync commands while preserving all true-positive detections.

## 2026-12-23 — Local AI Model Security Scanner (`b989d2a`)

- Added zero-dependency static AI model scanner (`model_scanner.py`, `caprun scan --models`, and Web UI `🛡️ Scan My Models`):
  - GGUF v2/v3 `tokenizer.chat_template` command/SSTI/Unicode poisoning inspection.
  - GGUF trailing-byte payload smuggling detection past the last tensor (PE/ELF/Mach-O/ZIP/scripts/>4 KiB non-zero payloads) using seek-only reads without loading weights into RAM.
  - Ollama manifests/blobs/Modelfile inspection, HuggingFace `config.json` `auto_map` (`trust_remote_code`) & `tokenizer_config.json`, and PyTorch/Pickle static opcode inspection (`pickletools.genops()`).

## 2026-12-21 — Simple Mode, AI Inventory, `caprun Flow`, Loop/Cost Guard & Security Shield (`08ebb3a`..`8be52f0`)

- Added beginner-friendly **Simple Mode** (PC Speed Diagnosis, 1-click idle AI pause/cleanup, project-grouped AI Workspace with persistent notes, Installed AI Tools & Model Cache disk inventory).
- Added **`caprun Flow`** local AI & ComfyUI DAG pipeline engine (Step Card View ↔ Node Graph View, GPU model swapping, Active LLM Protection locks).
- Added **6-Detector Loop & API Cost Guard** (hook identical-command & `A↔B` cycle brake, Edit Thrash revert detection, repeated error signatures, LLM API 429 burst cap, output-flood stop, Est. API spend tracking, and Safe Auto-Pause via `SIGSTOP`/Win32 suspend).
- Added **4-Layer Security Shield & Container Isolation** (macOS Seatbelt / Linux Landlock kernel credential vault, Egress Proxy + Secret DLP, live watchdog + Claude `PreToolUse` hook, pre-flight repo scanner, and `--isolate docker|podman|bwrap` air-gap sandboxes).
- Added 1-line installers (`install.sh`, `install.ps1`) and native desktop app launchers (`caprun install-app`).
