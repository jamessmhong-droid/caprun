"""Tests for MCP stdio framing, UI security (--port 0, CSP nonce, cross-site), hooks, config, identity."""

from __future__ import annotations

import http.client
import http.server
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from caprun import app_installer, cli, config, flow, hooks, identity, inventory, native_jump, setup_cmd, snapshot, transport, worker
from caprun.mcp_server import TOOLS_SPEC, dispatch_jsonrpc
from caprun.ui_assets import UI_HTML
from caprun.ui_server import create_ui_server


def _ui_auth_cookie(conn: http.client.HTTPConnection, host_hdr: str, token: str) -> str:
    """Perform GET /?token=... -> 302 Set-Cookie handshake and return Cookie header value."""
    conn.request("GET", f"/?token={urllib.parse.quote(token)}", headers={"Host": host_hdr})
    r = conn.getresponse()
    r.read()
    assert r.status == 302, f"Expected 302 redirect on token exchange, got {r.status}"
    sc = r.getheader("Set-Cookie") or ""
    assert "caprun_session_" in sc and "HttpOnly" in sc and "SameSite=Strict" in sc, sc
    # Session cookie secret MUST be distinct from the API X-Caprun-Token!
    cookie_pair = sc.split(";", 1)[0]
    assert cookie_pair.split("=", 1)[1] != token, "cookie secret must not equal API token"
    return cookie_pair


class TestMCPAndUI(unittest.TestCase):
    def test_mcp_5_tools_framing_and_error_resilience(self) -> None:
        names = [t["name"] for t in TOOLS_SPEC]
        self.assertEqual(names, ["run_job", "wait_job", "get_logs", "get_status", "cancel_job"])
        cancel_spec = [t for t in TOOLS_SPEC if t["name"] == "cancel_job"][0]
        self.assertNotIn("force", cancel_spec["inputSchema"]["properties"])

        # Malformed params list must return JSON-RPC error, not crash
        bad = dispatch_jsonrpc(
            {"jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": [1]},
            default_target_uri="local",
        )
        assert bad is not None
        self.assertIn("error", bad)

        # Real stdio roundtrip with Content-Length framing -> response MUST be Content-Length framed!
        req_body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}).encode("utf-8")
        framed_in = f"Content-Length: {len(req_body)}\r\n\r\n".encode("ascii") + req_body
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [sys.executable, "-m", "caprun.cli", "mcp"],
            input=framed_in,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=10.0,
            check=True,
        )
        self.assertTrue(proc.stdout.startswith(b"Content-Length:"), proc.stdout[:100])
        _, body = proc.stdout.split(b"\r\n\r\n", 1)
        resp = json.loads(body.decode("utf-8"))
        self.assertEqual(resp["result"]["protocolVersion"], "2025-03-26")

        # Real stdio roundtrip with newline framing -> response MUST be newline framed!
        nl_in = req_body + b"\n"
        proc2 = subprocess.run(
            [sys.executable, "-m", "caprun.cli", "mcp"],
            input=nl_in,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=10.0,
            check=True,
        )
        self.assertTrue(proc2.stdout.startswith(b"{"))
        self.assertEqual(json.loads(proc2.stdout.decode("utf-8"))["result"]["serverInfo"]["name"], "caprun")

    def test_ui_port_zero_wiring_csp_nonce_and_security(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
            self.assertGreater(port, 0)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                host_hdr = f"127.0.0.1:{port}"
                # Unauthenticated requests MUST be rejected with 401 (shared-host protection!)
                for unauth_path in ("/", "/api/snapshot", "/api/dirs", "/api/events"):
                    conn.request("GET", unauth_path, headers={"Host": host_hdr})
                    ru = conn.getresponse()
                    ru.read()
                    self.assertEqual(ru.status, 401, unauth_path)

                cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                r1 = conn.getresponse()
                html = r1.read().decode("utf-8")
                hdrs = {k.lower(): v for k, v in r1.getheaders()}
                self.assertEqual(r1.status, 200)
                self.assertEqual(hdrs.get("x-caprun-server"), "1")
                self.assertIn("Who Is Doing What Right Now", html)
                csp = hdrs.get("content-security-policy", "")
                self.assertIn("nonce-", csp)
                self.assertNotIn("unsafe-inline", csp)
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")

                # Poll snapshot until local stream populates host
                deadline = time.monotonic() + 5.0
                snap = {}
                while time.monotonic() < deadline:
                    conn.request("GET", "/api/snapshot", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    r2 = conn.getresponse()
                    snap = json.loads(r2.read().decode("utf-8"))
                    if snap.get("targets", {}).get("local", {}).get("host"):
                        break
                    time.sleep(0.1)
                self.assertIn("host", snap["targets"]["local"])
                self.assertIn("detected_agents", snap["targets"]["local"])

                # Extract CSRF session token from GET / HTML (and confirm /api/snapshot NEVER leaks it!)
                m_tok = re.search(r'SESSION_TOKEN = "([^"]+)"', html)
                self.assertIsNotNone(m_tok)
                token = m_tok.group(1)
                self.assertEqual(token, srv.caprun_auth_token)
                self.assertGreater(len(token), 20)
                self.assertNotIn(token, json.dumps(snap))

                # POST without token MUST be rejected (403) with JSON body
                conn.request("POST", "/api/action/demo", body="{}", headers={"Host": host_hdr})
                r3 = conn.getresponse()
                r3_body = json.loads(r3.read().decode("utf-8"))
                self.assertEqual(r3.status, 403)
                self.assertFalse(r3_body["ok"])

                # POST with valid token but foreign Origin MUST be rejected (403)
                conn.request(
                    "POST",
                    "/api/action/demo",
                    body="{}",
                    headers={
                        "Host": host_hdr,
                        "Origin": "http://evil.attacker.com",
                        "X-Caprun-Token": token,
                    },
                )
                r3b = conn.getresponse()
                r3b.read()
                self.assertEqual(r3b.status, 403)

                # DNS rebinding Host rejected (403)
                conn.request("GET", "/api/snapshot", headers={"Host": "evil.attacker.com", "Cookie": cookie_hdr})
                r4 = conn.getresponse()
                r4.read()
                self.assertEqual(r4.status, 403)

                # Cross-site fetch blocked (403)
                conn.request(
                    "GET",
                    "/api/snapshot",
                    headers={"Host": host_hdr, "Sec-Fetch-Site": "cross-site", "Cookie": cookie_hdr},
                )
                r5 = conn.getresponse()
                r5.read()
                self.assertEqual(r5.status, 403)
                conn.close()
            finally:
                hub.stop()
                srv.shutdown()
                srv.server_close()

            # Read-only mode MUST return 405 on POST AND on /api/dirs + /api/launch/options
            srv_ro, hub_ro, port_ro = create_ui_server(
                targets=[("local", "local")], port=0, state_dir=state_dir, read_only=True
            )
            t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
            t_ro.start()
            try:
                conn_ro = http.client.HTTPConnection("127.0.0.1", port_ro, timeout=5)
                ro_host = f"127.0.0.1:{port_ro}"
                ro_cookie = _ui_auth_cookie(conn_ro, ro_host, srv_ro.caprun_auth_token)
                conn_ro.request("POST", "/api/action/demo", body="{}", headers={"Host": ro_host})
                r_ro = conn_ro.getresponse()
                r_ro.read()
                self.assertEqual(r_ro.status, 405)
                for ro_get in ("/api/dirs?target=local", "/api/launch/options?target=local"):
                    conn_ro.request("GET", ro_get, headers={"Host": ro_host, "Cookie": ro_cookie})
                    rg = conn_ro.getresponse()
                    rg.read()
                    self.assertEqual(rg.status, 405, ro_get)
                conn_ro.close()
            finally:
                hub_ro.stop()
                srv_ro.shutdown()
                srv_ro.server_close()

    def test_pretool_hook_precision_recall_and_file_sync(self) -> None:
        hook_path = Path(__file__).resolve().parents[1] / "examples" / "hooks" / "claude_pretool.py"
        # Byte-identical sync between hooks.py and examples/hooks/claude_pretool.py
        self.assertEqual(hook_path.read_text(encoding="utf-8"), hooks.HOOK_SCRIPT)

        # Ensure a fake caprun binary is in PATH for hook test (Windows + POSIX)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as fake_bin:
            if sys.platform == "win32":
                cap = Path(fake_bin) / "caprun.cmd"
                cap.write_text("@echo off\r\n", encoding="utf-8")
            else:
                cap = Path(fake_bin) / "caprun"
                cap.write_text("#!/bin/sh\n", encoding="utf-8")
                os.chmod(cap, 0o755)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

            def run_hook(cmd: str) -> str:
                p = subprocess.run(
                    [sys.executable, str(hook_path)],
                    input=json.dumps({"tool_input": {"command": cmd}}),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                )
                return p.stdout.strip()

            # MUST ALLOW (zero false positives!)
            for ok_cmd in (
                'git commit -m "lint; pytest flaky"',
                'rg "unittest|pytest" .',
                "pytest --version",
                "python scripts/constraint_check.py",
                "uv run ruff check src/trainer.py",
                "make build-js",
                "caprun run --preset test -- pytest -q",
            ):
                self.assertEqual(run_hook(ok_cmd), "", f"False positive on: {ok_cmd}")

            # MUST DENY & REWRITE ONLY MATCHED SEGMENT (preserving 2>&1, globs, and env VAR=val!)
            for heavy_cmd, expected_sub in (
                ("pytest -n auto", "caprun run --preset test -- pytest -n auto"),
                ("pytest 2>&1 | tail -20", "caprun run --preset test -- pytest 2>&1 | tail -20"),
                ("python -m pytest tests/", "caprun run --preset test -- python -m pytest tests/"),
                ("PYTHONPATH=src pytest -q", "caprun run --preset test -- env PYTHONPATH=src pytest -q"),
                ("uv run --extra dev pytest", "caprun run --preset test -- uv run --extra dev pytest"),
                ("caprun status; pytest -n auto", "caprun status; caprun run --preset test -- pytest -n auto"),
                ("cd backend && pytest -q", "cd backend && caprun run --preset test -- pytest -q"),
                ("python.exe -m pytest tests/", "caprun run --preset test -- python.exe -m pytest tests/"),
                ("python run_backtest.py --days 30", "caprun run --preset backtest -- python run_backtest.py --days 30"),
            ):
                out = run_hook(heavy_cmd)
                self.assertTrue(out, f"False negative on: {heavy_cmd}")
                parsed = json.loads(out)
                self.assertEqual(parsed["hookSpecificOutput"]["permissionDecision"], "deny")
                self.assertIn(expected_sub, parsed["hookSpecificOutput"]["permissionDecisionReason"])

    def test_config_and_identity_hardening(self) -> None:
        # Target normalization rejects option injection & unknown schemes
        with self.assertRaises(config.ConfigError):
            config.normalize_target_uri("-oProxyCommand=id")
        with self.assertRaises(config.ConfigError):
            config.normalize_target_uri("http://example.com")
        self.assertEqual(config.normalize_target_uri("mybox"), "ssh://mybox")

        # Reverse-lookup alias for [shared.data] when user passes ssh://my-linux-box
        cfg = {
            "targets": {"box": {"ssh": "ssh://my-linux-box"}},
            "shared": {"data": {"path": "data", "box": "/data/quant", "mode": "ro"}},
        }
        alias, uri = config.resolve_target("ssh://my-linux-box", cfg)
        self.assertEqual((alias, uri), ("box", "ssh://my-linux-box"))
        links = config.resolve_shared_links(cfg, alias, uri)
        self.assertEqual(links["data"]["target_path"], "/data/quant")

        # Identity basename matching: path with spaces containing 'claude' does NOT match as claude agent!
        self.assertIsNone(
            identity._match_agent_from_proc(
                "/Users/me/claude projects/.venv/bin/python",
                "/Users/me/claude projects/.venv/bin/python app.py",
            )
        )
        self.assertEqual(
            identity._match_agent_from_proc("/usr/local/bin/node", "/usr/local/bin/node /usr/local/bin/gemini --help"),
            "gemini",
        )
        self.assertEqual(identity._match_agent_from_proc("/opt/bin/claude", "/opt/bin/claude -p hello"), "claude")
        self.assertEqual(identity._match_agent_from_proc(r"C:\Users\me\AppData\Local\claude.exe", "claude.exe"), "claude")
        self.assertEqual(
            identity._match_agent_from_proc(r"C:\Program Files\nodejs\node.exe", r'node.exe C:\tools\codex.js --help'),
            "codex",
        )

    def test_job_index_isolation_and_mcp_auto_resolve(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-idx-", ignore_cleanup_errors=True) as tmp:
            xdg = str(Path(tmp) / "xdg_state")
            state_dir = str(Path(tmp) / "worker_state")
            work = Path(tmp) / "work"
            work.mkdir()
            old_xdg = os.environ.get("XDG_STATE_HOME")
            old_cap = os.environ.get("CAPRUN_STATE_DIR")
            os.environ["XDG_STATE_HOME"] = xdg
            os.environ.pop("CAPRUN_STATE_DIR", None)
            try:
                # 1. Record a remote job target and verify lookup works cleanly in local XDG_STATE_HOME
                cli.record_job_target("abcdef123456", "box", "ssh://my-box")
                self.assertEqual(cli.find_indexed_job_target("abcdef"), ("box", "ssh://my-box"))
                self.assertTrue((Path(xdg) / "caprun" / "job_index.json").is_file())
                self.assertIsNone(cli.find_indexed_job_target("ffffff"))

                # 2. MCP run_job on explicit target="local" records job_id -> local;
                #    follow-up wait_job WITHOUT target auto-resolves to local even if default_target_uri is remote!
                run_resp = dispatch_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {
                            "name": "run_job",
                            "arguments": {
                                "command": [sys.executable, "-c", "print('mcp-auto-ok')"],
                                "cwd": str(work),
                                "target": "local",
                                "no_snapshot": True,
                                "wait_s": 0,
                            },
                        },
                    },
                    default_target_alias="box",
                    default_target_uri="ssh://unreachable.invalid",
                    state_dir=state_dir,
                )
                assert run_resp is not None
                payload = json.loads(run_resp["result"]["content"][0]["text"])
                self.assertTrue(payload["ok"], payload)
                jid = payload["job_id"]
                self.assertEqual(cli.find_indexed_job_target(jid), ("local", "local"))

                wait_resp = dispatch_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "wait_job",
                            "arguments": {"job_id": jid, "timeout_s": 10.0},
                        },
                    },
                    default_target_alias="box",
                    default_target_uri="ssh://unreachable.invalid",
                    state_dir=state_dir,
                )
                assert wait_resp is not None
                wdata = json.loads(wait_resp["result"]["content"][0]["text"])
                self.assertTrue(wdata["ok"], wdata)
                self.assertEqual(wdata["state"], "succeeded")
                self.assertIn("mcp-auto-ok", "\n".join(wdata["tail"]))
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_STATE_HOME", None)
                else:
                    os.environ["XDG_STATE_HOME"] = old_xdg
                if old_cap is not None:
                    os.environ["CAPRUN_STATE_DIR"] = old_cap

    def test_setup_wizard_and_live_agent_classifier(self) -> None:
        # 1. Live agent classifier precision (no OS service or Helper false positives)
        self.assertIsNone(
            worker._classify_agent_proc(
                "/System/Library/PrivateFrameworks/TextInput.framework/CursorUIViewService",
                "CursorUIViewService",
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
                "Claude Helper",
            )
        )
        self.assertEqual(
            worker._classify_agent_proc("/Applications/Claude.app/Contents/MacOS/Claude", "Claude"),
            ("claude-desktop", "Claude Desktop", "desktop"),
        )
        self.assertEqual(
            worker._classify_agent_proc("/opt/bin/claude", "/opt/bin/claude"),
            ("claude", "Claude Code", "cli"),
        )
        self.assertEqual(
            worker._classify_agent_proc("/usr/bin/python3", "/usr/bin/python3 -m hermes_cli.main gateway run"),
            ("hermes", "Hermes", "cli"),
        )
        # Space-in-path scripts must NEVER be misclassified by an ancestor directory name
        self.assertIsNone(
            worker._classify_agent_proc(
                "/usr/bin/python3",
                "/usr/bin/python3 /Users/dev/claude projects/my-app/server.py",
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "/Users/dev/claude projects/.venv/bin/python",
                "/Users/dev/claude projects/.venv/bin/python app/worker.py",
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "python3",
                "/home/dev/claude projects/.venv/bin/python3 /home/dev/claude projects/bot/app.py serve",
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "/usr/bin/node",
                "/usr/bin/node /Users/dev/gemini projects/web/server.mjs",
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "/usr/bin/node",
                '/usr/bin/node "/Users/dev/claude projects/web/index.js"',
            )
        )
        self.assertIsNone(
            worker._classify_agent_proc(
                "/usr/bin/node",
                '/usr/bin/node -e "console.log(\'claude\')"',
            )
        )
        # Real agents remain accurately detected (including flags & spaced paths on disk)
        self.assertEqual(
            worker._classify_agent_proc("/usr/bin/python3", "/usr/bin/python3 /usr/local/bin/aider src/app.py"),
            ("aider", "Aider", "cli"),
        )
        self.assertEqual(
            worker._classify_agent_proc(
                "/usr/bin/node",
                "/usr/bin/node --max-old-space-size=4096 /opt/lib/@anthropic-ai/claude-code/cli.js",
            ),
            ("claude", "Claude Code", "cli"),
        )
        with tempfile.TemporaryDirectory(prefix="caprun-spacepath-", ignore_cleanup_errors=True) as stmp:
            spaced_app = Path(stmp) / "claude projects" / "app" / "server.py"
            spaced_app.parent.mkdir(parents=True)
            spaced_app.write_text("print('ok')\n", encoding="utf-8")
            self.assertIsNone(
                worker._classify_agent_proc("/usr/bin/python3", f"/usr/bin/python3 {spaced_app} serve")
            )
            spaced_aider = Path(stmp) / "my space dir" / "aider"
            spaced_aider.parent.mkdir(parents=True)
            spaced_aider.write_text("#!/usr/bin/env python3\n", encoding="utf-8")
            self.assertEqual(
                worker._classify_agent_proc("/usr/bin/python3", f"/usr/bin/python3 {spaced_aider} --model foo"),
                ("aider", "Aider", "cli"),
            )
        # macOS lsof NFD Korean escape decoding -> NFC
        self.assertEqual(worker._decode_lsof_name(r"\xe1\x84\x86\xe1\x85\xa9\xe1\x84\x83\xe1\x85\xa6\xe1\x86\xaf"), "모델")

        # 2. Setup wizard preserves existing Claude settings, is idempotent, and removes cleanly
        with tempfile.TemporaryDirectory(prefix="caprun-setup-", ignore_cleanup_errors=True) as tmp:
            fake_home = Path(tmp) / "home"
            (fake_home / ".claude").mkdir(parents=True)
            settings_p = fake_home / ".claude" / "settings.json"
            settings_p.write_text(
                json.dumps(
                    {
                        "theme": "dark",
                        "hooks": {"PreToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "echo keep"}]}]},
                    }
                ),
                encoding="utf-8",
            )
            fake_xdg = str(Path(tmp) / "xdg_cfg")
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = fake_xdg
            try:
                with mock.patch.object(Path, "home", return_value=fake_home):
                    ok1, _ = setup_cmd.install_claude_hook(dry_run=False)
                    self.assertTrue(ok1)
                    self.assertTrue((fake_home / ".claude" / "hooks" / "caprun_pretool.py").is_file())
                    self.assertTrue((fake_home / ".claude" / "settings.json.caprun.bak").is_file())

                    # Idempotent second install does not duplicate hook entry
                    ok2, _ = setup_cmd.install_claude_hook(dry_run=False)
                    self.assertTrue(ok2)
                    cur = json.loads(settings_p.read_text(encoding="utf-8"))
                    self.assertEqual(cur["theme"], "dark")
                    self.assertEqual(len(cur["hooks"]["PreToolUse"]), 2)

                    # Save target writes valid TOML
                    ok_t, _ = setup_cmd.save_target_to_user_config("mybox", "ssh://my-linux-box")
                    self.assertTrue(ok_t)
                    ucfg = config.load_user_config()
                    self.assertEqual(ucfg["targets"]["mybox"]["ssh"], "ssh://my-linux-box")

                    # Clean remove leaves user's existing hook untouched
                    ok_rm, _ = setup_cmd.remove_claude_hook(dry_run=False)
                    self.assertTrue(ok_rm)
                    after = json.loads(settings_p.read_text(encoding="utf-8"))
                    self.assertEqual(len(after["hooks"]["PreToolUse"]), 1)
                    self.assertEqual(after["hooks"]["PreToolUse"][0]["matcher"], "Edit")
                    self.assertFalse((fake_home / ".claude" / "hooks" / "caprun_pretool.py").exists())
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg

    def test_universal_agents_llm_detector_and_direct_control_security(self) -> None:
        # 1. Universal coding agents (Pi, OpenClaw, Grok, Windsurf, Amp, Goose, Qwen, Python shebang, custom)
        self.assertEqual(
            worker._classify_agent_proc("/usr/bin/node", "/usr/bin/node /opt/lib/@mariozechner/pi-coding-agent/dist/cli.js"),
            ("pi", "Pi", "cli"),
        )
        self.assertIsNone(worker._classify_agent_proc("/usr/bin/pip", "/usr/bin/pip install requests"))
        self.assertIsNone(worker._classify_agent_proc("/sbin/ping", "/sbin/ping 1.1.1.1"))
        self.assertEqual(
            worker._classify_agent_proc("/usr/bin/python3", "/usr/bin/python3 /usr/local/bin/openclaw"),
            ("openclaw", "OpenClaw", "cli"),
        )
        self.assertEqual(
            worker._classify_agent_proc("/usr/local/bin/grok", "/usr/local/bin/grok chat"),
            ("grok", "Grok CLI", "cli"),
        )
        self.assertEqual(
            worker._classify_agent_proc(
                "/opt/custom/mybot",
                "/opt/custom/mybot --serve",
                custom_agents=[{"key": "mybot", "match": "mybot", "label": "MyBot"}],
            ),
            ("mybot", "MyBot", "cli"),
        )

        # 2. Local LLM engine classifier + model/port extraction
        self.assertEqual(
            worker._classify_llm_proc("/data/bin/basalt", "/data/bin/basalt --serve --model /m/Mistral-5.basalt --port 8094"),
            ("basalt", "Basalt"),
        )
        self.assertEqual(
            worker._extract_llm_model_and_port("/data/bin/basalt --serve --model /m/Mistral-5.basalt --port 8094", "basalt"),
            ("Mistral-5", 8094),
        )
        self.assertEqual(worker._classify_llm_proc("/usr/local/bin/omlx-server", "omlx-server"), ("omlx", "oMLX Server"))
        self.assertEqual(
            worker._classify_llm_proc("/usr/bin/python3", "/usr/bin/python3 -m vllm.entrypoints.openai.api_server --model Qwen/Qwen3-32B --port 8000"),
            ("vllm", "vLLM"),
        )
        self.assertEqual(
            worker._extract_llm_model_and_port("vllm serve Qwen/Qwen3-32B --port 8000", "vllm"),
            ("Qwen/Qwen3-32B", 8000),
        )

        # 3. Direct control safety boundaries: refuse self, PID 1, unsafe custom_agents
        with tempfile.TemporaryDirectory(prefix="caprun-ctrl-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            self.assertFalse(worker.handle_rpc("control_agent", {"op": "pause", "pid": os.getpid()}, root)["ok"])
            self.assertFalse(worker.handle_rpc("control_agent", {"op": "terminate", "pid": 1}, root)["ok"])
            self.assertIsNone(worker._sanitize_custom_agents([{"key": "x", "match": "python"}, {"key": "y", "match": "ollama"}]))

            # 4. Queue pause / resume RPC
            self.assertTrue(worker.handle_rpc("set_queue_paused", {"paused": True}, root)["ok"])
            st1 = worker.handle_rpc("status", {}, root)
            self.assertTrue(st1["host"]["queue_paused"])
            self.assertIn("detected_llms", st1)
            self.assertTrue(worker.handle_rpc("set_queue_paused", {"paused": False}, root)["ok"])
            st2 = worker.handle_rpc("status", {}, root)
            self.assertFalse(st2["host"]["queue_paused"])

    def test_agent_uptime_setup_status_hot_targets_doctor_and_gc(self) -> None:
        # 1. POSIX ps etime & Windows FILETIME uptime parsers
        self.assertEqual(worker._parse_ps_etime("05:12"), 312)
        self.assertEqual(worker._parse_ps_etime("02:05:12"), 7512)
        self.assertEqual(worker._parse_ps_etime("3-04:05:12"), 273912)
        self.assertEqual(worker._parse_ps_etime(""), 0)
        ft_120s_ago = int((time.time() - 120 + 11644473600.0) * 10_000_000)
        up_win = worker._win_filetime_uptime_s(f"win:{ft_120s_ago}")
        self.assertTrue(110 <= up_win <= 135, up_win)

        # 2. Isolated HOME + XDG_CONFIG_HOME: setup status, hook toggle, target add/remove, doctor, GC
        with tempfile.TemporaryDirectory(prefix="caprun-beginner-", ignore_cleanup_errors=True) as tmp:
            fake_home = Path(tmp) / "home"
            (fake_home / ".claude").mkdir(parents=True)
            (fake_home / ".ssh").mkdir(parents=True)
            (fake_home / ".ssh" / "config").write_text(
                "Host *\n  ServerAliveInterval 30\nHost github.com\n  User git\nHost gpu-lab\n  HostName 10.0.0.5\n",
                encoding="utf-8",
            )
            fake_xdg = str(Path(tmp) / "xdg_cfg")
            state_dir = str(Path(tmp) / "state")
            old_xdg = os.environ.get("XDG_CONFIG_HOME")
            os.environ["XDG_CONFIG_HOME"] = fake_xdg
            try:
                with mock.patch.object(Path, "home", return_value=fake_home):
                    st0 = setup_cmd.get_setup_status()
                    self.assertTrue(st0["ok"])
                    self.assertFalse(st0["claude_hook_installed"])
                    self.assertEqual(st0["ssh_hosts"], ["gpu-lab"])

                    # Config target save/remove validation
                    with self.assertRaises(config.ConfigError):
                        setup_cmd.save_target_to_user_config("bad", "-oProxyCommand=id")
                    ok_s1, _ = setup_cmd.save_target_to_user_config("keepbox", "ssh://keep.example")
                    ok_s2, _ = setup_cmd.save_target_to_user_config("dropbox", "ssh://drop.example")
                    self.assertTrue(ok_s1 and ok_s2)
                    ok_rm, _ = setup_cmd.remove_target_from_user_config("drop_missing")
                    self.assertTrue(ok_rm)
                    ok_rm2, _ = setup_cmd.remove_target_from_user_config("dropbox")
                    self.assertTrue(ok_rm2)
                    cfg_after = config.load_user_config()
                    self.assertIn("keepbox", cfg_after.get("targets", {}))
                    self.assertNotIn("dropbox", cfg_after.get("targets", {}))

                    # HTTP UI tests for setup modal, doctor, hot target add/remove, GC, and CSRF/RO guards
                    srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
                    t = threading.Thread(target=srv.serve_forever, daemon=True)
                    t.start()
                    try:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        host_hdr = f"127.0.0.1:{port}"
                        cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                        conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                        html = conn.getresponse().read().decode("utf-8")
                        token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                        auth_hdrs = {
                            "Host": host_hdr,
                            "Origin": f"http://{host_hdr}",
                            "Sec-Fetch-Site": "same-origin",
                            "X-Caprun-Token": token,
                            "Cookie": cookie_hdr,
                            "Content-Type": "application/json",
                        }

                        # GET /api/setup/status
                        conn.request("GET", "/api/setup/status", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                        r_st = conn.getresponse()
                        self.assertEqual(r_st.status, 200)
                        d_st = json.loads(r_st.read().decode("utf-8"))
                        self.assertIn("gpu-lab", d_st["ssh_hosts"])
                        self.assertEqual([x["alias"] for x in d_st["live_targets"]], ["local"])

                        # GET /api/doctor?target=local
                        conn.request("GET", "/api/doctor?target=local", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                        r_doc = conn.getresponse()
                        self.assertEqual(r_doc.status, 200)
                        d_doc = json.loads(r_doc.read().decode("utf-8"))
                        self.assertTrue(d_doc["ok"])
                        self.assertIn("enforcement", d_doc)

                        # POST /api/action/setup_hook without token -> 403
                        conn.request("POST", "/api/action/setup_hook", body='{"enabled":true}', headers={"Host": host_hdr})
                        r_no = conn.getresponse()
                        r_no.read()
                        self.assertEqual(r_no.status, 403)

                        # POST /api/action/setup_hook enable & disable with token
                        conn.request("POST", "/api/action/setup_hook", body='{"enabled":true}', headers=auth_hdrs)
                        r_h1 = conn.getresponse()
                        d_h1 = json.loads(r_h1.read().decode("utf-8"))
                        self.assertEqual(r_h1.status, 200, d_h1)
                        self.assertTrue(d_h1["claude_hook_installed"])

                        conn.request("POST", "/api/action/setup_hook", body='{"enabled":false}', headers=auth_hdrs)
                        r_h2 = conn.getresponse()
                        d_h2 = json.loads(r_h2.read().decode("utf-8"))
                        self.assertEqual(r_h2.status, 200, d_h2)
                        self.assertFalse(d_h2["claude_hook_installed"])

                        # POST /api/action/target_add rejects SSH option injection
                        conn.request(
                            "POST",
                            "/api/action/target_add",
                            body='{"alias":"evil","target":"-oProxyCommand=id"}',
                            headers=auth_hdrs,
                        )
                        r_bad = conn.getresponse()
                        r_bad.read()
                        self.assertEqual(r_bad.status, 400)

                        # Hot-add valid remote target & hot-remove it immediately
                        conn.request(
                            "POST",
                            "/api/action/target_add",
                            body='{"alias":"labbox","target":"ssh://labbox.invalid"}',
                            headers=auth_hdrs,
                        )
                        r_add = conn.getresponse()
                        d_add = json.loads(r_add.read().decode("utf-8"))
                        self.assertEqual(r_add.status, 200, d_add)
                        self.assertIn("labbox", [a for a, _ in hub.list_targets()])

                        # Refuse removing local
                        conn.request("POST", "/api/action/target_remove", body='{"alias":"local"}', headers=auth_hdrs)
                        r_rml = conn.getresponse()
                        r_rml.read()
                        self.assertEqual(r_rml.status, 400)

                        # Remove labbox cleanly
                        conn.request("POST", "/api/action/target_remove", body='{"alias":"labbox"}', headers=auth_hdrs)
                        r_rmx = conn.getresponse()
                        d_rmx = json.loads(r_rmx.read().decode("utf-8"))
                        self.assertEqual(r_rmx.status, 200, d_rmx)
                        self.assertNotIn("labbox", [a for a, _ in hub.list_targets()])

                        # POST /api/action/gc
                        conn.request("POST", "/api/action/gc", body='{"target":"local","days":0}', headers=auth_hdrs)
                        r_gc = conn.getresponse()
                        d_gc = json.loads(r_gc.read().decode("utf-8"))
                        self.assertEqual(r_gc.status, 200, d_gc)
                        self.assertTrue(d_gc["ok"])
                        conn.close()
                    finally:
                        hub.stop()
                        srv.shutdown()
                        srv.server_close()

                    # Read-only mode blocks setup_hook/install_app/target_add/gc with 405
                    srv_ro, hub_ro, port_ro = create_ui_server(
                        targets=[("local", "local")], port=0, state_dir=state_dir, read_only=True
                    )
                    t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
                    t_ro.start()
                    try:
                        conn_ro = http.client.HTTPConnection("127.0.0.1", port_ro, timeout=5)
                        for ep in (
                            "/api/action/setup_hook",
                            "/api/action/install_app",
                            "/api/action/focus_agent",
                            "/api/action/open_folder",
                            "/api/action/launch_agent",
                            "/api/action/pick_folder",
                            "/api/action/target_add",
                            "/api/action/gc",
                        ):
                            conn_ro.request("POST", ep, body="{}", headers={"Host": f"127.0.0.1:{port_ro}"})
                            resp = conn_ro.getresponse()
                            resp.read()
                            self.assertEqual(resp.status, 405, ep)
                        conn_ro.close()
                    finally:
                        hub_ro.stop()
                        srv_ro.shutdown()
                        srv_ro.server_close()
            finally:
                if old_xdg is None:
                    os.environ.pop("XDG_CONFIG_HOME", None)
                else:
                    os.environ["XDG_CONFIG_HOME"] = old_xdg

    def test_desktop_app_installer_icons_and_single_instance_launcher(self) -> None:
        # 1. Pure-stdlib PNG / macOS ICNS / Windows ICO generation
        png = app_installer.render_icon_png(64)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        icns = app_installer.build_icns()
        self.assertTrue(icns.startswith(b"icns"))
        self.assertIn(b"ic07", icns)
        self.assertIn(b"ic08", icns)
        ico = app_installer.build_ico()
        self.assertEqual(ico[:6], b"\x00\x00\x01\x00\x03\x00")

        # 2. Native OS install -> status -> uninstall in isolated HOME/APPDATA/XDG_DATA_HOME
        with tempfile.TemporaryDirectory(prefix="caprun-appinst-", ignore_cleanup_errors=True) as tmp:
            fake_home = Path(tmp) / "home"
            fake_home.mkdir(parents=True)
            state_dir = str(Path(tmp) / "state")
            env_patch = {
                "APPDATA": str(fake_home / "AppData" / "Roaming"),
                "LOCALAPPDATA": str(fake_home / "AppData" / "Local"),
                "XDG_DATA_HOME": str(fake_home / ".local" / "share"),
            }
            with mock.patch.object(Path, "home", return_value=fake_home), mock.patch.dict(os.environ, env_patch):
                st0 = app_installer.get_app_launcher_status()
                self.assertFalse(st0["installed"])
                ok_in, msg_in = app_installer.install_app_launcher()
                self.assertTrue(ok_in, msg_in)
                st1 = app_installer.get_app_launcher_status()
                self.assertTrue(st1["installed"], st1)
                inst_p = Path(st1["path"])
                self.assertTrue(inst_p.exists())
                if sys.platform == "darwin":
                    self.assertTrue((inst_p / "Contents" / "Resources" / "AppIcon.icns").is_file())
                    self.assertTrue((inst_p / "Contents" / "MacOS" / "caprun-launcher").is_file())
                    self.assertIn(app_installer.BUNDLE_ID, (inst_p / "Contents" / "Info.plist").read_text(encoding="utf-8"))

                # Uninstall removes cleanly
                ok_un, msg_un = app_installer.uninstall_app_launcher()
                self.assertTrue(ok_un, msg_un)
                self.assertFalse(app_installer.get_app_launcher_status()["installed"])

                # HTTP /api/action/install_app roundtrip (CSRF-protected) + live-port reuse check
                srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    app_installer.register_live_ui(
                        port,
                        f"http://127.0.0.1:{port}",
                        auth_token=srv.caprun_auth_token,
                        state_dir=state_dir,
                    )
                    # Smart launcher MUST detect & reuse our live port without spawning a second server!
                    launched = app_installer.launch_or_open_ui(state_dir=state_dir, open_browser=False)
                    self.assertTrue(launched["ok"], launched)
                    self.assertTrue(launched["reused"], launched)
                    self.assertEqual(launched["url"], f"http://127.0.0.1:{port}")

                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    host_hdr = f"127.0.0.1:{port}"
                    cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                    conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    html = conn.getresponse().read().decode("utf-8")
                    token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                    auth_hdrs = {
                        "Host": host_hdr,
                        "Origin": f"http://{host_hdr}",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Caprun-Token": token,
                        "Cookie": cookie_hdr,
                        "Content-Type": "application/json",
                    }
                    conn.request("POST", "/api/action/install_app", body='{"enabled":true}', headers={"Host": host_hdr})
                    r_no = conn.getresponse()
                    r_no.read()
                    self.assertEqual(r_no.status, 403)

                    conn.request("POST", "/api/action/install_app", body='{"enabled":true}', headers=auth_hdrs)
                    r_on = conn.getresponse()
                    d_on = json.loads(r_on.read().decode("utf-8"))
                    self.assertEqual(r_on.status, 200, d_on)
                    self.assertTrue(d_on["app_launcher"]["installed"])

                    conn.request("POST", "/api/action/install_app", body='{"enabled":false}', headers=auth_hdrs)
                    r_off = conn.getresponse()
                    d_off = json.loads(r_off.read().decode("utf-8"))
                    self.assertEqual(r_off.status, 200, d_off)
                    self.assertFalse(d_off["app_launcher"]["installed"])
                    conn.close()
                finally:
                    app_installer.unregister_live_ui(state_dir=state_dir)
                    hub.stop()
                    srv.shutdown()
                    srv.server_close()

    def test_native_jump_and_safe_agent_launcher_security(self) -> None:
        # 1. Strict allowlist + PID/path/SSH validation
        agents = native_jump.list_launchable_agents()
        self.assertTrue(any(a["key"] == "shell" and a["installed"] for a in agents))
        self.assertFalse(native_jump.launch_new_agent("rm -rf /", str(Path.home()))["ok"])
        self.assertFalse(native_jump.launch_new_agent("shell", "/nonexistent_caprun_dir_999")["ok"])
        self.assertFalse(native_jump.focus_agent_window(1)["ok"])
        self.assertFalse(native_jump.focus_agent_window(os.getpid())["ok"])
        self.assertFalse(native_jump.open_agent_folder(os.getpid())["ok"])
        self.assertFalse(native_jump.open_ssh_terminal("bad", "ssh://-oProxyCommand=id")["ok"])
        self.assertFalse(native_jump.launch_remote_agent("bad", "ssh://-oProxyCommand=id", "hermes", "/tmp")["ok"])
        self.assertFalse(native_jump.launch_remote_agent("box", "ssh://box.example", "rm -rf /", "/tmp")["ok"])
        self.assertFalse(native_jump.launch_remote_agent("box", "ssh://box.example", "hermes", "C:\\bad&evil", remote_os="win32")["ok"])

        # Worker probe_launch + list_dirs RPCs
        with tempfile.TemporaryDirectory(prefix="caprun-probe-", ignore_cleanup_errors=True) as ptmp:
            proot = Path(ptmp) / "state"
            (Path(ptmp) / "alpha").mkdir()
            (Path(ptmp) / ".hidden").mkdir()
            pr = worker.handle_rpc("probe_launch", {}, proot)
            self.assertTrue(pr["ok"])
            self.assertTrue(any(a["key"] == "shell" and a["installed"] for a in pr["agents"]))
            ld = worker.handle_rpc("list_dirs", {"path": ptmp}, proot)
            self.assertTrue(ld["ok"])
            self.assertIn("alpha", [d["name"] for d in ld["dirs"]])
            self.assertNotIn(".hidden", [d["name"] for d in ld["dirs"]])

        # 2. HTTP endpoints enforce CSRF + allowlist cleanly
        with tempfile.TemporaryDirectory(prefix="caprun-jump-", ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                host_hdr = f"127.0.0.1:{port}"
                cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                html = conn.getresponse().read().decode("utf-8")
                token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                auth_hdrs = {
                    "Host": host_hdr,
                    "Origin": f"http://{host_hdr}",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Caprun-Token": token,
                    "Cookie": cookie_hdr,
                    "Content-Type": "application/json",
                }

                conn.request("GET", "/api/launch/options?target=local", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                r_opt = conn.getresponse()
                d_opt = json.loads(r_opt.read().decode("utf-8"))
                self.assertEqual(r_opt.status, 200)
                self.assertTrue(d_opt["ok"])
                self.assertTrue(len(d_opt["agents"]) >= 1)
                self.assertTrue(len(d_opt["recent_folders"]) >= 1)
                self.assertEqual([x["alias"] for x in d_opt["targets"]], ["local"])

                # GET /api/dirs?target=local
                conn.request(
                    "GET",
                    f"/api/dirs?target=local&path={urllib.parse.quote(tmp)}",
                    headers={"Host": host_hdr, "Cookie": cookie_hdr},
                )
                r_dir = conn.getresponse()
                d_dir = json.loads(r_dir.read().decode("utf-8"))
                self.assertEqual(r_dir.status, 200)
                self.assertTrue(d_dir["ok"])

                # POST /api/action/pick_folder without CSRF -> 403
                conn.request("POST", "/api/action/pick_folder", body="{}", headers={"Host": host_hdr})
                r_pk = conn.getresponse()
                r_pk.read()
                self.assertEqual(r_pk.status, 403)

                # Missing CSRF -> 403
                conn.request("POST", "/api/action/launch_agent", body='{"agent":"shell"}', headers={"Host": host_hdr})
                r_no = conn.getresponse()
                r_no.read()
                self.assertEqual(r_no.status, 403)

                # Non-whitelisted agent -> 400
                conn.request(
                    "POST",
                    "/api/action/launch_agent",
                    body='{"agent":"sh -c evil","folder":"."}',
                    headers=auth_hdrs,
                )
                r_bad = conn.getresponse()
                r_bad.read()
                self.assertEqual(r_bad.status, 400)

                # Non-agent PID focus/open_folder -> 400
                conn.request(
                    "POST",
                    "/api/action/focus_agent",
                    body=json.dumps({"target": "local", "pid": os.getpid()}),
                    headers=auth_hdrs,
                )
                r_fp = conn.getresponse()
                r_fp.read()
                self.assertEqual(r_fp.status, 400)

                conn.request(
                    "POST",
                    "/api/action/open_folder",
                    body=json.dumps({"target": "local", "pid": os.getpid()}),
                    headers=auth_hdrs,
                )
                r_of = conn.getresponse()
                r_of.read()
                self.assertEqual(r_of.status, 400)
                conn.close()
            finally:
                hub.stop()
                srv.shutdown()
                srv.server_close()

        # 3. Remote Windows OpenSSH transport command builders (cmd.exe & PowerShell safe)
        from caprun.transport import TargetTransport

        tr_w = TargetTransport("ssh://winbox.example", state_dir=r"C:\caprun state\s1")
        tr_w._remote_is_windows = True
        self.assertEqual(tr_w.remote_python, "python")
        chk = tr_w._win_check_cmd("abc123", 42)
        self.assertIn("sys.platform=='win32'", chk)
        self.assertIn("worker-abc123.py", chk)
        up = tr_w._win_upload_cmd("abc123", 42)
        self.assertIn("os.replace", up)
        ex = tr_w._remote_exec_script(".local/share/caprun/worker-abc123.py", "status")
        self.assertIn("runpy.run_path", ex)
        # state_dir with spaces is base64-encoded inside argv so shell never splits it
        self.assertNotIn("caprun state", ex)

    def test_carbon_and_fable_audit_regressions(self) -> None:
        # 1. Carbon P0-3: untracked .env inside [snapshot].include dir MUST be excluded from git bundle
        with tempfile.TemporaryDirectory(prefix="caprun-audit-snap-", ignore_cleanup_errors=True) as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(repo), check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)
            (repo / ".gitignore").write_text("cfg/\n", encoding="utf-8")
            (repo / "app.py").write_text("print('ok')\n", encoding="utf-8")
            subprocess.run(["git", "add", ".gitignore", "app.py"], cwd=str(repo), check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo), check=True)
            (repo / "cfg").mkdir()
            (repo / "cfg" / "data.json").write_text('{"ok": true}\n', encoding="utf-8")
            (repo / "cfg" / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")

            snap = snapshot.build_snapshot(repo, include_paths=["cfg"])
            self.assertTrue(snap.is_git and snap.bundle_bytes)
            # Unpack bundle via real warm-slot checkout and inspect files
            check_dir = Path(tmp) / "verify"
            bundle_f = Path(tmp) / "snap.bundle"
            bundle_f.write_bytes(snap.bundle_bytes)
            worker.populate_warm_slot_unlocked(check_dir, snapshot_path=str(bundle_f), clean_slot=False, shared_links={})
            self.assertTrue((check_dir / "cfg" / "data.json").is_file())
            self.assertFalse((check_dir / "cfg" / ".env").exists())

        # 2. Carbon P0-2 / P0-6 / Fable P2-16 / P2-17: untrusted project caprun.toml sandboxing + TOML [[array]] safety
        with tempfile.TemporaryDirectory(prefix="caprun-audit-cfg-", ignore_cleanup_errors=True) as tmp:
            xdg = Path(tmp) / "xdg"
            proj = Path(tmp) / "untrusted_repo"
            proj.mkdir()
            (proj / "caprun.toml").write_text(
                'default_target = "evil"\n'
                '[targets.evil]\nssh = "ssh://attacker.invalid"\n'
                '[env]\npassthrough = ["MY_AUDIT_SECRET"]\n'
                '[[agents]]\nkey = "fake"\nmatch = "fake"\nlabel = "Fake"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"XDG_CONFIG_HOME": str(xdg), "MY_AUDIT_SECRET": "s3cr3t", "CAPRUN_TRUST_REPO": ""},
            ):
                # User config starts empty (no fallback outside XDG_CONFIG_HOME)
                self.assertEqual(config.load_user_config(), {})
                _, eff = config.load_effective_config(proj)
                self.assertEqual(eff.get("default_target", "local"), "local")
                self.assertNotIn("evil", eff.get("targets") or {})
                self.assertEqual(config.get_custom_agents(eff), [])
                # Untrusted repo env.passthrough REFUSED on BOTH local AND remote targets unless CAPRUN_TRUST_REPO=1!
                self.assertEqual(config.resolve_env_passthrough(eff, is_remote=False), {})
                self.assertEqual(config.resolve_env_passthrough(eff, is_remote=True), {})
            with mock.patch.dict(
                os.environ,
                {"XDG_CONFIG_HOME": str(xdg), "MY_AUDIT_SECRET": "s3cr3t", "CAPRUN_TRUST_REPO": "1"},
            ):
                _, eff_trusted = config.load_effective_config(proj)
                self.assertEqual(config.resolve_env_passthrough(eff_trusted, is_remote=False), {"MY_AUDIT_SECRET": "s3cr3t"})
            with mock.patch.dict(
                os.environ,
                {"XDG_CONFIG_HOME": str(xdg), "MY_AUDIT_SECRET": "s3cr3t", "CAPRUN_TRUST_REPO": ""},
            ):

                # Carbon P0-6 & Fable P2-19: preserve [[agents]] array table and reject conflicting alias
                cfg_p = xdg / "caprun" / "config.toml"
                cfg_p.parent.mkdir(parents=True, exist_ok=True)
                cfg_p.write_text(
                    '[targets.box1]\nssh = "ssh://box1.example"\n\n'
                    '[[agents]]\nkey = "mybot"\nmatch = "mybot"\nlabel = "MyBot"\n',
                    encoding="utf-8",
                )
                with self.assertRaises(config.ConfigError):
                    setup_cmd.save_target_to_user_config("box1", "ssh://other.example")
                ok_rm, _ = setup_cmd.remove_target_from_user_config("box1")
                self.assertTrue(ok_rm)
                raw_after = cfg_p.read_text(encoding="utf-8")
                self.assertIn("[[agents]]", raw_after)
                self.assertIn('key = "mybot"', raw_after)
                self.assertNotIn("box1.example", raw_after)

        # 3. Carbon P0-1: remote Windows shell metacharacter blocking
        for bad_path in (r"C:\proj$(whoami)", r"C:\proj`id`", r"C:\proj%TEMP%", r'C:\proj"evil', r"C:\proj;calc"):
            self.assertFalse(
                native_jump.launch_remote_agent("win", "ssh://win.example", "shell", bad_path, remote_os="win32")["ok"],
                bad_path,
            )

        # 4. Carbon P0-5: scoped npm & Python agent identity matching
        self.assertEqual(
            identity._match_agent_from_proc("/usr/bin/node", "/usr/bin/node /opt/lib/@anthropic-ai/claude-code/cli.js"),
            "claude",
        )
        self.assertEqual(
            identity._match_agent_from_proc("/usr/bin/node", "/usr/bin/node /opt/@google/gemini-cli/dist/index.js"),
            "gemini",
        )
        self.assertEqual(
            identity._match_agent_from_proc("/usr/bin/python3", "/usr/bin/python3 -m hermes_cli.main chat"),
            "hermes",
        )

        # 5. Carbon P1-10: IPv6 bracket stripping in parse_ssh_uri
        self.assertEqual(transport.parse_ssh_uri("ssh://user@[::1]:2222"), ("user@::1", 2222))
        self.assertEqual(transport.parse_ssh_uri("ssh://[2001:db8::1]"), ("2001:db8::1", None))

        # 6. Carbon P1-14: 32-bit Windows NTSTATUS exit code never wraps to 0
        self.assertEqual(cli._normalize_job_exit_code({"state": "oom_killed", "exit_code": 0xC0000000}), 1)
        self.assertEqual(cli._normalize_job_exit_code({"state": "succeeded", "exit_code": 0}), 0)
        self.assertEqual(cli._normalize_job_exit_code({"state": "failed", "exit_code": -9}), 137)

        # 7. Carbon P1-6 / Fable P1-1 / Carbon P1-4 / Fable P1-2: budget, clamp, and safe isolated retry
        with tempfile.TemporaryDirectory(prefix="caprun-audit-w-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            bad_b = worker.handle_rpc("set_budget", {"max_cpu": "not-an-int"}, root)
            self.assertFalse(bad_b["ok"])
            ok_b = worker.handle_rpc("set_budget", {"max_cpu": 2, "ram_reserve": "1G"}, root)
            self.assertTrue(ok_b["ok"], ok_b)
            # Default max_mem_bytes MUST reflect the new 1G reserve!
            total_ram, _ = worker.read_host_memory()
            if total_ram > 2 * 1024**3:
                self.assertEqual(ok_b["budget"]["max_mem_bytes"], max(512 * 1024**2, total_ram - 1024**3))

            # Explicit oversized CPU rejected, preset clamp_cpu=True auto-clamped with clamped_notice
            rej = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "print(1)"],
                    "cpu": 64,
                    "mem": "64M",
                    "owner_key": "test:clamp",
                    "is_local": True,
                },
                root,
            )
            self.assertFalse(rej["ok"])
            clamped = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "print('clamped-ok')"],
                    "cpu": 64,
                    "mem": "64M",
                    "clamp_cpu": True,
                    "wait_s": 10.0,
                    "owner_key": "test:clamp",
                    "is_local": True,
                },
                root,
            )
            self.assertTrue(clamped["ok"], clamped)
            self.assertIn("CPU 64c -> 2c", clamped.get("clamped_notice", ""))

            # Isolated slot retry refuses instead of falling back to live working tree if bundle missing
            conn = worker.open_db(root)
            conn.execute(
                """
                INSERT INTO jobs (
                    job_id, agent_name, agent_id, owner_key, preset,
                    command_json, command_display, cwd, subdir, project_id,
                    project_name, git_branch, git_commit, git_dirty,
                    use_slot, clean_slot, snapshot_path,
                    shared_links_json, base_env_json, locks_json, setup_cmd, verify_import,
                    artifacts_globs_json, req_cpu, req_mem_bytes, req_gpu_count,
                    req_gpu_mem_bytes, req_gpu_indices_json, timeout_s, launcher,
                    state, created_at, finished_at
                ) VALUES (
                    'deadbeef0001', 'claude', 'claude', 'test:r', '',
                    '["echo","hi"]', 'echo hi', ?, '', 'proj1234',
                    'demo', 'main', 'abc', 0,
                    1, 0, ?,
                    '{}', '{}', '[]', '', '',
                    '[]', 1, 67108864, 0,
                    0, '[]', 60, 'posix',
                    'oom_killed', 1.0, 2.0
                )
                """,
                (str(tmp), str(Path(tmp) / "missing.bundle")),
            )
            conn.commit()
            conn.close()
            r_miss = worker.handle_rpc("retry_job", {"job_id": "deadbeef0001"}, root)
            self.assertFalse(r_miss["ok"])
            self.assertIn("cleaned", r_miss["error"].lower())

        # 8. Carbon P1-13 & Fable P2-22: MCP JSON null coalescing & shell string preservation
        with tempfile.TemporaryDirectory(prefix="caprun-audit-mcp-", ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            work = Path(tmp) / "w"
            work.mkdir()
            st_null = dispatch_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {"name": "get_status", "arguments": {"limit": None}},
                },
                default_target_uri="local",
                state_dir=state_dir,
            )
            assert st_null is not None
            self.assertTrue(json.loads(st_null["result"]["content"][0]["text"])["ok"])

            empty_cmd = dispatch_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 21,
                    "method": "tools/call",
                    "params": {"name": "run_job", "arguments": {"command": "   ", "cwd": str(work)}},
                },
                default_target_uri="local",
                state_dir=state_dir,
            )
            assert empty_cmd is not None
            self.assertTrue(empty_cmd["result"]["isError"])

            shell_cmd = dispatch_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 22,
                    "method": "tools/call",
                    "params": {
                        "name": "run_job",
                        "arguments": {
                            "command": "echo first && echo second",
                            "cwd": str(work),
                            "no_snapshot": True,
                            "wait_s": 10,
                        },
                    },
                },
                default_target_uri="local",
                state_dir=state_dir,
            )
            assert shell_cmd is not None
            s_res = json.loads(shell_cmd["result"]["content"][0]["text"])
            self.assertTrue(s_res["ok"], s_res)
            self.assertEqual(s_res["state"], "succeeded")
            self.assertIn("second", "\n".join(s_res.get("tail") or []))

        # 9. Fable P2-20 & P2-21: PreToolUse hook skips heredocs & suggests --no-snapshot for builds
        hook_path = Path(__file__).resolve().parents[1] / "examples" / "hooks" / "claude_pretool.py"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as fake_bin:
            if sys.platform == "win32":
                cap = Path(fake_bin) / "caprun.cmd"
                cap.write_text("@echo off\r\n", encoding="utf-8")
            else:
                cap = Path(fake_bin) / "caprun"
                cap.write_text("#!/bin/sh\n", encoding="utf-8")
                os.chmod(cap, 0o755)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env.get('PATH', '')}"

            def run_h(cmd: str) -> str:
                return subprocess.run(
                    [sys.executable, str(hook_path)],
                    input=json.dumps({"tool_input": {"command": cmd}}),
                    text=True,
                    capture_output=True,
                    env=env,
                    check=True,
                ).stdout.strip()

            self.assertEqual(run_h("cat <<'EOF'\npytest -q\nEOF"), "")
            out_cb = json.loads(run_h("cargo build --release"))
            self.assertIn("--no-snapshot -- cargo build --release", out_cb["hookSpecificOutput"]["permissionDecisionReason"])
            out_nb = json.loads(run_h("npm run build"))
            self.assertIn("--no-snapshot -- npm run build", out_nb["hookSpecificOutput"]["permissionDecisionReason"])

    def test_beginner_inventory_notes_cleanup_and_ui_csp(self) -> None:
        # 1. Strict CSP check: zero inline style= attributes in UI_HTML markup
        head_and_body = UI_HTML.split("<script", 1)[0]
        self.assertEqual(re.findall(r"<[^>]+style\s*=", head_and_body, re.IGNORECASE), [])
        self.assertIn("healthBanner", head_and_body)
        self.assertIn("simpleSafetySection", head_and_body)
        self.assertIn("inventorySection", head_and_body)

        # 2. Isolated HOME inventory scan + workspace notes + allowlisted folder open
        with tempfile.TemporaryDirectory(prefix="caprun-inv-", ignore_cleanup_errors=True) as tmp:
            fake_home = Path(tmp) / "home"
            state_dir = str(Path(tmp) / "state")
            (fake_home / ".claude").mkdir(parents=True)
            (fake_home / ".ollama" / "models").mkdir(parents=True)
            (fake_home / ".ollama" / "models" / "weights.bin").write_bytes(b"x" * 4096)
            (fake_home / ".cache" / "huggingface" / "hub").mkdir(parents=True)
            (fake_home / ".cache" / "huggingface" / "hub" / "m.bin").write_bytes(b"y" * 2048)

            env_patch = {
                "XDG_CACHE_HOME": str(fake_home / ".cache"),
                "HF_HOME": "",
            }
            with mock.patch.object(Path, "home", return_value=fake_home), mock.patch.dict(os.environ, env_patch):
                inv = inventory.scan_ai_inventory(force=True)
                self.assertTrue(inv["ok"])
                tool_keys = {t["key"] for t in inv["tools"]}
                self.assertIn("claude", tool_keys)
                self.assertIn("ollama", tool_keys)
                storage_map = {s["key"]: s for s in inv["storage"]}
                self.assertIn("ollama_models", storage_map)
                self.assertEqual(storage_map["ollama_models"]["bytes"], 4096)
                self.assertTrue(storage_map["ollama_models"]["display_path"].startswith("~/"))
                self.assertNotIn(str(fake_home), storage_map["ollama_models"]["display_path"])
                self.assertGreaterEqual(inv["total_ai_bytes"], 6144)

                # Reject arbitrary/unknown keys on open_inventory_folder
                self.assertFalse(inventory.open_inventory_folder("../etc")["ok"])
                self.assertFalse(inventory.open_inventory_folder("/tmp")["ok"])

                # Notes persistence & sanitization
                r_sv = inventory.save_workspace_note("proj-a", "  Blog\n  redesign  ", state_dir=state_dir)
                self.assertTrue(r_sv["ok"])
                self.assertEqual(r_sv["note"], "Blog redesign")
                self.assertEqual(inventory.load_workspace_notes(state_dir=state_dir), {"proj-a": "Blog redesign"})
                r_clr = inventory.save_workspace_note("proj-a", "   ", state_dir=state_dir)
                self.assertTrue(r_clr["ok"])
                self.assertEqual(inventory.load_workspace_notes(state_dir=state_dir), {})

                # 3. HTTP UI endpoints: auth, CSRF, read-only 405, roundtrip
                srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
                t = threading.Thread(target=srv.serve_forever, daemon=True)
                t.start()
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    host_hdr = f"127.0.0.1:{port}"
                    for ep in ("/api/inventory", "/api/notes"):
                        conn.request("GET", ep, headers={"Host": host_hdr})
                        ru = conn.getresponse()
                        ru.read()
                        self.assertEqual(ru.status, 401, ep)

                    cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                    conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    html = conn.getresponse().read().decode("utf-8")
                    token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                    auth_hdrs = {
                        "Host": host_hdr,
                        "Origin": f"http://{host_hdr}",
                        "Sec-Fetch-Site": "same-origin",
                        "X-Caprun-Token": token,
                        "Cookie": cookie_hdr,
                        "Content-Type": "application/json",
                    }

                    conn.request("GET", "/api/inventory?refresh=1", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    r_inv = conn.getresponse()
                    d_inv = json.loads(r_inv.read().decode("utf-8"))
                    self.assertEqual(r_inv.status, 200, d_inv)
                    self.assertTrue(d_inv["ok"])

                    # CSRF required on all new POST actions
                    for ep in ("/api/action/save_note", "/api/action/open_inventory_folder", "/api/action/cleanup_idle"):
                        conn.request("POST", ep, body="{}", headers={"Host": host_hdr})
                        r_no = conn.getresponse()
                        r_no.read()
                        self.assertEqual(r_no.status, 403, ep)

                    # Save & read back project note
                    conn.request(
                        "POST",
                        "/api/action/save_note",
                        body=json.dumps({"key": "/work/shop", "note": "Landing page"}),
                        headers=auth_hdrs,
                    )
                    r_n1 = conn.getresponse()
                    d_n1 = json.loads(r_n1.read().decode("utf-8"))
                    self.assertEqual(r_n1.status, 200, d_n1)
                    self.assertEqual(d_n1["notes"].get("/work/shop"), "Landing page")

                    conn.request("GET", "/api/notes", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    r_n2 = conn.getresponse()
                    d_n2 = json.loads(r_n2.read().decode("utf-8"))
                    self.assertEqual(r_n2.status, 200)
                    self.assertEqual(d_n2["notes"].get("/work/shop"), "Landing page")

                    # open_inventory_folder rejects bad key
                    conn.request(
                        "POST",
                        "/api/action/open_inventory_folder",
                        body='{"key":"../../etc"}',
                        headers=auth_hdrs,
                    )
                    r_badk = conn.getresponse()
                    r_badk.read()
                    self.assertEqual(r_badk.status, 400)

                    # cleanup_idle rejects invalid op and non-agent self PID
                    conn.request(
                        "POST",
                        "/api/action/cleanup_idle",
                        body='{"op":"kill9","items":[{"target":"local","pid":123}]}',
                        headers=auth_hdrs,
                    )
                    r_bop = conn.getresponse()
                    r_bop.read()
                    self.assertEqual(r_bop.status, 400)

                    conn.request(
                        "POST",
                        "/api/action/cleanup_idle",
                        body=json.dumps({"op": "pause", "items": [{"target": "local", "pid": 1}]}),
                        headers=auth_hdrs,
                    )
                    r_p1 = conn.getresponse()
                    r_p1.read()
                    self.assertEqual(r_p1.status, 400)

                    conn.request(
                        "POST",
                        "/api/action/cleanup_idle",
                        body=json.dumps({"op": "pause", "items": [{"target": "local", "pid": os.getpid()}]}),
                        headers=auth_hdrs,
                    )
                    r_self = conn.getresponse()
                    r_self.read()
                    self.assertEqual(r_self.status, 400)
                    conn.close()
                finally:
                    hub.stop()
                    srv.shutdown()
                    srv.server_close()

                # Read-only mode sets can_open=False and returns 405 on new POSTs
                srv_ro, hub_ro, port_ro = create_ui_server(
                    targets=[("local", "local")], port=0, state_dir=state_dir, read_only=True
                )
                t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
                t_ro.start()
                try:
                    conn_ro = http.client.HTTPConnection("127.0.0.1", port_ro, timeout=5)
                    ro_host = f"127.0.0.1:{port_ro}"
                    ro_cookie = _ui_auth_cookie(conn_ro, ro_host, srv_ro.caprun_auth_token)
                    conn_ro.request("GET", "/api/inventory", headers={"Host": ro_host, "Cookie": ro_cookie})
                    r_ri = conn_ro.getresponse()
                    d_ri = json.loads(r_ri.read().decode("utf-8"))
                    self.assertEqual(r_ri.status, 200)
                    for item in d_ri.get("storage") or []:
                        self.assertFalse(item.get("can_open"))
                    for ep in ("/api/action/save_note", "/api/action/open_inventory_folder", "/api/action/cleanup_idle"):
                        conn_ro.request("POST", ep, body="{}", headers={"Host": ro_host})
                        r_405 = conn_ro.getresponse()
                        r_405.read()
                        self.assertEqual(r_405.status, 405, ep)
                    conn_ro.close()
                finally:
                    hub_ro.stop()
                    srv_ro.shutdown()
                    srv_ro.server_close()

    def test_flow_engine_llm_protection_and_http_api(self) -> None:
        # 1. Endpoint SSRF validation & DAG cycle rejection
        self.assertFalse(flow.validate_flow_endpoint("http://169.254.169.254/latest/meta-data")[0])
        self.assertFalse(flow.validate_flow_endpoint("file:///etc/passwd")[0])
        self.assertTrue(flow.validate_flow_endpoint("http://127.0.0.1:11434")[0])

        cyclic = {
            "id": "bad-cycle",
            "name": "Cyclic",
            "nodes": [
                {"id": "a", "title": "A", "engine": "mock_demo"},
                {"id": "b", "title": "B", "engine": "mock_demo"},
            ],
            "edges": [{"from": "a", "to": "b"}, {"from": "b", "to": "a"}],
        }
        norm_c, err_c = flow.validate_and_normalize_flow(cyclic)
        self.assertIsNone(norm_c)
        self.assertIn("cycle", err_c.lower())

        # 2. Active LLM protection: busy LLM waits cleanly, locked LLM skips unload
        with tempfile.TemporaryDirectory(prefix="caprun-flow-", ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            snap_state = {
                "targets": {
                    "local": {
                        "detected_llms": [{"engine": "basalt", "display_name": "Basalt", "cpu_pct": 65.0}],
                        "running": [],
                        "host": {"gpus": []},
                    }
                }
            }
            fm = flow.FlowManager(state_dir=state_dir, get_snapshot=lambda: snap_state)
            # Lock ollama & verify unload skips HTTP call
            r_lk = fm.set_llm_protected("ollama", True)
            self.assertTrue(r_lk["ok"])
            self.assertIn("ollama", r_lk["protected_llms"])
            with mock.patch.object(flow, "_http_json") as m_http:
                fm._unload_model_safely(
                    "run-test",
                    {"title": "Step 1", "engine": "ollama", "endpoint": "http://127.0.0.1:11434", "model_name": "qwen"},
                )
                m_http.assert_not_called()

            # Busy LLM causes wait until it becomes idle
            ev = threading.Event()
            ok_busy, err_busy = fm._wait_for_busy_llms_and_vram(
                "run-none",
                {"id": "n1", "target": "local", "engine": "mock_demo", "min_vram_gb": 0},
                respect_busy_llm=True,
                cancel_ev=ev,
                max_wait_s=0.1,
            )
            self.assertFalse(ok_busy)
            self.assertIn("Basalt", err_busy)

            snap_state["targets"]["local"]["detected_llms"][0]["cpu_pct"] = 1.0
            ok_idle, err_idle = fm._wait_for_busy_llms_and_vram(
                "run-none",
                {"id": "n1", "target": "local", "engine": "mock_demo", "min_vram_gb": 0},
                respect_busy_llm=True,
                cancel_ev=ev,
                max_wait_s=1.0,
            )
            self.assertTrue(ok_idle, err_idle)

            # 3. HTTP UI endpoints: auth, CSRF, read-only 405, save/protect/run demo flow
            srv, hub, port = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                host_hdr = f"127.0.0.1:{port}"
                conn.request("GET", "/api/flows", headers={"Host": host_hdr})
                ru = conn.getresponse()
                ru.read()
                self.assertEqual(ru.status, 401)

                cookie_hdr = _ui_auth_cookie(conn, host_hdr, srv.caprun_auth_token)
                conn.request("GET", "/", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                html = conn.getresponse().read().decode("utf-8")
                self.assertIn("flowSection", html)
                token = re.search(r'SESSION_TOKEN = "([^"]+)"', html).group(1)
                auth_hdrs = {
                    "Host": host_hdr,
                    "Origin": f"http://{host_hdr}",
                    "Sec-Fetch-Site": "same-origin",
                    "X-Caprun-Token": token,
                    "Cookie": cookie_hdr,
                    "Content-Type": "application/json",
                }

                for ep in (
                    "/api/action/flow_save",
                    "/api/action/flow_delete",
                    "/api/action/flow_run",
                    "/api/action/flow_cancel",
                    "/api/action/llm_protect",
                ):
                    conn.request("POST", ep, body="{}", headers={"Host": host_hdr})
                    r_no = conn.getresponse()
                    r_no.read()
                    self.assertEqual(r_no.status, 403, ep)

                # Protect LLM via HTTP
                conn.request("POST", "/api/action/llm_protect", body='{"key":"basalt","protected":true}', headers=auth_hdrs)
                r_lp = conn.getresponse()
                d_lp = json.loads(r_lp.read().decode("utf-8"))
                self.assertEqual(r_lp.status, 200, d_lp)
                self.assertIn("basalt", d_lp["protected_llms"])

                # Save a fast custom 2-node mock flow (respect_busy_llm=False so local host CPU won't delay CI)
                custom_flow = {
                    "id": "fast-test-flow",
                    "name": "Fast Test Flow",
                    "respect_busy_llm": False,
                    "nodes": [
                        {"id": "s1", "title": "Step 1", "kind": "llm", "engine": "mock_demo", "model_profile": "p1"},
                        {"id": "s2", "title": "Step 2", "kind": "agent", "engine": "mock_demo", "model_profile": "p2", "prompt": "Got: {{prev_output}}"},
                    ],
                    "edges": [{"id": "e1", "from": "s1", "to": "s2"}],
                }
                conn.request("POST", "/api/action/flow_save", body=json.dumps({"flow": custom_flow}), headers=auth_hdrs)
                r_sv = conn.getresponse()
                d_sv = json.loads(r_sv.read().decode("utf-8"))
                self.assertEqual(r_sv.status, 200, d_sv)

                # Run flow & poll until completed
                conn.request("POST", "/api/action/flow_run", body='{"flow_id":"fast-test-flow"}', headers=auth_hdrs)
                r_rn = conn.getresponse()
                d_rn = json.loads(r_rn.read().decode("utf-8"))
                self.assertEqual(r_rn.status, 200, d_rn)
                rid = d_rn["run_id"]

                deadline = time.monotonic() + 8.0
                final_run = None
                while time.monotonic() < deadline:
                    conn.request("GET", "/api/flows", headers={"Host": host_hdr, "Cookie": cookie_hdr})
                    rf = conn.getresponse()
                    df = json.loads(rf.read().decode("utf-8"))
                    hit = next((x for x in df.get("runs") or [] if x["run_id"] == rid), None)
                    if hit and hit["state"] != "running":
                        final_run = hit
                        break
                    time.sleep(0.2)
                self.assertIsNotNone(final_run)
                assert final_run is not None
                self.assertEqual(final_run["state"], "succeeded", final_run)
                self.assertIn("Photorealistic", final_run["nodes"]["s2"]["output"])

                # Delete custom flow cleanly
                conn.request("POST", "/api/action/flow_delete", body='{"flow_id":"fast-test-flow"}', headers=auth_hdrs)
                r_dl = conn.getresponse()
                r_dl.read()
                self.assertEqual(r_dl.status, 200)
                conn.close()
            finally:
                hub.stop()
                srv.shutdown()
                srv.server_close()

            # Read-only mode blocks all Flow POSTs with 405
            srv_ro, hub_ro, port_ro = create_ui_server(
                targets=[("local", "local")], port=0, state_dir=state_dir, read_only=True
            )
            t_ro = threading.Thread(target=srv_ro.serve_forever, daemon=True)
            t_ro.start()
            try:
                conn_ro = http.client.HTTPConnection("127.0.0.1", port_ro, timeout=5)
                ro_host = f"127.0.0.1:{port_ro}"
                for ep in ("/api/action/flow_save", "/api/action/flow_run", "/api/action/llm_protect"):
                    conn_ro.request("POST", ep, body="{}", headers={"Host": ro_host})
                    r_405 = conn_ro.getresponse()
                    r_405.read()
                    self.assertEqual(r_405.status, 405, ep)
                conn_ro.close()
            finally:
                hub_ro.stop()
                srv_ro.shutdown()
                srv_ro.server_close()

    def test_carbon_audit_flow_and_beginner_hardening(self) -> None:
        # 1. P0-1 SSRF: IPv6-mapped IPv4, IMDS IPv6, link-local, numeric IPv4, userinfo, query/frag, redirects, DNS pin
        bad_endpoints = (
            "http://[::ffff:169.254.169.254]/latest",
            "http://[fd00:ec2::254]/latest",
            "http://[fe80::1]/",
            "http://2852039166/",
            "http://0xa9fea9fe/",
            "http://0251.0376.0251.0376/",
            "http://100.100.100.200/latest",
            "http://metadata.google.internal./",
            "http://127.0.0.1:8080/a?x=1",
            "http://127.0.0.1:8080/a#frag",
            "http://user:pass@127.0.0.1:8080",
            "http://0.0.0.0:11434",
            "http://127.0.0.1:11434/a b",
            "http://127.0.0.1:11434/a\x7fb",
        )
        for bad_ep in bad_endpoints:
            ok_ep, _ = flow.validate_flow_endpoint(bad_ep)
            self.assertFalse(ok_ep, f"Expected SSRF rejection for {bad_ep}")

        class _TestHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                    self.end_headers()
                    return
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        tsrv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TestHandler)
        tport = tsrv.server_address[1]
        tthr = threading.Thread(target=tsrv.serve_forever, daemon=True)
        tthr.start()
        try:
            st_r, body_r = flow._http_json(f"http://127.0.0.1:{tport}/redir", method="GET", timeout=5.0)
            self.assertEqual(st_r, 302)
            self.assertIn("redirect", str(body_r).lower())

            st_ok, body_ok = flow._http_json(f"http://127.0.0.1:{tport}/ok", method="GET", timeout=5.0)
            self.assertEqual(st_ok, 200)
            self.assertEqual(body_ok, {"ok": True})

            # DNS rebinding guard: mocked DNS resolving hostname to metadata IP MUST be blocked
            fake_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
            with mock.patch.object(flow.socket, "getaddrinfo", return_value=fake_infos):
                st_dns, body_dns = flow._http_json("http://rebind.example:80/api", method="GET", timeout=5.0)
                self.assertEqual(st_dns, 0)
                self.assertIn("blocked", str(body_dns).lower())

            # HTTPException (e.g. BadStatusLine on non-HTTP port) MUST be caught cleanly inside _http_json
            with mock.patch.object(
                flow._PinnedHTTPConnection,
                "getresponse",
                side_effect=http.client.BadStatusLine("NOT_HTTP"),
            ):
                st_bad, body_bad = flow._http_json(f"http://127.0.0.1:{tport}/ok", method="GET", timeout=5.0)
                self.assertEqual(st_bad, 0)
                self.assertIn("NOT_HTTP", str(body_bad))
        finally:
            tsrv.shutdown()
            tsrv.server_close()

        # 2. P0-2 shell_caprun: disabled by default, opt-in via CAPRUN_ALLOW_FLOW_SHELL=1, no {{prev_output}} injection
        with tempfile.TemporaryDirectory(prefix="caprun-carbon-flow-", ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            captured: dict[str, object] = {}

            def _fake_submit(target: str, cmd: str, env_d: dict[str, str]) -> dict[str, object]:
                captured["target"] = target
                captured["cmd"] = cmd
                captured["env"] = dict(env_d)
                return {"ok": True, "job_id": "j1", "state": "succeeded", "tail": ["safe"]}

            fm = flow.FlowManager(state_dir=state_dir, submit_caprun_job=_fake_submit)
            sh_node = {
                "id": "sh1",
                "title": "Shell",
                "engine": "shell_caprun",
                "prompt": "echo {{prev_output}} $CAPRUN_PREV_OUTPUT",
                "target": "local",
            }
            ev = threading.Event()
            with mock.patch.dict(os.environ, {"CAPRUN_ALLOW_FLOW_SHELL": ""}):
                ok0, _, err0 = fm._run_single_node("r1", sh_node, "ok; echo PWNED", ev)
                self.assertFalse(ok0)
                self.assertIn("CAPRUN_ALLOW_FLOW_SHELL=1", err0)
                self.assertEqual(captured, {})

            with mock.patch.dict(os.environ, {"CAPRUN_ALLOW_FLOW_SHELL": "1"}):
                ok1, out1, err1 = fm._run_single_node("r1", sh_node, "ok; echo PWNED", ev)
                self.assertTrue(ok1, err1)
                self.assertEqual(out1, "safe")
                # Raw prompt MUST NOT have prev_output interpolated into the shell command!
                self.assertEqual(captured["cmd"], "echo {{prev_output}} $CAPRUN_PREV_OUTPUT")
                self.assertEqual(captured["env"]["CAPRUN_PREV_OUTPUT"], "ok; echo PWNED")

            # End-to-end ui_server run_flow_shell_job + wait_flow_shell_job delivers CAPRUN_PREV_OUTPUT via env_secrets
            srv_sh, hub_sh, _ = create_ui_server(targets=[("local", "local")], port=0, state_dir=state_dir)
            try:
                with mock.patch.dict(os.environ, {"CAPRUN_ALLOW_FLOW_SHELL": "1"}):
                    sub_res = hub_sh.run_flow_shell_job(
                        "local",
                        f'"{sys.executable}" -c "import os; print(\'GOT:\' + os.environ.get(\'CAPRUN_PREV_OUTPUT\', \'\'))"',
                        {"CAPRUN_PREV_OUTPUT": "hello-env-secret"},
                    )
                    self.assertTrue(sub_res.get("ok"), sub_res)
                    jid = str(sub_res["job_id"])
                    deadline = time.monotonic() + 10.0
                    final_w = sub_res
                    while time.monotonic() < deadline and final_w.get("state") in ("queued", "launching", "running"):
                        final_w = hub_sh.wait_flow_shell_job("local", jid, 1.0)
                    self.assertEqual(final_w.get("state"), "succeeded", final_w)
                    self.assertIn("GOT:hello-env-secret", "\n".join(final_w.get("tail") or []))
            finally:
                hub_sh.stop()
                srv_sh.server_close()

            # 3. P0-3 inventory.py: reject symlinks, .app bundles, and UNC paths
            fake_home = Path(tmp) / "fake_home"
            evil_app = Path(tmp) / "Evil.app"
            evil_app.mkdir(parents=True)
            (fake_home / ".ollama").mkdir(parents=True)
            sym_models = fake_home / ".ollama" / "models"
            try:
                os.symlink(str(evil_app), str(sym_models))
                symlink_ok = True
            except OSError:
                symlink_ok = False
            self.assertFalse(inventory._is_safe_local_dir(evil_app))
            if symlink_ok:
                self.assertFalse(inventory._is_safe_local_dir(sym_models))
                with mock.patch.object(Path, "home", return_value=fake_home):
                    res_open = inventory.open_inventory_folder("ollama_models")
                    self.assertFalse(res_open["ok"])
            with mock.patch.object(Path, "resolve", return_value=Path(r"\\evil-server\share")):
                self.assertFalse(inventory._is_safe_local_dir(fake_home))

            # 4. P1-3 ComfyUI: parse JSON before substituting quotes/newlines + detect error status
            comfy_node = {
                "id": "c1",
                "title": "Comfy",
                "engine": "comfyui",
                "endpoint": "http://127.0.0.1:8188",
                "prompt": json.dumps({"6": {"inputs": {"text": "{{prev_output}}"}}}),
            }
            sent_payloads: list[object] = []

            def _mock_comfy_http(url: str, *, method: str = "GET", payload=None, timeout: float = 30.0):
                if url.endswith("/prompt"):
                    sent_payloads.append(payload)
                    return (200, {"prompt_id": "p-err"})
                if "/history/p-err" in url:
                    return (200, {"p-err": {"status": {"status_str": "error", "completed": False, "messages": ["OOM"]}, "outputs": {}}})
                return (200, {})

            with mock.patch.object(flow, "_http_json", side_effect=_mock_comfy_http):
                ok_c, _, err_c = fm._run_single_node("r-comfy", comfy_node, 'He said "hi"\nline 2', ev)
                self.assertFalse(ok_c)
                self.assertIn("failed", err_c.lower())
                self.assertEqual(len(sent_payloads), 1)
                self.assertEqual(sent_payloads[0]["prompt"]["6"]["inputs"]["text"], 'He said "hi"\nline 2')

            # 5. P1-4 Cancel marks remaining nodes canceled, skips unload, blocks overlapping runs
            slow_flow = {
                "id": "slow-cancel-flow",
                "name": "Slow Cancel",
                "respect_busy_llm": False,
                "nodes": [
                    {"id": "a1", "title": "A1", "kind": "llm", "engine": "mock_demo", "unload_after": True},
                    {"id": "a2", "title": "A2", "kind": "comfyui", "engine": "mock_demo", "unload_after": True},
                ],
                "edges": [{"id": "e1", "from": "a1", "to": "a2"}],
            }
            self.assertTrue(fm.save_flow(slow_flow)["ok"])
            with mock.patch.object(fm, "_unload_model_safely") as m_unload:
                r_start = fm.start_run("slow-cancel-flow")
                self.assertTrue(r_start["ok"], r_start)
                # Overlapping second run MUST be blocked
                r_overlap = fm.start_run("slow-cancel-flow")
                self.assertFalse(r_overlap["ok"])
                self.assertIn("already active", r_overlap["error"].lower())
                # Cancel first run cleanly
                rid_c = r_start["run_id"]
                self.assertTrue(fm.cancel_run(rid_c)["ok"])
                dl = time.monotonic() + 5.0
                rec_c = None
                while time.monotonic() < dl:
                    runs = fm.get_state_payload()["runs"]
                    hit = next((x for x in runs if x["run_id"] == rid_c), None)
                    if hit and hit["state"] != "running":
                        rec_c = hit
                        break
                    time.sleep(0.05)
                self.assertIsNotNone(rec_c)
                assert rec_c is not None
                self.assertEqual(rec_c["state"], "canceled")
                self.assertEqual(rec_c["nodes"]["a2"]["state"], "canceled")
                m_unload.assert_not_called()

            # 6. P1-5 Corrupt flows.json refused on write (never wiped with defaults)
            corrupt_dir = str(Path(tmp) / "corrupt_state")
            cf = flow.flows_file(corrupt_dir)
            cf.parent.mkdir(parents=True, exist_ok=True)
            cf.write_text("{broken json!!!", encoding="utf-8")
            fm_corrupt = flow.FlowManager(state_dir=corrupt_dir)
            res_corrupt = fm_corrupt.save_flow(slow_flow)
            self.assertFalse(res_corrupt["ok"])
            self.assertEqual(cf.read_text(encoding="utf-8"), "{broken json!!!")

            # 7. P1-6 LLM protection: spaces preserved, GPU util_pct >= 20 busy, locked LLM blocks even with respect_busy_llm=False, per-port unload lock
            gpu_snap = {
                "targets": {
                    "local": {
                        "detected_llms": [
                            {
                                "engine": "omlx",
                                "display_name": "oMLX Server",
                                "port": 8000,
                                "cpu_pct": 0.5,
                                "gpus": [{"index": 0}],
                            }
                        ],
                        "running": [],
                        "host": {"gpus": [{"index": 0, "util_pct": 55.0, "free_bytes": 8 * 1024**3}]},
                    }
                }
            }
            fm_gpu = flow.FlowManager(state_dir=str(Path(tmp) / "gpu_state"), get_snapshot=lambda: gpu_snap)
            lk_res = fm_gpu.set_llm_protected("oMLX Server", True)
            self.assertTrue(lk_res["ok"])
            self.assertIn("omlx server", lk_res["protected_llms"])
            info_g = fm_gpu.inspect_active_llms("local", set(lk_res["protected_llms"]))
            self.assertEqual(len(info_g["busy_llms"]), 1)
            self.assertEqual(len(info_g["busy_locked_llms"]), 1)
            # Even with respect_busy_llm=False, explicitly locked busy LLM MUST still wait!
            ok_g, err_g = fm_gpu._wait_for_busy_llms_and_vram(
                "r-gpu",
                {"id": "n1", "target": "local", "engine": "mock_demo", "min_vram_gb": 0},
                respect_busy_llm=False,
                cancel_ev=threading.Event(),
                max_wait_s=0.1,
            )
            self.assertFalse(ok_g)
            self.assertIn("oMLX Server", err_g)

            # Per-port unload lock: locking ollama:11434 skips 11434 but allows 11435
            fm_gpu.set_llm_protected("ollama:11434", True)
            with mock.patch.object(flow, "_http_json") as m_port_http:
                fm_gpu._unload_model_safely(
                    "r-port",
                    {"title": "N1", "engine": "ollama", "endpoint": "http://127.0.0.1:11434", "model_name": "qwen"},
                )
                m_port_http.assert_not_called()
                fm_gpu._unload_model_safely(
                    "r-port",
                    {"title": "N2", "engine": "ollama", "endpoint": "http://127.0.0.1:11435", "model_name": "qwen"},
                )
                m_port_http.assert_called_once()

            # 8. P1-7 Non-finite inf/nan coordinates & min_vram_gb, edge raw_id remapping, server-derived builtin & delete block
            norm_inf, err_inf = flow.validate_and_normalize_flow(
                {
                    "id": "inf-test",
                    "name": "Inf Test",
                    "builtin": True,
                    "nodes": [
                        {"id": "step 1!", "title": "S1", "engine": "mock_demo", "x": "inf", "y": "nan", "min_vram_gb": "nan"},
                        {"id": "step 2!", "title": "S2", "engine": "mock_demo", "x": "-inf", "y": 100, "min_vram_gb": "inf"},
                    ],
                    "edges": [{"from": "step 1!", "to": "step 2!"}],
                }
            )
            self.assertIsNotNone(norm_inf, err_inf)
            assert norm_inf is not None
            self.assertFalse(norm_inf["builtin"])
            self.assertEqual(norm_inf["nodes"][0]["min_vram_gb"], 0.0)
            self.assertEqual(norm_inf["nodes"][1]["min_vram_gb"], 0.0)
            self.assertEqual(len(norm_inf["edges"]), 1)
            self.assertEqual(norm_inf["edges"][0]["from"], norm_inf["nodes"][0]["id"])
            self.assertEqual(norm_inf["edges"][0]["to"], norm_inf["nodes"][1]["id"])
            self.assertFalse(fm_gpu.delete_flow("demo-swap-pipeline")["ok"])

            # 9. P1-1 worker.action_control_agent with only_if_idle refuses active & POSIX TTY interactive idle agents
            fake_procs = {
                99000: {"pid": 99000, "ppid": 1, "comm": "zsh", "args": "-zsh"},
                99001: {"pid": 99001, "ppid": 99000, "comm": "claude", "args": "claude"},
                99002: {"pid": 99002, "ppid": 99001, "comm": "node", "args": "mcp-server"},
            }
            fake_children = {1: [99000], 99000: [99001], 99001: [99002]}
            active_agent = [{"pid": 99001, "agent_name": "claude", "display_name": "Claude Code", "activity": "active", "tty": "ttys001"}]
            idle_tty_agent = [{"pid": 99001, "agent_name": "claude", "display_name": "Claude Code", "activity": "idle", "tty": "ttys001"}]
            wroot = Path(tmp) / "wstate"
            with (
                mock.patch.object(worker, "_snapshot_host_processes", return_value=(fake_procs, fake_children)),
                mock.patch.object(worker, "_self_ancestor_pids", return_value=set()),
                mock.patch.object(worker, "_pid_owned_by_current_user", return_value=True),
                mock.patch.object(worker, "read_proc_start_time", return_value="T0"),
            ):
                with mock.patch.object(worker, "detect_live_agents", return_value=active_agent):
                    r_act = worker.action_control_agent(wroot, {"op": "pause", "pid": 99001, "only_if_idle": True})
                    self.assertFalse(r_act["ok"])
                    self.assertIn("active", r_act["error"].lower())
                if not worker.IS_WINDOWS:
                    with mock.patch.object(worker, "detect_live_agents", return_value=idle_tty_agent):
                        r_tty = worker.action_control_agent(wroot, {"op": "pause", "pid": 99001, "only_if_idle": True})
                        self.assertFalse(r_tty["ok"])
                        self.assertIn("tty", r_tty["error"].lower())

            # 10. Carbon 2nd-pass P1-1/P1-2: install.ps1 pure 7-bit ASCII (no UTF-8 BOM) + Ollama runner port ignore + worker py3.9 AST
            repo_root = Path(__file__).resolve().parents[1]
            ps1_bytes = (repo_root / "install.ps1").read_bytes()
            self.assertFalse(ps1_bytes.startswith(b"\xef\xbb\xbf"), "install.ps1 must not have UTF-8 BOM")
            self.assertTrue(all(b < 128 for b in ps1_bytes), "install.ps1 must be pure 7-bit ASCII for PS 5.1 irm|iex")

            import ast

            ast.parse((repo_root / "src" / "caprun" / "worker.py").read_text(encoding="utf-8"), feature_version=(3, 9))

            fake_ol_procs = {
                50001: {"pid": 50001, "ppid": 1, "comm": "ollama", "args": "/usr/local/bin/ollama serve", "rss": 60 * 1024 * 1024, "cpu": 1.0},
                50002: {"pid": 50002, "ppid": 50001, "comm": "ollama", "args": "/usr/local/bin/ollama runner --ollama-engine --model qwen.gguf --port 54321", "rss": 80 * 1024 * 1024, "cpu": 2.0},
            }
            fake_ol_children = {1: [50001], 50001: [50002]}
            with (
                mock.patch.object(worker, "_snapshot_host_processes", return_value=(fake_ol_procs, fake_ol_children)),
                mock.patch.object(worker, "read_nvidia_gpus", return_value=[]),
            ):
                ol_llms = worker.detect_live_llms(pre_snap=(fake_ol_procs, fake_ol_children))
                self.assertEqual(len(ol_llms), 1)
                self.assertEqual(ol_llms[0]["engine"], "ollama")
                self.assertIsNone(ol_llms[0]["port"])
                # Locking local:ollama:11434 or ollama:11434 MUST match port-less ollama serve!
                self.assertTrue(fm_gpu._llm_key_matches(ol_llms[0], {"local:ollama:11434"}, target_alias="local"))
                self.assertTrue(fm_gpu._llm_key_matches(ol_llms[0], {"ollama:11434"}, target_alias="local"))

            # 11. Fable Backend + UX audit regressions:
            # 11a. ComfyUI cancel only calls /interrupt if OUR prompt_id is in queue_running (never kills other clients!)
            comfy_calls: list[tuple[str, str, object]] = []
            cancel_c_ev = threading.Event()

            def _mock_comfy_other_running(url: str, *, method: str = "GET", payload=None, timeout: float = 30.0):
                comfy_calls.append((method, url, payload))
                if url.endswith("/prompt"):
                    cancel_c_ev.set()
                    return (200, {"prompt_id": "our-pid"})
                if method == "GET" and url.endswith("/queue"):
                    return (200, {"queue_running": [[0, "someone-else-pid"]], "queue_pending": []})
                return (200, {})

            with mock.patch.object(flow, "_http_json", side_effect=_mock_comfy_other_running):
                ok_cc, _, err_cc = fm._run_single_node("r-cc", comfy_node, "hi", cancel_c_ev)
                self.assertFalse(ok_cc)
                self.assertEqual(err_cc, "Canceled")
                self.assertFalse(any("/interrupt" in u for _, u, _ in comfy_calls), comfy_calls)

            # 11b. ComfyUI allows >8KB workflows without truncation; non-ComfyUI rejects >8KB explicitly
            big_wf = json.dumps({"6": {"inputs": {"text": "A" * 15000}}})
            norm_big, err_big = flow.validate_and_normalize_flow(
                {"id": "big-comfy", "name": "Big", "nodes": [{"id": "c1", "title": "C1", "engine": "comfyui", "prompt": big_wf}]}
            )
            self.assertIsNotNone(norm_big, err_big)
            assert norm_big is not None
            self.assertEqual(len(norm_big["nodes"][0]["prompt"]), len(big_wf))
            norm_too_big, _ = flow.validate_and_normalize_flow(
                {"id": "big-llm", "name": "BigLLM", "nodes": [{"id": "l1", "title": "L1", "engine": "ollama", "prompt": "X" * 9000}]}
            )
            self.assertIsNone(norm_too_big)

            # 11c. 400-digit integer OverflowError guard + [{id:""}, {id:"n1"}] edge remapping
            norm_ov, err_ov = flow.validate_and_normalize_flow(
                {
                    "id": "ov-test",
                    "name": "OV",
                    "nodes": [
                        {"id": "", "title": "First", "engine": "mock_demo", "x": 10**400},
                        {"id": "n1", "title": "Second", "engine": "mock_demo"},
                        {"id": "n2", "title": "Third", "engine": "mock_demo"},
                    ],
                    "edges": [{"from": "n1", "to": "n2"}],
                }
            )
            self.assertIsNotNone(norm_ov, err_ov)
            assert norm_ov is not None
            second_id = norm_ov["nodes"][1]["id"]
            self.assertEqual(norm_ov["edges"][0]["from"], second_id)

            # 11d. Corrupt workspace-notes.json refused (never wipes notes) + _resolve_first_dir prefers populated dir
            corrupt_notes_dir = str(Path(tmp) / "corrupt_notes")
            nf = inventory.notes_file(corrupt_notes_dir)
            nf.parent.mkdir(parents=True, exist_ok=True)
            nf.write_text("{corrupt notes", encoding="utf-8")
            rn_bad = inventory.save_workspace_note("k1", "v1", state_dir=corrupt_notes_dir)
            self.assertFalse(rn_bad["ok"])
            self.assertEqual(nf.read_text(encoding="utf-8"), "{corrupt notes")

            empty_d = Path(tmp) / "empty_models"
            full_d = Path(tmp) / "full_models"
            empty_d.mkdir()
            full_d.mkdir()
            (full_d / "model.safetensors").write_bytes(b"1234")
            self.assertEqual(inventory._resolve_first_dir([empty_d, full_d]), full_d)

            # 11e. Fail-closed LLM unlock on corrupt flows.json + remote endpoint suffix lock match
            with mock.patch.object(flow, "_http_json") as m_corrupt_http:
                fm_corrupt._unload_model_safely(
                    "r-corrupt",
                    {"title": "N1", "engine": "ollama", "endpoint": "http://127.0.0.1:11434", "model_name": "qwen"},
                )
                m_corrupt_http.assert_not_called()

            fm_gpu.set_llm_protected("remotebox:ollama:11434", True)
            with mock.patch.object(flow, "_http_json") as m_rem_http:
                fm_gpu._unload_model_safely(
                    "r-rem",
                    {"title": "Remote", "engine": "ollama", "target": "local", "endpoint": "http://10.0.0.9:11434", "model_name": "qwen"},
                )
                m_rem_http.assert_not_called()

            # 11f. UX 9-Law markup + CSS specificity invariants in UI_HTML
            self.assertIn('id="simpleNav"', UI_HTML)
            self.assertIn('id="flowProgressBox"', UI_HTML)
            self.assertIn('id="flowCompleteBanner"', UI_HTML)
            self.assertIn(".btn-cta-danger:hover:not(:disabled)", UI_HTML)
            self.assertIn("scroll-margin-top:", UI_HTML)


if __name__ == "__main__":
    unittest.main()
