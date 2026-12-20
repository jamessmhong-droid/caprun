"""Tests for MCP stdio framing, UI security (--port 0, CSP nonce, cross-site), hooks, config, identity."""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from unittest import mock

from caprun import app_installer, cli, config, hooks, identity, native_jump, setup_cmd, snapshot, transport, worker
from caprun.mcp_server import TOOLS_SPEC, dispatch_jsonrpc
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


if __name__ == "__main__":
    unittest.main()
