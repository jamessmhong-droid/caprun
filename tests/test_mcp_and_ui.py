"""Tests for MCP server JSON-RPC tools, read-only Live UI security, and PreToolUse hook."""

from __future__ import annotations

import http.client
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from caprun.mcp_server import TOOLS_SPEC, dispatch_jsonrpc
from caprun.ui_server import TargetHub, make_handler


class TestMCPAndUI(unittest.TestCase):
    def test_mcp_5_tools_and_no_force_on_cancel(self) -> None:
        names = [t["name"] for t in TOOLS_SPEC]
        self.assertEqual(names, ["run_job", "wait_job", "get_logs", "get_status", "cancel_job"])
        cancel_spec = [t for t in TOOLS_SPEC if t["name"] == "cancel_job"][0]
        self.assertNotIn("force", cancel_spec["inputSchema"]["properties"])

        with tempfile.TemporaryDirectory() as tmp:
            state_dir = str(Path(tmp) / "state")
            init_resp = dispatch_jsonrpc(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                default_target_uri="local",
                state_dir=state_dir,
            )
            assert init_resp is not None
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "caprun")

            run_resp = dispatch_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "run_job",
                        "arguments": {
                            "command": [sys.executable, "-c", "print('hello-mcp')"],
                            "cwd": tmp,
                            "no_snapshot": True,
                            "wait_s": 10.0,
                        },
                    },
                },
                default_target_uri="local",
                state_dir=state_dir,
            )
            assert run_resp is not None
            self.assertFalse(run_resp["result"]["isError"])
            body = json.loads(run_resp["result"]["content"][0]["text"])
            self.assertEqual(body["state"], "succeeded")
            self.assertIn("hello-mcp", "\n".join(body["tail"]))

    def test_ui_readonly_and_host_header_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = str(Path(tmp) / "state")
            hub = TargetHub([("local", "local")], state_dir=state_dir)
            hub.start()
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(hub, 0))
            port = srv.server_address[1]
            # Rebind handler with exact bound port
            srv.RequestHandlerClass = make_handler(hub, port)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                time.sleep(0.4)
                # Valid GET /
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn.request("GET", "/", headers={"Host": f"127.0.0.1:{port}"})
                r1 = conn.getresponse()
                html = r1.read().decode("utf-8")
                self.assertEqual(r1.status, 200)
                self.assertIn("Read-Only Local Board", html)
                self.assertIn("Content-Security-Policy", dict(r1.getheaders()))

                # Valid GET /api/snapshot
                conn.request("GET", "/api/snapshot", headers={"Host": f"127.0.0.1:{port}"})
                r2 = conn.getresponse()
                snap = json.loads(r2.read().decode("utf-8"))
                self.assertEqual(r2.status, 200)
                self.assertIn("targets", snap)

                # Mutation rejected (405)
                conn.request("POST", "/api/snapshot", headers={"Host": f"127.0.0.1:{port}"})
                r3 = conn.getresponse()
                r3.read()
                self.assertEqual(r3.status, 405)

                # DNS rebinding Host rejected (403)
                conn.request("GET", "/api/snapshot", headers={"Host": "evil.attacker.com"})
                r4 = conn.getresponse()
                r4.read()
                self.assertEqual(r4.status, 403)
                conn.close()
            finally:
                hub.stop()
                srv.shutdown()
                srv.server_close()

    def test_pretool_hook_blocks_bare_pytest_and_allows_caprun(self) -> None:
        hook_path = Path(__file__).resolve().parents[1] / "examples" / "hooks" / "claude_pretool.py"
        ev_block = json.dumps({"tool_input": {"command": "pytest -n auto tests/"}})
        p1 = subprocess.run(
            [sys.executable, str(hook_path)],
            input=ev_block,
            text=True,
            capture_output=True,
            check=True,
        )
        out1 = json.loads(p1.stdout)
        self.assertEqual(out1["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("caprun run --preset test", out1["hookSpecificOutput"]["permissionDecisionReason"])

        ev_allow = json.dumps({"tool_input": {"command": "caprun run --preset test -- pytest -q"}})
        p2 = subprocess.run(
            [sys.executable, str(hook_path)],
            input=ev_allow,
            text=True,
            capture_output=True,
            check=True,
        )
        self.assertEqual(p2.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
