"""Unit and end-to-end tests for Loop & API Cost Guard (hooks, proxy RPM, output flood, JSONL usage)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT_SRC = Path(__file__).resolve().parents[1] / "src"
if str(ROOT_SRC) not in sys.path:
    sys.path.insert(0, str(ROOT_SRC))

from caprun import worker  # noqa: E402
from caprun.hooks import HOOK_SCRIPT  # noqa: E402


class LoopGuardTests(unittest.TestCase):
    def test_hook_blocks_identical_retry_loop_and_ignores_benign_cmds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = Path(td) / "state"
            st.mkdir(parents=True)
            (st / "guard_config.json").write_text(
                json.dumps({"enabled": True, "max_repeat_cmd": 4, "repeat_window_sec": 180}),
                encoding="utf-8",
            )
            hook_file = Path(td) / "hook.py"
            hook_file.write_text(HOOK_SCRIPT, encoding="utf-8")
            env = {**os.environ, "CAPRUN_STATE_DIR": str(st), "PATH": "/usr/bin:/bin"}

            def run_hook(cmd: str, sess: str = "sess-loop-1") -> dict:
                payload = json.dumps({"session_id": sess, "tool_input": {"command": cmd}})
                p = subprocess.run(
                    [sys.executable, str(hook_file)],
                    input=payload,
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=10,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                return json.loads(p.stdout) if p.stdout.strip() else {}

            # Benign read-only `git status` repeated 6x must NEVER be blocked
            for _ in range(6):
                res = run_hook("git status")
                self.assertEqual(res, {})

            # Non-benign script repeated 3x passes, 4th triggers Loop Guard deny
            for i in range(3):
                res = run_hook("python3 run_check.py --strict")
                self.assertEqual(res, {}, f"Unexpected block on attempt {i + 1}")
            blocked = run_hook("python3 run_check.py --strict")
            ho = blocked.get("hookSpecificOutput") or {}
            self.assertEqual(ho.get("permissionDecision"), "deny")
            self.assertIn("Loop Guard", ho.get("permissionDecisionReason", ""))

            # Verify forensic event was written to security_hook_events.jsonl
            ev_file = st / "security_hook_events.jsonl"
            self.assertTrue(ev_file.is_file())
            ev = json.loads(ev_file.read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual(ev.get("category"), "loop_detected")

    def test_claude_jsonl_dedup_cost_and_repeat_loop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            jf = Path(td) / "demo-session.jsonl"
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            lines = [
                # Duplicate streaming chunks with SAME requestId -> must NOT double-count!
                json.dumps(
                    {
                        "cwd": "/tmp/demo-proj",
                        "sessionId": "sess-abc",
                        "requestId": "req-1",
                        "timestamp": now_iso,
                        "message": {
                            "model": "claude-sonnet-4-6",
                            "usage": {"input_tokens": 100_000, "output_tokens": 5_000, "cache_read_input_tokens": 0},
                        },
                    }
                ),
                json.dumps(
                    {
                        "cwd": "/tmp/demo-proj",
                        "sessionId": "sess-abc",
                        "requestId": "req-1",
                        "timestamp": now_iso,
                        "message": {
                            "model": "claude-sonnet-4-6",
                            "usage": {"input_tokens": 100_000, "output_tokens": 20_000, "cache_read_input_tokens": 1_000_000},
                        },
                    }
                ),
            ]
            # Add 6 identical Bash retries inside the session transcript
            for idx in range(6):
                lines.append(
                    json.dumps(
                        {
                            "cwd": "/tmp/demo-proj",
                            "sessionId": "sess-abc",
                            "requestId": f"req-bash-{idx}",
                            "timestamp": now_iso,
                            "message": {
                                "model": "claude-sonnet-4-6",
                                "content": [
                                    {"type": "tool_use", "name": "Bash", "input": {"command": "pytest tests/test_pay.py"}}
                                ],
                            },
                        }
                    )
                )
            jf.write_text("\n".join(lines) + "\n", encoding="utf-8")
            parsed = worker._parse_claude_jsonl_usage(jf)
            self.assertEqual(len(parsed["turns"]), 1)
            _, mdl, in_t, out_t, cw_t, cr_t = parsed["turns"][0]
            # Sonnet: 0.1M * $3 ($0.30) + 0.02M * $15 ($0.30) + 1.0M * $0.30 ($0.30) = $0.90
            est = worker._estimate_model_cost_usd(mdl, in_t, out_t, cw_t, cr_t)
            self.assertAlmostEqual(est, 0.90, places=3)
            self.assertEqual(len(parsed["recent_cmds"]), 6)

    def test_egress_proxy_blocks_llm_api_burst_with_429(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            conn = worker.open_db(root)
            conn.close()
            proxy = worker._EgressGuardProxy(
                root=root,
                job_id="ab12cd34",
                agent_name="loop-test",
                command_display="python3 agent.py",
                net_policy="monitor",
                allow_hosts=(),
                fallback_pid_fn=os.getpid,
                max_llm_rpm=2,
            )
            proxy.start()
            try:
                # Directly pre-seed 2 timestamps inside the current 60s window so test needs zero internet!
                with proxy._lock:
                    now = time.time()
                    proxy._llm_req_ts = [now - 5.0, now - 2.0]
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5.0) as s:
                    s.sendall(
                        b"POST http://api.anthropic.com/v1/messages HTTP/1.1\r\n"
                        b"Host: api.anthropic.com\r\n"
                        b"Content-Length: 2\r\n\r\n{}"
                    )
                    resp = s.recv(4096).decode("utf-8", errors="replace")
                self.assertIn("429 Too Many Requests", resp)
                self.assertIn("LLM API burst cap exceeded", resp)
            finally:
                proxy.stop()

            conn = worker.open_db(root)
            row = conn.execute(
                "SELECT category, action, source FROM security_events ORDER BY id DESC LIMIT 1"
            ).fetchone()
            conn.close()
            self.assertIsNotNone(row)
            self.assertEqual(row["category"], "api_rate_loop")
            self.assertEqual(row["action"], "blocked")
            self.assertEqual(row["source"], "loop_guard")

    def test_output_flood_loop_stops_managed_job_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "state"
            code = (
                "import time\n"
                "for i in range(1, 500):\n"
                "    print(f'[loop-demo] Retry #{i}: AssertionError: identical failure repeating forever', flush=True)\n"
                "    time.sleep(0.01)\n"
            )
            sub = worker.handle_rpc(
                "submit",
                {
                    "job_id": "112233aabbcc",
                    "command": [sys.executable, "-c", code],
                    "cwd": td,
                    "project_name": "caprun-loop-demo",
                    "use_slot": False,
                    "cpu": 1,
                    "mem": "128M",
                    "timeout": "15s",
                    "preset": "loop-demo",
                    "shield_enabled": True,
                    "net_policy": "monitor",
                    "is_local": True,
                    "wait_s": 10.0,
                    "agent_name": "loop-demo",
                    "agent_id": "loop-demo-test",
                    "owner_key": "test:loop",
                },
                root,
            )
            self.assertTrue(sub.get("ok"), sub)
            w = worker.handle_rpc("wait", {"job_id": sub["job_id"], "timeout_s": 10.0}, root)
            self.assertTrue(w.get("ok"), w)
            self.assertEqual(w.get("state"), "loop_stopped", w)
            self.assertEqual(w.get("exit_code"), 138)

            gs = worker.handle_rpc("guard_status", {}, root)
            self.assertTrue(gs.get("ok"))
            self.assertGreaterEqual(int(gs.get("loop_blocked_count") or 0), 1)

    def test_set_guard_config_persists_and_syncs_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "state"
            res = worker.handle_rpc(
                "set_guard_config",
                {
                    "enabled": True,
                    "auto_pause": True,
                    "session_cost_usd": 12.5,
                    "hourly_cost_usd": 30.0,
                    "max_repeat_cmd": 5,
                    "max_llm_rpm": 25,
                    "max_output_repeat": 150,
                },
                root,
            )
            self.assertTrue(res.get("ok"), res)
            cfg = res.get("config") or {}
            self.assertTrue(cfg["auto_pause"])
            self.assertEqual(cfg["session_cost_usd"], 12.5)
            self.assertEqual(cfg["max_repeat_cmd"], 5)
            self.assertEqual(cfg["max_llm_rpm"], 25)
            mirror = json.loads((root / "guard_config.json").read_text(encoding="utf-8"))
            self.assertEqual(mirror["max_repeat_cmd"], 5)
            self.assertTrue(mirror["auto_pause"])


if __name__ == "__main__":
    unittest.main()
