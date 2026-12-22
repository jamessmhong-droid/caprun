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

    def test_hook_detects_ab_pingpong_cycle_edit_thrash_and_session_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            st = Path(td) / "state"
            st.mkdir(parents=True)
            (st / "guard_config.json").write_text(
                json.dumps({"enabled": True, "max_repeat_cmd": 10, "repeat_window_sec": 180}),
                encoding="utf-8",
            )
            hook_file = Path(td) / "hook.py"
            hook_file.write_text(HOOK_SCRIPT, encoding="utf-8")
            env = {**os.environ, "CAPRUN_STATE_DIR": str(st), "PATH": "/usr/bin:/bin"}

            def run_ev(payload_dict: dict) -> dict:
                p = subprocess.run(
                    [sys.executable, str(hook_file)],
                    input=json.dumps(payload_dict),
                    text=True,
                    capture_output=True,
                    env=env,
                    timeout=10,
                )
                self.assertEqual(p.returncode, 0, p.stderr)
                return json.loads(p.stdout) if p.stdout.strip() else {}

            # 1. A <-> B ping-pong cycle (5 calls ok, 6th = 3rd full cycle -> deny!)
            seq = ["python3 a.py", "python3 b.py", "python3 a.py", "python3 b.py", "python3 a.py"]
            for c in seq:
                self.assertEqual(run_ev({"session_id": "s1", "tool_input": {"command": c}}), {})
            # Another session running python3 b.py must NOT trip s1 or get blocked
            self.assertEqual(run_ev({"session_id": "s2", "tool_input": {"command": "python3 b.py"}}), {})
            # 6th call in s1 completes A<->B x3 -> blocked!
            cyc_res = run_ev({"session_id": "s1", "tool_input": {"command": "python3 b.py"}})
            ho = cyc_res.get("hookSpecificOutput") or {}
            self.assertEqual(ho.get("permissionDecision"), "deny")
            self.assertIn("Alternating command cycle", ho.get("permissionDecisionReason", ""))

            # 2. Edit Thrash hook: progressive edits pass, reverting back to earlier state blocks!
            fp = str(Path(td) / "app.py")
            self.assertEqual(
                run_ev({"session_id": "s3", "tool_name": "Edit", "tool_input": {"file_path": fp, "old_string": "x = 1", "new_string": "x = 2"}}),
                {},
            )
            self.assertEqual(
                run_ev({"session_id": "s3", "tool_name": "Edit", "tool_input": {"file_path": fp, "old_string": "x = 2", "new_string": "x = 3"}}),
                {},
            )
            # Revert x=3 -> x=1 (1st revisit ok), then re-apply x=1 -> x=2 (thrash -> deny!)
            self.assertEqual(
                run_ev({"session_id": "s3", "tool_name": "Edit", "tool_input": {"file_path": fp, "old_string": "x = 3", "new_string": "x = 1"}}),
                {},
            )
            thr_res = run_ev(
                {"session_id": "s3", "tool_name": "Edit", "tool_input": {"file_path": fp, "old_string": "x = 1", "new_string": "x = 2"}}
            )
            ho2 = thr_res.get("hookSpecificOutput") or {}
            self.assertEqual(ho2.get("permissionDecision"), "deny")
            self.assertIn("Edit thrash", ho2.get("permissionDecisionReason", ""))

    def test_worker_detects_cycle_edit_thrash_and_repeated_error_without_false_positives(self) -> None:
        now = time.time()
        now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

        # 1. Progressive debugging (distinct Edit hashes + pytest) must NOT false-positive!
        with tempfile.TemporaryDirectory() as td:
            jf_ok = Path(td) / "progressive.jsonl"
            ok_lines = []
            for i in range(4):
                ok_lines.append(
                    json.dumps(
                        {
                            "cwd": "/tmp/ok-proj",
                            "sessionId": "sess-ok",
                            "timestamp": now_iso,
                            "message": {
                                "model": "claude-sonnet-4-6",
                                "content": [
                                    {"type": "tool_use", "name": "Edit", "input": {"file_path": "/tmp/ok-proj/a.py", "old_string": f"v={i}", "new_string": f"v={i + 1}"}},
                                    {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -q"}},
                                ],
                            },
                        }
                    )
                )
            jf_ok.write_text("\n".join(ok_lines) + "\n", encoding="utf-8")
            p_ok = worker._parse_claude_jsonl_usage(jf_ok)
            self.assertIsNone(worker._detect_periodic_cycle_worker([(s, l) for _, s, l in p_ok["recent_tools"]]))
            self.assertIsNone(worker._detect_edit_thrash_worker(p_ok["recent_edits"], cutoff=now - 600.0))

            # 2. Oscillating Edit Thrash (A -> B -> A -> B) + A<->B cycle + repeated error across DIFFERENT commands
            jf_bad = Path(td) / "thrash_and_err.jsonl"
            bad_lines = []
            # Edit thrash: v1 -> v2 -> v1 -> v2
            for old_v, new_v in [("v=1", "v=2"), ("v=2", "v=1"), ("v=1", "v=2")]:
                bad_lines.append(
                    json.dumps(
                        {
                            "cwd": "/tmp/bad-proj",
                            "sessionId": "sess-bad",
                            "timestamp": now_iso,
                            "message": {
                                "model": "claude-sonnet-4-6",
                                "content": [
                                    {"type": "tool_use", "name": "Edit", "input": {"file_path": "/tmp/bad-proj/auth.py", "old_string": old_v, "new_string": new_v}}
                                ],
                            },
                        }
                    )
                )
            # 5 different commands all hitting the SAME normalized error (mix of list and str tool_result!)
            for idx in range(5):
                tr_content = (
                    [{"type": "text", "text": f"File '/tmp/run_{idx}/x.py', line {10 + idx}\nModuleNotFoundError: No module named 'stripe'"}]
                    if idx % 2 == 0
                    else f"Traceback (most recent call last):\n  line {40 + idx}\nModuleNotFoundError: No module named 'stripe'"
                )
                bad_lines.append(
                    json.dumps(
                        {
                            "cwd": "/tmp/bad-proj",
                            "sessionId": "sess-bad",
                            "timestamp": now_iso,
                            "message": {
                                "role": "user",
                                "content": [
                                    {"type": "tool_result", "tool_use_id": f"tu-{idx}", "is_error": True, "content": tr_content}
                                ],
                            },
                        }
                    )
                )
            jf_bad.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            p_bad = worker._parse_claude_jsonl_usage(jf_bad)
            thr = worker._detect_edit_thrash_worker(p_bad["recent_edits"], cutoff=now - 600.0, min_revisits=2)
            self.assertIsNotNone(thr)
            assert thr is not None
            self.assertEqual(thr[0], "auth.py")
            err = worker._detect_repeated_error_worker(p_bad["recent_errors"], cutoff=now - 300.0, threshold=5)
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err[0], 5)
            self.assertIn("ModuleNotFoundError", err[1])

            # 3. A<->B cycle detection in worker
            cyc_items = [("sigA", "cmdA"), ("sigB", "cmdB")] * 3
            cyc = worker._detect_periodic_cycle_worker(cyc_items, min_cycles=3)
            self.assertIsNotNone(cyc)
            assert cyc is not None
            self.assertEqual((cyc[0], cyc[1]), (2, 3))

    def test_cost_cap_active_only_cross_process_dedup_and_shield_isolation(self) -> None:
        """Ended historical sessions must stay quiet; active cost_cap dedups across processes & never pollutes Shield."""
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "state"
            root.mkdir(parents=True)
            conn = worker.open_db(root)

            # 1. Historical session (>20m ago turns, $0 in last 10m, 0 turns in 5m, no live PID) with $45 total est cost
            old_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
            jf_old = Path(td) / "old-big.jsonl"
            jf_old.write_text(
                json.dumps(
                    {
                        "cwd": "/tmp/old-proj",
                        "sessionId": "sess-old-big",
                        "requestId": "req-old-1",
                        "timestamp": old_iso,
                        "message": {
                            "model": "claude-opus-4-6",
                            "usage": {"input_tokens": 1_000_000, "output_tokens": 400_000},
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            # 2. Active session (recent turn now) with $25 total est cost (exceeds $15 cap)
            now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            jf_act = Path(td) / "active-big.jsonl"
            jf_act.write_text(
                json.dumps(
                    {
                        "cwd": "/tmp/act-proj",
                        "sessionId": "sess-act-big",
                        "requestId": "req-act-1",
                        "timestamp": now_iso,
                        "message": {
                            "model": "claude-opus-4-6",
                            "usage": {"input_tokens": 500_000, "output_tokens": 250_000},
                        },
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            guard_cfg = worker.get_guard_config(conn, root=root)
            guard_cfg["session_cost_usd"] = 15.0

            with mock.patch.object(
                worker,
                "_discover_recent_session_files",
                return_value=[("claude", jf_old), ("claude", jf_act)],
            ):
                worker._LOOP_ALERT_LOGGED.clear()
                res1 = worker.scan_agent_usage_and_loops(root, conn, guard_cfg, [], ({}, {}))
                # Simulate a SECOND caprun UI process with a fresh empty in-memory _LOOP_ALERT_LOGGED dict!
                worker._LOOP_ALERT_LOGGED.clear()
                res2 = worker.scan_agent_usage_and_loops(root, conn, guard_cfg, [], ({}, {}))

            by_id = {s["session_id"]: s for s in res2["active_sessions"]}
            # Ended historical session must NOT trigger cost_cap!
            self.assertEqual(by_id["sess-old-big"]["loop_risk"], "ok")
            self.assertFalse(by_id["sess-old-big"]["session_active"])
            # Active session MUST trigger cost_cap!
            self.assertEqual(by_id["sess-act-big"]["loop_risk"], "cost_cap")
            self.assertTrue(by_id["sess-act-big"]["session_active"])
            self.assertEqual(res1["at_risk_count"], 1)
            self.assertEqual(res2["at_risk_count"], 1)
            # Passive cost_cap notices must NOT inflate loop_blocked_count!
            self.assertEqual(res2["loop_blocked_count"], 0)
            # DB-backed dedup: exactly 1 cost_cap row across both simulated UI processes!
            cost_rows = conn.execute("SELECT * FROM security_events WHERE category = 'cost_cap'").fetchall()
            self.assertEqual(len(cost_rows), 1)
            conn.close()

            # Shield status feed & alert_count MUST exclude passive cost_cap notices!
            with mock.patch.object(worker, "_discover_recent_session_files", return_value=[]):
                st = worker.handle_rpc("status", {}, root)
            sec = st["security"]
            self.assertEqual(sec["alert_count"], 0)
            self.assertTrue(all(ev.get("category") != "cost_cap" for ev in sec["events"]))


if __name__ == "__main__":
    unittest.main()
