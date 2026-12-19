"""Local POSIX integration tests: queue, crash reconcile, ownership, secrets, exit 75, >256KB logs."""

from __future__ import annotations

import base64
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from caprun import cli, worker


class TestPosixLocalIntegration(unittest.TestCase):
    def _poll_until(self, pred, timeout_s: float = 8.0) -> bool:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.15)
        return False

    def test_queue_concurrency_ownership_and_invalid_job_ids(self) -> None:
        if (os.cpu_count() or 1) < 2:
            self.skipTest("Need >=2 CPUs to test 2-slot concurrency")
        with tempfile.TemporaryDirectory(prefix="caprun-test-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()

            self.assertTrue(worker.handle_rpc("set_budget", {"max_cpu": 2, "max_slots": 2}, root)["ok"])

            j1 = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import time; print('j1'); time.sleep(3.5)"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 0,
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "sess:111111",
                },
                root,
            )
            j2 = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import time; print('j2'); time.sleep(2.5)"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 0,
                    "agent_name": "codex",
                    "agent_id": "codex-1",
                    "owner_key": "sess:222222",
                },
                root,
            )
            j3 = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "print('j3-done')"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 0,
                    "agent_name": "gemini",
                    "agent_id": "gemini-1",
                    "owner_key": "sess:333333",
                },
                root,
            )
            self.assertTrue(j1["ok"] and j2["ok"] and j3["ok"])

            # Poll until j1 & j2 are running and j3 is queued with CPU wait_reason
            st_holder = [{}]

            def _is_expected() -> bool:
                st = worker.handle_rpc("status", {}, root)
                st_holder[0] = st
                rids = {j["job_id"] for j in st["running"]}
                qmap = {j["job_id"]: j for j in st["queued"]}
                return (
                    j1["job_id"] in rids
                    and j2["job_id"] in rids
                    and j3["job_id"] in qmap
                    and "Waiting for CPU" in qmap[j3["job_id"]]["wait_reason"]
                )

            self.assertTrue(self._poll_until(_is_expected), f"Unexpected status: {st_holder[0]}")

            # Public status must NOT leak owner_key
            for j in st_holder[0]["running"]:
                self.assertNotIn("owner_key", j)

            # Invalid job_ids rejected cleanly
            for bad in ("", "%", "a", "zz9999"):
                res_bad = worker.handle_rpc("cancel", {"job_id": bad, "owner_key": "sess:111111"}, root)
                self.assertFalse(res_bad["ok"])

            # Cross-agent cancel denied WITHOUT leaking --force instructions
            deny = worker.handle_rpc(
                "cancel",
                {"job_id": j1["job_id"], "owner_key": "sess:222222", "agent_name": "codex", "force": False},
                root,
            )
            self.assertFalse(deny["ok"])
            self.assertIn("Ownership mismatch", deny["error"])
            self.assertNotIn("--force", deny["error"])

            # Owner cancels j1 -> frees CPU for j3
            allow = worker.handle_rpc(
                "cancel",
                {"job_id": j1["job_id"], "owner_key": "sess:111111", "agent_name": "claude", "force": False},
                root,
            )
            self.assertTrue(allow["ok"])
            self.assertEqual(allow["state"], "canceled")

            w2 = worker.handle_rpc("wait", {"job_id": j2["job_id"], "timeout_s": 15.0}, root)
            w3 = worker.handle_rpc("wait", {"job_id": j3["job_id"], "timeout_s": 15.0}, root)
            self.assertEqual(w2["state"], "succeeded")
            self.assertEqual(w3["state"], "succeeded")
            self.assertIn("j3-done", "\n".join(w3["tail"]))

    def test_startup_reconcile_frees_orphan_slots_and_sweeps_secrets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-rec-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            conn = worker.open_db(root)
            # Simulate crash leaving a busy slot for a non-live job + stale secret file
            conn.execute(
                "INSERT INTO slots (project_id, slot_id, path, status, job_id) VALUES (?, 0, ?, 'busy', 'deadbeef0001')",
                ("0123456789abcdef", str(root / "slot0")),
            )
            stale_dir = root / "jobs" / "deadbeef0001"
            stale_dir.mkdir(parents=True)
            stale_sec = stale_dir / "secrets_env.json"
            stale_sec.write_text('{"KEY":"VAL"}', encoding="utf-8")

            worker.reconcile_on_startup(conn, root, cur_boot=worker.read_boot_id())
            slot_st = conn.execute("SELECT status, job_id FROM slots WHERE slot_id = 0").fetchone()
            conn.close()
            self.assertEqual(slot_st["status"], "idle")
            self.assertEqual(slot_st["job_id"], "")
            self.assertFalse(stale_sec.exists())

    def test_secret_not_in_setup_not_in_wal_and_artifacts_harvested_on_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-sec-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()
            secret_val = "TOP_SECRET_TOKEN_999111"
            import hashlib
            expected_sha = hashlib.sha256(secret_val.encode("utf-8")).hexdigest()

            # Setup command verifies secret is NOT exposed to setup_cmd!
            setup_cmd = f'"{sys.executable}" -c "import os, sys; sys.exit(0 if \'MY_API_KEY\' not in os.environ else 99)"'
            cmd = [
                sys.executable,
                "-c",
                (
                    "import hashlib, os, pathlib, sys; "
                    f"assert hashlib.sha256(os.environ.get('MY_API_KEY', '').encode()).hexdigest() == {expected_sha!r}; "
                    "out = pathlib.Path(os.environ['CAPRUN_ARTIFACTS']) / 'report.txt'; "
                    "out.write_text('partial-report-ok', encoding='utf-8'); "
                    "print('verified-secret-ok'); "
                    "sys.exit(3)"
                ),
            ]
            res = worker.handle_rpc(
                "submit",
                {
                    "command": cmd,
                    "cwd": str(work),
                    "setup_cmd": setup_cmd,
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 15.0,
                    "env_secrets": {"MY_API_KEY": secret_val},
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "sess:sec1",
                },
                root,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["state"], "failed")
            self.assertEqual(res["exit_code"], 3)

            job_dir = root / "jobs" / res["job_id"]
            self.assertFalse((job_dir / "secrets_env.json").exists())
            self.assertNotIn(secret_val, (job_dir / "job.log").read_text(encoding="utf-8"))
            for db_f in (root / "state.db", root / "state.db-wal"):
                if db_f.exists():
                    self.assertNotIn(secret_val.encode("utf-8"), db_f.read_bytes())

            art = worker.handle_rpc("tar_artifacts", {"job_id": res["job_id"]}, root)
            self.assertTrue(art["ok"])
            self.assertIn("report.txt", art["files"])
            raw = base64.b64decode(art["tar_b64"])
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                f = tf.extractfile("report.txt")
                assert f is not None
                self.assertEqual(f.read().decode("utf-8"), "partial-report-ok")

    def test_auto_detach_exits_75_and_large_logs_drain_completely(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-cli-", ignore_cleanup_errors=True) as tmp:
            state_dir = str(Path(tmp) / "state")
            # Auto-detach after --wait 0.4 must exit 75 (EX_TEMPFAIL), NOT 0!
            rc = cli.main(
                [
                    "run",
                    "--state-dir",
                    state_dir,
                    "--no-snapshot",
                    "--wait",
                    "0.4",
                    "--",
                    sys.executable,
                    "-c",
                    "import time; time.sleep(2.0); print('A' * 300000); print('END_MARKER')",
                ]
            )
            self.assertEqual(rc, cli.EX_TEMPFAIL)

            # Find job_id, wait for completion, then verify full >300KB log drains completely
            st = worker.handle_rpc("status", {}, Path(state_dir))
            jid = (st["running"] or st["queued"] or st["recent"])[0]["job_id"]
            w = worker.handle_rpc("wait", {"job_id": jid, "timeout_s": 15.0}, Path(state_dir))
            self.assertEqual(w["state"], "succeeded")

            buf = io.StringIO()
            old_stdout = sys.stdout
            try:
                sys.stdout = buf
                rc_log = cli.main(["logs", "--state-dir", state_dir, jid])
            finally:
                sys.stdout = old_stdout
            self.assertEqual(rc_log, 0)
            out_txt = buf.getvalue()
            self.assertGreater(len(out_txt), 300000)
            self.assertIn("END_MARKER", out_txt)

    def test_sigterm_exit_zero_not_succeeded_and_stopping_reason_mapping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-term-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()

            # 1. A job that catches SIGTERM (POSIX) or gets stop.flag (Windows) MUST NOT be marked succeeded!
            script = (
                "import signal, sys, time; "
                "signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0)); "
                "print('ready', flush=True); "
                "time.sleep(30)"
            )
            sub = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", script],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 0,
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "sess:term1",
                },
                root,
            )
            self.assertTrue(sub["ok"])
            jid = sub["job_id"]
            self.assertTrue(
                self._poll_until(
                    lambda: (root / "jobs" / jid / "job.log").exists()
                    and "ready" in (root / "jobs" / jid / "job.log").read_text(encoding="utf-8")
                )
            )
            conn = worker.open_db(root)
            row = conn.execute("SELECT launcher, unit_name, pid, pgid FROM jobs WHERE job_id = ?", (jid,)).fetchone()
            conn.close()
            if row["launcher"] == "systemd":
                self.assertTrue(row["unit_name"])
                subprocess.run(
                    ["systemctl", "--user", "kill", "-s", "SIGTERM", "--kill-who=main", row["unit_name"]],
                    check=True,
                )
            else:
                self.assertIsNotNone(row["pid"])
                if sys.platform == "win32":
                    (root / "jobs" / jid / "stop.flag").write_text("stop\n", encoding="utf-8")
                else:
                    import signal as _sig
                    os.kill(int(row["pid"]), _sig.SIGTERM)

            w = worker.handle_rpc("wait", {"job_id": jid, "timeout_s": 10.0}, root)
            self.assertEqual(w["state"], "failed")
            self.assertNotEqual(w["exit_code"], 0)
            if sys.platform != "win32":
                self.assertEqual(w["exit_code"], 143)

            # 2. Stopping finalization maps cancel_requester back to watchdog/timeout terminal states!
            conn = worker.open_db(root)
            cases = [
                ("timeout", "timed_out", 124),
                ("ram-watchdog", "oom_killed", 137),
                ("vram-watchdog", "vram_killed", 137),
                ("reconcile-error", "failed", 1),
                ("alice", "canceled", 130),
            ]
            for idx, (requester, exp_state, exp_ec) in enumerate(cases):
                sjid = f"stop0000000{idx}"
                conn.execute(
                    """
                    INSERT INTO jobs (
                        job_id, state, agent_name, agent_id, owner_key, command_json, command_display,
                        cwd, launcher, pgid, cancel_requested, cancel_requester, timeout_s, req_mem_bytes,
                        req_gpu_mem_bytes, created_at
                    ) VALUES (?, 'stopping', 'claude', 'claude-1', 'sess:s', '["true"]', 'true',
                              ?, 'posix', 999999, 1, ?, 10, 67108864, 134217728, ?)
                    """,
                    (sjid, str(work), requester, time.time()),
                )
                srow = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (sjid,)).fetchone()
                worker._reconcile_one_live_job(
                    conn,
                    root,
                    srow,
                    running_count=2,
                    cur_boot=worker.read_boot_id(),
                    pgid_table={},
                    gpu_procs=[],
                )
                done = conn.execute("SELECT state, exit_code FROM jobs WHERE job_id = ?", (sjid,)).fetchone()
                self.assertEqual(done["state"], exp_state, f"requester={requester}")
                self.assertEqual(done["exit_code"], exp_ec, f"requester={requester}")
            conn.close()

    def test_empty_cwd_uses_isolated_job_scratch_dir(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-scratch-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            res = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import os; print('PWD=' + os.path.realpath(os.getcwd()))"],
                    "cwd": "",
                    "use_slot": False,
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 10.0,
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "sess:scr1",
                },
                root,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["state"], "succeeded")
            expected_dir = os.path.realpath(str(root / "jobs" / res["job_id"] / "work"))
            self.assertIn(f"PWD={expected_dir}", "\n".join(res["tail"]))

    @unittest.skipUnless(sys.platform == "win32", "Windows-only Win32 Job Object hard OOM test")
    def test_windows_job_object_hard_oom_containment(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-winoom-", ignore_cleanup_errors=True) as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()

            good = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import time; x=bytearray(16*1024*1024); time.sleep(2.0); print('WIN_GOOD_OK')"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "128M",
                    "wait_s": 0,
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "sess:win1",
                },
                root,
            )
            bad = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import time; time.sleep(0.3); x=bytearray(150*1024*1024); x[:]=b'a'*len(x)"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "64M",
                    "wait_s": 0,
                    "agent_name": "codex",
                    "agent_id": "codex-1",
                    "owner_key": "sess:win2",
                },
                root,
            )
            self.assertTrue(good["ok"] and bad["ok"])
            wb = worker.handle_rpc("wait", {"job_id": bad["job_id"], "timeout_s": 15.0}, root)
            wg = worker.handle_rpc("wait", {"job_id": good["job_id"], "timeout_s": 15.0}, root)
            self.assertEqual(wb["state"], "oom_killed", wb)
            self.assertEqual(wb["exit_code"], 137)
            self.assertIn("--mem", wb["retry_hint"])
            self.assertEqual(wg["state"], "succeeded", wg)
            self.assertIn("WIN_GOOD_OK", "\n".join(wg["tail"]))


if __name__ == "__main__":
    unittest.main()
