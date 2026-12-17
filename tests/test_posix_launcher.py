"""Local POSIX integration tests: queue concurrency, ownership cancel, artifacts, secret hygiene."""

from __future__ import annotations

import base64
import io
import sqlite3
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from caprun import worker


class TestPosixLocalIntegration(unittest.TestCase):
    def test_queue_concurrency_ownership_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-test-") as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()

            # Constrain target budget to 2 CPUs so 3rd concurrent job MUST queue
            res_b = worker.handle_rpc("set_budget", {"max_cpu": 2, "max_slots": 2}, root)
            self.assertTrue(res_b["ok"])

            # Submit 3 jobs (1 CPU each, 2s sleep) from 2 agents
            j1 = worker.handle_rpc(
                "submit",
                {
                    "command": [sys.executable, "-c", "import time; print('j1'); time.sleep(2.5)"],
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 0,
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "claude:sess-1",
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
                    "owner_key": "codex:sess-2",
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
                    "owner_key": "gemini:sess-3",
                },
                root,
            )
            self.assertTrue(j1["ok"] and j2["ok"] and j3["ok"])

            # Give dispatcher ~1.2s to admit j1 & j2 and mark j3 queued with CPU wait_reason
            time.sleep(1.3)
            st = worker.handle_rpc("status", {}, root)
            running_ids = {j["job_id"] for j in st["running"]}
            queued_map = {j["job_id"]: j for j in st["queued"]}
            self.assertIn(j1["job_id"], running_ids)
            self.assertIn(j2["job_id"], running_ids)
            self.assertIn(j3["job_id"], queued_map)
            self.assertIn("Waiting for CPU", queued_map[j3["job_id"]]["wait_reason"])

            # Ownership check: codex cannot cancel claude's running job without force
            deny = worker.handle_rpc(
                "cancel",
                {
                    "job_id": j1["job_id"],
                    "owner_key": "codex:sess-2",
                    "agent_name": "codex",
                    "force": False,
                },
                root,
            )
            self.assertFalse(deny["ok"])
            self.assertIn("Ownership mismatch", deny["error"])

            # Owner claude cancels j1 -> frees slot immediately for j3!
            allow = worker.handle_rpc(
                "cancel",
                {
                    "job_id": j1["job_id"],
                    "owner_key": "claude:sess-1",
                    "agent_name": "claude",
                    "force": False,
                },
                root,
            )
            self.assertTrue(allow["ok"])

            w2 = worker.handle_rpc("wait", {"job_id": j2["job_id"], "timeout_s": 15.0}, root)
            w3 = worker.handle_rpc("wait", {"job_id": j3["job_id"], "timeout_s": 15.0}, root)
            self.assertEqual(w2["state"], "succeeded")
            self.assertEqual(w3["state"], "succeeded")
            self.assertIn("j3-done", "\n".join(w3["tail"]))

    def test_secret_passthrough_unlinked_and_artifacts_harvested_on_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="caprun-sec-") as tmp:
            root = Path(tmp) / "state"
            work = Path(tmp) / "work"
            work.mkdir()
            secret_val = "TOP_SECRET_TOKEN_999111"

            cmd = [
                sys.executable,
                "-c",
                (
                    "import os, pathlib, sys; "
                    "assert os.environ.get('MY_API_KEY') == 'TOP_SECRET_TOKEN_999111'; "
                    "out = pathlib.Path(os.environ['CAPRUN_ARTIFACTS']) / 'report.txt'; "
                    "out.write_text('partial-report-ok', encoding='utf-8'); "
                    "print('verified-secret-len=' + str(len(os.environ['MY_API_KEY']))); "
                    "sys.exit(3)"
                ),
            ]
            res = worker.handle_rpc(
                "submit",
                {
                    "command": cmd,
                    "cwd": str(work),
                    "cpu": 1,
                    "mem": "256M",
                    "wait_s": 15.0,
                    "env_secrets": {"MY_API_KEY": secret_val},
                    "agent_name": "claude",
                    "agent_id": "claude-1",
                    "owner_key": "claude:s1",
                },
                root,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["state"], "failed")
            self.assertEqual(res["exit_code"], 3)

            # Secret file must be deleted and never present in sqlite or logs
            job_dir = root / "jobs" / res["job_id"]
            self.assertFalse((job_dir / "secrets_env.json").exists())
            log_text = (job_dir / "job.log").read_text(encoding="utf-8")
            self.assertNotIn(secret_val, log_text)
            db_bytes = (root / "state.db").read_bytes()
            self.assertNotIn(secret_val.encode("utf-8"), db_bytes)

            # Artifacts must still be pullable after nonzero exit
            art = worker.handle_rpc("tar_artifacts", {"job_id": res["job_id"]}, root)
            self.assertTrue(art["ok"])
            self.assertIn("report.txt", art["files"])
            raw = base64.b64decode(art["tar_b64"])
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tf:
                extracted = tf.extractfile("report.txt")
                assert extracted is not None
                self.assertEqual(extracted.read().decode("utf-8"), "partial-report-ok")


if __name__ == "__main__":
    unittest.main()
