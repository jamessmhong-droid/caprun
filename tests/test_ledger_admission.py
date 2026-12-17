"""Unit tests for resource parsing, SMT core pinning, and min(ledger, measured) admission."""

from __future__ import annotations

import unittest

from caprun.worker import (
    evaluate_admission,
    format_bytes,
    parse_bytes,
    parse_duration,
    select_pinned_cpus,
)

GIB = 1024**3


class TestParsers(unittest.TestCase):
    def test_parse_bytes(self) -> None:
        self.assertEqual(parse_bytes("32G"), 32 * GIB)
        self.assertEqual(parse_bytes("512M"), 512 * 1024**2)
        self.assertEqual(parse_bytes("1.5GiB"), int(1.5 * GIB))
        self.assertEqual(parse_bytes(0), 0)
        self.assertEqual(format_bytes(32 * GIB), "32.0G")

    def test_parse_duration(self) -> None:
        self.assertEqual(parse_duration("90s"), 90)
        self.assertEqual(parse_duration("15m"), 900)
        self.assertEqual(parse_duration("2h"), 7200)


class TestAdmission(unittest.TestCase):
    def test_smt_sibling_grouping(self) -> None:
        groups = [[0, 1], [2, 3], [4, 5], [6, 7]]
        picked = select_pinned_cpus(groups, used_cpus={0, 1}, requested_cpus=4)
        self.assertEqual(picked, [2, 3, 4, 5])
        # When 3 cores needed and [2,3] intact while [0] alone free, keeps intact siblings together
        picked2 = select_pinned_cpus(groups, used_cpus={1}, requested_cpus=2)
        self.assertEqual(picked2, [2, 3])

    def test_ram_min_of_ledger_and_measured_external(self) -> None:
        # Host has 192G total, budget 160G, reserve 4G, but external process uses 140G -> only 52G avail -> 48G usable
        job = {
            "req_cpu": 8,
            "req_mem_bytes": 60 * GIB,
            "req_gpu_count": 0,
            "req_gpu_mem_bytes": 0,
            "req_gpu_indices": [],
            "locks": [],
            "use_slot": False,
        }
        ok, reason, _, _ = evaluate_admission(
            job,
            running_jobs=[],
            host_total_cpu=64,
            host_total_ram=192 * GIB,
            host_avail_ram=52 * GIB,
            budget={"max_cpu": 64, "max_mem_bytes": 160 * GIB, "ram_reserve_bytes": 4 * GIB},
            cpu_groups=[[i] for i in range(64)],
            gpus=[],
            has_idle_or_creatable_slot=True,
        )
        self.assertFalse(ok)
        self.assertIn("Waiting for RAM", reason)
        self.assertIn("external", reason)

    def test_gpu_free_vram_respects_resident_llms_and_unallocated_lease(self) -> None:
        # GPU 0 has 16G total, 15G used externally (1G free); GPU 1 has 24G total, 14G free
        gpus = [
            {"index": 0, "name": "RTX 5070 Ti", "total_bytes": 16 * GIB, "used_bytes": 15 * GIB, "free_bytes": 1 * GIB},
            {"index": 1, "name": "RTX 3090 Ti", "total_bytes": 24 * GIB, "used_bytes": 10 * GIB, "free_bytes": 14 * GIB},
        ]
        # Existing running job leased 10G on GPU 1 but only allocated 2G so far -> 8G still reserved!
        running = [
            {
                "job_id": "aaaa11112222",
                "agent_name": "claude",
                "req_cpu": 4,
                "req_mem_bytes": 8 * GIB,
                "cur_mem_bytes": 4 * GIB,
                "req_gpu_mem_bytes": 10 * GIB,
                "cur_vram_bytes": 2 * GIB,
                "assigned_gpus": [1],
                "pinned_cpus": [0, 1, 2, 3],
                "locks": [],
            }
        ]
        # Effective free on GPU 1 is 14G - (10G - 2G) = 6G -> requesting 8G must wait!
        new_job = {
            "req_cpu": 4,
            "req_mem_bytes": 8 * GIB,
            "req_gpu_count": 1,
            "req_gpu_mem_bytes": 8 * GIB,
            "req_gpu_indices": [],
            "locks": [],
            "use_slot": False,
        }
        ok, reason, _, _ = evaluate_admission(
            new_job,
            running_jobs=running,
            host_total_cpu=64,
            host_total_ram=192 * GIB,
            host_avail_ram=160 * GIB,
            budget={"max_cpu": 64, "max_mem_bytes": 160 * GIB, "ram_reserve_bytes": 4 * GIB},
            cpu_groups=[[i] for i in range(64)],
            gpus=gpus,
            has_idle_or_creatable_slot=True,
        )
        self.assertFalse(ok)
        self.assertIn("Waiting for GPU VRAM", reason)

        # Requesting 5G fits on GPU 1!
        new_job["req_gpu_mem_bytes"] = 5 * GIB
        ok2, reason2, cpus2, gpus2 = evaluate_admission(
            new_job,
            running_jobs=running,
            host_total_cpu=64,
            host_total_ram=192 * GIB,
            host_avail_ram=160 * GIB,
            budget={"max_cpu": 64, "max_mem_bytes": 160 * GIB, "ram_reserve_bytes": 4 * GIB},
            cpu_groups=[[i] for i in range(64)],
            gpus=gpus,
            has_idle_or_creatable_slot=True,
        )
        self.assertTrue(ok2, reason2)
        self.assertEqual(gpus2, [1])
        self.assertEqual(len(cpus2), 4)

    def test_named_lock_blocks_overlapping_job(self) -> None:
        running = [
            {
                "job_id": "deadbeef1234",
                "agent_name": "codex",
                "req_cpu": 1,
                "req_mem_bytes": 1 * GIB,
                "cur_mem_bytes": 0,
                "req_gpu_mem_bytes": 0,
                "cur_vram_bytes": 0,
                "assigned_gpus": [],
                "pinned_cpus": [0],
                "locks": ["port:8000"],
            }
        ]
        job = {
            "req_cpu": 1,
            "req_mem_bytes": 1 * GIB,
            "req_gpu_count": 0,
            "req_gpu_mem_bytes": 0,
            "req_gpu_indices": [],
            "locks": ["port:8000"],
            "use_slot": False,
        }
        ok, reason, _, _ = evaluate_admission(
            job,
            running_jobs=running,
            host_total_cpu=8,
            host_total_ram=32 * GIB,
            host_avail_ram=24 * GIB,
            budget={"max_cpu": 8, "max_mem_bytes": 24 * GIB, "ram_reserve_bytes": 2 * GIB},
            cpu_groups=[[i] for i in range(8)],
            gpus=[],
            has_idle_or_creatable_slot=True,
        )
        self.assertFalse(ok)
        self.assertIn("port:8000", reason)
        self.assertIn("codex", reason)


if __name__ == "__main__":
    unittest.main()
