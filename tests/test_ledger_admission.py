"""Unit tests for parsers, SMT pinning, min(ledger, measured) admission, and systemd parsing."""

from __future__ import annotations

import unittest

from caprun.worker import (
    evaluate_admission,
    format_bytes,
    parse_bytes,
    parse_duration,
    parse_systemd_show,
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

    def test_parse_systemd_show(self) -> None:
        kv = parse_systemd_show("LoadState=not-found\nActiveState=inactive\nResult=success\nExecMainStatus=0\n")
        self.assertEqual(kv["LoadState"], "not-found")
        self.assertEqual(kv["ActiveState"], "inactive")


class TestAdmission(unittest.TestCase):
    def test_smt_sibling_grouping_even_and_odd(self) -> None:
        groups = [[0, 1], [2, 3], [4, 5], [6, 7]]
        self.assertEqual(select_pinned_cpus(groups, used_cpus={0, 1}, requested_cpus=4), [2, 3, 4, 5])
        # Intact physical pair [2,3] preferred over singleton [0] when 2 logical CPUs requested
        self.assertEqual(select_pinned_cpus(groups, used_cpus={1}, requested_cpus=2), [2, 3])
        # Odd request of 3 takes intact pair [2,3] + one core [4]
        self.assertEqual(select_pinned_cpus(groups, used_cpus={0, 1}, requested_cpus=3), [2, 3, 4])

    def test_ram_unallocated_lease_subtraction_prevents_oversubscription(self) -> None:
        # Host has 100G avail, 4G reserve -> 96G usable.
        # Job 1 just launched with req=60G, cur=1G (59G unallocated lease!)
        running = [
            {
                "job_id": "111122223333",
                "agent_name": "claude",
                "req_cpu": 4,
                "req_mem_bytes": 60 * GIB,
                "cur_mem_bytes": 1 * GIB,
                "req_gpu_mem_bytes": 0,
                "cur_vram_bytes": 0,
                "assigned_gpus": [],
                "pinned_cpus": [0, 1, 2, 3],
                "locks": [],
            }
        ]
        # Job 2 requests 60G -> measured_free = 100 - 4 - 59 = 37G -> MUST WAIT!
        job2 = {
            "req_cpu": 4,
            "req_mem_bytes": 60 * GIB,
            "req_gpu_count": 0,
            "req_gpu_mem_bytes": 0,
            "req_gpu_indices": [],
            "locks": [],
            "use_slot": False,
        }
        ok, kind, reason, _, _ = evaluate_admission(
            job2,
            running_jobs=running,
            host_total_cpu=64,
            host_total_ram=192 * GIB,
            host_avail_ram=100 * GIB,
            budget={"max_cpu": 64, "max_mem_bytes": 160 * GIB, "ram_reserve_bytes": 4 * GIB},
            cpu_groups=[[i] for i in range(64)],
            gpus=[],
            has_idle_or_creatable_slot=True,
        )
        self.assertFalse(ok)
        self.assertEqual(kind, "ram")
        self.assertIn("Waiting for RAM", reason)

    def test_whole_gpu_job_blocks_vram_capped_job_on_same_gpu(self) -> None:
        gpus = [
            {"index": 0, "name": "RTX 5070 Ti", "total_bytes": 16 * GIB, "used_bytes": 1 * GIB, "free_bytes": 15 * GIB},
        ]
        running = [
            {
                "job_id": "aaaa11112222",
                "agent_name": "claude",
                "req_cpu": 4,
                "req_mem_bytes": 8 * GIB,
                "cur_mem_bytes": 4 * GIB,
                "req_gpu_mem_bytes": 0,  # Whole GPU exclusive!
                "cur_vram_bytes": 1 * GIB,
                "assigned_gpus": [0],
                "pinned_cpus": [0, 1, 2, 3],
                "locks": [],
            }
        ]
        new_job = {
            "req_cpu": 2,
            "req_mem_bytes": 4 * GIB,
            "req_gpu_count": 1,
            "req_gpu_mem_bytes": 4 * GIB,
            "req_gpu_indices": [],
            "locks": [],
            "use_slot": False,
        }
        ok, kind, reason, _, _ = evaluate_admission(
            new_job,
            running_jobs=running,
            host_total_cpu=16,
            host_total_ram=64 * GIB,
            host_avail_ram=48 * GIB,
            budget={"max_cpu": 16, "max_mem_bytes": 60 * GIB, "ram_reserve_bytes": 2 * GIB},
            cpu_groups=[[i] for i in range(16)],
            gpus=gpus,
            has_idle_or_creatable_slot=True,
        )
        self.assertFalse(ok)
        self.assertEqual(kind, "gpu")
        self.assertIn("Waiting for GPU VRAM", reason)

    def test_gpu_free_vram_respects_resident_llms_and_unallocated_lease(self) -> None:
        gpus = [
            {"index": 0, "name": "RTX 5070 Ti", "total_bytes": 16 * GIB, "used_bytes": 15 * GIB, "free_bytes": 1 * GIB},
            {"index": 1, "name": "RTX 3090 Ti", "total_bytes": 24 * GIB, "used_bytes": 10 * GIB, "free_bytes": 14 * GIB},
        ]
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
        new_job = {
            "req_cpu": 4,
            "req_mem_bytes": 8 * GIB,
            "req_gpu_count": 1,
            "req_gpu_mem_bytes": 8 * GIB,
            "req_gpu_indices": [],
            "locks": [],
            "use_slot": False,
        }
        ok, kind, reason, _, _ = evaluate_admission(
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
        self.assertEqual(kind, "gpu")
        self.assertIn("Waiting for GPU VRAM", reason)

        new_job["req_gpu_mem_bytes"] = 5 * GIB
        ok2, kind2, reason2, cpus2, gpus2 = evaluate_admission(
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
        self.assertEqual(kind2, "")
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
        ok, kind, reason, _, _ = evaluate_admission(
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
        self.assertEqual(kind, "lock")
        self.assertIn("port:8000", reason)


if __name__ == "__main__":
    unittest.main()
