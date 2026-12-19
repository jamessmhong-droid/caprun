"""Tests for non-destructive shadow-GIT_DIR snapshotting, info/exclude, gitlinks, and warm slots."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from caprun.snapshot import SnapshotError, build_snapshot
from caprun.worker import populate_warm_slot_unlocked


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_AUTHOR_NAME"] = "tester"
    env["GIT_AUTHOR_EMAIL"] = "tester@example.com"
    env["GIT_COMMITTER_NAME"] = "tester"
    env["GIT_COMMITTER_EMAIL"] = "tester@example.com"
    subprocess.run(["git", *args], cwd=str(repo), env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


class TestSnapshotAndSlots(unittest.TestCase):
    def _init_repo(self, tmp: Path) -> Path:
        repo = tmp / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / ".gitignore").write_text(".pytest_cache/\n*.pyc\n", encoding="utf-8")
        (repo / ".env.example").write_text("API_KEY=example\n", encoding="utf-8")
        (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (repo / "keep.txt").write_text("stable\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "init")
        return repo

    def test_snapshot_respects_info_exclude_preserves_tracked_env_example_and_warm_cache(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            repo = self._init_repo(Path(tmp))
            # Local-only exclude in .git/info/exclude MUST be respected!
            info_ex = repo / ".git" / "info" / "exclude"
            info_ex.write_text("local_secret.json\n", encoding="utf-8")
            (repo / "local_secret.json").write_text('{"secret":true}\n', encoding="utf-8")

            # Uncommitted edits + untracked .env
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            (repo / "extra.py").write_text("EXTRA = True\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET=do-not-ship\n", encoding="utf-8")

            git_dir = repo / ".git"
            before_files = sorted(str(p.relative_to(git_dir)) for p in git_dir.rglob("*") if p.is_file())
            before_index_bytes = (git_dir / "index").read_bytes()

            snap = build_snapshot(repo)
            self.assertTrue(snap.is_git)
            self.assertTrue(snap.git_dirty)
            self.assertEqual(snap.project_name, "repo")
            self.assertIsNotNone(snap.bundle_bytes)

            # Real .git MUST be 100% untouched
            after_files = sorted(str(p.relative_to(git_dir)) for p in git_dir.rglob("*") if p.is_file())
            after_index_bytes = (git_dir / "index").read_bytes()
            self.assertEqual(before_files, after_files)
            self.assertEqual(before_index_bytes, after_index_bytes)

            slot = Path(tmp) / "slot0"
            bundle = Path(tmp) / "snap1.bundle"
            bundle.write_bytes(snap.bundle_bytes or b"")
            populate_warm_slot_unlocked(slot, snapshot_path=str(bundle), clean_slot=False, shared_links={})

            # Bundle is retained until GC so isolated `retry_job` can re-run the exact snapshot!
            self.assertTrue(bundle.exists())
            self.assertEqual((slot / "app.py").read_text(encoding="utf-8"), "VALUE = 2\n")
            self.assertEqual((slot / "extra.py").read_text(encoding="utf-8"), "EXTRA = True\n")
            self.assertTrue((slot / ".env.example").exists(), "tracked .env.example must be kept")
            self.assertFalse((slot / ".env").exists(), "untracked .env must be excluded")
            self.assertFalse((slot / "local_secret.json").exists(), ".git/info/exclude must be honored")

            # Warm cache in ignored dir + unchanged file mtime survive next snapshot
            cache_dir = slot / ".pytest_cache"
            cache_dir.mkdir()
            (cache_dir / "warm.txt").write_text("hot-cache", encoding="utf-8")
            keep_mtime_before = (slot / "keep.txt").stat().st_mtime_ns
            time.sleep(0.05)

            (repo / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
            (repo / "extra.py").unlink()
            snap2 = build_snapshot(repo)
            bundle2 = Path(tmp) / "snap2.bundle"
            bundle2.write_bytes(snap2.bundle_bytes or b"")
            populate_warm_slot_unlocked(slot, snapshot_path=str(bundle2), clean_slot=False, shared_links={})

            self.assertEqual((slot / "app.py").read_text(encoding="utf-8"), "VALUE = 3\n")
            self.assertFalse((slot / "extra.py").exists())
            self.assertTrue((cache_dir / "warm.txt").exists())
            self.assertEqual((slot / "keep.txt").stat().st_mtime_ns, keep_mtime_before)

    def test_nested_gitlink_large_untracked_and_submodules_fail_loudly(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            repo = self._init_repo(Path(tmp))
            big = repo / "huge.bin"
            big.write_bytes(b"x" * (1200 * 1024))
            with self.assertRaises(SnapshotError) as ctx:
                build_snapshot(repo, max_untracked_mb=1)
            self.assertIn("exceed 1 MB", str(ctx.exception))
            big.unlink()

            # Nested git repo (gitlink mode 160000) without .gitmodules
            nested = repo / "vendor" / "sub"
            nested.mkdir(parents=True)
            _git(nested, "init", "-q")
            (nested / "x.txt").write_text("hi\n", encoding="utf-8")
            _git(nested, "add", ".")
            _git(nested, "commit", "-q", "-m", "sub")
            with self.assertRaises(SnapshotError) as ctx_gl:
                build_snapshot(repo)
            self.assertIn("gitlink", str(ctx_gl.exception).lower())

    def test_missing_shared_target_fails_loudly(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            repo = self._init_repo(Path(tmp))
            snap = build_snapshot(repo)
            bundle = Path(tmp) / "s.bundle"
            bundle.write_bytes(snap.bundle_bytes or b"")
            slot = Path(tmp) / "slot0"
            with self.assertRaises(RuntimeError) as ctx:
                populate_warm_slot_unlocked(
                    slot,
                    snapshot_path=str(bundle),
                    clean_slot=False,
                    shared_links={"data": {"path": "data", "target_path": str(Path(tmp) / "does-not-exist"), "mode": "ro"}},
                )
            self.assertIn("does not exist", str(ctx.exception))

            # Valid shared directory link works on both POSIX (symlink) and Windows (junction/symlink)
            shared_src = Path(tmp) / "shared_data"
            shared_src.mkdir()
            (shared_src / "sample.csv").write_text("a,b\n1,2\n", encoding="utf-8")
            bundle2 = Path(tmp) / "s2.bundle"
            bundle2.write_bytes(snap.bundle_bytes or b"")
            populate_warm_slot_unlocked(
                slot,
                snapshot_path=str(bundle2),
                clean_slot=False,
                shared_links={"data": {"path": "data", "target_path": str(shared_src), "mode": "ro"}},
            )
            self.assertEqual((slot / "data" / "sample.csv").read_text(encoding="utf-8"), "a,b\n1,2\n")


if __name__ == "__main__":
    unittest.main()
