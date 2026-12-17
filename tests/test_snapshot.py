"""Tests for non-destructive shadow-GIT_DIR snapshotting and warm slot unpacking."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from caprun.snapshot import SnapshotError, build_snapshot
from caprun.worker import _apply_git_bundle_to_slot


def _git(repo: Path, *args: str) -> None:
    env = os.environ.copy()
    env.setdefault("GIT_AUTHOR_NAME", "tester")
    env.setdefault("GIT_AUTHOR_EMAIL", "tester@example.com")
    env.setdefault("GIT_COMMITTER_NAME", "tester")
    env.setdefault("GIT_COMMITTER_EMAIL", "tester@example.com")
    subprocess.run(["git", *args], cwd=str(repo), env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


class TestSnapshotAndSlots(unittest.TestCase):
    def _init_repo(self, tmp: Path) -> Path:
        repo = tmp / "repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        (repo / ".gitignore").write_text(".pytest_cache/\n*.pyc\n", encoding="utf-8")
        (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
        (repo / "keep.txt").write_text("stable\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-q", "-m", "init")
        return repo

    def test_snapshot_never_mutates_real_git_and_excludes_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._init_repo(Path(tmp))
            # Uncommitted modification + new untracked file + secret .env
            (repo / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
            (repo / "extra.py").write_text("EXTRA = True\n", encoding="utf-8")
            (repo / ".env").write_text("SECRET=do-not-ship\n", encoding="utf-8")

            git_dir = repo / ".git"
            before_files = sorted(str(p.relative_to(git_dir)) for p in git_dir.rglob("*") if p.is_file())
            before_index_bytes = (git_dir / "index").read_bytes()

            snap = build_snapshot(repo)
            self.assertTrue(snap.is_git)
            self.assertIsNotNone(snap.bundle_bytes)

            after_files = sorted(str(p.relative_to(git_dir)) for p in git_dir.rglob("*") if p.is_file())
            after_index_bytes = (git_dir / "index").read_bytes()
            self.assertEqual(before_files, after_files)
            self.assertEqual(before_index_bytes, after_index_bytes)

            # Unpack into warm slot and verify contents
            slot = Path(tmp) / "slot0"
            slot.mkdir()
            bundle = Path(tmp) / "snap1.bundle"
            bundle.write_bytes(snap.bundle_bytes or b"")
            _apply_git_bundle_to_slot(slot, bundle, clean_all=False)

            self.assertEqual((slot / "app.py").read_text(encoding="utf-8"), "VALUE = 2\n")
            self.assertEqual((slot / "extra.py").read_text(encoding="utf-8"), "EXTRA = True\n")
            self.assertFalse((slot / ".env").exists(), ".env must be excluded by default")

            # Warm cache in ignored dir + unchanged file mtime survive next snapshot!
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
            _apply_git_bundle_to_slot(slot, bundle2, clean_all=False)

            self.assertEqual((slot / "app.py").read_text(encoding="utf-8"), "VALUE = 3\n")
            self.assertFalse((slot / "extra.py").exists())
            self.assertTrue((cache_dir / "warm.txt").exists(), "ignored warm cache must survive")
            self.assertEqual((slot / "keep.txt").stat().st_mtime_ns, keep_mtime_before)

    def test_large_untracked_and_submodules_fail_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._init_repo(Path(tmp))
            big = repo / "huge.bin"
            big.write_bytes(b"x" * (1200 * 1024))
            with self.assertRaises(SnapshotError) as ctx:
                build_snapshot(repo, max_untracked_mb=1)
            self.assertIn("exceed 1 MB", str(ctx.exception))
            big.unlink()

            (repo / ".gitmodules").write_text("[submodule]\n", encoding="utf-8")
            with self.assertRaises(SnapshotError) as ctx2:
                build_snapshot(repo)
            self.assertIn("submodules", str(ctx2.exception).lower())


if __name__ == "__main__":
    unittest.main()
