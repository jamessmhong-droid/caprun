"""Non-destructive shadow-GIT_DIR snapshot builder.

Never writes to the user's real .git directory (uses a temporary shadow GIT_DIR
with objects/info/alternates pointing at the real .git/objects and a copy of the
real index for fast incremental hashing).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


class SnapshotError(RuntimeError):
    """Raised when a repo has unsafe/unsupported snapshot conditions."""


@dataclass
class SnapshotResult:
    is_git: bool
    repo_root: Path
    subdir: str
    project_id: str
    git_branch: str
    git_commit: str
    bundle_bytes: Optional[bytes]
    warning: str = ""


def _git(
    args: Sequence[str],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 60.0,
) -> Tuple[int, str, str]:
    proc = subprocess.run(
        ["git"] + list(args),
        cwd=str(cwd),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
    )
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", errors="replace"),
        proc.stderr.decode("utf-8", errors="replace"),
    )


def _detect_git_root(cwd: Path) -> Optional[Tuple[Path, Path]]:
    rc, top, _ = _git(["rev-parse", "--show-toplevel"], cwd=cwd, timeout=5.0)
    if rc != 0 or not top.strip():
        return None
    rc2, gdir, _ = _git(["rev-parse", "--absolute-git-dir"], cwd=cwd, timeout=5.0)
    if rc2 != 0 or not gdir.strip():
        return None
    return (Path(top.strip()).resolve(), Path(gdir.strip()).resolve())


def _project_hash(repo_root: Path, git_dir: Optional[Path]) -> str:
    seed = str(repo_root)
    if git_dir:
        rc, remote, _ = _git(["config", "--get", "remote.origin.url"], cwd=repo_root, timeout=3.0)
        if rc == 0 and remote.strip():
            seed = f"{remote.strip()}::{repo_root.name}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _check_safety_guards(repo_root: Path, max_untracked_mb: int) -> None:
    # 1. Submodule guard
    if (repo_root / ".gitmodules").is_file():
        raise SnapshotError(
            "Git submodules detected (.gitmodules). "
            "Submodules are not auto-snapshotted in v0.1; pass --no-snapshot to run in-place."
        )

    # 2. Git LFS guard
    gitattrs = repo_root / ".gitattributes"
    if gitattrs.is_file():
        try:
            text = gitattrs.read_text(encoding="utf-8", errors="replace")
            if "filter=lfs" in text:
                raise SnapshotError(
                    "Git LFS pointers detected (.gitattributes contains filter=lfs). "
                    "Pass --no-snapshot or store large data under [shared.<name>]."
                )
        except OSError:
            pass

    # 3. Large untracked file guard
    max_bytes = max(1, int(max_untracked_mb)) * 1024 * 1024
    rc, out, _ = _git(["ls-files", "--others", "--exclude-standard", "-z"], cwd=repo_root, timeout=15.0)
    if rc == 0 and out:
        oversized: List[str] = []
        for rel in out.split("\x00"):
            if not rel:
                continue
            p = repo_root / rel
            try:
                if p.is_file() and not p.is_symlink():
                    sz = p.stat().st_size
                    if sz > max_bytes:
                        oversized.append(f"{rel} ({sz / (1024 * 1024):.1f} MB)")
            except OSError:
                continue
        if oversized:
            shown = ", ".join(oversized[:5])
            raise SnapshotError(
                f"Untracked file(s) exceed {max_untracked_mb} MB limit: {shown}. "
                "Add them to .gitignore, move them to [shared.<name>], or increase [snapshot].max_untracked_mb."
            )


def build_snapshot(
    cwd: Path,
    *,
    include_paths: Optional[List[str]] = None,
    max_untracked_mb: int = 50,
    allow_non_git: bool = True,
) -> SnapshotResult:
    """Create a self-contained root-tree git bundle without touching the user's .git."""
    cwd_res = cwd.resolve()
    detected = _detect_git_root(cwd_res)
    if not detected:
        if not allow_non_git:
            raise SnapshotError(
                f"{cwd_res} is not inside a Git repository. "
                "Initialize git or run on --target local with --no-snapshot."
            )
        return SnapshotResult(
            is_git=False,
            repo_root=cwd_res,
            subdir="",
            project_id=_project_hash(cwd_res, None),
            git_branch="",
            git_commit="",
            bundle_bytes=None,
            warning="Not a Git repository: running in-place without warm slot snapshot.",
        )

    repo_root, real_git_dir = detected
    try:
        subdir = str(cwd_res.relative_to(repo_root))
        if subdir == ".":
            subdir = ""
    except ValueError:
        subdir = ""

    _check_safety_guards(repo_root, max_untracked_mb=max_untracked_mb)

    rc_b, branch_out, _ = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root, timeout=3.0)
    git_branch = branch_out.strip() if rc_b == 0 else ""
    rc_c, commit_out, _ = _git(["rev-parse", "--short", "HEAD"], cwd=repo_root, timeout=3.0)
    git_commit = commit_out.strip() if rc_c == 0 else ""
    proj_id = _project_hash(repo_root, real_git_dir)

    with tempfile.TemporaryDirectory(prefix="caprun-snap-") as tmp:
        tmp_path = Path(tmp)
        shadow_git = tmp_path / "shadow.git"
        (shadow_git / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (shadow_git / "refs" / "heads").mkdir(parents=True, exist_ok=True)
        (shadow_git / "refs" / "caprun").mkdir(parents=True, exist_ok=True)
        (shadow_git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

        # Point alternates at the real repo's objects directory (read-only!)
        real_objects = real_git_dir / "objects"
        # Handle linked worktrees where commondir holds objects
        commondir_file = real_git_dir / "commondir"
        if commondir_file.is_file():
            rel_common = commondir_file.read_text(encoding="utf-8").strip()
            common_path = (real_git_dir / rel_common).resolve()
            if (common_path / "objects").is_dir():
                real_objects = common_path / "objects"
        (shadow_git / "objects" / "info" / "alternates").write_text(
            str(real_objects) + "\n", encoding="utf-8"
        )

        # Copy the real index for fast incremental stat caching
        real_index = real_git_dir / "index"
        shadow_index = shadow_git / "index"
        if real_index.is_file():
            shutil.copy2(real_index, shadow_index)

        env = os.environ.copy()
        env["GIT_DIR"] = str(shadow_git)
        env["GIT_WORK_TREE"] = str(repo_root)
        env["GIT_INDEX_FILE"] = str(shadow_index)
        env["GIT_AUTHOR_NAME"] = "caprun"
        env["GIT_AUTHOR_EMAIL"] = "caprun@local"
        env["GIT_COMMITTER_NAME"] = "caprun"
        env["GIT_COMMITTER_EMAIL"] = "caprun@local"

        rc, _, err = _git(["add", "-A"], cwd=repo_root, env=env, timeout=60.0)
        if rc != 0:
            raise SnapshotError(f"git add -A in shadow index failed: {err.strip()}")

        # Exclude .env and .env.* by default unless explicitly requested in include_paths
        include_set = set(include_paths or [])
        rc_ls, staged_out, _ = _git(["ls-files", "-z"], cwd=repo_root, env=env, timeout=15.0)
        if rc_ls == 0 and staged_out:
            env_files = []
            for rel in staged_out.split("\x00"):
                if not rel:
                    continue
                base = os.path.basename(rel)
                if (base == ".env" or base.startswith(".env.")) and rel not in include_set and base not in include_set:
                    env_files.append(rel)
            if env_files:
                _git(["rm", "--cached", "-q", "--"] + env_files, cwd=repo_root, env=env, timeout=15.0)

        # Force-include any explicitly configured gitignored paths
        for inc in include_paths or []:
            if (repo_root / inc).exists():
                _git(["add", "-f", "--", inc], cwd=repo_root, env=env, timeout=15.0)

        rc_t, tree_sha, err_t = _git(["write-tree"], cwd=repo_root, env=env, timeout=30.0)
        if rc_t != 0 or not tree_sha.strip():
            raise SnapshotError(f"git write-tree failed: {err_t.strip()}")

        rc_cm, commit_sha, err_cm = _git(
            ["commit-tree", tree_sha.strip(), "-m", "caprun snapshot"],
            cwd=repo_root,
            env=env,
            timeout=15.0,
        )
        if rc_cm != 0 or not commit_sha.strip():
            raise SnapshotError(f"git commit-tree failed: {err_cm.strip()}")

        rc_ur, _, err_ur = _git(
            ["update-ref", "refs/caprun/snapshot", commit_sha.strip()],
            cwd=repo_root,
            env=env,
            timeout=10.0,
        )
        if rc_ur != 0:
            raise SnapshotError(f"git update-ref failed: {err_ur.strip()}")

        bundle_file = tmp_path / "snapshot.bundle"
        rc_b2, _, err_b2 = _git(
            ["bundle", "create", str(bundle_file), "refs/caprun/snapshot"],
            cwd=repo_root,
            env=env,
            timeout=60.0,
        )
        if rc_b2 != 0:
            raise SnapshotError(f"git bundle create failed: {err_b2.strip()}")

        bundle_bytes = bundle_file.read_bytes()

    return SnapshotResult(
        is_git=True,
        repo_root=repo_root,
        subdir=subdir,
        project_id=proj_id,
        git_branch=git_branch,
        git_commit=git_commit,
        bundle_bytes=bundle_bytes,
    )
