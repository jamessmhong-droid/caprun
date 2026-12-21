"""Non-destructive shadow-GIT_DIR snapshot builder.

Never writes to the user's real .git directory: copies real index & info/exclude
into a temporary shadow GIT_DIR with objects/info/alternates pointing read-only at
the repo's common objects dir, scrubs inherited GIT_* env vars, detects submodules,
nested gitlinks, LFS attributes, and large untracked files.
"""

from __future__ import annotations

import hashlib
import os
import posixpath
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
    project_name: str
    subdir: str
    project_id: str
    git_branch: str
    git_commit: str
    git_dirty: bool
    bundle_bytes: Optional[bytes]
    warning: str = ""


SCRUB_GIT_ENV_PREFIXES = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
    "GIT_CONFIG",
)


def _clean_git_env() -> Dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not any(k == p or k.startswith(p) for p in SCRUB_GIT_ENV_PREFIXES)
    }
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ATTR_NOSYSTEM"] = "1"
    return env


def _local_filter_disable_opts(repo_root: Path, env: Dict[str, str]) -> List[str]:
    """Return `-c filter.<name>.(clean|smudge|process)=` overrides to neutralize repo & included clean/smudge filters."""
    rc, out, _ = _git(
        ["config", "--local", "--includes", "--name-only", "--get-regexp", r"^filter\."],
        cwd=repo_root,
        env=env,
        timeout=5.0,
    )
    opts: List[str] = []
    seen = set()
    if rc == 0 and out:
        for line in out.splitlines():
            key = line.strip()
            low = key.lower()
            if not key or low in seen:
                continue
            if low.endswith(".clean") or low.endswith(".smudge") or low.endswith(".process"):
                seen.add(low)
                opts.extend(["-c", f"{key}="])
            elif low.endswith(".required"):
                seen.add(low)
                opts.extend(["-c", f"{key}=false"])
    return opts


def _is_escaping_symlink(rel_posix_path: str, raw_target: str, repo_root: Optional[Path] = None) -> bool:
    """Return True if a Git symlink target is absolute or resolves outside the repository root (incl. chained links)."""
    t = str(raw_target or "").strip()
    if not t:
        return False
    t_posix = t.replace("\\", "/")
    if os.path.isabs(t) or t_posix.startswith("/") or (len(t_posix) >= 2 and t_posix[1] == ":" and t_posix[0].isalpha()):
        return True
    parent = posixpath.dirname(rel_posix_path.replace("\\", "/"))
    joined = posixpath.normpath(posixpath.join(parent, t_posix)) if parent else posixpath.normpath(t_posix)
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        return True
    if repo_root is not None:
        try:
            repo_real = os.path.realpath(str(repo_root))
            resolved_real = os.path.realpath(str(repo_root / rel_posix_path))
            if resolved_real != repo_real and not resolved_real.startswith(repo_real + os.sep):
                return True
        except OSError:
            return True
    return False


def _git(
    args: Sequence[str],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 60.0,
) -> Tuple[int, str, str]:
    safe_git_opts = [
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sshCommand=false",
        "-c",
        "protocol.ext.allow=never",
    ]
    try:
        proc = subprocess.run(
            ["git"] + safe_git_opts + list(args),
            cwd=str(cwd),
            env=env if env is not None else _clean_git_env(),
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
    except subprocess.TimeoutExpired as exc:
        raise SnapshotError(f"git {' '.join(args[:3])} timed out after {timeout}s") from exc
    except FileNotFoundError as exc:
        raise SnapshotError("git executable not found in PATH") from exc


def _detect_git_root(cwd: Path) -> Optional[Tuple[Path, Path, Path]]:
    """Return (repo_root, real_git_dir, common_git_dir) or None."""
    rc, top, _ = _git(["rev-parse", "--show-toplevel"], cwd=cwd, timeout=5.0)
    if rc != 0 or not top.strip():
        return None
    rc2, gdir, _ = _git(["rev-parse", "--absolute-git-dir"], cwd=cwd, timeout=5.0)
    if rc2 != 0 or not gdir.strip():
        return None
    rc3, cdir, _ = _git(["rev-parse", "--git-common-dir"], cwd=cwd, timeout=5.0)
    real_gd = Path(gdir.strip()).resolve()
    common_gd = (cwd / cdir.strip()).resolve() if (rc3 == 0 and cdir.strip()) else real_gd
    return (Path(top.strip()).resolve(), real_gd, common_gd)


def _project_hash(repo_root: Path, is_git: bool) -> str:
    seed = str(repo_root)
    if is_git:
        rc, remote, _ = _git(["config", "--get", "remote.origin.url"], cwd=repo_root, timeout=3.0)
        if rc == 0 and remote.strip():
            seed = f"{remote.strip()}::{repo_root.name}"
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()[:16]


def _check_pre_guards(repo_root: Path) -> None:
    if (repo_root / ".gitmodules").is_file():
        raise SnapshotError(
            "Git submodules detected (.gitmodules). "
            "Submodules are not auto-snapshotted in v0.1; pass --no-snapshot to run in-place."
        )
    # Detect LFS anywhere in the repo via gitattributes query
    rc_lfs, lfs_out, _ = _git(["ls-files", ":(attr:filter=lfs)"], cwd=repo_root, timeout=15.0)
    if rc_lfs == 0 and lfs_out.strip():
        sample = lfs_out.strip().splitlines()[0]
        raise SnapshotError(
            f"Git LFS tracked file(s) detected (e.g. {sample}). "
            "Store large files under [shared.<name>] or pass --no-snapshot."
        )


def _check_untracked_size_guard(repo_root: Path, max_untracked_mb: int) -> None:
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
                "Add them to .gitignore, move them to [shared.<name>], or raise [snapshot].max_untracked_mb."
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
            project_name=cwd_res.name,
            subdir="",
            project_id=_project_hash(cwd_res, False),
            git_branch="",
            git_commit="",
            git_dirty=False,
            bundle_bytes=None,
            warning="Not a Git repository: running in-place without warm slot snapshot.",
        )

    repo_root, real_git_dir, common_git_dir = detected
    try:
        subdir = cwd_res.relative_to(repo_root).as_posix()
        if subdir == ".":
            subdir = ""
    except ValueError:
        subdir = ""

    _check_pre_guards(repo_root)
    _check_untracked_size_guard(repo_root, max_untracked_mb=max_untracked_mb)

    rc_b, branch_out, _ = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_root, timeout=3.0)
    git_branch = branch_out.strip() if rc_b == 0 else ""
    if git_branch == "HEAD":
        git_branch = "(detached)"
    rc_c, commit_out, _ = _git(["rev-parse", "--short", "HEAD"], cwd=repo_root, timeout=3.0)
    git_commit = commit_out.strip() if rc_c == 0 else ""
    rc_st, st_out, _ = _git(["--no-optional-locks", "status", "--porcelain"], cwd=repo_root, timeout=10.0)
    git_dirty = bool(rc_st == 0 and st_out.strip())
    proj_id = _project_hash(repo_root, True)

    # Identify currently tracked files so we only exclude UNTRACKED .env files (preserving .env.example!)
    rc_tr, tracked_out, _ = _git(["ls-files", "-z"], cwd=repo_root, timeout=15.0)
    tracked_set = set(p for p in (tracked_out.split("\x00") if rc_tr == 0 else []) if p)

    with tempfile.TemporaryDirectory(prefix="caprun-snap-") as tmp:
        tmp_path = Path(tmp)
        shadow_git = tmp_path / "shadow.git"
        (shadow_git / "objects" / "info").mkdir(parents=True, exist_ok=True)
        (shadow_git / "info").mkdir(parents=True, exist_ok=True)
        (shadow_git / "refs" / "heads").mkdir(parents=True, exist_ok=True)
        (shadow_git / "refs" / "caprun").mkdir(parents=True, exist_ok=True)
        (shadow_git / "HEAD").write_bytes(b"ref: refs/heads/main\n")

        # Point alternates read-only at the real repo's objects directory (MUST be LF-only on Windows!)
        real_objects = common_git_dir / "objects"
        if not real_objects.is_dir():
            real_objects = real_git_dir / "objects"
        (shadow_git / "objects" / "info" / "alternates").write_bytes(
            (real_objects.as_posix() + "\n").encode("utf-8")
        )

        # Copy .git/info/exclude so local excludes are respected in shadow_git!
        real_exclude = common_git_dir / "info" / "exclude"
        if real_exclude.is_file():
            shutil.copy2(real_exclude, shadow_git / "info" / "exclude")

        # Copy real index for fast incremental stat cache
        real_index = real_git_dir / "index"
        shadow_index = shadow_git / "index"
        if real_index.is_file():
            shutil.copy2(real_index, shadow_index)

        env = _clean_git_env()
        env["GIT_DIR"] = str(shadow_git)
        env["GIT_WORK_TREE"] = str(repo_root)
        env["GIT_INDEX_FILE"] = str(shadow_index)
        env["GIT_AUTHOR_NAME"] = "caprun"
        env["GIT_AUTHOR_EMAIL"] = "caprun@local"
        env["GIT_COMMITTER_NAME"] = "caprun"
        env["GIT_COMMITTER_EMAIL"] = "caprun@local"
        env["GIT_AUTHOR_DATE"] = "1700000000 +0000"
        env["GIT_COMMITTER_DATE"] = "1700000000 +0000"

        filter_null_opts = _local_filter_disable_opts(repo_root, env)
        rc, _, err = _git(filter_null_opts + ["add", "-A"], cwd=repo_root, env=env, timeout=60.0)
        if rc != 0:
            raise SnapshotError(f"git add -A in shadow index failed: {err.strip()}")

        # Guard untracked Git LFS files staged by `git add -A` (avoid broken 130B LFS pointers)
        rc_lfs, lfs_out, _ = _git(["ls-files", ":(attr:filter=lfs)"], cwd=repo_root, env=env, timeout=10.0)
        if rc_lfs == 0 and lfs_out.strip():
            sample = ", ".join(lfs_out.strip().splitlines()[:3])
            raise SnapshotError(
                f"Git LFS-tracked files detected ({sample}); caprun snapshots do not transfer LFS blobs. "
                "Mount via [shared.<name>] or pass --no-snapshot."
            )

        # Force-include any explicitly configured gitignored paths FIRST
        for inc in include_paths or []:
            if (repo_root / inc).exists():
                rc_inc, _, err_inc = _git(filter_null_opts + ["add", "-f", "--", inc], cwd=repo_root, env=env, timeout=15.0)
                if rc_inc != 0:
                    raise SnapshotError(f"Failed to include {inc!r}: {err_inc.strip()}")

        # Detect nested git repos (mode 160000 gitlinks) AND symlinks escaping repo root (mode 120000),
        # running AFTER include_paths so force-included symlinks cannot bypass validation!
        rc_s, stage_list, _ = _git(["ls-files", "-s", "-z"], cwd=repo_root, env=env, timeout=15.0)
        if rc_s == 0 and stage_list:
            for entry in stage_list.split("\x00"):
                if entry.startswith("160000 "):
                    gpath = entry.split("\t", 1)[-1]
                    raise SnapshotError(
                        f"Nested git repository (gitlink) detected at '{gpath}'. "
                        "Add it to .gitignore or pass --no-snapshot."
                    )
                if entry.startswith("120000 "):
                    meta_part, spath = entry.split("\t", 1)
                    meta_bits = meta_part.split()
                    oid = meta_bits[1] if len(meta_bits) >= 2 else ""
                    target_str = ""
                    if oid:
                        rc_cat, blob_out, _ = _git(["cat-file", "blob", oid], cwd=repo_root, env=env, timeout=5.0)
                        if rc_cat == 0:
                            target_str = blob_out
                    if not target_str:
                        try:
                            target_str = os.readlink(str(repo_root / spath))
                        except OSError:
                            target_str = ""
                    if _is_escaping_symlink(spath, target_str, repo_root=repo_root):
                        raise SnapshotError(
                            f"Unsafe symlink '{spath}' -> '{target_str}' escapes repository root. "
                            "Remove it or pass --no-snapshot."
                        )

        # Exclude UNTRACKED .env and .env.* AFTER force-includes unless explicitly named in include_paths
        include_set = set(include_paths or [])
        rc_ls, staged_out, _ = _git(["ls-files", "-z"], cwd=repo_root, env=env, timeout=15.0)
        if rc_ls == 0 and staged_out:
            env_files = []
            for rel in staged_out.split("\x00"):
                if not rel:
                    continue
                base = os.path.basename(rel)
                if (
                    (base == ".env" or base.startswith(".env."))
                    and rel not in tracked_set
                    and rel not in include_set
                    and base not in include_set
                ):
                    env_files.append(rel)
            if env_files:
                rc_rm, _, err_rm = _git(
                    ["rm", "--cached", "-q", "--"] + env_files, cwd=repo_root, env=env, timeout=15.0
                )
                if rc_rm != 0:
                    raise SnapshotError(f"Failed to exclude .env file(s) from snapshot: {err_rm.strip()}")

        rc_t, tree_sha, err_t = _git(["write-tree"], cwd=repo_root, env=env, timeout=30.0)
        if rc_t != 0 or not tree_sha.strip():
            raise SnapshotError(f"git write-tree failed: {err_t.strip()}")

        rc_cm, commit_sha, err_cm = _git(
            ["-c", "commit.gpgsign=false", "commit-tree", tree_sha.strip(), "-m", "caprun snapshot"],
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
        project_name=repo_root.name,
        subdir=subdir,
        project_id=proj_id,
        git_branch=git_branch,
        git_commit=git_commit,
        git_dirty=git_dirty,
        bundle_bytes=bundle_bytes,
    )
