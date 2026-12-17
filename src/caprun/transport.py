"""Transport abstraction for local execution and remote SSH worker execution.

SSH transport uses a dedicated ControlPath under ~/.cache/caprun/ssh-ctl/ so it never
interferes with the user's own SSH master sockets. Remote worker bootstrap is atomic
(temp file + mv) and version-hashed so zero manual installation is required on remote boxes.
"""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from . import worker


class TransportError(RuntimeError):
    """Raised on SSH or worker communication failure."""


def _worker_source_and_hash() -> tuple[bytes, str]:
    worker_file = Path(worker.__file__).resolve()
    raw = worker_file.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()[:12]
    return (raw, sha)


def _ssh_control_dir() -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".cache")
    d = base / "caprun" / "ssh-ctl"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(d, 0o700)
    return d


def _ssh_base_args(host: str) -> List[str]:
    ctl_hash = hashlib.sha256(host.encode("utf-8")).hexdigest()[:12]
    ctl_path = _ssh_control_dir() / f"cm-{ctl_hash}"
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ControlMaster=auto",
        "-o",
        f"ControlPath={ctl_path}",
        "-o",
        "ControlPersist=120",
        host,
    ]


class TargetTransport:
    def __init__(self, target_uri: str, state_dir: Optional[str] = None) -> None:
        self.target_uri = target_uri
        self.state_dir = state_dir
        self.is_remote = target_uri.startswith("ssh://")
        self.ssh_host = target_uri[len("ssh://") :] if self.is_remote else ""
        self._bootstrapped_remote_path: Optional[str] = None

    def _ensure_remote_worker(self) -> str:
        if self._bootstrapped_remote_path:
            return self._bootstrapped_remote_path
        raw, sha = _worker_source_and_hash()
        remote_dir = "$HOME/.local/share/caprun"
        remote_path = f"{remote_dir}/worker-{sha}.py"

        # Fast check if this exact hash already exists on remote
        check_cmd = f"test -f {remote_path} && echo OK"
        proc = subprocess.run(
            _ssh_base_args(self.ssh_host) + [check_cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=15.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.decode("utf-8", errors="replace").strip() == "OK":
            self._bootstrapped_remote_path = remote_path
            return remote_path

        # Atomic upload: mkdir -> write temp -> mv
        upload_cmd = (
            f"mkdir -p {remote_dir} && "
            f"tmp=$(mktemp {remote_dir}/.worker-{sha}.XXXXXX) && "
            f"cat > \"$tmp\" && chmod 0755 \"$tmp\" && mv -f \"$tmp\" {remote_path}"
        )
        up = subprocess.run(
            _ssh_base_args(self.ssh_host) + [upload_cmd],
            input=raw,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30.0,
            check=False,
        )
        if up.returncode != 0:
            err = up.stderr.decode("utf-8", errors="replace").strip()
            raise TransportError(f"Failed to bootstrap remote worker on {self.ssh_host}: {err}")
        self._bootstrapped_remote_path = remote_path
        return remote_path

    def call(self, action: str, payload: Dict[str, Any], *, timeout: Optional[float] = None) -> Dict[str, Any]:
        if not self.is_remote:
            root = worker.state_root(self.state_dir)
            return worker.handle_rpc(action, payload, root)

        remote_path = self._ensure_remote_worker()
        remote_args = ["python3", remote_path]
        if self.state_dir:
            remote_args.extend(["--state-dir", self.state_dir])
        remote_args.append(action)
        remote_cmd = " ".join(
            arg if arg.startswith("$HOME/") else shlex.quote(arg) for arg in remote_args
        )
        raw_in = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        proc = subprocess.run(
            _ssh_base_args(self.ssh_host) + [remote_cmd],
            input=raw_in,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        out = proc.stdout.decode("utf-8", errors="replace").strip()
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        if not out:
            raise TransportError(
                f"Remote worker ({self.ssh_host}) returned no output (rc={proc.returncode}): {err}"
            )
        # Parse last JSON line (protects against login banners on stdout)
        last_line = out.splitlines()[-1]
        try:
            return json.loads(last_line)
        except json.JSONDecodeError as exc:
            raise TransportError(
                f"Invalid JSON from remote worker ({self.ssh_host}): {exc} | stdout={out[:300]} | stderr={err[:300]}"
            ) from exc

    def stream_status(self, *, interval_s: float = 1.0, limit: int = 25) -> Iterator[Dict[str, Any]]:
        """Yield 1Hz live status snapshots via a single persistent subprocess (local or SSH)."""
        req = {"interval_s": interval_s, "limit": limit}
        raw_in = (json.dumps(req) + "\n").encode("utf-8")

        if not self.is_remote:
            cmd = [sys.executable, str(Path(worker.__file__).resolve())]
            if self.state_dir:
                cmd.extend(["--state-dir", self.state_dir])
            cmd.append("stream")
        else:
            remote_path = self._ensure_remote_worker()
            remote_args = ["python3", remote_path]
            if self.state_dir:
                remote_args.extend(["--state-dir", self.state_dir])
            remote_args.append("stream")
            remote_cmd = " ".join(
                arg if arg.startswith("$HOME/") else shlex.quote(arg) for arg in remote_args
            )
            cmd = _ssh_base_args(self.ssh_host) + [remote_cmd]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(raw_in)
            proc.stdin.close()
            for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    try:
                        pipe.close()
                    except Exception:
                        pass
