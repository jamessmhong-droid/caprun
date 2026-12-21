"""Transport abstraction for local execution and remote SSH worker execution.

Security & reliability invariants:
- Validates SSH hostnames strictly (no leading '-', rejects unknown schemes, passes '--').
- Supports ssh://host[:port] properly via `-p <port>`.
- Dedicated ControlPath with macOS 104-byte SUN_LEN overflow fallback to /tmp/caprun-<uid>/.
- Atomic version-hashed remote worker bootstrap wrapped in `sh -c` (fish/csh safe) with
  byte-length integrity check before `mv`, remote Python >=3.9 gate, and login-banner resilience.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from . import worker

HOST_RE = re.compile(r"^[A-Za-z0-9._@:\[\]-]+$")
IPV6_ZONE_RE = re.compile(r"^[0-9A-Fa-f:]+(?:%[A-Za-z0-9._-]+)?$")
USER_PREFIX_RE = re.compile(r"^[A-Za-z0-9._-]+$")
SENTINEL_OK = "CAPRUN_BOOT_OK_39"
IS_WINDOWS = sys.platform == "win32"


class TransportError(RuntimeError):
    """Raised on SSH, timeout, or worker communication failure."""


def _worker_source_and_hash() -> Tuple[bytes, str]:
    worker_file = Path(worker.__file__).resolve()
    raw = worker_file.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()[:12]
    return (raw, sha)


def _worker_full_sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _subproc_win_kw() -> Dict[str, Any]:
    if IS_WINDOWS:
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}


def parse_ssh_uri(target_uri: str) -> Tuple[str, Optional[int]]:
    """Parse 'ssh://[user@]host[:port]' safely (including IPv6 '[::1]:2222') and reject option injection."""
    if not target_uri.startswith("ssh://"):
        raise TransportError(f"Unsupported target URI scheme: {target_uri!r} (expected 'local' or 'ssh://...')")
    rest = target_uri[len("ssh://") :].strip()
    if not rest or "/" in rest:
        raise TransportError(f"Invalid SSH target URI: {target_uri!r}")

    user_prefix = ""
    host_port = rest
    if "@" in rest:
        user_part, host_port = rest.rsplit("@", 1)
        if not user_part or user_part.startswith("-") or not USER_PREFIX_RE.fullmatch(user_part):
            raise TransportError(f"Invalid SSH username in {target_uri!r}")
        user_prefix = user_part + "@"

    port: Optional[int] = None
    host_only = host_port
    is_ipv6 = False
    if host_port.startswith("["):
        is_ipv6 = True
        if "]:" in host_port:
            h_inner, port_part = host_port.rsplit("]:", 1)
            host_only = h_inner[1:]
            if not port_part.isdigit():
                raise TransportError(f"Invalid SSH port in {target_uri!r}")
            port = int(port_part)
        elif host_port.endswith("]"):
            host_only = host_port[1:-1]
        else:
            raise TransportError(f"Malformed bracketed IPv6 host in {target_uri!r}")
    elif host_port.count(":") == 1:
        h_part, port_part = host_port.rsplit(":", 1)
        if not port_part or not port_part.isdigit():
            raise TransportError(f"Invalid SSH port in {target_uri!r}")
        host_only = h_part
        port = int(port_part)
    elif host_port.count(":") >= 2:
        # Unbracketed IPv6 literal (e.g. ssh://::1 or ssh://fe80::1%en8) — keep as literal without port
        is_ipv6 = True
        host_only = host_port

    if is_ipv6:
        if not host_only or not IPV6_ZONE_RE.fullmatch(host_only):
            raise TransportError(f"Invalid IPv6 SSH host: {host_only!r}")
    else:
        if not host_only or host_only.startswith("-") or not HOST_RE.fullmatch(host_only) or ":" in host_only:
            raise TransportError(f"Invalid or unsafe SSH host: {host_only!r}")
    host = user_prefix + host_only
    if host.startswith("-"):
        raise TransportError(f"Invalid or unsafe SSH host: {host!r}")
    if port is not None and not (1 <= port <= 65535):
        raise TransportError(f"SSH port out of range: {port}")
    return (host, port)


def _ssh_control_path(host: str, port: Optional[int]) -> Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = Path(xdg).expanduser() if xdg else (Path.home() / ".cache")
    d = base / "caprun" / "ssh-ctl"
    ctl_hash = hashlib.sha256(f"{host}:{port or 22}".encode("utf-8")).hexdigest()[:12]
    candidate = d / f"cm-{ctl_hash}"
    # macOS UNIX domain socket SUN_LEN is 104 bytes; OpenSSH appends ~17-char random suffix
    if len(str(candidate)) > 80:
        d = Path(f"/tmp/caprun-ssh-{os.getuid()}")
        candidate = d / f"cm-{ctl_hash}"
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    st = d.stat()
    if st.st_uid != os.getuid():
        raise TransportError(f"SSH control dir {d} is not owned by current user")
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return candidate


def _ssh_base_args(host: str, port: Optional[int]) -> List[str]:
    args = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
    ]
    # OpenSSH for Windows does not support Unix-socket ControlMaster multiplexing
    if not IS_WINDOWS:
        ctl_path = _ssh_control_path(host, port)
        args.extend(
            [
                "-o",
                "ControlMaster=auto",
                "-o",
                f"ControlPath={ctl_path}",
                "-o",
                "ControlPersist=120",
            ]
        )
    if port is not None:
        args.extend(["-p", str(port)])
    args.extend(["--", host])
    return args


def _sh_wrap(posix_script: str) -> str:
    """Wrap command in `sh -c` so fish/csh remote login shells execute POSIX syntax cleanly."""
    return f"sh -c {shlex.quote(posix_script)}"


class TargetTransport:
    def __init__(self, target_uri: str, state_dir: Optional[str] = None) -> None:
        self.target_uri = target_uri
        self.state_dir = state_dir
        if target_uri == "local":
            self.is_remote = False
            self.ssh_host = ""
            self.ssh_port: Optional[int] = None
        elif target_uri.startswith("ssh://"):
            self.is_remote = True
            self.ssh_host, self.ssh_port = parse_ssh_uri(target_uri)
        else:
            raise TransportError(f"Unknown target URI scheme: {target_uri!r} (expected 'local' or 'ssh://...')")
        self._bootstrapped_rel_path: Optional[str] = None
        self._remote_is_windows: bool = False

    @property
    def remote_python(self) -> str:
        return "python" if self._remote_is_windows else "python3"

    def _win_check_cmd(self, sha: str, expected_len: int, full_sha256: str = "") -> str:
        # Works identically whether Windows OpenSSH default shell is cmd.exe or PowerShell
        hash_check = (
            f"assert hashlib.sha256(p.read_bytes()).hexdigest()=={full_sha256!r}; "
            if full_sha256
            else ""
        )
        code = (
            "import hashlib,pathlib,sys; "
            "assert sys.platform=='win32' and sys.version_info>=(3,9); "
            f"p=pathlib.Path.home()/'.local'/'share'/'caprun'/'worker-{sha}.py'; "
            f"assert p.is_file() and p.stat().st_size=={expected_len}; "
            f"{hash_check}"
            f"print({SENTINEL_OK!r})"
        )
        return f'python -c "{code}"'

    def _win_upload_cmd(self, sha: str, expected_len: int, full_sha256: str = "") -> str:
        hash_check = (
            f"assert hashlib.sha256(raw).hexdigest()=={full_sha256!r}, 'HASH_MISMATCH'; "
            if full_sha256
            else ""
        )
        code = (
            "import hashlib,os,pathlib,sys; "
            "assert sys.platform=='win32' and sys.version_info>=(3,9); "
            "d=pathlib.Path.home()/'.local'/'share'/'caprun'; "
            "d.mkdir(parents=True,exist_ok=True); "
            "raw=sys.stdin.buffer.read(); "
            f"assert len(raw)=={expected_len}, f'TRUNC:{{len(raw)}}!={expected_len}'; "
            f"{hash_check}"
            f"tmp=d/f'.worker-{sha}-{{os.getpid()}}.tmp'; "
            "tmp.write_bytes(raw); "
            f"os.replace(tmp, d/'worker-{sha}.py'); "
            f"print({SENTINEL_OK!r})"
        )
        return f'python -c "{code}"'

    def _win_exec_cmd(self, rel_worker: str, action: str) -> str:
        argv_list: List[str] = ["caprun-worker"]
        if self.state_dir:
            argv_list.extend(["--state-dir", self.state_dir])
        argv_list.append(action)
        args_b64 = base64.b64encode(json.dumps(argv_list).encode("utf-8")).decode("ascii")
        rel_b64 = base64.b64encode(rel_worker.encode("utf-8")).decode("ascii")
        code = (
            "import base64,json,pathlib,runpy,sys; "
            f"rel=base64.b64decode('{rel_b64}').decode('utf-8'); "
            "p=pathlib.Path.home().joinpath(*rel.split('/')); "
            f"sys.argv=json.loads(base64.b64decode('{args_b64}').decode('utf-8')); "
            "sys.argv[0]=str(p); "
            "runpy.run_path(str(p), run_name='__main__')"
        )
        return f'python -c "{code}"'

    def _ensure_remote_worker(self, *, force: bool = False) -> str:
        if self._bootstrapped_rel_path and not force:
            return self._bootstrapped_rel_path
        raw, sha = _worker_source_and_hash()
        full_sha = _worker_full_sha256(raw)
        expected_len = len(raw)
        rel_dir = ".local/share/caprun"
        rel_path = f"{rel_dir}/worker-{sha}.py"

        # 1. If already known to be Windows, check/upload directly via Windows path
        if self._remote_is_windows:
            return self._ensure_remote_worker_windows(raw, sha, expected_len, rel_path, force=force)

        # 2. Fast POSIX check: Python >=3.9 AND exact file size + SHA-256 integrity match!
        check_script = (
            f'p="$HOME"/{shlex.quote(rel_path)}; '
            f'python3 -c "import hashlib,os,sys; '
            f'assert sys.version_info>=(3,9); '
            f'assert os.path.isfile(sys.argv[1]) and os.path.getsize(sys.argv[1])=={expected_len}; '
            f'assert hashlib.sha256(open(sys.argv[1], \'rb\').read()).hexdigest()=={full_sha!r}; '
            f'print({SENTINEL_OK!r})" "$p" 2>/dev/null'
        )
        try:
            proc = subprocess.run(
                _ssh_base_args(self.ssh_host, self.ssh_port) + [_sh_wrap(check_script)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15.0,
                check=False,
                **_subproc_win_kw(),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise TransportError(f"SSH connection to {self.ssh_host} failed: {exc}") from exc

        if proc.returncode == 0 and SENTINEL_OK in proc.stdout.decode("utf-8", errors="replace").splitlines():
            self._bootstrapped_rel_path = rel_path
            return rel_path

        # 3. Auto-detect Windows OpenSSH remote (when `sh` is missing or Windows shell error appears)
        chk_err = proc.stderr.decode("utf-8", errors="replace")
        if proc.returncode != 0 and (
            "'sh' is not recognized" in chk_err
            or "The term 'sh' is not recognized" in chk_err
            or "not recognized as an internal or external command" in chk_err
            or "CommandNotFoundException" in chk_err
            or proc.returncode == 9009
        ):
            self._remote_is_windows = True
            return self._ensure_remote_worker_windows(raw, sha, expected_len, rel_path, force=force)

        # 4. Atomic POSIX upload with byte-count integrity verification BEFORE mv (prevents truncated install!)
        upload_script = (
            f'd="$HOME"/{shlex.quote(rel_dir)}; '
            f'p="$HOME"/{shlex.quote(rel_path)}; '
            f'mkdir -p "$d" && chmod 700 "$d" && '
            f'tmp=$(mktemp "$d/.worker-{sha}.XXXXXX") && '
            f'cat > "$tmp" && '
            f'sz=$(wc -c < "$tmp" | tr -d " ") && '
            f'if [ "$sz" -ne {expected_len} ]; then rm -f "$tmp"; echo "TRUNCATED:$sz!={expected_len}" >&2; exit 1; fi && '
            f'chmod 700 "$tmp" && mv -f "$tmp" "$p" && '
            f'python3 -c "import sys; assert sys.version_info>=(3,9), sys.version; print({SENTINEL_OK!r})"'
        )
        try:
            up = subprocess.run(
                _ssh_base_args(self.ssh_host, self.ssh_port) + [_sh_wrap(upload_script)],
                input=raw,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=45.0,
                check=False,
                **_subproc_win_kw(),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise TransportError(f"SSH worker upload to {self.ssh_host} failed: {exc}") from exc

        if up.returncode != 0 or SENTINEL_OK not in up.stdout.decode("utf-8", errors="replace").splitlines():
            # Last-chance check for Windows OpenSSH running a localized cmd.exe error message
            probe = subprocess.run(
                _ssh_base_args(self.ssh_host, self.ssh_port)
                + ['python -c "import sys; print(\'CAPRUN_WIN32\' if sys.platform==\'win32\' else \'OTHER\')"'],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10.0,
                check=False,
                **_subproc_win_kw(),
            )
            if probe.returncode == 0 and "CAPRUN_WIN32" in probe.stdout.decode("utf-8", errors="replace"):
                self._remote_is_windows = True
                return self._ensure_remote_worker_windows(raw, sha, expected_len, rel_path, force=force)
            err = up.stderr.decode("utf-8", errors="replace").strip()
            raise TransportError(
                f"Failed to bootstrap remote worker on {self.ssh_host} (requires python3 >= 3.9): {err}"
            )
        self._bootstrapped_rel_path = rel_path
        return rel_path

    def _ensure_remote_worker_windows(
        self,
        raw: bytes,
        sha: str,
        expected_len: int,
        rel_path: str,
        *,
        force: bool = False,
    ) -> str:
        full_sha = _worker_full_sha256(raw)
        if not force:
            try:
                chk = subprocess.run(
                    _ssh_base_args(self.ssh_host, self.ssh_port) + [self._win_check_cmd(sha, expected_len, full_sha)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=15.0,
                    check=False,
                    **_subproc_win_kw(),
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                raise TransportError(f"SSH connection to Windows host {self.ssh_host} failed: {exc}") from exc
            if chk.returncode == 0 and SENTINEL_OK in chk.stdout.decode("utf-8", errors="replace").splitlines():
                self._bootstrapped_rel_path = rel_path
                return rel_path

        try:
            up = subprocess.run(
                _ssh_base_args(self.ssh_host, self.ssh_port) + [self._win_upload_cmd(sha, expected_len, full_sha)],
                input=raw,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=45.0,
                check=False,
                **_subproc_win_kw(),
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise TransportError(f"SSH worker upload to Windows host {self.ssh_host} failed: {exc}") from exc
        if up.returncode != 0 or SENTINEL_OK not in up.stdout.decode("utf-8", errors="replace").splitlines():
            err = up.stderr.decode("utf-8", errors="replace").strip()
            raise TransportError(
                f"Failed to bootstrap remote Windows worker on {self.ssh_host} (requires python >= 3.9): {err}"
            )
        self._bootstrapped_rel_path = rel_path
        return rel_path

    def _remote_exec_script(self, rel_worker: str, action: str) -> str:
        if self._remote_is_windows:
            return self._win_exec_cmd(rel_worker, action)
        # User-provided --state-dir is ALWAYS strictly shlex.quoted; only internal $HOME/rel_worker uses "$HOME"/
        parts = ["python3", f'"$HOME"/{shlex.quote(rel_worker)}']
        if self.state_dir:
            parts.extend(["--state-dir", shlex.quote(self.state_dir)])
        parts.append(shlex.quote(action))
        return _sh_wrap(" ".join(parts))

    def call(self, action: str, payload: Dict[str, Any], *, timeout: Optional[float] = None) -> Dict[str, Any]:
        if not self.is_remote:
            root = worker.state_root(self.state_dir)
            return worker.handle_rpc(action, payload, root)

        for attempt in range(2):
            rel_path = self._ensure_remote_worker(force=(attempt == 1))
            remote_cmd = self._remote_exec_script(rel_path, action)
            raw_in = json.dumps(payload, ensure_ascii=True).encode("ascii")
            try:
                proc = subprocess.run(
                    _ssh_base_args(self.ssh_host, self.ssh_port) + [remote_cmd],
                    input=raw_in,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    timeout=timeout,
                    check=False,
                    **_subproc_win_kw(),
                )
            except subprocess.TimeoutExpired as exc:
                raise TransportError(
                    f"SSH RPC '{action}' to {self.ssh_host} timed out after {timeout}s"
                ) from exc
            except OSError as exc:
                raise TransportError(f"SSH RPC '{action}' to {self.ssh_host} failed: {exc}") from exc

            out = proc.stdout.decode("utf-8", errors="replace").strip()
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            if not out and attempt == 0 and ("No such file" in err or "can't open file" in err):
                self._bootstrapped_rel_path = None
                continue
            if not out:
                raise TransportError(
                    f"Remote worker ({self.ssh_host}) returned no output (rc={proc.returncode}): {err}"
                )
            # Parse last JSON line (resilient to SSH login banners)
            for line in reversed(out.splitlines()):
                line = line.strip()
                if line.startswith("{"):
                    try:
                        return json.loads(line)
                    except json.JSONDecodeError:
                        continue
            raise TransportError(
                f"Invalid JSON from remote worker ({self.ssh_host}): stdout={out[:300]} | stderr={err[:300]}"
            )
        raise TransportError(f"Remote worker ({self.ssh_host}) failed after retry")

    def stream_status(
        self,
        *,
        interval_s: float = 1.0,
        limit: int = 25,
        custom_agents: Optional[List[Dict[str, str]]] = None,
    ) -> Iterator[Dict[str, Any]]:
        """Yield 1Hz live status snapshots; raises TransportError with stderr tail on non-zero EOF."""
        req: Dict[str, Any] = {"interval_s": interval_s, "limit": limit}
        if custom_agents:
            req["custom_agents"] = custom_agents
        raw_in = (json.dumps(req, ensure_ascii=True) + "\n").encode("ascii")

        if not self.is_remote:
            cmd = [sys.executable, str(Path(worker.__file__).resolve())]
            if self.state_dir:
                cmd.extend(["--state-dir", self.state_dir])
            cmd.append("stream")
        else:
            rel_path = self._ensure_remote_worker()
            cmd = _ssh_base_args(self.ssh_host, self.ssh_port) + [self._remote_exec_script(rel_path, "stream")]

        # Capture stderr to a temp file so the 64KB pipe buffer can NEVER deadlock the stream
        import tempfile

        err_file = tempfile.TemporaryFile(mode="w+b")
        popen_kw: Dict[str, Any] = {}
        if IS_WINDOWS:
            popen_kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=err_file,
            **popen_kw,
        )
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(raw_in)
            proc.stdin.close()
            for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue
            rc = proc.wait(timeout=3.0)
            if rc != 0:
                err_file.seek(0)
                err_tail = err_file.read(4096).decode("utf-8", errors="replace").strip()
                if "No such file" in err_tail or "can't open file" in err_tail or "FileNotFoundError" in err_tail:
                    self._bootstrapped_rel_path = None
                raise TransportError(f"Status stream ended (rc={rc}): {err_tail or 'connection closed'}")
        finally:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
            try:
                err_file.close()
            except Exception:
                pass
