"""Read-only local Live Visibility Web UI server (127.0.0.1, SSE, zero external deps).

Never opens ports on remote Linux hosts: runs on the client machine and maintains
one persistent SSH `stream` pipe per remote target, broadcasting 1Hz JSON snapshots
over SSE to browser tabs. Strictly GET-only with Host header validation to prevent
CSRF and DNS rebinding.
"""

from __future__ import annotations

import json
import queue
import threading
import time
import urllib.parse
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .transport import TargetTransport
from .ui_assets import UI_HTML


class TargetHub:
    """Maintains latest 1Hz snapshots across 1..N targets and fans out to SSE clients."""

    def __init__(self, targets: List[Tuple[str, str]], state_dir: Optional[str] = None) -> None:
        self.targets = targets
        self.state_dir = state_dir
        self.transports: Dict[str, TargetTransport] = {
            alias: TargetTransport(uri, state_dir=state_dir) for alias, uri in targets
        }
        self._lock = threading.Lock()
        self._latest: Dict[str, Dict[str, Any]] = {}
        self._subscribers: List[queue.Queue] = []
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []

    def start(self) -> None:
        for alias, uri in self.targets:
            t = threading.Thread(
                target=self._poll_loop,
                args=(alias, uri),
                daemon=True,
                name=f"caprun-stream-{alias}",
            )
            t.start()
            self._threads.append(t)
        broadcaster = threading.Thread(target=self._broadcast_loop, daemon=True, name="caprun-sse")
        broadcaster.start()
        self._threads.append(broadcaster)

    def stop(self) -> None:
        self._stop.set()

    def _poll_loop(self, alias: str, uri: str) -> None:
        tr = self.transports[alias]
        while not self._stop.is_set():
            try:
                for snap in tr.stream_status(interval_s=1.0, limit=20):
                    if self._stop.is_set():
                        return
                    with self._lock:
                        self._latest[alias] = snap
            except Exception as exc:
                with self._lock:
                    self._latest[alias] = {"ok": False, "error": str(exc)}
                self._stop.wait(2.5)

    def snapshot_payload(self) -> Dict[str, Any]:
        with self._lock:
            return {"ts": time.time(), "targets": dict(self._latest)}

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=4)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast_loop(self) -> None:
        while not self._stop.is_set():
            payload = self.snapshot_payload()
            with self._lock:
                subs = list(self._subscribers)
            for q in subs:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    try:
                        q.get_nowait()
                        q.put_nowait(payload)
                    except queue.Empty:
                        pass
            self._stop.wait(1.0)

    def fetch_log_tail(self, target_alias: str, job_id: str) -> Dict[str, Any]:
        tr = self.transports.get(target_alias)
        if not tr:
            return {"ok": False, "error": f"Unknown target: {target_alias}"}
        try:
            return tr.call("logs", {"job_id": job_id, "offset": 0, "tail": 80}, timeout=10.0)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


def make_handler(hub: TargetHub, bound_port: int) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {
        f"127.0.0.1:{bound_port}",
        f"localhost:{bound_port}",
        "127.0.0.1",
        "localhost",
    }

    class CaprunUIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Quiet stderr

        def _check_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if host and host not in allowed_hosts:
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden Host header")
                return False
            return True

        def do_POST(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_PUT(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_DELETE(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_GET(self) -> None:
            if not self._check_host():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                body = UI_HTML.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'",
                )
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/snapshot":
                body = json.dumps(hub.snapshot_payload(), ensure_ascii=False).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/logs":
                qs = urllib.parse.parse_qs(parsed.query)
                target = (qs.get("target") or [""])[0]
                job_id = (qs.get("job_id") or [""])[0]
                res = hub.fetch_log_tail(target, job_id)
                body = json.dumps(res, ensure_ascii=False).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/events":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = hub.subscribe()
                try:
                    # Send immediate snapshot on connect
                    first = json.dumps(hub.snapshot_payload(), ensure_ascii=False)
                    self.wfile.write(f"data: {first}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            payload = q.get(timeout=10.0)
                            msg = json.dumps(payload, ensure_ascii=False)
                            self.wfile.write(f"data: {msg}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": heartbeat\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    return
                finally:
                    hub.unsubscribe(q)
                return

            self.send_error(HTTPStatus.NOT_FOUND, "Not found")

    return CaprunUIHandler


def run_ui_server(
    *,
    targets: List[Tuple[str, str]],
    port: int = 7421,
    state_dir: Optional[str] = None,
    open_browser: bool = True,
) -> int:
    hub = TargetHub(targets, state_dir=state_dir)
    hub.start()
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(hub, port))
    server.daemon_threads = True
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}"
    target_desc = ", ".join(f"{a} ({u})" for a, u in targets)
    print(f"[caprun] Live visibility board running at {url}")
    print(f"[caprun] Monitoring targets: {target_desc} (read-only, Ctrl+C to stop)")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[caprun] UI stopped.")
    finally:
        hub.stop()
        server.server_close()
    return 0
