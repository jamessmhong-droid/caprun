"""Read-only local Live Visibility Web UI server (127.0.0.1, SSE, zero external deps).

Security invariants:
- Binds strictly to 127.0.0.1 AFTER resolving actual port (fixes --port 0!).
- Validates Host header strictly (400 if missing, 403 if mismatched) and rejects
  Sec-Fetch-Site: cross-site (403) to block CSRF & DNS rebinding.
- Uses per-request CSP nonce (no 'unsafe-inline'), frame-ancestors 'none', nosniff.
- Strictly GET-only; never opens ports on remote Linux boxes.
"""

from __future__ import annotations

import json
import queue
import secrets
import sys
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
    """Maintains latest 1Hz snapshots across 1..N targets with backoff and staleness tracking."""

    def __init__(self, targets: List[Tuple[str, str]], state_dir: Optional[str] = None) -> None:
        self.targets = targets
        self.state_dir = state_dir
        self.transports: Dict[str, TargetTransport] = {
            alias: TargetTransport(uri, state_dir=state_dir) for alias, uri in targets
        }
        self._lock = threading.Lock()
        self._latest: Dict[str, Dict[str, Any]] = {
            alias: {"ok": False, "connecting": True, "uri": uri, "received_at": time.time()}
            for alias, uri in targets
        }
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
        backoff = 1.5
        while not self._stop.is_set():
            got_any = False
            try:
                for snap in tr.stream_status(interval_s=1.0, limit=20):
                    if self._stop.is_set():
                        return
                    got_any = True
                    backoff = 1.5
                    snap["received_at"] = time.time()
                    snap["uri"] = uri
                    with self._lock:
                        self._latest[alias] = snap
                if not self._stop.is_set():
                    with self._lock:
                        prev = dict(self._latest.get(alias) or {})
                        prev["ok"] = False
                        prev["connecting"] = False
                        prev["error"] = "Stream closed unexpectedly; reconnecting..."
                        self._latest[alias] = prev
            except Exception as exc:
                with self._lock:
                    prev = dict(self._latest.get(alias) or {})
                    prev["ok"] = False
                    prev["connecting"] = False
                    prev["error"] = str(exc)
                    self._latest[alias] = prev
            self._stop.wait(backoff if not got_any else 1.5)
            backoff = min(15.0, backoff * 1.7)

    def snapshot_payload(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            out_targets: Dict[str, Any] = {}
            for alias, snap in self._latest.items():
                copy_s = dict(snap)
                rec = float(copy_s.get("received_at") or 0.0)
                copy_s["age_s"] = round(max(0.0, now - rec), 1) if rec > 0 else 0.0
                out_targets[alias] = copy_s
            return {"ts": now, "targets": out_targets}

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
            return tr.call("logs", {"job_id": job_id, "offset": 0, "tail": 80, "max_bytes": 32768}, timeout=10.0)
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


def make_handler(hub: TargetHub, bound_port: int) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {
        f"127.0.0.1:{bound_port}",
        f"localhost:{bound_port}",
        f"[::1]:{bound_port}",
    }

    class CaprunUIHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _validate_request_security(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            if not host:
                self.send_error(HTTPStatus.BAD_REQUEST, "Missing Host header")
                return False
            if host not in allowed_hosts:
                self.send_error(HTTPStatus.FORBIDDEN, "Forbidden Host header")
                return False
            fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
            if fetch_site == "cross-site":
                self.send_error(HTTPStatus.FORBIDDEN, "Cross-site requests blocked")
                return False
            return True

        def do_POST(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_PUT(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_DELETE(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_PATCH(self) -> None:
            self.send_error(HTTPStatus.METHOD_NOT_ALLOWED, "Read-only UI")

        def do_GET(self) -> None:
            if not self._validate_request_security():
                return
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                nonce = secrets.token_urlsafe(16)
                html = UI_HTML.replace("__CSP_NONCE__", nonce)
                body = html.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header(
                    "Content-Security-Policy",
                    (
                        f"default-src 'self'; script-src 'nonce-{nonce}'; "
                        f"style-src 'nonce-{nonce}'; frame-ancestors 'none'; base-uri 'none'"
                    ),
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
                self.send_header("X-Content-Type-Options", "nosniff")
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
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/events":
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                q = hub.subscribe()
                try:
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


def create_ui_server(
    *,
    targets: List[Tuple[str, str]],
    port: int = 7421,
    state_dir: Optional[str] = None,
) -> Tuple[ThreadingHTTPServer, TargetHub, int]:
    """Bind server FIRST, wire actual port into Host validator, THEN start TargetHub."""
    hub = TargetHub(targets, state_dir=state_dir)
    server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    actual_port = int(server.server_address[1])
    server.RequestHandlerClass = make_handler(hub, actual_port)
    server.daemon_threads = True
    hub.start()
    return (server, hub, actual_port)


def run_ui_server(
    *,
    targets: List[Tuple[str, str]],
    port: int = 7421,
    state_dir: Optional[str] = None,
    open_browser: bool = True,
) -> int:
    try:
        server, hub, actual_port = create_ui_server(targets=targets, port=port, state_dir=state_dir)
    except OSError as exc:
        sys.stderr.write(
            f"[caprun] could not bind 127.0.0.1:{port} ({exc}). "
            f"Is another `caprun ui` already running at http://127.0.0.1:{port}? "
            f"Use `--port <other>` to run a second instance.\n"
        )
        return 1

    url = f"http://127.0.0.1:{actual_port}"
    target_desc = ", ".join(f"{a} ({u})" for a, u in targets)
    print(f"[caprun] Live visibility board running at {url}")
    print(f"[caprun] Monitoring targets: {target_desc} (read-only, Ctrl+C to stop)", flush=True)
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
