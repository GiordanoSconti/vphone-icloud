#!/usr/bin/env python3
"""Host mint proxy: guest → TCP :6972 → AnisetteMiddleware :6971.

Standalone replacement for a vphone-cli-embedded vsock listener. The guest
reaches this process via the vmnet NAT gateway (typically 192.168.64.1).

Protocol (HTTP, same JSON as Middleware MintResponse):
  GET /health
  GET /v1/get_headers
  GET /v1/get_headers?fresh=1
  GET /get_headers
  POST /otp
"""

from __future__ import annotations

import argparse
import errno
import json
import signal
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional
from urllib.parse import parse_qs, urlparse


DEFAULT_UPSTREAM = "http://127.0.0.1:6971"
DEFAULT_BIND = "0.0.0.0"
DEFAULT_PORT = 6972

# Guest (NSURLSession / CFNetwork) often RST mid-flight or after one request.
_DISCONNECT_ERRNOS = {
    errno.EPIPE,  # 32 Broken pipe
    errno.ECONNRESET,  # 54 Connection reset by peer
    errno.ENOTCONN,  # 57 Socket is not connected
    getattr(errno, "ECONNABORTED", 53),
}


def _is_disconnect(exc: BaseException) -> bool:
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
        return True
    if isinstance(exc, OSError):
        return exc.errno in _DISCONNECT_ERRNOS
    return False


class BridgeState:
    def __init__(self, upstream: str, bearer: Optional[str], bind: str = DEFAULT_BIND, port: int = DEFAULT_PORT):
        self.upstream = upstream.rstrip("/")
        self.bearer = (bearer or "").strip() or None
        self.bind = bind
        self.port = port


STATE = BridgeState(DEFAULT_UPSTREAM, None)


def upstream_get(path_qs: str) -> tuple[int, bytes, str]:
    url = f"{STATE.upstream}{path_qs}"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    if STATE.bearer:
        req.add_header("Authorization", f"Bearer {STATE.bearer}")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            body = resp.read()
            ctype = resp.headers.get("Content-Type", "application/json")
            return int(resp.status), body, ctype
    except urllib.error.HTTPError as e:
        body = e.read() if e.fp else b""
        ctype = e.headers.get("Content-Type", "application/json") if e.headers else "application/json"
        return int(e.code), body, ctype
    except Exception as e:
        payload = json.dumps({"ok": False, "error": str(e), "upstream": STATE.upstream}).encode()
        return 503, payload, "application/json"


class Handler(BaseHTTPRequestHandler):
    # Advertise 1.1 but always close: guest clients rarely keep-alive cleanly
    # across the vmnet NAT path, and a half-closed peer used to raise
    # OSError(ENOTCONN) on the next readline in handle().
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[anisette-bridge] " + (fmt % args) + "\n")

    def handle(self) -> None:
        try:
            super().handle()
        except Exception as e:
            if _is_disconnect(e):
                self.close_connection = True
                return
            raise

    def finish(self) -> None:
        try:
            super().finish()
        except Exception as e:
            if _is_disconnect(e):
                return
            raise

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.close_connection = True
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            try:
                self.wfile.flush()
            except Exception:
                pass
        except Exception as e:
            self.close_connection = True
            if _is_disconnect(e):
                return
            raise

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path or "/"

        if path == "/health":
            code, body, ctype = upstream_get("/health")
            # Annotate bridge liveness even if upstream is down.
            try:
                data = json.loads(body.decode() or "{}")
            except Exception:
                data = {"upstream_raw": body.decode(errors="replace")[:200]}
            data["bridge"] = {
                "ok": True,
                "listen": f"{STATE.bind}:{STATE.port}",
                "upstream": STATE.upstream,
            }
            out = json.dumps(data).encode()
            self._send(code if code < 500 else 200, out, "application/json")
            return

        if path in ("/", "/get_headers", "/v1/get_headers"):
            qs = parsed.query
            # Normalize to middleware's /v1/get_headers
            fresh = False
            if qs:
                q = parse_qs(qs)
                fresh = (q.get("fresh") or [""])[0] in ("1", "true", "yes")
            target = "/v1/get_headers"
            if fresh:
                target += "?fresh=1"
            code, body, ctype = upstream_get(target)
            self._send(code, body, ctype)
            return

        self._send(404, b'{"ok":false,"error":"not_found"}', "application/json")

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/otp":
            # Drain body; mint ignores it.
            length = int(self.headers.get("Content-Length") or 0)
            if length:
                self.rfile.read(length)
            code, body, ctype = upstream_get("/v1/get_headers?fresh=1")
            self._send(code, body, ctype)
            return
        self._send(404, b'{"ok":false,"error":"not_found"}', "application/json")


class BridgeServer(ThreadingHTTPServer):
    # Don't let stuck client threads keep the process alive after Ctrl-C.
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address) -> None:  # noqa: ANN001
        exc = sys.exc_info()[1]
        if exc is not None and _is_disconnect(exc):
            sys.stderr.write(
                f"[anisette-bridge] client disconnected {client_address[0]}:{client_address[1]}\n"
            )
            return
        super().handle_error(request, client_address)


def main() -> int:
    ap = argparse.ArgumentParser(description="Anisette mint proxy for vphone guest")
    ap.add_argument("--bind", default=DEFAULT_BIND, help="Listen address (default 0.0.0.0)")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="Listen port (default 6972)")
    ap.add_argument(
        "--upstream",
        default=DEFAULT_UPSTREAM,
        help="AnisetteMiddleware base URL (default http://127.0.0.1:6971)",
    )
    ap.add_argument(
        "--bearer",
        default=None,
        help="Optional Package-C / license Bearer for Licensed middleware",
    )
    args = ap.parse_args()

    global STATE
    STATE = BridgeState(args.upstream, args.bearer, bind=args.bind, port=args.port)

    # Avoid process death on peer RST during wfile.write (macOS / older Pythons).
    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    # Probe upstream once.
    code, body, _ = upstream_get("/health")
    print(f"[anisette-bridge] upstream {STATE.upstream}/health → HTTP {code}", flush=True)
    if code >= 400:
        print(f"[anisette-bridge] warning: upstream unhealthy: {body[:200]!r}", flush=True)

    httpd = BridgeServer((args.bind, args.port), Handler)
    print(
        f"[anisette-bridge] listening on http://{args.bind}:{args.port} → {STATE.upstream}",
        flush=True,
    )
    print(
        "[anisette-bridge] guest should use http://<vmnet-gateway>:6972 "
        "(usually http://192.168.64.1:6972)",
        flush=True,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[anisette-bridge] stopped", flush=True)
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
