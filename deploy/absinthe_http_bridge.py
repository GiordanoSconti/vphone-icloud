#!/usr/bin/env python3
"""Absinthe/NAC over HTTP — the Frida-less counterpart of absinthe_bridge.py.

absinthe_bridge.py drives the three AAAbsintheContext NAC operations on the real
phone and feeds them to the guest's Preferences *over Frida*. The in-guest tweak
(AnisetteRemote.dylib) cannot use Frida, so it needs the same phone-computed NAC
answers over plain HTTP. This process keeps the phone connection (reusing the
Phone driver from absinthe_bridge.py) and exposes it as:

    POST /v1/nac/new
        -> {"ok": true, "ctx": <int>}                 a fresh phone AAAbsintheContext
    POST /v1/nac/call                                   headers carry the metadata:
        X-NAC-Ctx:  <int>        (from /v1/nac/new)
        X-NAC-Sel:  <selector>   (e.g. a 12-char NAC selector + ":error:")
        X-NAC-Kind: data | bool
        body:       raw input bytes (the NSData argument)
        -> kind=data: 200 application/octet-stream, body = raw output bytes
        -> kind=bool: 200 application/json {"ok": true, "value": true|false}
        -> error:    502 application/json {"ok": false, "error": "..."}
    GET  /health -> {"ok": true}

Only sizes are logged, never data. The guest stays Frida-free; the host keeps the
Frida link to the phone, exactly as the anisette mint already does.

Run (host):
    ./deploy/absinthe_bridge.sh --phone 192.168.0.216:27042 --http-only
  or directly:
    python3 deploy/absinthe_http_bridge.py --phone 192.168.0.216:27042 --port 6973
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

# Reuse the phone driver (Frida session + PHONE_JS with newctx/call) verbatim.
from absinthe_bridge import Phone

DEFAULT_PORT = 6973
DEFAULT_BIND = "0.0.0.0"

_phone: Phone | None = None


class Handler(BaseHTTPRequestHandler):
    # Quieter logging; never log payloads.
    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[nac-http] " + (fmt % args) + "\n")

    def _json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _octet(self, status: int, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if urlparse(self.path).path == "/health":
            self._json(200, {"ok": True})
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if _phone is None:
            self._json(503, {"ok": False, "error": "phone not connected"})
            return

        if path == "/v1/nac/new":
            r = _phone.rpc("newctx")
            if r.get("ctx") is not None:
                print(f"[nac] new phone context {r['ctx']}", flush=True)
                self._json(200, {"ok": True, "ctx": r["ctx"]})
            else:
                self._json(502, {"ok": False, "error": str(r.get("error"))})
            return

        if path == "/v1/nac/call":
            try:
                ctx = int(self.headers.get("X-NAC-Ctx", ""))
            except ValueError:
                self._json(400, {"ok": False, "error": "bad X-NAC-Ctx"})
                return
            sel = self.headers.get("X-NAC-Sel", "")
            kind = self.headers.get("X-NAC-Kind", "data")
            if not sel:
                self._json(400, {"ok": False, "error": "missing X-NAC-Sel"})
                return
            n = int(self.headers.get("Content-Length", "0") or "0")
            payload = self.rfile.read(n) if n else b""
            r = _phone.rpc("call", ctx, sel, kind, payload.hex())
            if kind == "bool":
                if r.get("error") and not r.get("value"):
                    print(f"[nac] {sel} in={len(payload)}B -> ERROR {r.get('error')}", flush=True)
                    self._json(502, {"ok": False, "error": str(r.get("error"))})
                else:
                    print(f"[nac] {sel} in={len(payload)}B -> {r.get('value')}", flush=True)
                    self._json(200, {"ok": True, "value": bool(r.get("value"))})
                return
            if r.get("out") is not None:
                out = bytes.fromhex(r["out"])
                print(f"[nac] {sel} in={len(payload)}B -> out={len(out)}B", flush=True)
                self._octet(200, out)
            else:
                print(f"[nac] {sel} in={len(payload)}B -> ERROR {r.get('error')}", flush=True)
                self._json(502, {"ok": False, "error": str(r.get("error"))})
            return

        self._json(404, {"ok": False, "error": "not found"})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phone", default="192.168.0.216:27042")
    ap.add_argument("--phone-bundle", default="com.apple.Preferences")
    ap.add_argument("--bind", default=DEFAULT_BIND)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args()

    global _phone
    print(f"[nac-http] connecting to phone {a.phone} ({a.phone_bundle})…", flush=True)
    _phone = Phone(a.phone, a.phone_bundle)

    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print(f"[nac-http] serving /v1/nac/* on {a.bind}:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[nac-http] stop", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
