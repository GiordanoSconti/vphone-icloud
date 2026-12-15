#!/usr/bin/env python3
"""Mescal (FairPlay SAP) over HTTP — the Frida-less counterpart of fp_sap_bridge.py.

The App Store "Get"/buyProduct flow needs a FairPlay SAP (Mescal) session the
store accepts. The guest's fairplayd has no FairPlay SEP identity, so its own
-[AMSMescalFairPlay …] operations build buffers the store refuses. fp_sap_bridge.py
forwarded those operations to the real phone's accountsd over Frida. The in-guest
tweak (AnisetteRemote.dylib) cannot use Frida, so it needs the same phone-computed
SAP answers over plain HTTP. This process keeps the Frida link to the phone
(reusing the phone-side engine from fp_sap_engine.py) and exposes it as:

    POST /v1/mescal/open                        header X-Mescal-Type: <int>
        -> 200 {"ok":true,"id":<int>,"via":"<init selector>"}   a fresh phone session
    POST /v1/mescal/exchange | /sign | /prime   header X-Mescal-Sid: <int>
        body:  raw input bytes (the NSData argument)
        -> 200 application/octet-stream, body = raw output bytes (empty is valid)
        -> 502 application/json {"ok":false,"error":"..."}
    POST /v1/mescal/verify                      headers X-Mescal-Sid, X-Mescal-Sig: <base64 sig>
        body:  raw data bytes
        -> 200 {"ok": true|false}
    POST /v1/mescal/verifyPrime                 header X-Mescal-Sid
        body:  raw signature bytes
        -> 200 {"ok": true|false}
    POST /v1/mescal/complete                    header X-Mescal-Sid
        -> 200 {"ok":true,"complete": true|false}
    POST /v1/mescal/teardown                    header X-Mescal-Sid
        -> 200 {"ok":true}
    GET  /health -> {"ok":true}

Only sizes are logged, never data. The guest stays Frida-free; the host keeps the
Frida link to the phone, exactly as the anisette mint, NAC and BAA bridges do.
The phone process must have an App Store FairPlay identity (open the App Store on
it once so its SEP has a cached SAP certificate).

Run (host):
    python3 deploy/mescal_http_bridge.py --phone 192.168.0.216:27042 --port 6975
  or:
    ./deploy/run_mescal_http.sh --phone 192.168.0.216:27042
Over the reverse tunnel, forward this port too:  ssh -R 6975:127.0.0.1:6975 root@<guest-ip>
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import frida

# Reuse the phone-side Mescal engine verbatim (rpc.exports: open/exchange/sign/
# prime/verify/verifyPrime/complete/teardown).
from fp_sap_engine import JS as PHONE_JS

DEFAULT_PORT = 6975
DEFAULT_BIND = "0.0.0.0"

# Data ops that take one NSData and return one NSData (raw bytes on the wire).
_DATA_OPS = {"exchange", "sign", "prime"}


class AuthDialogStore:
    """Relay point for the App Store authorization password dialog.

    appstored POSTs the kind=authorization dialog it received (but cannot present)
    to /v1/authdialog/pending. The App Store UI app polls /v1/authdialog/current,
    presents a password sheet, and POSTs the typed password to /v1/authdialog/submit.
    An incrementing id lets the UI app detect a new dialog and lets a later caller
    collect the matching answer. Milestone 1: store + round-trip only (no resubmit).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._pending = None           # dict currently awaiting an answer
        self._answers = {}             # id -> {"password":..., "cancelled":bool, "ts":...}

    def put_pending(self, dlg: dict) -> int:
        with self._lock:
            self._seq += 1
            dlg = dict(dlg)
            dlg["id"] = self._seq
            self._pending = dlg
            return self._seq

    def current(self):
        with self._lock:
            return dict(self._pending) if self._pending else None

    def submit(self, dialog_id: int, password, cancelled: bool) -> bool:
        with self._lock:
            self._answers[dialog_id] = {
                "password": password,
                "cancelled": bool(cancelled),
                "ts": time.time(),
            }
            # Clear the pending slot once its answer arrives so the UI stops showing it.
            if self._pending and self._pending.get("id") == dialog_id:
                self._pending = None
            return True

    def answer(self, dialog_id: int):
        with self._lock:
            return self._answers.get(dialog_id)


_authdlg = AuthDialogStore()


class Phone:
    """Frida link to the phone's accountsd running fp_sap_engine's JS."""

    def __init__(self, host: str, process: str):
        self.host, self.process = host, process
        self.lock = threading.Lock()
        self.script = None
        self.connect()

    def connect(self) -> None:
        dev = frida.get_device_manager().add_remote_device(self.host)
        sess = dev.attach(self.process)
        sc = sess.create_script(PHONE_JS)
        sc.load()
        time.sleep(1.0)
        self.script = sc
        probe = self._raw("probe")
        print(f"[phone] mescal engine ready (process={self.process}, "
              f"AMSMescalFairPlay present={probe.get('present')})", flush=True)

    def _api(self):
        return self.script.exports_sync

    def _raw(self, method: str, *args):
        """Call an engine export by name, tolerating camelCase/snake_case."""
        api = self._api()
        fn = getattr(api, method, None)
        if fn is None:
            # frida may expose camelCase as snake_case (verifyPrime -> verify_prime)
            snake = "".join("_" + c.lower() if c.isupper() else c for c in method)
            fn = getattr(api, snake, None)
        if fn is None:
            return {"ok": False, "error": f"no engine export {method}"}
        return fn(*args)

    def call(self, method: str, *args) -> dict:
        with self.lock:
            for attempt in (1, 2):
                try:
                    return self._raw(method, *args)
                except Exception as e:  # noqa: BLE001
                    print(f"[phone] {method} failed ({e}); reconnect {attempt}/2", flush=True)
                    try:
                        self.connect()
                    except Exception as e2:  # noqa: BLE001
                        print(f"[phone] reconnect failed: {e2}", flush=True)
            return {"ok": False, "error": "phone unavailable"}


_phone: Phone | None = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[mescal-http] " + (fmt % args) + "\n")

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

    def _sid(self):
        try:
            return int(self.headers.get("X-Mescal-Sid", ""))
        except ValueError:
            return None

    def _body(self) -> bytes:
        n = int(self.headers.get("Content-Length", "0") or "0")
        return self.rfile.read(n) if n else b""

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/health":
            self._json(200, {"ok": True})
            return
        # App Store UI app polls this for a pending authorization dialog.
        if path == "/v1/authdialog/current":
            cur = _authdlg.current()
            self._json(200, cur if cur else {"ok": True, "kind": None})
            return
        # Collect the answer for a given dialog id (used by the resubmit path later).
        if path == "/v1/authdialog/answer":
            try:
                did = int(urlparse(self.path).query.split("id=", 1)[1].split("&", 1)[0])
            except (IndexError, ValueError):
                self._json(400, {"ok": False, "error": "missing id"})
                return
            ans = _authdlg.answer(did)
            self._json(200, {"ok": True, "answered": ans is not None, "answer": ans})
            return
        self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path

        # Authorization-dialog relay — these do NOT require the phone (M1 round-trip).
        if path == "/v1/authdialog/pending":
            try:
                dlg = json.loads(self._body() or b"{}")
            except ValueError:
                self._json(400, {"ok": False, "error": "bad json"})
                return
            did = _authdlg.put_pending(dlg)
            print(f"[authdlg] pending #{did} kind={dlg.get('kind')} "
                  f"buyParams={len(dlg.get('buyParams') or '')}B", flush=True)
            self._json(200, {"ok": True, "id": did})
            return
        if path == "/v1/authdialog/submit":
            try:
                ans = json.loads(self._body() or b"{}")
            except ValueError:
                self._json(400, {"ok": False, "error": "bad json"})
                return
            did = int(ans.get("id", -1))
            cancelled = bool(ans.get("cancelled"))
            pw = ans.get("password")
            _authdlg.submit(did, pw, cancelled)
            print(f"[authdlg] submit #{did} cancelled={cancelled} "
                  f"password={'<set>' if pw else '<none>'}", flush=True)
            self._json(200, {"ok": True})
            return

        if _phone is None:
            self._json(503, {"ok": False, "error": "phone not connected"})
            return

        if path == "/v1/mescal/open":
            try:
                mtype = int(self.headers.get("X-Mescal-Type", "1"))
            except ValueError:
                self._json(400, {"ok": False, "error": "bad X-Mescal-Type"})
                return
            r = _phone.call("open", mtype)
            if r.get("ok") and r.get("id") is not None:
                print(f"[mescal] open type={mtype} -> phone session {r['id']} via {r.get('via')}", flush=True)
                self._json(200, {"ok": True, "id": r["id"], "via": r.get("via")})
            else:
                print(f"[mescal] open type={mtype} -> ERROR {r.get('err') or r.get('why') or r.get('error')}", flush=True)
                self._json(502, {"ok": False, "error": str(r.get("err") or r.get("why") or r.get("error"))})
            return

        if path == "/v1/mescal/anisette2":
            # iTunes AMD anisette headers (X-Apple-AMD*) for the buyProduct SP step,
            # from the phone's +[AMSAnisette _headersForRequest:account:type:] (type 2).
            url = self.headers.get("X-Anisette-URL", "")
            r = _phone.call("anisette2", url)
            if r.get("ok") and isinstance(r.get("headers"), dict):
                print(f"[mescal] anisette2 url={url[:80]} -> {len(r['headers'])} header(s)", flush=True)
                self._json(200, {"ok": True, "headers": r["headers"]})
            else:
                print(f"[mescal] anisette2 url={url[:80]} -> ERROR {r.get('why') or r.get('error')}", flush=True)
                self._json(502, {"ok": False, "error": str(r.get("why") or r.get("error"))})
            return

        op = path.rsplit("/", 1)[-1] if path.startswith("/v1/mescal/") else ""
        sid = self._sid()
        if op not in {"exchange", "sign", "prime", "verify", "verifyPrime", "complete", "teardown"}:
            self._json(404, {"ok": False, "error": "not found"})
            return
        if sid is None:
            self._json(400, {"ok": False, "error": "bad/missing X-Mescal-Sid"})
            return

        if op in _DATA_OPS:
            payload = self._body()
            r = _phone.call(op, sid, base64.b64encode(payload).decode())
            if r.get("ok"):
                out_b64 = r.get("out") or ""
                out = base64.b64decode(out_b64) if out_b64 else b""
                print(f"[mescal] {op} sid={sid} in={len(payload)}B -> out={len(out)}B", flush=True)
                self._octet(200, out)
            else:
                print(f"[mescal] {op} sid={sid} in={len(payload)}B -> ERROR {r.get('err') or r.get('why')}", flush=True)
                self._json(502, {"ok": False, "error": str(r.get("err") or r.get("why"))})
            return

        if op == "verify":
            sig_b64 = self.headers.get("X-Mescal-Sig", "")
            data_b64 = base64.b64encode(self._body()).decode()
            r = _phone.call("verify", sid, sig_b64, data_b64)
            print(f"[mescal] verify sid={sid} -> {r.get('ok')} {r.get('err') or ''}", flush=True)
            self._json(200, {"ok": bool(r.get("ok"))})
            return

        if op == "verifyPrime":
            sig_b64 = base64.b64encode(self._body()).decode()
            r = _phone.call("verifyPrime", sid, sig_b64)
            print(f"[mescal] verifyPrime sid={sid} -> {r.get('ok')} {r.get('err') or ''}", flush=True)
            self._json(200, {"ok": bool(r.get("ok"))})
            return

        if op == "complete":
            r = _phone.call("complete", sid)
            comp = bool(r.get("complete"))
            print(f"[mescal] complete sid={sid} -> {comp}", flush=True)
            self._json(200, {"ok": True, "complete": comp})
            return

        if op == "teardown":
            _phone.call("teardown", sid)
            print(f"[mescal] teardown sid={sid}", flush=True)
            self._json(200, {"ok": True})
            return

        self._json(404, {"ok": False, "error": "not found"})


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phone", default="192.168.0.216:27042")
    ap.add_argument("--phone-process", default="accountsd",
                    help="phone process with AMSMescalFairPlay + an App Store FairPlay identity")
    ap.add_argument("--bind", default=DEFAULT_BIND)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args()

    global _phone
    print(f"[mescal-http] connecting to phone {a.phone} ({a.phone_process})…", flush=True)
    _phone = Phone(a.phone, a.phone_process)

    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print(f"[mescal-http] serving /v1/mescal/* on {a.bind}:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[mescal-http] stop", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
