#!/usr/bin/env python3
"""BAA-sign over HTTP: the real phone's SEP signs akd's attestation hash.

Strong Device Identity attestation (AKBAAAttestationData) is backed by a SEP
BAA key the guest does not have. The resident fp_sap_bridge.py proved the real
phone can produce it: -[AKAttestationSigner _baaSignatureForData:completion:]
signs the data, and AMSBAAKeychainItems.sharedInstance.BAACert is the cert.

This process keeps a Frida link to the phone and exposes that one primitive as
plain HTTP, so the in-guest tweak (no Frida) can present a genuine BAA during
sign-in when attestationMode=strong:

    POST /v1/baa/sign        body: raw signingDataHash bytes
        -> 200 application/json
           {"ok":true,
            "sig":"<base64>","sigFormat":"string",
            "cert":"<base64>","certFormat":"string",
            "deviceToken": null }
        -> 502 {"ok":false,"error":"..."}
    GET  /health -> {"ok":true}

Only lengths are logged, never the signature or the hash. The guest stays
Frida-free; the host keeps the phone link, as the anisette mint already does.
Whether the sign-in server ACCEPTS a strong BAA is unproven (see
docs/FAIRPLAY-DEVICE.md): this is the plumbing for attestationMode=strong, which
the tweak leaves off by default.

    python3 deploy/baa_sign_bridge.py --phone 192.168.0.216:27042 --port 6974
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

DEFAULT_PORT = 6974

PHONE_JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const object_getClassName = new NativeFunction(g('object_getClassName'), P, [P]);
const class_respondsToSelector = new NativeFunction(g('class_respondsToSelector'), 'bool', [P, P]);
const object_getClass = new NativeFunction(g('object_getClass'), P, [P]);
const msg = g('objc_msgSend');
const m0 = new NativeFunction(msg, P, [P, P]);
const mData = new NativeFunction(msg, P, [P, P, P, 'ulong']);
const mU = new NativeFunction(msg, 'uint64', [P, P]);
const mB64 = new NativeFunction(msg, P, [P, P, 'uint64']);
const m2 = new NativeFunction(msg, 'void', [P, P, P, P]);
const m3 = new NativeFunction(msg, 'void', [P, P, P, P, P]);
const C = (n) => getClass(Memory.allocUtf8String(n));
const S = (n) => selReg(Memory.allocUtf8String(n));
const cls = (o) => object_getClassName(o).readUtf8String();
const cstr = (o) => { if (o.isNull()) return null; const u = m0(o, S('UTF8String')); return u.isNull() ? null : u.readUtf8String(); };
const responds = (o, s) => class_respondsToSelector(object_getClass(o), S(s));
function b64(o) { if (o.isNull() || !responds(o, 'base64EncodedStringWithOptions:')) return null; const s = mB64(o, S('base64EncodedStringWithOptions:'), 0); return s.isNull() ? null : cstr(s); }
function dataFromHex(h) {
  const n = h.length / 2; const b = Memory.alloc(Math.max(n, 1));
  for (let i = 0; i < n; i++) b.add(i).writeU8(parseInt(h.substr(i * 2, 2), 16));
  return mData(C('NSData'), S('dataWithBytes:length:'), b, n);
}
const KEEP = [];

function baaCert() {
  try {
    const kc = C('AMSBAAKeychainItems');
    if (kc.isNull()) return null;
    let inst = NULL;
    if (responds(kc, 'sharedInstance')) inst = m0(kc, S('sharedInstance'));
    if (inst.isNull()) { try { inst = m0(m0(kc, S('alloc')), S('init')); } catch (e) {} }
    if (inst.isNull() || !responds(inst, 'BAACert')) return null;
    const cert = m0(inst, S('BAACert'));
    if (cert.isNull() || !responds(cert, 'length')) return null;
    return { b64: b64(cert), len: Number(mU(cert, S('length'))) };
  } catch (e) { return null; }
}

rpc.exports = {
  // Sign one attestation hash with the phone's SEP BAA key. Promise: resolves
  // from the async completion (exports_sync blocks the Python caller on it).
  baasign(hashHex) {
    return new Promise((resolve) => {
      try {
        ['/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit',
         '/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices'
        ].forEach((p) => { try { Module.load(p); } catch (e) {} });
        const data = dataFromHex(hashHex || '');
        if (data.isNull()) { resolve({ ok: false, why: 'hash decode -> nil' }); return; }
        const sc = C('AKAttestationSigner');
        if (sc.isNull()) { resolve({ ok: false, why: 'no AKAttestationSigner' }); return; }
        let signer = NULL;
        try { signer = m0(m0(sc, S('alloc')), S('init')); } catch (e) {}
        if (signer.isNull()) { resolve({ ok: false, why: 'signer init nil' }); return; }
        m0(signer, S('retain'));
        const cert = baaCert();

        // Completion block (global block, invoke = NativeCallback(sig, err)).
        const descr = Memory.alloc(16); descr.writeU64(0); descr.add(8).writeU64(32);
        const blk = Memory.alloc(32);
        blk.writePointer(g('_NSConcreteGlobalBlock'));
        blk.add(8).writeS32(1 << 28); blk.add(12).writeS32(0);
        let done = false;
        const cb = new NativeCallback(function (self, sig, err) {
          if (done) return; done = true;
          try {
            let sigB64 = null, sigLen = 0;
            if (!sig.isNull() && responds(sig, 'length')) { sigLen = Number(mU(sig, S('length'))); sigB64 = b64(sig); }
            else if (!sig.isNull()) {
              ['signature', 'attestation', 'data', 'baaSignature'].forEach((acc) => {
                if (!sigB64 && responds(sig, acc)) { const d = m0(sig, S(acc)); if (!d.isNull() && responds(d, 'length')) { sigLen = Number(mU(d, S('length'))); sigB64 = b64(d); } }
              });
            }
            const er = (err && !err.isNull()) ? (cstr(m0(err, S('localizedDescription'))) || cls(err)) : null;
            resolve({ ok: !!sigB64, sigB64: sigB64, sigLen: sigLen,
                      certB64: cert ? cert.b64 : null, certLen: cert ? cert.len : 0, err: er });
          } catch (e) { resolve({ ok: false, why: 'cb ' + e }); }
        }, 'void', [P, P, P]);
        blk.add(16).writePointer(cb); blk.add(24).writePointer(descr);
        KEEP.push(blk, descr, cb, data);
        setTimeout(() => { if (!done) { done = true; resolve({ ok: false, why: 'phone timeout 30s' }); } }, 30000);

        if (responds(signer, 'signatureForData:options:completion:')) {
          const opts = m0(C('NSMutableDictionary'), S('dictionary'));
          m3(signer, S('signatureForData:options:completion:'), data, opts, blk);
        } else if (responds(signer, '_baaSignatureForData:completion:')) {
          m2(signer, S('_baaSignatureForData:completion:'), data, blk);
        } else {
          done = true; resolve({ ok: false, why: 'signer lacks signature selector' });
        }
      } catch (e) { resolve({ ok: false, why: 'baasign ' + e }); }
    });
  }
};
"""


class Phone:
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
        print(f"[phone] BAA signer ready (process={self.process})", flush=True)

    def sign(self, data: bytes) -> dict:
        with self.lock:
            for attempt in (1, 2):
                try:
                    return self.script.exports_sync.baasign(data.hex())
                except Exception as e:
                    print(f"[phone] baasign failed ({e}); reconnect {attempt}/2", flush=True)
                    try:
                        self.connect()
                    except Exception as e2:
                        print(f"[phone] reconnect failed: {e2}", flush=True)
            return {"ok": False, "why": "phone unavailable"}


_phone: Phone | None = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        sys.stderr.write("[baa-http] " + (fmt % args) + "\n")

    def _json(self, status: int, obj: dict) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if urlparse(self.path).path == "/health":
            self._json(200, {"ok": True})
        else:
            self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/v1/baa/sign":
            self._json(404, {"ok": False, "error": "not found"})
            return
        if _phone is None:
            self._json(503, {"ok": False, "error": "phone not connected"})
            return
        n = int(self.headers.get("Content-Length", "0") or "0")
        payload = self.rfile.read(n) if n else b""
        if not payload:
            self._json(400, {"ok": False, "error": "empty hash"})
            return
        r = _phone.sign(payload)
        if not r.get("ok") or not r.get("sigB64"):
            print(f"[baa] hash={len(payload)}B -> ERROR {r.get('err') or r.get('why')}", flush=True)
            self._json(502, {"ok": False, "error": str(r.get("err") or r.get("why"))})
            return
        print(f"[baa] hash={len(payload)}B -> sig={r.get('sigLen')}B cert={r.get('certLen')}B", flush=True)
        self._json(200, {
            "ok": True,
            "sig": r["sigB64"], "sigFormat": "string",
            "cert": r.get("certB64"), "certFormat": "string",
            "deviceToken": None,
        })


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phone", default="192.168.0.216:27042")
    ap.add_argument("--phone-process", default="accountsd",
                    help="phone process with AKAttestationSigner + a provisioned SEP BAA key")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args()

    global _phone
    print(f"[baa-http] connecting to phone {a.phone} ({a.phone_process})…", flush=True)
    _phone = Phone(a.phone, a.phone_process)
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print(f"[baa-http] serving /v1/baa/sign on {a.bind}:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[baa-http] stop", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
