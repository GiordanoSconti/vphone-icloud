#!/usr/bin/env python3
"""FPDI-sign over HTTP: the real phone's SEP signs with the FairPlay device-identity
key `fpdi-rk-ucrt` that the guest's SEP does not have.

The iOS-27 buyProduct attestation (AMSFairPlayDeviceIdentity / DeviceIdentity.framework)
ultimately signs with an EC-P256 SEP key labelled `fpdi-rk-ucrt`. The guest cannot
produce it (no provisioned FairPlay identity); the real iPhone 8+ (iPhone10,5) HAS the
key and `SecKeyCreateSignature` works with it. This process keeps a Frida link to the
phone and exposes that one SEP primitive as plain HTTP so the in-guest tweak
(Frida-free, ellekit-injected) can route the guest daemon's FPDI sign to the phone.

    POST /v1/fpdi/sign?algo=message256   body: raw bytes to sign
        -> 200 {"ok":true,"sig":"<base64>","sigLen":N,"algo":"message256"}
    GET  /v1/fpdi/key   -> key attributes (for consistency checks)
    GET  /health        -> {"ok":true}

algo (query or X-FPDI-Algo header): message256 (default) | digest256 | message384.
Only lengths are logged, never the signature or the data.

    python3 deploy/fpdi_sign_bridge.py --phone 192.168.0.216:27042 --port 6977
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import frida

DEFAULT_PORT = 6977
KEY_LABEL = "fpdi-rk-ucrt"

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
const msgObj = new NativeFunction(msg, P, [P, P, P]);
const msgSet = new NativeFunction(msg, 'void', [P, P, P, P]);
const msgIdx = new NativeFunction(msg, P, [P, P, 'uint64']);
const C = (n) => getClass(Memory.allocUtf8String(n));
const S = (n) => selReg(Memory.allocUtf8String(n));
const cstr = (o) => { if (o.isNull()) return null; const u = m0(o, S('UTF8String')); return u.isNull() ? null : u.readUtf8String(); };
const responds = (o, s) => class_respondsToSelector(object_getClass(o), S(s));
function b64(o) { if (o.isNull() || !responds(o, 'base64EncodedStringWithOptions:')) return null; const s = mB64(o, S('base64EncodedStringWithOptions:'), 0); return s.isNull() ? null : cstr(s); }
function dataFromHex(h) {
  const n = h.length / 2; const b = Memory.alloc(Math.max(n, 1));
  for (let i = 0; i < n; i++) b.add(i).writeU8(parseInt(h.substr(i * 2, 2), 16));
  return mData(C('NSData'), S('dataWithBytes:length:'), b, n);
}
const K = (n) => { try { const a = g(n); return (a && !a.isNull()) ? a.readPointer() : NULL; } catch (e) { return NULL; } };
const mkstr = (x) => msgObj(C('NSString'), S('stringWithUTF8String:'), Memory.allocUtf8String(x));
const LABEL = '%KEY_LABEL%';

function findKey() {
  const SecItemCopyMatching = new NativeFunction(g('SecItemCopyMatching'), 'int', [P, P]);
  let q = m0(C('NSMutableDictionary'), S('dictionary'));
  const setq = (d, v, k) => { if (!v.isNull() && !k.isNull()) msgSet(d, S('setObject:forKey:'), v, k); };
  setq(q, K('kSecClassKey'), K('kSecClass'));
  setq(q, K('kSecAttrKeyClassPrivate'), K('kSecAttrKeyClass'));
  setq(q, mkstr(LABEL), K('kSecAttrLabel'));
  setq(q, K('kCFBooleanTrue'), K('kSecReturnRef'));
  setq(q, K('kSecMatchLimitOne'), K('kSecMatchLimit'));
  let outp = Memory.alloc(Process.pointerSize); outp.writePointer(NULL);
  let st = SecItemCopyMatching(q, outp);
  let key = outp.readPointer();
  if (st === 0 && !key.isNull()) return { key: key, how: 'label' };

  q = m0(C('NSMutableDictionary'), S('dictionary'));
  setq(q, K('kSecClassKey'), K('kSecClass'));
  setq(q, K('kSecAttrKeyClassPrivate'), K('kSecAttrKeyClass'));
  setq(q, K('kCFBooleanTrue'), K('kSecReturnRef'));
  setq(q, K('kCFBooleanTrue'), K('kSecReturnAttributes'));
  setq(q, K('kSecMatchLimitAll'), K('kSecMatchLimit'));
  outp = Memory.alloc(Process.pointerSize); outp.writePointer(NULL);
  st = SecItemCopyMatching(q, outp);
  const arr = outp.readPointer();
  if (st === 0 && !arr.isNull() && responds(arr, 'count')) {
    const n = Number(mU(arr, S('count')));
    for (let i = 0; i < n; i++) {
      const item = msgIdx(arr, S('objectAtIndex:'), i);
      let lbl = '';
      try { const l = msgObj(item, S('objectForKey:'), K('kSecAttrLabel')); if (!l.isNull()) lbl = cstr(m0(l, S('description'))) || ''; } catch (e) {}
      let albl = '';
      try { const a = msgObj(item, S('objectForKey:'), K('kSecAttrApplicationLabel')); if (!a.isNull()) albl = cstr(m0(a, S('description'))) || ''; } catch (e) {}
      if (lbl.indexOf(LABEL) !== -1 || albl.indexOf('5c6d64c7') !== -1) {
        const ref = msgObj(item, S('objectForKey:'), K('kSecValueRef'));
        if (!ref.isNull()) return { key: ref, how: 'enum lbl=' + lbl };
      }
    }
  }
  return { key: NULL, how: 'not-found st=' + st };
}

function algoConst(name) {
  if (name === 'digest256')  return K('kSecKeyAlgorithmECDSASignatureDigestX962SHA256');
  if (name === 'message384') return K('kSecKeyAlgorithmECDSASignatureMessageX962SHA384');
  return K('kSecKeyAlgorithmECDSASignatureMessageX962SHA256');
}

rpc.exports = {
  fpdikey() {
    try {
      const r = findKey();
      if (r.key.isNull()) return { ok: false, why: r.how };
      let desc = '';
      try { const a = m0(r.key, S('description')); desc = cstr(a) || ''; } catch (e) {}
      return { ok: true, how: r.how, desc: desc };
    } catch (e) { return { ok: false, why: 'fpdikey ' + e }; }
  },
  fpdisign(hashHex, algoName) {
    try {
      const SecKeyCreateSignature = new NativeFunction(g('SecKeyCreateSignature'), P, [P, P, P, P]);
      const data = dataFromHex(hashHex || '');
      if (data.isNull()) return { ok: false, why: 'hex decode -> nil' };
      const r = findKey();
      if (r.key.isNull()) return { ok: false, why: 'key ' + r.how };
      const algo = algoConst(algoName || 'message256');
      if (algo.isNull()) return { ok: false, why: 'no algo const for ' + algoName };
      const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
      const sig = SecKeyCreateSignature(r.key, algo, data, errp);
      let sigB64 = null, sigLen = 0;
      if (!sig.isNull() && responds(sig, 'length')) { sigLen = Number(mU(sig, S('length'))); sigB64 = b64(sig); }
      if (!sigB64) { let ew = ''; try { const e = errp.readPointer(); if (!e.isNull()) ew = cstr(m0(e, S('description'))) || 'err'; } catch (e2) {} return { ok: false, why: 'SecKeyCreateSignature nil ' + ew }; }
      return { ok: true, sigB64: sigB64, sigLen: sigLen, how: r.how };
    } catch (e) { return { ok: false, why: 'fpdisign ' + e }; }
  }
};
""".replace("%KEY_LABEL%", KEY_LABEL)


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
        print(f"[phone] FPDI signer ready (process={self.process})", flush=True)

    def key(self) -> dict:
        with self.lock:
            try:
                return self.script.exports_sync.fpdikey()
            except Exception as e:
                return {"ok": False, "why": f"phone {e}"}

    def sign(self, data: bytes, algo: str) -> dict:
        with self.lock:
            for attempt in (1, 2):
                try:
                    return self.script.exports_sync.fpdisign(data.hex(), algo)
                except Exception as e:
                    print(f"[phone] fpdisign failed ({e}); reconnect {attempt}/2", flush=True)
                    try:
                        self.connect()
                    except Exception as e2:
                        print(f"[phone] reconnect failed: {e2}", flush=True)
            return {"ok": False, "why": "phone unavailable"}


_phone = None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[fpdi-http] " + (fmt % args) + "\n")

    def _json(self, status, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            self._json(200, {"ok": True})
        elif path == "/v1/fpdi/key":
            if _phone is None:
                self._json(503, {"ok": False, "error": "phone not connected"})
                return
            self._json(200, _phone.key())
        else:
            self._json(404, {"ok": False, "error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if u.path != "/v1/fpdi/sign":
            self._json(404, {"ok": False, "error": "not found"})
            return
        if _phone is None:
            self._json(503, {"ok": False, "error": "phone not connected"})
            return
        algo = (parse_qs(u.query).get("algo", [None])[0]
                or self.headers.get("X-FPDI-Algo") or "message256")
        n = int(self.headers.get("Content-Length", "0") or "0")
        payload = self.rfile.read(n) if n else b""
        if not payload:
            self._json(400, {"ok": False, "error": "empty data"})
            return
        r = _phone.sign(payload, algo)
        if not r.get("ok") or not r.get("sigB64"):
            print(f"[fpdi] data={len(payload)}B algo={algo} -> ERROR {r.get('why')}", flush=True)
            self._json(502, {"ok": False, "error": str(r.get("why"))})
            return
        print(f"[fpdi] data={len(payload)}B algo={algo} -> sig={r.get('sigLen')}B via {r.get('how')}", flush=True)
        self._json(200, {"ok": True, "sig": r["sigB64"], "sigLen": r.get("sigLen"), "algo": algo})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phone", default="192.168.0.216:27042")
    ap.add_argument("--phone-process", default="fairplaydeviceidentityd",
                    help="phone process whose keychain reaches fpdi-rk-ucrt")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    a = ap.parse_args()

    global _phone
    print(f"[fpdi-http] connecting to phone {a.phone} ({a.phone_process})…", flush=True)
    _phone = Phone(a.phone, a.phone_process)
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    print(f"[fpdi-http] serving /v1/fpdi/sign on {a.bind}:{a.port}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[fpdi-http] stop", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
