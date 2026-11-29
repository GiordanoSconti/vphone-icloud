#!/usr/bin/env python3
"""Absinthe bridge: guest AppleAccount signatures computed by the real phone.

  guest Preferences  --(data to sign)-->  host  --(rpc)-->  phone Preferences
  guest Preferences  <--(signature)----   host  <---------  [AAAbsintheSigner signatureForData:]

Run alongside run_agent.sh (akd). Open Settings in the guest first.
Only sizes are logged, never data or signatures.
"""
from __future__ import annotations
import argparse, os, sys, threading, time
import frida

GUEST_BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_absinthe_guest.js")

PHONE_JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const objGetClass = new NativeFunction(g('object_getClass'), P, [P]);
const className = new NativeFunction(g('class_getName'), P, [P]);
const msgSend = g('objc_msgSend');
const m0 = new NativeFunction(msgSend, P, [P, P]);
const mDataBytes = new NativeFunction(msgSend, P, [P, P, P, 'ulong']);
const mLen = new NativeFunction(msgSend, 'ulong', [P, P]);
const m2 = new NativeFunction(msgSend, 'void', [P, P, P, P]);
const S = (n) => selReg(Memory.allocUtf8String(n));
const C = (n) => getClass(Memory.allocUtf8String(n));
const cls = (o) => className(objGetClass(o)).readUtf8String();
const desc = (o) => { const d = m0(o, S('description')); const u = m0(d, S('UTF8String')); return u.isNull() ? '' : u.readUtf8String(); };
const KEEP = [];
function hex(buf) { return Array.from(new Uint8Array(buf)).map((x) => ('0' + x.toString(16)).slice(-2)).join(''); }

const CTXS = {}; let NEXTCTX = 1;
const mP3 = new NativeFunction(msgSend, P, [P, P, P, P]);
const mB3 = new NativeFunction(msgSend, 'bool', [P, P, P, P]);
function bufFromHex(h) {
  const n = h.length / 2; const b = Memory.alloc(Math.max(n, 1));
  for (let i = 0; i < n; i++) b.add(i).writeU8(parseInt(h.substr(i * 2, 2), 16));
  return mDataBytes(C('NSData'), S('dataWithBytes:length:'), b, n);
}
function shape(o) {
  if (o.isNull()) return 'nil';
  let c = cls(o), extra = '';
  try { if (c.indexOf('Data') >= 0) extra = ' len=' + Number(mLen(o, S('length'))); } catch (e) {}
  try { if (c.indexOf('String') >= 0) extra = ' strlen=' + Number(mLen(o, S('length'))); } catch (e) {}
  return c + extra;
}
rpc.exports = {
  newctx() {
    const o = m0(m0(C('AAAbsintheContext'), S('alloc')), S('init'));
    if (o.isNull()) return { error: 'AAAbsintheContext init nil on phone' };
    const id = NEXTCTX++; CTXS[id] = o;
    return { ctx: id };
  },
  call(id, sel, kind, inHex) {
    const o = CTXS[id];
    if (!o) return { error: 'unknown phone ctx ' + id };
    const data = bufFromHex(inHex);
    const errPtr = Memory.alloc(8); errPtr.writePointer(ptr(0));
    if (kind === 'bool') {
      const v = mB3(o, S(sel), data, errPtr);
      const e = errPtr.readPointer();
      return { value: !!v, error: (!v && !e.isNull()) ? (cls(e) + ' ' + desc(e).slice(0, 200)) : null };
    }
    const r = mP3(o, S(sel), data, errPtr);
    const e = errPtr.readPointer();
    if (r.isNull()) return { error: e.isNull() ? 'nil result' : (cls(e) + ' ' + desc(e).slice(0, 200)) };
    const len = Number(mLen(r, S('length')));
    return { out: hex(m0(r, S('bytes')).readByteArray(len)) };
  },
  info() {
    const signer = m0(C('AAAbsintheSigner'), S('sharedSigner'));
    if (signer.isNull()) return { error: 'sharedSigner nil' };
    return { session: shape(m0(signer, S('session'))), context: shape(m0(signer, S('context'))) };
  },
  sign(inHex) {
    return new Promise((resolve) => {
      const signer = m0(C('AAAbsintheSigner'), S('sharedSigner'));
      if (signer.isNull()) { resolve({ error: 'sharedSigner nil' }); return; }
      const n = inHex.length / 2;
      const bytes = Memory.alloc(Math.max(n, 1));
      for (let i = 0; i < n; i++) bytes.add(i).writeU8(parseInt(inHex.substr(i * 2, 2), 16));
      const data = mDataBytes(C('NSData'), S('dataWithBytes:length:'), bytes, n);
      const descr = Memory.alloc(16); descr.writeU64(0); descr.add(8).writeU64(32);
      const blk = Memory.alloc(32);
      blk.writePointer(g('_NSConcreteGlobalBlock'));
      blk.add(8).writeS32(1 << 28); blk.add(12).writeS32(0);
      let done = false;
      const cb = new NativeCallback(function (self, sig, err) {
        if (done) return; done = true;
        try {
          if (!sig.isNull()) {
            const len = Number(mLen(sig, S('length')));
            const p = m0(sig, S('bytes'));
            resolve({ sig: hex(p.readByteArray(len)) });
          } else {
            resolve({ error: err.isNull() ? 'nil signature' : (cls(err) + ' ' + desc(err).slice(0, 300)) });
          }
        } catch (e) { resolve({ error: 'cb ' + e }); }
      }, 'void', [P, P, P]);
      blk.add(16).writePointer(cb); blk.add(24).writePointer(descr);
      KEEP.push(blk, descr, cb, bytes);
      setTimeout(() => { if (!done) { done = true; resolve({ error: 'phone timeout 30s' }); } }, 30000);
      m2(signer, S('signatureForData:completion:'), data, blk);
    });
  }
};
"""


class Phone:
    def __init__(self, host, bundle):
        self.host, self.bundle = host, bundle
        self.lock = threading.Lock()
        self.script = None
        self.connect()

    def connect(self):
        dev = frida.get_device_manager().add_remote_device(self.host)
        pid = dev.spawn([self.bundle])
        sess = dev.attach(pid)
        sc = sess.create_script(PHONE_JS)
        sc.load()
        dev.resume(pid)
        time.sleep(2.0)
        self.script = sc
        print(f"[phone] signer ready ({self.bundle} pid={pid})", flush=True)

    def rpc(self, name, *args):
        with self.lock:
            for attempt in (1, 2):
                try:
                    return getattr(self.script.exports_sync, name)(*args)
                except Exception as e:
                    print(f"[phone] rpc {name} failed ({e}); reconnect {attempt}/2", flush=True)
                    try:
                        self.connect()
                    except Exception as e2:
                        print(f"[phone] reconnect failed: {e2}", flush=True)
            return {"error": "phone unavailable"}

    def sign(self, data: bytes) -> dict:
        with self.lock:
            for attempt in (1, 2):
                try:
                    return self.script.exports_sync.sign(data.hex())
                except Exception as e:
                    print(f"[phone] rpc failed ({e}); reconnect {attempt}/2", flush=True)
                    try:
                        self.connect()
                    except Exception as e2:
                        print(f"[phone] reconnect failed: {e2}", flush=True)
            return {"error": "phone unavailable"}


def run_guest(host, process, phone, stop):
    src = open(GUEST_BUNDLE).read()
    dev = frida.get_device_manager().add_remote_device(host)
    while not stop.is_set():
        try:
            if not any(p.name == process for p in dev.enumerate_processes()):
                print(f"[guest] waiting for {process} (apri Impostazioni nel guest)…", flush=True)
                time.sleep(2.0)
                continue
            sess = dev.attach(process)
            gone = threading.Event()
            sess.on("detached", lambda reason, crash=None: (print(f"[guest] detached: {reason}", flush=True), gone.set()))
            sc = sess.create_script(src)

            def on_msg(message, data, sc=sc):
                if message.get("type") == "error":
                    print(f"[guest][agent-error] {message.get('description')}", flush=True)
                    return
                p = message.get("payload") or {}
                if p.get("event") == "log":
                    print(p.get("msg"), flush=True)
                elif p.get("event") == "nac":
                    def nac_work(p=p, data=data, sc=sc):
                        rid, payload = p.get("id"), data or b""
                        rtype = f"nac-result-{rid}"
                        if p.get("op") == "new":
                            r = phone.rpc("newctx")
                            if r.get("ctx"):
                                print(f"[bridge] new phone context {r['ctx']}", flush=True)
                                sc.post({"type": rtype, "ok": True, "ctx": r["ctx"]})
                            else:
                                print(f"[bridge] new context ERROR {r.get('error')}", flush=True)
                                sc.post({"type": rtype, "ok": False, "error": str(r.get("error"))})
                        else:
                            t0 = time.time()
                            r = phone.rpc("call", p.get("ctx"), p.get("sel"), p.get("kind"), payload.hex())
                            dt = time.time() - t0
                            if p.get("kind") == "bool":
                                ok = r.get("error") is None or r.get("value")
                                print(f"[bridge] {p.get('sel')} in={len(payload)} B -> {r.get('value')} err={r.get('error')} ({dt:.2f}s)", flush=True)
                                sc.post({"type": rtype, "ok": bool(ok), "value": bool(r.get("value")), "error": str(r.get("error"))})
                            elif r.get("out") is not None:
                                out = bytes.fromhex(r["out"])
                                print(f"[bridge] {p.get('sel')} in={len(payload)} B -> out={len(out)} B ({dt:.2f}s)", flush=True)
                                sc.post({"type": rtype, "ok": True}, data=out)
                            else:
                                print(f"[bridge] {p.get('sel')} in={len(payload)} B -> ERROR {r.get('error')} ({dt:.2f}s)", flush=True)
                                sc.post({"type": rtype, "ok": False, "error": str(r.get("error"))})
                    threading.Thread(target=nac_work, daemon=True).start()
                elif p.get("event") == "absinthe-sign":
                    rid, payload = p.get("id"), data or b""

                    def work():
                        t0 = time.time()
                        r = phone.sign(payload)
                        if r.get("sig"):
                            sig = bytes.fromhex(r["sig"])
                            print(f"[bridge] #{rid} data {len(payload)} B -> sig {len(sig)} B ({time.time()-t0:.1f}s)", flush=True)
                            try:
                                with phone.lock:
                                    print(f"[phone] signer state: {phone.script.exports_sync.info()}", flush=True)
                            except Exception as e:
                                print(f"[phone] info err {e}", flush=True)
                            sc.post({"type": "absinthe-result", "id": rid, "ok": True}, data=sig)
                        else:
                            print(f"[bridge] #{rid} phone error: {r.get('error')}", flush=True)
                            sc.post({"type": "absinthe-result", "id": rid, "ok": False, "error": str(r.get("error"))})
                    threading.Thread(target=work, daemon=True).start()

            sc.on("message", on_msg)
            sc.load()
            ok = sc.exports_sync.install("context")
            print(f"[guest] {process} hook installed={ok}", flush=True)
            while not stop.is_set() and not gone.is_set():
                time.sleep(0.5)
        except Exception as e:
            print(f"[guest] attach/run error: {e}; retry…", flush=True)
            time.sleep(2.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--guest", default="192.168.64.10:27042")
    ap.add_argument("--guest-process", default="Preferences")
    ap.add_argument("--phone", default="192.168.0.216:27042")
    ap.add_argument("--phone-bundle", default="com.apple.Preferences")
    a = ap.parse_args()
    if not os.path.exists(GUEST_BUNDLE):
        raise SystemExit(f"bundle mancante: {GUEST_BUNDLE} (usa absinthe_bridge.sh)")
    phone = Phone(a.phone, a.phone_bundle)
    stop = threading.Event()
    t = threading.Thread(target=run_guest, args=(a.guest, a.guest_process, phone, stop), daemon=True)
    t.start()
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        stop.set()
        print("\n[bridge] stop", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
