#!/usr/bin/env python3
"""Test (no guest involvement): ask the real phone's AppleAccount to produce an
Absinthe signature for test bytes via -[AAAbsintheSigner signatureForData:completion:].
Raw objc runtime only (the phone's frida-server drops the ObjC bridge bundle).
The phone performs its own qualify/cert + session with Apple; nothing is sent
from the guest.

  phone_absinthe_test.py --host 192.168.0.216:27042 --process Settings
"""
from __future__ import annotations
import argparse, sys
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const objGetClass = new NativeFunction(g('object_getClass'), P, [P]);
const className = new NativeFunction(g('class_getName'), P, [P]);
const msgSend = g('objc_msgSend');
const m0 = new NativeFunction(msgSend, P, [P, P]);
const mB1 = new NativeFunction(msgSend, 'bool', [P, P, P]);
const mDataBytes = new NativeFunction(msgSend, P, [P, P, P, 'ulong']);
const mLen = new NativeFunction(msgSend, 'ulong', [P, P]);
const m2 = new NativeFunction(msgSend, 'void', [P, P, P, P]);
const S = (n) => selReg(Memory.allocUtf8String(n));
const C = (n) => getClass(Memory.allocUtf8String(n));
const cls = (o) => className(objGetClass(o)).readUtf8String();
const desc = (o) => { const d = m0(o, S('description')); const u = m0(d, S('UTF8String')); return u.isNull() ? '' : u.readUtf8String(); };
const KEEP = [];

rpc.exports = {
  sign(hex) {
    return new Promise((resolve) => {
      const out = { frida: Frida.version };
      const Signer = C('AAAbsintheSigner');
      if (Signer.isNull()) { out.error = 'AAAbsintheSigner missing (AppleAccount not loaded in this process?)'; resolve(out); return; }
      const signer = m0(Signer, S('sharedSigner'));
      if (signer.isNull()) { out.error = 'sharedSigner nil'; resolve(out); return; }
      if (!mB1(signer, S('respondsToSelector:'), S('signatureForData:completion:'))) {
        out.error = 'no signatureForData:completion: on this iOS'; resolve(out); return;
      }
      const bytes = Memory.alloc(hex.length / 2);
      for (let i = 0; i < hex.length / 2; i++) bytes.add(i).writeU8(parseInt(hex.substr(i * 2, 2), 16));
      const data = mDataBytes(C('NSData'), S('dataWithBytes:length:'), bytes, hex.length / 2);

      // Hand-built global block: invoke(block, arg1, arg2)
      const descr = Memory.alloc(16); descr.writeU64(0); descr.add(8).writeU64(32);
      const blk = Memory.alloc(32);
      blk.writePointer(g('_NSConcreteGlobalBlock'));
      blk.add(8).writeS32(1 << 28); blk.add(12).writeS32(0);
      let done = false;
      const cb = new NativeCallback(function (self, a1, a2) {
        if (done) return; done = true;
        try {
          out.arg1 = a1.isNull() ? null : cls(a1);
          if (!a1.isNull() && out.arg1.indexOf('Data') >= 0) {
            out.arg1_len = Number(mLen(a1, S('length')));
            const b = m0(a1, S('base64EncodedStringWithOptions:'));
          }
          out.arg2 = a2.isNull() ? null : (cls(a2) + ' ' + desc(a2).slice(0, 300));
        } catch (e) { out.cbError = '' + e; }
        resolve(out);
      }, 'void', [P, P, P]);
      blk.add(16).writePointer(cb); blk.add(24).writePointer(descr);
      KEEP.push(blk, descr, cb, bytes);
      setTimeout(() => { if (!done) { done = true; out.error = 'timeout 30s (no completion)'; resolve(out); } }, 30000);
      m2(signer, S('signatureForData:completion:'), data, blk);
    });
  }
};
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--spawn", default="", help="bundle id to spawn, e.g. com.apple.Preferences")
    a = ap.parse_args()
    dev = frida.get_device_manager().add_remote_device(a.host)
    spawned = 0
    if a.spawn:
        spawned = dev.spawn([a.spawn])
        target = spawned
        print(f"[spawn] {a.spawn} pid={spawned}", flush=True)
    elif a.pid:
        target = a.pid
    elif a.process:
        target = a.process
    else:
        raise SystemExit("serve --process, --pid o --spawn")
    s = dev.attach(target)
    try:
        sc = s.create_script(JS); sc.load()
        if spawned:
            dev.resume(spawned)
            import time; time.sleep(2.0)
        r = sc.exports_sync.sign("00112233445566778899aabbccddeeff")
    finally:
        try: s.detach()
        except Exception: pass
    for k, v in r.items():
        print(f"[absinthe-test] {k} = {v}")

if __name__ == "__main__":
    sys.exit(main())
