#!/usr/bin/env python3
"""Read the real phone's APNs public token from its akd (read-only).

Uses a tiny raw-objc script (no ObjC bridge bundle): the phone's frida-server
drops the connection when sent the 150 KB bridge bundle.

  phone_push_token.py --host 192.168.0.216:27042          # redacted
  phone_push_token.py --host 192.168.0.216:27042 --show   # full value
"""
from __future__ import annotations
import argparse, sys
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const selName = new NativeFunction(g('sel_getName'), P, [P]);
const objGetClass = new NativeFunction(g('object_getClass'), P, [P]);
const copyMethods = new NativeFunction(g('class_copyMethodList'), P, [P, P]);
const methodName = new NativeFunction(g('method_getName'), P, [P]);
const freeFn = new NativeFunction(g('free'), 'void', [P]);
const msg0 = new NativeFunction(g('objc_msgSend'), P, [P, P]);
const msgB1 = new NativeFunction(g('objc_msgSend'), 'bool', [P, P, P]);
const cstr = (s) => Memory.allocUtf8String(s);
const S = (n) => selReg(cstr(n));
const responds = (o, n) => msgB1(o, S('respondsToSelector:'), S(n));
function nsstr(p) {
  if (p.isNull()) return null;
  const u = msg0(p, S('UTF8String'));
  return u.isNull() ? null : u.readUtf8String();
}
function methods(cls) {
  const out = [];
  const cnt = Memory.alloc(4);
  const list = copyMethods(cls, cnt);
  const n = cnt.readU32();
  for (let i = 0; i < n; i++) {
    const m = list.add(i * Process.pointerSize).readPointer();
    out.push(selName(methodName(m)).readUtf8String());
  }
  if (!list.isNull()) freeFn(list);
  return out;
}
rpc.exports = {
  token() {
    const out = { frida: Frida.version };
    const C = getClass(cstr('AKAppleIDPushHelperService'));
    if (C.isNull()) { out.error = 'AKAppleIDPushHelperService missing'; return out; }
    let svc = ptr(0);
    for (const a of ['sharedService', 'sharedInstance']) {
      if (responds(C, a)) { svc = msg0(C, S(a)); out.accessor = a; break; }
    }
    if (svc.isNull()) {
      out.error = 'no shared accessor';
      out.classMethods = methods(objGetClass(C));
      return out;
    }
    if (responds(svc, 'publicAPSTokenString')) {
      out.token = nsstr(msg0(svc, S('publicAPSTokenString')));
    } else {
      out.error = 'no publicAPSTokenString';
      out.instanceMethods = methods(C).filter((m) => /token|aps/i.test(m));
    }
    return out;
  }
};
"""


def read_token(host: str, process: str = "akd") -> dict:
    dev = frida.get_device_manager().add_remote_device(host)
    session = dev.attach(process)
    try:
        script = session.create_script(JS)
        script.load()
        return script.exports_sync.token()
    finally:
        try:
            session.detach()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="akd")
    ap.add_argument("--show", action="store_true")
    a = ap.parse_args()
    r = read_token(a.host, a.process)
    tok = r.get("token")
    if tok and not a.show:
        r["token"] = f"<len={len(tok)} {tok[:8]}…>"
    for k, v in r.items():
        print(f"[phone] {k} = {v}")
    return 0 if tok else 1


if __name__ == "__main__":
    sys.exit(main())
