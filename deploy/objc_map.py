#!/usr/bin/env python3
"""Read-only ObjC class map via raw objc runtime calls (no ObjC bridge bundle,
so it also works on the real phone whose frida-server drops large scripts).

  objc_map.py --host 192.168.64.10:27042 --process Preferences --match 'Absinthe|NAC'
  objc_map.py --host 192.168.0.216:27042 --process Preferences --match 'Absinthe|NAC'
  # optional: --load /System/Library/PrivateFrameworks/AppleAccount.framework/AppleAccount
"""
from __future__ import annotations
import argparse, json, sys
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const copyClassList = new NativeFunction(g('objc_copyClassList'), P, [P]);
const className = new NativeFunction(g('class_getName'), P, [P]);
const objGetClass = new NativeFunction(g('object_getClass'), P, [P]);
const superOf = new NativeFunction(g('class_getSuperclass'), P, [P]);
const copyMethods = new NativeFunction(g('class_copyMethodList'), P, [P, P]);
const methodName = new NativeFunction(g('method_getName'), P, [P]);
const methodEnc = new NativeFunction(g('method_getTypeEncoding'), P, [P]);
const selName = new NativeFunction(g('sel_getName'), P, [P]);
const imageOf = new NativeFunction(g('class_getImageName'), P, [P]);
const freeFn = new NativeFunction(g('free'), 'void', [P]);
function methods(cls, prefix) {
  const out = []; const cnt = Memory.alloc(4);
  const list = copyMethods(cls, cnt); const n = cnt.readU32();
  for (let i = 0; i < n; i++) {
    const m = list.add(i * Process.pointerSize).readPointer();
    const enc = methodEnc(m);
    out.push(prefix + selName(methodName(m)).readUtf8String() + '  ' + (enc.isNull() ? '' : enc.readUtf8String()));
  }
  if (!list.isNull()) freeFn(list);
  return out;
}
rpc.exports = {
  map(pattern, loadPath) {
    const res = { frida: Frida.version, loaded: null, classes: [] };
    if (loadPath) { try { Module.load(loadPath); res.loaded = loadPath; } catch (e) { res.loaded = 'ERR ' + e; } }
    const re = new RegExp(pattern);
    const cnt = Memory.alloc(4);
    const list = copyClassList(cnt); const n = cnt.readU32();
    for (let i = 0; i < n; i++) {
      const c = list.add(i * Process.pointerSize).readPointer();
      const name = className(c).readUtf8String();
      if (!re.test(name)) continue;
      const sup = superOf(c); const img = imageOf(c);
      res.classes.push({
        name, superclass: sup.isNull() ? null : className(sup).readUtf8String(),
        image: img.isNull() ? null : img.readUtf8String(),
        methods: methods(objGetClass(c), '+ ').concat(methods(c, '- ')),
      });
    }
    freeFn(list);
    res.total = n;
    return res;
  }
};
"""

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--spawn", default="", help="bundle id to spawn, e.g. com.apple.Preferences")
    ap.add_argument("--match", default="Absinthe|NAC")
    ap.add_argument("--load", default="")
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
        r = sc.exports_sync.map(a.match, a.load)
    finally:
        try: s.detach()
        except Exception: pass
    print(f"[map] {a.host}/{a.spawn or a.pid or a.process} frida={r['frida']} classes_total={r['total']} loaded={r['loaded']}")
    for c in r["classes"]:
        print(f"\n== {c['name']} : {c['superclass']}   [{c['image']}]")
        for m in c["methods"]:
            print(f"   {m}")
    if not r["classes"]:
        print("(nessuna classe corrispondente)")

if __name__ == "__main__":
    sys.exit(main())
