#!/usr/bin/env python3
"""What does akd pass as `completion` to the AKAnisetteProvisioningService methods? (read-only)

Both crashes of the AnisetteRemote tweak inside akd (2026-12-11) were in the call of
the `completion` argument of -[AKAnisetteProvisioningService
attestationDataForRequestData:completion:]: the word at completion+16, where a block
keeps its invoke pointer, was not a code address either time. This attaches to akd
with Interceptor.attach on the four service methods the tweak hooks and logs, for
each call: the method's type encoding, every argument's ObjC class, the first qwords
of the completion object and, when it is a block, its signature. The originals run
untouched; nothing is modified.

  svc_completion_probe.py --host 192.168.64.11:27042
  (then trigger a sign-in, or wait: cloudd / StatusKitAgent call this on their own)
"""
from __future__ import annotations
import argparse, sys, time
import frida

JS = r"""
'use strict';
const CLS = 'AKAnisetteProvisioningService';
const SELS = [
  '- attestationDataForRequestData:completion:',
  '- attestationDataForDevice:withRequest:completion:',
  '- absintheSignatureForData:completion:',
  '- fetchSignedDeviceInfoHeadersWithCompletion:',
];
function cls(p) {
  try { if (p.isNull()) return 'nil'; return new ObjC.Object(p).$className; }
  catch (e) { return 'not-objc'; }
}
function qwords(p, n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    try { out.push(p.add(i * 8).readPointer().toString()); } catch (e) { out.push('?'); }
  }
  return out.join(' ');
}
function blockInfo(p) {
  try {
    const b = new ObjC.Block(p);
    return 'block types=' + (b.types || '(none)');
  } catch (e) { return 'not a block (' + e.message + ')'; }
}
const c = ObjC.classes[CLS];
if (!c) { send({ log: 'no class ' + CLS }); }
else {
  for (const s of SELS) {
    const m = c[s];
    if (!m) { send({ log: 'no method ' + s }); continue; }
    send({ log: s + '\n  encoding=' + m.types + '\n  argumentTypes=' + JSON.stringify(m.argumentTypes) + '\n  impl=' + m.implementation });
    const nargs = m.argumentTypes.length;
    Interceptor.attach(m.implementation, {
      onEnter(args) {
        const lines = ['CALL ' + s + ' self=' + cls(args[0])];
        for (let i = 2; i < nargs; i++) {
          const a = args[i];
          let line = '  arg' + i + '=' + a + ' class=' + cls(a);
          if (!a.isNull()) line += '\n    qwords=' + qwords(a, 5) + '\n    ' + blockInfo(a);
          lines.push(line);
        }
        try {
          lines.push('  bt=' + Thread.backtrace(this.context, Backtracer.ACCURATE).slice(0, 5)
            .map(DebugSymbol.fromAddress).map(String).join(' | '));
        } catch (e) {}
        send({ log: lines.join('\n') });
      }
    });
  }
  send({ log: 'attached; waiting for calls (trigger a sign-in, or wait for cloudd/StatusKitAgent)' });
}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.11:27042", help="guest frida-server host:port")
    ap.add_argument("--process", default="akd")
    a = ap.parse_args()

    dev = frida.get_device_manager().add_remote_device(a.host)
    try:
        session = dev.attach(a.process)
    except frida.ProcessNotFoundError:
        print(f"[probe] process not running: {a.process}")
        return 2
    script = session.create_script(JS)

    def on_message(msg, data):
        if msg.get("type") == "send":
            print("[probe] " + str(msg["payload"].get("log", msg["payload"])), flush=True)
        else:
            print("[probe] " + str(msg), flush=True)

    script.on("message", on_message)
    script.load()
    print(f"[probe] {a.host} attached to {a.process}; Ctrl-C to stop", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            session.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
