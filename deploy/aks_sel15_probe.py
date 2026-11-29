#!/usr/bin/env python3
"""Probe of keybagd's AppleKeyStore selector 15 (change-secret) in the guest.

Prints the scalar arguments of every selector-15 call and its return code.
Secrets are never read: for the four (ptr,len) pairs only the length and
whether the pointer is NULL are shown.

  aks_sel15_probe.py                      # read-only: dump arguments
  aks_sel15_probe.py --drop-blob          # A/B test, see below

Scalar layout (from the kext, see deploy/diag/sep/NOTES-e00002ce.md):
  [0] handle  [1] u32  [2] u8  [3,4] old  [5,6] new  [7,8] blob  [9,10] pair 4
  [11] options (only when 12 scalars are passed)
The SEP returns -5 (e00002ce) when the blob is present and pair 4 is not
exactly 16 bytes, or the blob is not 16..128 bytes long.

--drop-blob changes ONE call: the next selector-15 call is sent with the blob
pair zeroed (the caller's buffer is restored afterwards). If that call
succeeds, the passcode typed in Settings IS set, without the blob. Use it
only on a guest you can restore.

Start it, then set a passcode in guest Settings. Ctrl-C to stop.
"""
from __future__ import annotations
import argparse, sys, time
import frida

JS = r"""
const SEL = 15;
let dropBlob = false;
const log = (m) => send({ event: 'log', msg: m });
const hex = (v) => '0x' + v.toString(16);
function find(name) {
  try { return Process.getModuleByName('IOKit').getExportByName(name); } catch (e) {}
  return Module.getGlobalExportByName(name);
}
function pair(a, b) {
  // one of the two is a user pointer, the other a length; order is not assumed
  const big = (v) => v.compare(uint64(0x100000)) > 0;
  const ptr = big(a) ? a : (big(b) ? b : null);
  const len = big(a) ? b : (big(b) ? a : null);
  if (ptr === null) return 'ptr=NULL values=(' + hex(a) + ', ' + hex(b) + ')';
  return 'ptr=set len=' + len.toString();
}
rpc.exports = {
  start(drop) {
    dropBlob = !!drop;
    const fn = find('IOConnectCallMethod');
    Interceptor.attach(fn, {
      onEnter(args) {
        if (args[1].toInt32() !== SEL) return;
        const n = args[3].toInt32();
        const p = args[2];
        this.hit = true;
        if (p.isNull() || n < 11) { log('[sel15] unexpected input: scalars=' + n); return; }
        const s = [];
        for (let i = 0; i < n; i++) s.push(p.add(i * 8).readU64());
        log('[sel15] scalars=' + n + ' handle=' + s[0].toNumber().toString() + ' (' + hex(s[0]) + ')' +
            ' s1=' + hex(s[1]) + ' s2=' + hex(s[2]) + (n > 11 ? ' options=' + hex(s[11]) : ' options=(none)'));
        log('[sel15]   old    : ' + pair(s[3], s[4]));
        log('[sel15]   new    : ' + pair(s[5], s[6]));
        log('[sel15]   blob   : ' + pair(s[7], s[8]));
        log('[sel15]   pair 4 : ' + pair(s[9], s[10]));
        log('[sel15]   structIn=' + (args[4].isNull() ? 'NULL' : 'set') + ' len=' + args[5].toInt32());
        if (dropBlob) {
          dropBlob = false;                       // one call only
          this.restore = { at: p.add(7 * 8), a: s[7], b: s[8] };
          p.add(7 * 8).writeU64(uint64(0));
          p.add(8 * 8).writeU64(uint64(0));
          log('[sel15]   --drop-blob: this call is sent with blob = (0, 0)');
        }
      },
      onLeave(ret) {
        if (!this.hit) return;
        if (this.restore) {
          this.restore.at.writeU64(this.restore.a);
          this.restore.at.add(8).writeU64(this.restore.b);
        }
        log('[sel15] return ' + hex(ret.toUInt32()));
      },
    });
    return { frida: Frida.version, hooked: fn.toString(), dropBlob };
  },
};
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--process", default="keybagd")
    ap.add_argument("--drop-blob", action="store_true",
                    help="send the next selector-15 call without the blob (modifies that one call)")
    a = ap.parse_args()

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    s.on("detached", lambda reason, crash=None: print(f"[{a.process}] detached: {reason}", flush=True))
    sc = s.create_script(JS)

    def on_msg(m, d):
        if m.get("type") == "send":
            p = m.get("payload") or {}
            print(p.get("msg") if p.get("event") == "log" else f"[{a.process}] {p}", flush=True)
        elif m.get("type") == "error":
            print(f"[agent-error] {m.get('description')}", flush=True)
    sc.on("message", on_msg)
    sc.load()
    print(f"[host] {sc.exports_sync.start(a.drop_blob)}", flush=True)
    if a.drop_blob:
        print("[host] --drop-blob armed: the NEXT change-secret call goes out without the blob", flush=True)
    print("[host] now set a passcode in guest Settings (Ctrl-C to stop)", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
