"""Probe of keybagd's AppleKeyStore selector 15 (change-secret) in the guest.

Prints the scalar arguments of every selector-15 call and its return code.
Secrets are never read: for the four (ptr,len) pairs only the length and
whether the pointer is NULL are shown.

  aks_sel15_probe.py                         # read-only: dump arguments
  aks_sel15_probe.py --raw-secrets 123456    # A/B test, see below
  aks_sel15_probe.py --empty-new             # A/B test, see below

Scalar layout (from the kext, see docs/SEP-PASSCODE-NOTES.md):
  [0] handle  [1] u32  [2] u8  [3,4] old  [5,6] new  [7,8] blob  [9,10] pair 4
  [11] options (only when 12 scalars are passed)

Read-only result so far: no blob is passed, options = 0x4, and "old"/"new" are
16-byte handles that the SEP resolves through the credential manager, not the
passcode bytes.

--raw-secrets PASSCODE changes ONE call, to take the credential manager out of
the picture: old = (NULL, 0), new = the given bytes, options bit 2 cleared.
The caller's buffer is restored afterwards.
  - return 0: the secret coming from the credential manager was the problem.
    The guest's passcode IS then set to PASSCODE. Type the SAME value in
    Settings, so that what Settings believes and what the keybag holds agree.
  - e00002ce again: not an old-secret mismatch (an internal failure of the
    old-secret verification, or one of the later checks, is still possible).
  - anything else: note it, the kext table maps each sks code to its own value.

--empty-new changes ONE call the same way, but with new = (NULL, 0) as well:
an empty -> empty change. If it succeeds nothing changes for the user (the
guest still has no passcode).
  - return 0: the failure is specific to setting a NON-EMPTY secret.
  - e00002ce again: the failure does not depend on the new secret.

Every call also prints its duration, to tell whether a key derivation ran.
Use the two modes only on a guest you can restore.

Start it, then set a passcode in guest Settings. Ctrl-C to stop.
"""
from __future__ import annotations
import argparse, sys, time
import frida

JS = r"""
const SEL = 15;
let raw = null;            // array of bytes (possibly empty), armed for one call
const log = (m) => send({ event: 'log', msg: m });
const hex = (v) => '0x' + v.toString(16);
function find(name) {
  try { return Process.getModuleByName('IOKit').getExportByName(name); } catch (e) {}
  return Module.getGlobalExportByName(name);
}
const big = (v) => v.compare(uint64(0x100000)) > 0;
function pair(a, b) {
  // one of the two is a user pointer, the other a length; order is not assumed
  const ptr = big(a) ? a : (big(b) ? b : null);
  const len = big(a) ? b : (big(b) ? a : null);
  if (ptr === null) return 'ptr=NULL values=(' + hex(a) + ', ' + hex(b) + ')';
  return 'ptr=set len=' + len.toString();
}
rpc.exports = {
  start(armed, rawBytes) {
    raw = armed ? (rawBytes || []) : null;
    const fn = find('IOConnectCallMethod');
    Interceptor.attach(fn, {
      onEnter(args) {
        if (args[1].toInt32() !== SEL) return;
        const n = args[3].toInt32();
        const p = args[2];
        this.hit = true;
        this.t0 = Date.now();
        if (p.isNull() || n < 11) { log('[sel15] unexpected input: scalars=' + n); return; }
        const s = [];
        for (let i = 0; i < n; i++) s.push(p.add(i * 8).readU64());
        log('[sel15] scalars=' + n + ' handle=' + p.readS64().toString() + ' (' + hex(s[0]) + ')' +
            ' s1=' + hex(s[1]) + ' s2=' + hex(s[2]) + (n > 11 ? ' options=' + hex(s[11]) : ' options=(none)'));
        log('[sel15]   old    : ' + pair(s[3], s[4]));
        log('[sel15]   new    : ' + pair(s[5], s[6]));
        log('[sel15]   blob   : ' + pair(s[7], s[8]));
        log('[sel15]   pair 4 : ' + pair(s[9], s[10]));
        log('[sel15]   structIn=' + (args[4].isNull() ? 'NULL' : 'set') + ' len=' + args[5].toInt32());
        if (raw === null) return;
        if (n < 12) { log('[sel15]   modified call: no options word in this call, left untouched'); return; }
        if (raw.length && !big(s[5]) && !big(s[6])) { log('[sel15]   modified call: "new" has no pointer, left untouched'); return; }
        const bytes = raw; raw = null;            // one call only
        this.saved = { p, s };
        p.add(3 * 8).writeU64(uint64(0));
        p.add(4 * 8).writeU64(uint64(0));
        if (bytes.length) {
          this.buf = Memory.alloc(bytes.length);  // kept alive until onLeave
          this.buf.writeByteArray(bytes);
          const ptrFirst = big(s[5]);             // keep the caller's (ptr,len) order
          p.add((ptrFirst ? 5 : 6) * 8).writePointer(this.buf);
          p.add((ptrFirst ? 6 : 5) * 8).writeU64(uint64(bytes.length));
        } else {
          p.add(5 * 8).writeU64(uint64(0));
          p.add(6 * 8).writeU64(uint64(0));
        }
        p.add(11 * 8).writeU64(s[11].and(uint64(4).not()));
        log('[sel15]   modified call: sent old=(0,0) new=' + (bytes.length ? 'raw len=' + bytes.length : '(0,0)') +
            ' options=' + hex(s[11].and(uint64(4).not())));
      },
      onLeave(ret) {
        if (!this.hit) return;
        if (this.saved) {
          for (const i of [3, 4, 5, 6, 11]) this.saved.p.add(i * 8).writeU64(this.saved.s[i]);
        }
        log('[sel15] return ' + hex(ret.toUInt32()) + ' after ' + (Date.now() - this.t0) + ' ms');
      },
    });
    return { frida: Frida.version, hooked: fn.toString(), armed: raw !== null };
  },
};
"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--process", default="keybagd")
    ap.add_argument("--raw-secrets", metavar="PASSCODE", default="",
                    help="send the next selector-15 call with old=(NULL,0), new=PASSCODE bytes, "
                         "options bit 2 cleared (modifies that one call; may really set the passcode)")
    ap.add_argument("--empty-new", action="store_true",
                    help="send the next selector-15 call with old=(NULL,0), new=(NULL,0), "
                         "options bit 2 cleared (modifies that one call)")
    a = ap.parse_args()
    if a.raw_secrets and a.empty_new:
        sys.exit("--raw-secrets and --empty-new are alternatives")
    raw = list(a.raw_secrets.encode("utf-8"))
    armed = bool(raw) or a.empty_new
    if len(raw) > 0x80:
        sys.exit("--raw-secrets: at most 128 bytes")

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
    print(f"[host] {sc.exports_sync.start(armed, raw)}", flush=True)
    if raw:
        print(f"[host] --raw-secrets armed ({len(raw)} bytes): the NEXT change-secret call is modified.", flush=True)
        print("[host] type the SAME passcode in guest Settings.", flush=True)
    elif a.empty_new:
        print("[host] --empty-new armed: the NEXT change-secret call is sent as empty -> empty.", flush=True)
    print("[host] now set a passcode in guest Settings (Ctrl-C to stop)", flush=True)
    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())