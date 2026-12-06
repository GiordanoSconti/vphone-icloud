#!/usr/bin/env python3
"""Read-only activity log of guest fairplayd: when it calls a kernel driver and
when it receives a Mach message. Numbers and sizes only, no contents.

Run it next to ams_anisette_trace.py during one store sign-in and compare the
timestamps (both are stamped by this Mac): if fairplayd works at the moment
accountsd calls -[AMSMescalFairPlay exchangeData:error:], the SAP message comes
from fairplayd and the kernel FairPlay driver, not from accountsd alone.

  fairplayd_activity.py --host 192.168.64.10:27042 --process fairplayd.H2 --out deploy/diag/fairplayd_activity.log
"""
from __future__ import annotations
import argparse, datetime, sys, time
import frida

JS = r"""
function log(s) { send(s); }
let lines = 0;
function out(s) { if (lines++ < 400) log(s); else if (lines === 401) log('... further lines suppressed'); }
let hooks = 0;
function exp(n) { try { return Module.getGlobalExportByName(n); } catch (e) { return null; } }

// IOKit calls: selector and sizes.
[['IOConnectCallMethod', (a) => 'sel=' + a[1].toInt32() + ' scalarIn=' + a[3].toInt32() + ' structIn=' + a[5].toInt32()],
 ['IOConnectCallStructMethod', (a) => 'sel=' + a[1].toInt32() + ' structIn=' + a[3].toInt32()],
 ['IOConnectCallScalarMethod', (a) => 'sel=' + a[1].toInt32() + ' scalarIn=' + a[3].toInt32()],
 ['IOConnectCallAsyncMethod', (a) => 'sel=' + a[1].toInt32()],
 ['IOServiceOpen', (a) => 'type=' + a[2].toInt32()],
 ['IOServiceClose', (a) => '']].forEach(([name, fmt]) => {
  const p = exp(name); if (!p) return;
  try {
    Interceptor.attach(p, {
      onEnter(a) { this.s = fmt(a); },
      onLeave(rv) { out('driver ' + name + ' ' + this.s + ' -> ' + (rv.toInt32() >>> 0).toString(16)); }
    });
    hooks++;
  } catch (e) {}
});

// Received Mach messages: id and size from the header.
function hdr(buf) {
  try { return 'id=' + buf.add(20).readS32() + ' size=' + buf.add(4).readU32(); } catch (e) { return '?'; }
}
const mmo = exp('mach_msg_overwrite');
if (mmo) {
  try {
    Interceptor.attach(mmo, {
      onEnter(a) { this.rcv = (a[1].toInt32() & 2) !== 0; this.buf = a[7].isNull() ? a[0] : a[7]; },
      onLeave(rv) { if (this.rcv && rv.toInt32() === 0) out('mach rcv ' + hdr(this.buf)); }
    });
    hooks++;
  } catch (e) {}
}
const mm2 = exp('mach_msg2_internal');
if (mm2) {
  try {
    Interceptor.attach(mm2, {
      onEnter(a) { this.buf = a[0]; this.rcv = (a[1].and(2).toInt32()) !== 0; },
      onLeave(rv) { if (this.rcv && rv.toInt32() === 0) out('mach2 rcv ' + hdr(this.buf)); }
    });
    hooks++;
  } catch (e) {}
}
rpc.exports = { info() { return { frida: Frida.version, hooks }; } };
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="fairplayd.H2")
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    out = open(a.out, "a", buffering=1) if a.out else None

    def emit(line: str) -> None:
        line = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3] + " " + line
        print(line, flush=True)
        if out:
            out.write(line + "\n")

    def on_message(msg, _data):
        emit(str(msg["payload"]) if msg.get("type") == "send" else "[script] " + str(msg.get("description") or msg))

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    s.on("detached", lambda reason, *_: emit(f"[detached] {reason}"))
    sc = s.create_script(JS)
    sc.on("message", on_message)
    sc.load()
    i = sc.exports_sync.info()
    emit(f"[fp-activity] {a.host}/{a.process} frida={i['frida']} hooks={i['hooks']} - Ctrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            s.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
