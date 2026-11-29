#!/usr/bin/env python3
"""Read-only probe of akd's APNs push token (guest or real phone).

  push_probe.py --host 192.168.64.10:27042      # vphone guest
  push_probe.py --usb                           # real iPhone over USB
  push_probe.py --host <phone-ip>:27042         # real iPhone over network

Token values are printed redacted (length + first 8 chars) unless --show.
"""
from __future__ import annotations
import argparse, json, os, sys
import frida

BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_push_probe.js")


def redact(v, show):
    if not isinstance(v, str) or show:
        return v
    kind, _, rest = v.partition(":")
    if kind == "str":
        return f"str len={len(rest)} {rest[:8]}…" if rest else "str <empty>"
    if kind == "data":
        n, _, hx = rest.partition(":")
        return f"data len={n} {hx[:8]}…"
    return v


def main():
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--host")
    g.add_argument("--usb", action="store_true")
    ap.add_argument("--process", default="akd")
    ap.add_argument("--show", action="store_true", help="print full token values")
    a = ap.parse_args()

    dev = frida.get_usb_device(timeout=10) if a.usb else frida.get_device_manager().add_remote_device(a.host)
    print(f"[probe] device: {dev.name} ({dev.id})")
    print(f"[probe] client frida {frida.__version__}")
    session = dev.attach(a.process)
    session.on("detached", lambda reason, crash=None: print(f"[probe] session detached: {reason} crash={crash}"))
    # Step 1: trivial script — proves the remote runtime accepts scripts at all.
    tiny = session.create_script("rpc.exports = { v() { return Frida.version + ' / ' + Process.arch + ' / pid ' + Process.id; } };")
    tiny.load()
    print(f"[probe] remote runtime: {tiny.exports_sync.v()}")
    tiny.unload()
    # Step 2: the real probe bundle (ObjC bridge).
    src = open(BUNDLE).read()
    print(f"[probe] loading bundle ({len(src)} bytes)…")
    script = session.create_script(src)
    script.on("message", lambda m, d: print(f"[probe] msg: {m}"))
    script.load()
    print("[probe] surface:")
    for c in script.exports_sync.surface():
        print(f"  {c['cls']}: {', '.join(c['methods'])}")
    print("[probe] tokens:")
    for k, v in script.exports_sync.tokens().items():
        print(f"  {k} = {redact(v, a.show)}")
    session.detach()


if __name__ == "__main__":
    sys.exit(main())
