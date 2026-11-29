#!/usr/bin/env python3
"""Read-only tracer for the post-login iCloud service daemons on the guest.

Attaches to several processes at once, injects the trace agent into each, and
prints tagged network + NSError activity. Keep this running while you sign in,
alongside run_agent.sh (which drives akd auth in a separate session).

  ./deploy/trace_services.sh                    # default procs on the guest
  ./deploy/trace_services.sh --procs accountsd,cloudd
"""
from __future__ import annotations
import argparse, os, sys, threading, time
import frida

BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_trace.js")
DEFAULT = "accountsd,cloudd,apsd,identityservicesd"


def on_message(proc):
    def _cb(message, _data):
        if message.get("type") == "send":
            p = message.get("payload") or {}
            if p.get("event") == "log":
                print(f"{p.get('msg')}", flush=True)
            else:
                print(f"[{proc}] {p}", flush=True)
        elif message.get("type") == "error":
            print(f"[{proc}][agent-error] {message.get('description')}", flush=True)
    return _cb


def attach_loop(device, proc, src, stop):
    while not stop.is_set():
        try:
            if not any(p.name == proc for p in device.enumerate_processes()):
                time.sleep(1.0); continue
            session = device.attach(proc)
            session.on("detached", lambda reason, crash=None, pr=proc:
                       print(f"[{pr}] detached: {reason}", flush=True))
            script = session.create_script(src)
            script.on("message", on_message(proc))
            script.load()
            script.exports_sync.start(proc)
            print(f"[{proc}] attached + tracing", flush=True)
            while not stop.is_set():
                time.sleep(0.5)
            try: session.detach()
            except Exception: pass
            return
        except Exception as e:
            print(f"[{proc}] attach failed: {e}; retry…", flush=True)
            time.sleep(2.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--procs", default=DEFAULT)
    a = ap.parse_args()
    if not os.path.exists(BUNDLE):
        raise SystemExit(f"bundle missing: {BUNDLE} (build via trace_services.sh)")
    src = open(BUNDLE).read()
    device = frida.get_device_manager().add_remote_device(a.host)
    procs = [p.strip() for p in a.procs.split(",") if p.strip()]
    print(f"[trace] host={a.host} procs={procs}. Ctrl-C to stop.", flush=True)
    stop = threading.Event()
    threads = [threading.Thread(target=attach_loop, args=(device, p, src, stop), daemon=True) for p in procs]
    for t in threads: t.start()
    try:
        while True: time.sleep(1.0)
    except KeyboardInterrupt:
        stop.set(); print("\n[trace] stopping…", flush=True); time.sleep(1.0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
