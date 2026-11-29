#!/usr/bin/env python3
"""Attach to a guest daemon *at launch* via spawn gating (for daemons such as
accountsd where a normal attach times out). Every other spawned process is
resumed immediately; gating is always disabled on exit.

  catch_spawn.py --process accountsd --bundle deploy/_trace.js
  # then, in the guest (SSH):  killall -9 accountsd   (launchd respawns it)
"""
from __future__ import annotations
import argparse, atexit, os, sys, threading, time
import frida


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--process", default="accountsd")
    ap.add_argument("--bundle", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "_trace.js"))
    ap.add_argument("--start-arg", default="", help="argument passed to rpc start() (default: process name)")
    a = ap.parse_args()
    src = open(a.bundle).read()
    dev = frida.get_device_manager().add_remote_device(a.host)
    caught = threading.Event()
    sessions = []

    def resume(pid):
        try:
            dev.resume(pid)
        except Exception as e:
            print(f"[spawn] resume {pid} failed: {e}", flush=True)

    def handle_target(spawn):
        pid = spawn.pid
        print(f"[spawn] caught {a.process} pid={pid} ({spawn.identifier})", flush=True)
        try:
            s = dev.attach(pid)
            s.on("detached", lambda reason, crash=None: print(f"[{a.process}] detached: {reason}", flush=True))
            sc = s.create_script(src)

            def on_msg(m, d):
                if m.get("type") == "send":
                    p = m.get("payload") or {}
                    print(p.get("msg") if p.get("event") == "log" else f"[{a.process}] {p}", flush=True)
                elif m.get("type") == "error":
                    print(f"[{a.process}][agent-error] {m.get('description')}", flush=True)
            sc.on("message", on_msg)
            sc.load()
            try:
                sc.exports_sync.start(a.start_arg or a.process)
            except Exception as e:
                print(f"[spawn] start() not available/failed: {e}", flush=True)
            sessions.append((s, sc))
            print(f"[spawn] {a.process} attached + agent loaded", flush=True)
        except Exception as e:
            print(f"[spawn] attach failed: {e}", flush=True)
        finally:
            resume(pid)
            caught.set()

    def on_spawn(spawn):
        name = os.path.basename(spawn.identifier or "")
        print(f"[spawn] event pid={spawn.pid} id={spawn.identifier}", flush=True)
        ident = spawn.identifier or ""
        is_target = (name == a.process or ident == a.process or ident.endswith("." + a.process))
        if is_target and not caught.is_set():
            threading.Thread(target=handle_target, args=(spawn,), daemon=True).start()
        else:
            threading.Thread(target=resume, args=(spawn.pid,), daemon=True).start()

    def cleanup():
        try:
            dev.disable_spawn_gating()
        except Exception:
            pass
        try:
            for sp in dev.enumerate_pending_spawn():
                resume(sp.pid)
        except Exception:
            pass
        print("[spawn] gating disabled", flush=True)
    atexit.register(cleanup)

    dev.on("spawn-added", on_spawn)
    dev.enable_spawn_gating()
    for sp in dev.enumerate_pending_spawn():
        on_spawn(sp)
    print(f"[spawn] gating ON — ora riavvia {a.process} nel guest (killall -9 {a.process})", flush=True)

    try:
        while not caught.is_set():
            time.sleep(0.2)
        dev.disable_spawn_gating()
        print("[spawn] gating OFF (target caught). Ctrl-C per staccare.", flush=True)
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
