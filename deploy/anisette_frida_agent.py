#!/usr/bin/env python3
"""AnisetteRemote as a resident Frida agent (no dylib injection needed).

Why: on this vphone guest, akd is a CS_PLATFORM_BINARY under CS_ENFORCEMENT, so a
dlopen'd dev-signed dylib never gets executable (r-x) pages (the initializer faults
on an r-- page). Frida's own agent *does* run with r-x inside akd, so we re-implement
the AuthKit swizzles from guest/AnisetteRemote.tweak/AnisetteRemote.m directly in the
Frida agent via the ObjC bridge.

Architecture:
  - Host Python mints anisette from the bridge (http://127.0.0.1:6972/v1/get_headers)
    and pushes the snapshot into the agent (host can reach the bridge directly).
  - The agent (inside akd) swizzles AuthKit classes and serves the remote mint,
    disabling Strong Device Identity / BAA so classic Absinthe/anisette is used.

The script stays resident (hooks are NativeCallbacks that must outlive the call) and
re-attaches if akd respawns. Ctrl-C to stop.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import urllib.request

import frida

PUSH_TOKEN = ""   # real phone APNs token (hex), read once at startup

AGENT_BUNDLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_agent.js")

# (JS agent is compiled from deploy/agent-src → deploy/_agent.js)



def fetch_snapshot(bridge_url: str) -> dict | None:
    try:
        with urllib.request.urlopen(bridge_url.rstrip("/") + "/v1/get_headers?fresh=1", timeout=30) as r:
            d = json.loads(r.read().decode())
    except Exception as e:
        print(f"[host] mint fetch failed: {e}", file=sys.stderr)
        return None
    md = d.get("X-Apple-I-MD", "")
    mdm = d.get("X-Apple-I-MD-M", "")
    if not md or not mdm:
        print(f"[host] mint missing MD/MD-M: keys={list(d)}", file=sys.stderr)
        return None
    return {
        "md": md, "mdM": mdm,
        "mdLu": d.get("X-Apple-I-MD-LU", ""),
        "mdRinfo": d.get("X-Apple-I-MD-RINFO") or "17106176",
        "clientInfo": d.get("X-MMe-Client-Info", ""),
        "deviceId": d.get("X-Mme-Device-Id", ""),
        "clientTime": d.get("X-Apple-I-Client-Time", ""),
        "serialNumber": d.get("serialNumber", "") or "",
        "localUserUUID": d.get("localUserUUID", "") or "",
        "pushToken": PUSH_TOKEN,
    }


def on_message(message, _data):
    if message.get("type") == "send":
        p = message.get("payload") or {}
        if p.get("event") == "log":
            print(f"[agent] {p.get('msg')}")
        else:
            print(f"[agent] {p}")
    elif message.get("type") == "error":
        print(f"[agent-error] {message.get('description')}\n{message.get('stack','')}")


def attach_and_run(device, process, bridge_url, stop_evt):
    session = device.attach(process)
    if not os.path.exists(AGENT_BUNDLE):
        raise SystemExit(f"agent bundle missing: {AGENT_BUNDLE} (run: cd deploy/agent-src && npm install && npm run build)")
    with open(AGENT_BUNDLE, "r") as f:
        agent_src = f.read()
    script = session.create_script(agent_src)
    script.on("message", on_message)
    script.load()

    snap = fetch_snapshot(bridge_url)
    if snap:
        mm = snap["mdM"]
        print(f"[host] snapshot MD-M={mm[:14]}… deviceId={snap['deviceId']} clientInfo={snap['clientInfo'][:40]}")
        script.exports_sync.setsnapshot(snap)
    else:
        print("[host] no snapshot yet; installing hooks without data")
        script.exports_sync.install()

    print(f"[host] status: {script.exports_sync.status()}")

    last = time.time()
    while not stop_evt.is_set():
        time.sleep(1.0)
        if time.time() - last >= 10:
            last = time.time()
            s = fetch_snapshot(bridge_url)
            if s:
                try:
                    script.exports_sync.setsnapshot(s)
                    print(f"[host] push MD={s['md'][12:24]}… t={s['clientTime']}", flush=True)
                except Exception as e:
                    print(f"[host] push failed (akd gone?): {e}")
                    break
    try:
        session.detach()
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--process", default="akd")
    ap.add_argument("--bridge", default="http://127.0.0.1:6972")
    ap.add_argument("--phone", default="", help="real phone frida-server host:port (for its APNs push token)")
    args = ap.parse_args()

    global PUSH_TOKEN
    if args.phone:
        try:
            from phone_push_token import read_token
            r = read_token(args.phone)
            PUSH_TOKEN = r.get("token") or ""
            if PUSH_TOKEN:
                print(f"[host] phone push token: len={len(PUSH_TOKEN)} {PUSH_TOKEN[:8]}…", flush=True)
            else:
                print(f"[host] phone push token NOT available: {r}", flush=True)
        except Exception as e:
            print(f"[host] phone push token read failed: {e}", flush=True)

    device = frida.get_device_manager().add_remote_device(args.host)
    stop = threading.Event()
    print(f"[host] resident agent → {args.host}/{args.process}, bridge {args.bridge}. Ctrl-C to stop.")
    try:
        while not stop.is_set():
            try:
                procs = device.enumerate_processes()
            except Exception as e:
                # frida-server blip/respawn: re-add remote device and retry,
                # never let the resident agent exit.
                print(f"[host] device error: {e}; reconnecting…", flush=True)
                time.sleep(1.5)
                try:
                    device = frida.get_device_manager().add_remote_device(args.host)
                except Exception as e2:
                    print(f"[host] reconnect failed: {e2}", flush=True)
                continue
            if not any(p.name == args.process for p in procs):
                print(f"[host] waiting for {args.process}…", flush=True)
                time.sleep(1.0)
                continue
            try:
                attach_and_run(device, args.process, args.bridge, stop)
            except Exception as e:
                print(f"[host] attach/run error: {e}; retrying…", flush=True)
                time.sleep(1.5)
    except KeyboardInterrupt:
        stop.set()
        print("\n[host] stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
