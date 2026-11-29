#!/usr/bin/env python3
"""A/B dlopen test from *inside* akd (bypasses RootHide dual-view).

For each dylib given, this:
  1. bounces akd (launchctl kickstart over ssh)
  2. attaches Frida
  3. writes the bytes into akd's own filesystem namespace via open/write syscalls
     (RootHide hides SSH-copied files from akd, so we must write in-process)
  4. installs tripwires on abort/exit/_exit/kill/objc_exception_throw and a native
     exception handler, so we learn *why* akd dies instead of just "it died"
  5. dlopen(RTLD_NOW) on a fresh pthread so the Frida JS thread is never blocked by
     constructors, then polls for the module and for the dlopen handle/dlerror
  6. reports handle, dlerror, tripwire hits, and whether akd is still alive

Usage:
  ab_dlopen_test.py --host 192.168.64.10:27042 \
      stub=/tmp/ar_stub.dylib baa=/tmp/AnisetteRemote.dylib
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time

import frida

JS = r"""
'use strict';
var DEST = null, FORCE = true;
var chunks = [], total = 0, expect = 0;
var tripwires = [];

function resolve(n) {
  if (typeof Module.getGlobalExportByName === 'function') {
    try { var a = Module.getGlobalExportByName(n); if (a) return a; } catch (e) {}
  }
  return Module.findExportByName(null, n) ||
         Module.findExportByName('libsystem_c.dylib', n) ||
         Module.findExportByName('libsystem_kernel.dylib', n) ||
         Module.findExportByName('libdyld.dylib', n);
}

function trip(name, addr, onEnter) {
  if (!addr) return;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) {
        var info = onEnter ? onEnter(args) : '';
        tripwires.push(name + (info ? (' ' + info) : ''));
        send({ event: 'trip', name: name, info: info, bt:
          Thread.backtrace(this.context, Backtracer.ACCURATE)
            .slice(0, 8).map(DebugSymbol.fromAddress).map(String) });
      }
    });
  } catch (e) {}
}

function armTripwires() {
  trip('abort', resolve('abort'));
  trip('exit', resolve('exit'), function (a) { return 'code=' + a[0].toInt32(); });
  trip('_exit', resolve('_exit'), function (a) { return 'code=' + a[0].toInt32(); });
  trip('__exit', resolve('__exit'), function (a) { return 'code=' + a[0].toInt32(); });
  trip('kill', resolve('kill'), function (a) { return 'pid=' + a[0].toInt32() + ' sig=' + a[1].toInt32(); });
  trip('__assert_rtn', resolve('__assert_rtn'));
  trip('objc_exception_throw', resolve('objc_exception_throw'), function (a) {
    try {
      var ObjC_ = (typeof ObjC !== 'undefined' && ObjC.available) ? ObjC : null;
      if (ObjC_) { var o = new ObjC_.Object(a[0]); return String(o); }
    } catch (e) {}
    return '';
  });
  trip('__cxa_throw', resolve('__cxa_throw'));
  Process.setExceptionHandler(function (details) {
    tripwires.push('EXC ' + details.type + ' @' + details.address);
    send({ event: 'exception', type: details.type, address: '' + details.address,
      bt: (details.nativeContext ?
        Thread.backtrace(details.context, Backtracer.ACCURATE).slice(0, 10)
          .map(DebugSymbol.fromAddress).map(String) : []) });
    return false; // let it propagate
  });
}

function writeBytes(path, bytes) {
  var openFn = new NativeFunction(resolve('open'), 'int', ['pointer', 'int', 'int']);
  var writeFn = new NativeFunction(resolve('write'), 'int', ['int', 'pointer', 'int']);
  var closeFn = new NativeFunction(resolve('close'), 'int', ['int']);
  var unlinkFn = new NativeFunction(resolve('unlink'), 'int', ['pointer']);
  var fchmodFn = new NativeFunction(resolve('fchmod'), 'int', ['int', 'int']);
  var p = Memory.allocUtf8String(path);
  unlinkFn(p);
  var fd = openFn(p, 0x601, 0x1ed); // O_CREAT|O_TRUNC|O_WRONLY, 0755
  if (fd < 0) throw new Error('open failed fd=' + fd);
  var CH = 4096;
  for (var off = 0; off < bytes.length; off += CH) {
    var n = Math.min(CH, bytes.length - off);
    var buf = Memory.alloc(n);
    for (var i = 0; i < n; i++) buf.add(i).writeU8(bytes[off + i]);
    if (writeFn(fd, buf, n) !== n) { closeFn(fd); throw new Error('short write'); }
  }
  fchmodFn(fd, 0x1ed);
  closeFn(fd);
}

function concat() {
  var out = new Uint8Array(total), o = 0;
  for (var i = 0; i < chunks.length; i++) { out.set(chunks[i], o); o += chunks[i].length; }
  return out;
}

function dlopenAsync(path) {
  var pthreadCreate = new NativeFunction(resolve('pthread_create'), 'int', ['pointer', 'pointer', 'pointer', 'pointer']);
  var pthreadDetach = new NativeFunction(resolve('pthread_detach'), 'int', ['pointer']);
  var dlopen = new NativeFunction(resolve('dlopen'), 'pointer', ['pointer', 'int']);
  var dlerror = new NativeFunction(resolve('dlerror'), 'pointer', []);
  var pathBuf = Memory.allocUtf8String(path);
  var resultPtr = Memory.alloc(Process.pointerSize); resultPtr.writePointer(ptr(0));
  var errPtr = Memory.alloc(256); errPtr.writeU8(0);
  var doneFlag = Memory.alloc(4); doneFlag.writeU32(0);

  var cb = new NativeCallback(function () {
    try {
      var h = dlopen(pathBuf, 2); // RTLD_NOW
      resultPtr.writePointer(h);
      if (h.isNull()) {
        var ep = dlerror();
        if (!ep.isNull()) { var s = ep.readUtf8String(); errPtr.writeUtf8String(s ? s.substr(0, 250) : ''); }
      }
    } catch (e) {
      try { errPtr.writeUtf8String(('' + e).substr(0, 250)); } catch (e2) {}
    }
    doneFlag.writeU32(1);
    return ptr(0);
  }, 'pointer', ['pointer']);

  var tid = Memory.alloc(Process.pointerSize);
  var rc = pthreadCreate(tid, ptr(0), cb, ptr(0));
  if (rc !== 0) throw new Error('pthread_create rc=' + rc);
  pthreadDetach(tid.readPointer());

  var waited = 0;
  while (doneFlag.readU32() === 0 && waited < 10000) { Thread.sleep(0.05); waited += 50; }
  return {
    handle: resultPtr.readPointer().toString(),
    dlerror: errPtr.readUtf8String(),
    timedOut: doneFlag.readU32() === 0,
    waitedMs: waited,
    cb: cb  // keep ref alive
  };
}

function findLoadedMod() {
  var mods = Process.enumerateModules();
  var needle = DEST.split('/').pop();
  for (var i = 0; i < mods.length; i++)
    if (mods[i].path.indexOf(needle) >= 0) return mods[i];
  return null;
}

function modRanges(mod) {
  var out = [];
  try {
    var ranges = Process.enumerateRanges('---');
    var lo = mod.base, hi = mod.base.add(mod.size);
    for (var i = 0; i < ranges.length; i++) {
      var r = ranges[i];
      if (r.base.compare(lo) >= 0 && r.base.compare(hi) < 0)
        out.push({ base: r.base.toString(), size: r.size, prot: r.protection });
      if (out.length >= 10) break;
    }
  } catch (e) { out.push({ err: '' + e }); }
  return out;
}

function run() {
  try {
    armTripwires();
    if (total !== expect) { send({ event: 'done', result: { ok: false, error: 'size ' + total + '/' + expect } }); return; }
    var bytes = concat();
    var magic = (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)) >>> 0;
    send({ event: 'log', msg: 'write ' + bytes.length + 'b magic=0x' + magic.toString(16) + ' -> ' + DEST });
    writeBytes(DEST, bytes);
    var r = dlopenAsync(DEST);
    var mod = null;
    for (var t = 0; t < 30; t++) { mod = findLoadedMod(); if (mod) break; Thread.sleep(0.1); }
    var ranges = mod ? modRanges(mod) : [];
    send({ event: 'done', result: {
      ok: (!!mod || (r.handle !== '0x0' && !r.timedOut)),
      loadedPath: mod ? mod.path : null, modBase: mod ? mod.base.toString() : null,
      ranges: ranges, handle: r.handle, dlerror: r.dlerror,
      timedOut: r.timedOut, waitedMs: r.waitedMs, tripwires: tripwires } });
  } catch (e) {
    send({ event: 'done', result: { ok: false, error: '' + e, stack: e.stack, tripwires: tripwires } });
  }
}

recv('meta', function (m) {
  DEST = m.dest; expect = m.expect; FORCE = !!m.force; chunks = []; total = 0;
  send({ event: 'log', msg: 'expect=' + expect + ' dest=' + DEST });
  recv('chunk', onChunk);
});
function onChunk(message, data) {
  if (!data) { send({ event: 'done', result: { ok: false, error: 'empty chunk' } }); return; }
  var u8 = new Uint8Array(data);
  chunks.push(u8); total += u8.length;
  if (total >= expect) run(); else recv('chunk', onChunk);
}
"""


def ssh(host_ip, cmd):
    return subprocess.run(
        ["sshpass", "-p", "alpine", "ssh", "-o", "StrictHostKeyChecking=no",
         "-o", "UserKnownHostsFile=/dev/null", "-o", "PreferredAuthentications=password",
         "-o", "PubkeyAuthentication=no", "-o", "ConnectTimeout=5", "-p", "22",
         f"root@{host_ip}", cmd],
        capture_output=True, text=True)


def bounce(dev, host_ip):
    ssh(host_ip, "launchctl kickstart -k system/com.apple.akd >/dev/null 2>&1 || killall -9 akd 2>/dev/null; sleep 1")
    for _ in range(60):
        if any(p.name == "akd" for p in dev.enumerate_processes()):
            return True
        time.sleep(0.25)
    return False


def test_one(dev, host_ip, label, dylib_path, dest):
    data = open(dylib_path, "rb").read()
    print(f"\n===== {label}: {dylib_path} ({len(data)}b) -> {dest} =====")
    if not bounce(dev, host_ip):
        print("  [!] no akd after bounce"); return {"label": label, "ok": False, "error": "no akd"}
    akd_pid_before = next((p.pid for p in dev.enumerate_processes() if p.name == "akd"), None)
    print(f"  akd pid before = {akd_pid_before}")
    try:
        session = dev.attach("akd")
    except Exception as e:
        print(f"  [!] attach failed: {e}"); return {"label": label, "ok": False, "error": f"attach {e}"}

    result_box, done = {}, {"v": False}

    def on_msg(m, _d):
        if m.get("type") == "send":
            p = m.get("payload") or {}
            ev = p.get("event")
            if ev == "done":
                result_box["result"] = p.get("result"); done["v"] = True
            elif ev == "trip":
                print(f"  [TRIP] {p.get('name')} {p.get('info','')}")
                for b in (p.get("bt") or [])[:5]:
                    print(f"        {b}")
            elif ev == "exception":
                print(f"  [EXC] {p.get('type')} @ {p.get('address')}")
                for b in (p.get("bt") or [])[:6]:
                    print(f"        {b}")
            elif ev == "log":
                print(f"  [log] {p.get('msg')}")
        elif m.get("type") == "error":
            print(f"  [frida-error] {m.get('description')}")
            result_box["result"] = {"ok": False, "error": m.get("description")}; done["v"] = True

    script = session.create_script(JS)
    script.on("message", on_msg)
    script.load()
    script.post({"type": "meta", "dest": dest, "expect": len(data), "force": True})
    time.sleep(0.05)
    CS = 48 * 1024
    for i in range(0, len(data), CS):
        script.post({"type": "chunk"}, data[i:i + CS])

    t0 = time.time()
    while not done["v"] and time.time() - t0 < 25:
        time.sleep(0.05)

    time.sleep(0.4)
    akd_alive = any(p.name == "akd" for p in dev.enumerate_processes())
    akd_pid_after = next((p.pid for p in dev.enumerate_processes() if p.name == "akd"), None)
    res = result_box.get("result") or {"ok": False, "error": "timeout(no done)"}
    res["label"] = label
    res["akd_alive"] = akd_alive
    res["akd_respawned"] = (akd_pid_after != akd_pid_before)
    print(f"  result: ok={res.get('ok')} handle={res.get('handle')} "
          f"dlerror={res.get('dlerror')!r} timedOut={res.get('timedOut')} "
          f"loaded={res.get('loadedPath')}")
    print(f"  tripwires: {res.get('tripwires')}")
    for rg in (res.get("ranges") or []):
        print(f"    range {rg.get('base')} size={rg.get('size')} prot={rg.get('prot')} {rg.get('err','')}")
    print(f"  akd_alive={akd_alive} akd_respawned={res['akd_respawned']} "
          f"(pid {akd_pid_before}->{akd_pid_after})")
    try:
        script.unload(); session.detach()
    except Exception:
        pass
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--dest", default="/var/mobile/Library/Caches/ab_probe.bin")
    ap.add_argument("variants", nargs="+", help="label=path ...")
    args = ap.parse_args()
    host_ip = args.host.split(":")[0]

    dev = frida.get_device_manager().add_remote_device(args.host)
    time.sleep(0.2)

    summary = []
    for v in args.variants:
        label, _, path = v.partition("=")
        if not path:
            print(f"skip malformed variant {v!r}"); continue
        # unique dest per variant so a stale mapping of a prior one can't shadow it
        dest = f"/var/mobile/Library/Caches/ab_{label}.bin"
        summary.append(test_one(dev, host_ip, label, path, dest))

    print("\n================ SUMMARY ================")
    for r in summary:
        verdict = ("LOADED" if r.get("ok") else
                   ("KILLED-AKD" if not r.get("akd_alive") else "FAILED"))
        print(f"  {r.get('label'):14} {verdict:11} "
              f"alive={r.get('akd_alive')} dlerror={r.get('dlerror')!r} "
              f"trip={r.get('tripwires')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
