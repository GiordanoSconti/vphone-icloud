#!/usr/bin/env python3
"""Write AnisetteRemote from inside target (bypasses RootHide), dlopen in a native thread."""
from __future__ import annotations

import argparse
import sys
import threading
import time

import frida

INSTALL_JS = r"""
'use strict';

var DEST = '/var/mobile/Library/Caches/AnisetteRemote.bin';
var CONFIG = '/var/mobile/Library/Caches/anisette_remote_cfg.plist';
var FORCE = false;
var chunks = [];
var total = 0;
var expect = 0;

function resolve(name) {
  if (typeof Module.getGlobalExportByName === 'function') {
    try {
      var a = Module.getGlobalExportByName(name);
      if (a) return a;
    } catch (e) {}
  }
  return Module.findExportByName(null, name) || Module.findExportByName('libsystem_c.dylib', name) ||
         Module.findExportByName('libsystem_pthread.dylib', name) ||
         Module.findExportByName('libdyld.dylib', name);
}

function alreadyLoaded() {
  var mods = Process.enumerateModules();
  for (var i = 0; i < mods.length; i++) {
    // Prefer the explicit AnisetteRemote.bin / AnisetteRemote.dylib names.
    if (/AnisetteRemote/i.test(mods[i].name + mods[i].path)) {
      return mods[i].path;
    }
  }
  for (var j = 0; j < mods.length; j++) {
    if (/akd_authsupport/i.test(mods[j].name + mods[j].path)) {
      return mods[j].path;
    }
  }
  return null;
}

function loadedAnisetteRemote() {
  var mods = Process.enumerateModules();
  for (var i = 0; i < mods.length; i++) {
    if (/AnisetteRemote\.(bin|dylib)/i.test(mods[i].path) ||
        /\/AnisetteRemote\.bin$/i.test(mods[i].path)) {
      return mods[i].path;
    }
  }
  return null;
}

function writeViaSyscalls(dest, bytes) {
  var openFn = new NativeFunction(resolve('open'), 'int', ['pointer', 'int', 'int']);
  var writeFn = new NativeFunction(resolve('write'), 'int', ['int', 'pointer', 'int']);
  var closeFn = new NativeFunction(resolve('close'), 'int', ['int']);
  var unlinkPtr = resolve('unlink');
  var unlinkFn = unlinkPtr ? new NativeFunction(unlinkPtr, 'int', ['pointer']) : null;
  var fchmodPtr = resolve('fchmod');
  var fchmodFn = fchmodPtr ? new NativeFunction(fchmodPtr, 'int', ['int', 'int']) : null;
  var pathPtr = Memory.allocUtf8String(dest);
  if (unlinkFn) unlinkFn(pathPtr);
  var fd = openFn(pathPtr, 0x601, 0x1ed);
  if (fd < 0) throw new Error('open failed fd=' + fd + ' for ' + dest);
  var CHUNK = 4096;
  for (var off = 0; off < bytes.length; off += CHUNK) {
    var n = Math.min(CHUNK, bytes.length - off);
    var buf = Memory.alloc(n);
    for (var i = 0; i < n; i++) buf.add(i).writeU8(bytes[off + i]);
    var w = writeFn(fd, buf, n);
    if (w !== n) { closeFn(fd); throw new Error('write short'); }
  }
  if (fchmodFn) fchmodFn(fd, 0x1ed);
  closeFn(fd);
}

function concatChunks() {
  var out = new Uint8Array(total);
  var o = 0;
  for (var i = 0; i < chunks.length; i++) {
    out.set(chunks[i], o);
    o += chunks[i].length;
  }
  return out;
}

function dlopenAsync(path) {
  // Run dlopen on a pthread so Frida's JS thread is not blocked by constructors.
  var pthreadCreate = new NativeFunction(resolve('pthread_create'), 'int', ['pointer', 'pointer', 'pointer', 'pointer']);
  var pthreadDetach = new NativeFunction(resolve('pthread_detach'), 'int', ['pointer']);
  var dlopen = new NativeFunction(resolve('dlopen'), 'pointer', ['pointer', 'int']);

  var pathBuf = Memory.allocUtf8String(path);
  var resultPtr = Memory.alloc(Process.pointerSize);
  resultPtr.writePointer(ptr(0));
  var doneFlag = Memory.alloc(4);
  doneFlag.writeU32(0);

  var trampoline = new NativeCallback(function (arg) {
    try {
      // RTLD_NOW = 2 — may be slower but surfaces missing symbols
      var h = dlopen(pathBuf, 2);
      resultPtr.writePointer(h);
    } catch (e) {
      resultPtr.writePointer(ptr(0));
    }
    doneFlag.writeU32(1);
    return ptr(0);
  }, 'pointer', ['pointer']);

  var tid = Memory.alloc(Process.pointerSize);
  var rc = pthreadCreate(tid, ptr(0), trampoline, ptr(0));
  if (rc !== 0) throw new Error('pthread_create rc=' + rc);
  pthreadDetach(tid.readPointer());

  var waited = 0;
  while (doneFlag.readU32() === 0 && waited < 8000) {
    Thread.sleep(0.05);
    waited += 50;
  }
  var handle = resultPtr.readPointer();
  var timedOut = doneFlag.readU32() === 0;
  return { handle: handle, timedOut: timedOut, waitedMs: waited };
}

function doInstall() {
  try {
    var existingRemote = loadedAnisetteRemote();
    if (existingRemote && !FORCE) {
      send({ event: 'done', result: { ok: true, already: true, path: existingRemote } });
      return;
    }
    var stale = alreadyLoaded();
    if (stale && !FORCE && /akd_authsupport/i.test(stale)) {
      // Old blob may be mapped; still install AnisetteRemote.bin alongside it.
      send({ event: 'log', msg: 'stale mapped: ' + stale + ' — installing fresh AnisetteRemote.bin' });
    } else if (stale && !FORCE) {
      send({ event: 'done', result: { ok: true, already: true, path: stale } });
      return;
    }
    if (total !== expect) {
      send({ event: 'done', result: { ok: false, error: 'size mismatch got=' + total + ' expect=' + expect } });
      return;
    }
    var bytes = concatChunks();
    var magic = (bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24)) >>> 0;
    send({ event: 'log', msg: 'magic=0x' + magic.toString(16) + ' n=' + bytes.length + ' force=' + FORCE });

    writeViaSyscalls(DEST, bytes);

    // Ensure bridge URL + strong-DI pref visible to akd (RootHide hides jb-written plists)
    var plist = '<?xml version="1.0" encoding="UTF-8"?>\n' +
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
      '<plist version="1.0"><dict>' +
      '<key>bridgeURL</key><string>http://127.0.0.1:6972</string>' +
      '<key>disableStrongDeviceIdentity</key><true/>' +
      '</dict></plist>\n';
    var plistBytes = [];
    for (var i = 0; i < plist.length; i++) plistBytes.push(plist.charCodeAt(i) & 0xff);
    writeViaSyscalls('/var/mobile/Library/Caches/com.vphone.anisette-remote.plist', new Uint8Array(plistBytes));
    try {
      writeViaSyscalls('/Library/Preferences/com.vphone.anisette-remote.plist', new Uint8Array(plistBytes));
    } catch (e) {
      send({ event: 'log', msg: 'prefs write skip: ' + e });
    }

    var r = dlopenAsync(DEST);
    send({ event: 'log', msg: 'dlopen handle=' + r.handle + ' timedOut=' + r.timedOut + ' waited=' + r.waitedMs });

    // Poll for module even if dlopen thread still in constructors
    var path = null;
    for (var t = 0; t < 40; t++) {
      path = loadedAnisetteRemote() || alreadyLoaded();
      if (path && /AnisetteRemote/i.test(path)) break;
      path = null;
      Thread.sleep(0.1);
    }

    if (path || (!r.handle.isNull() && !r.timedOut)) {
      send({ event: 'done', result: { ok: true, path: path || DEST, handle: r.handle.toString(), timedOut: r.timedOut } });
    } else {
      var dlerrorPtr = resolve('dlerror');
      var err = 'dlopen failed';
      if (dlerrorPtr) {
        var dlerror = new NativeFunction(dlerrorPtr, 'pointer', []);
        var ep = dlerror();
        if (!ep.isNull()) err = ep.readUtf8String();
      }
      send({ event: 'done', result: { ok: false, error: err, timedOut: r.timedOut, handle: r.handle.toString() } });
    }
  } catch (e) {
    send({ event: 'done', result: { ok: false, error: '' + e, stack: e.stack } });
  }
}

recv('meta', function (message) {
  expect = message.expect;
  FORCE = !!message.force;
  chunks = [];
  total = 0;
  send({ event: 'log', msg: 'expect=' + expect + ' force=' + FORCE });
  recv('chunk', onChunk);
});

function onChunk(message, data) {
  if (!data) {
    send({ event: 'done', result: { ok: false, error: 'empty chunk' } });
    return;
  }
  var u8 = new Uint8Array(data);
  chunks.push(u8);
  total += u8.length;
  if (total >= expect) doInstall();
  else recv('chunk', onChunk);
}
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="192.168.64.10:27042")
    ap.add_argument("--process", default="akd")
    ap.add_argument("--dylib", default="/tmp/AnisetteRemote.dylib")
    ap.add_argument("--force", action="store_true",
                    help="Rewrite + dlopen even if a prior Anisette/authsupport module is mapped")
    args = ap.parse_args()

    data = open(args.dylib, "rb").read()
    print(f"[*] dylib {args.dylib} ({len(data)} bytes) → {args.host}/{args.process} force={args.force}")

    done = threading.Event()
    result_box: dict = {}

    device = frida.get_device_manager().add_remote_device(args.host)
    time.sleep(0.2)
    session = device.attach(args.process)
    script = session.create_script(INSTALL_JS)

    def on_msg(message, _data):
        print("[frida]", message)
        if message.get("type") == "send" and (message.get("payload") or {}).get("event") == "done":
            result_box["result"] = message["payload"].get("result")
            done.set()

    script.on("message", on_msg)
    script.load()
    script.post({"type": "meta", "expect": len(data), "force": bool(args.force)})
    time.sleep(0.05)
    chunk_size = 48 * 1024
    for i in range(0, len(data), chunk_size):
        script.post({"type": "chunk"}, data[i : i + chunk_size])

    if not done.wait(timeout=45):
        print("[!] timeout", file=sys.stderr)
        session.detach()
        return 1

    result = result_box.get("result")
    print("[*] result:", result)
    # Keep session briefly so async constructor can finish, then detach
    time.sleep(2.0)
    session.detach()
    return 0 if isinstance(result, dict) and result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
