#!/usr/bin/env python3
"""What akd itself sees: the files the tweak injection depends on, from inside akd.
(read-only)

RootHide's dual view means a jailbroken shell and a system daemon can see different
copies of the same path, so this asks akd. It attaches with Frida and reports, from
akd's filesystem view:

  - whether /var/jb/.tweak-daemons (the SystemHook switch), ElleKit's TweakLoader,
    the tweak in TweakInject and the tweak's plist exist;
  - whether SystemHook-vphone.dylib is loaded in akd and whether the copy on disk is
    the patched build (it contains the string ".tweak-daemons");
  - the last lines of SystemHook's logs and of the tweak's log.

  akd_view_probe.py --host 192.168.64.11:27042
"""
from __future__ import annotations
import argparse, sys
import frida

JS = r"""
'use strict';
function sym(name) {
  try { return Module.getGlobalExportByName(name); } catch (e) {}
  return Module.findExportByName(null, name);
}
const access = new NativeFunction(sym('access'), 'int', ['pointer', 'int']);
const getenv = new NativeFunction(sym('getenv'), 'pointer', ['pointer']);
function exists(path) { return access(Memory.allocUtf8String(path), 0) === 0; }
function env(name) { const v = getenv(Memory.allocUtf8String(name)); return v.isNull() ? null : v.readUtf8String(); }
function tail(path, n) {
  try {
    const text = File.readAllText(path);
    const lines = text.split('\n').filter(l => l.length);
    return { lines: lines.length, tail: lines.slice(-n) };
  } catch (e) { return { error: e.message }; }
}
function contains(path, needle) {
  try {
    const bytes = new Uint8Array(File.readAllBytes(path));
    const pat = Array.from(needle).map(c => c.charCodeAt(0));
    outer: for (let i = 0; i + pat.length <= bytes.length; i++) {
      for (let j = 0; j < pat.length; j++) if (bytes[i + j] !== pat[j]) continue outer;
      return true;
    }
    return false;
  } catch (e) { return 'unreadable: ' + e.message; }
}
rpc.exports = {
  report() {
    // SystemHook takes the bootstrap root from VPHONE_JB_ROOT (the real jbroot
    // path, /private/var/containers/Bundle/Application/.jbroot-…); /var/jb is
    // only a fallback and need not exist in a daemon's view.
    const root = env('VPHONE_JB_ROOT') || '/var/jb';
    const paths = {
      marker: root + '/.tweak-daemons',
      tweakLoader: root + '/usr/lib/TweakLoader.dylib',
      ellekit: root + '/usr/lib/libellekit.dylib',
      tweakDylib: root + '/usr/lib/TweakInject/AnisetteRemote.dylib',
      tweakPlist: root + '/usr/lib/TweakInject/AnisetteRemote.plist',
      configPlist: '/Library/Preferences/com.vphone.anisette-remote.plist',
      configFallback: '/var/mobile/Library/Caches/com.vphone.anisette-remote.plist',
      systemHook: '/usr/lib/SystemHook-vphone.dylib',
    };
    const seen = {};
    for (const k in paths) seen[k] = { path: paths[k], exists: exists(paths[k]) };
    const mods = Process.enumerateModules()
      .filter(m => /SystemHook|TweakLoader|ellekit|TweakInject|AnisetteRemote/i.test(m.path))
      .map(m => m.path);
    return {
      pid: Process.id,
      root: root,
      rootFromEnv: env('VPHONE_JB_ROOT') !== null,
      dyldInsert: env('DYLD_INSERT_LIBRARIES'),
      loadedHookModules: mods,
      files: seen,
      systemHookIsPatchedBuild: contains(paths.systemHook, '.tweak-daemons'),
      systemhookLog: tail('/var/mobile/Library/Caches/vphone-systemhook.log', 12),
      spawnLog: tail('/var/mobile/Library/Caches/vphone-systemhook-spawn.log', 6),
      tweakLog: tail('/var/mobile/Library/Caches/anisette_remote.log', 8),
    };
  }
};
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
    try:
        script = session.create_script(JS)
        script.load()
        r = script.exports_sync.report()
    finally:
        try:
            session.detach()
        except Exception:
            pass

    print(f"[probe] {a.process} pid={r['pid']}")
    print(f"[probe] bootstrap root: {r['root']} ({'VPHONE_JB_ROOT' if r['rootFromEnv'] else 'fallback, env unset'})")
    print(f"[probe] DYLD_INSERT_LIBRARIES in {a.process}: {r['dyldInsert'] or 'unset'}")
    print(f"[probe] hook modules loaded in {a.process}: {r['loadedHookModules'] or 'none'}")
    print(f"[probe] SystemHook on disk is the patched build (has '.tweak-daemons'): {r['systemHookIsPatchedBuild']}")
    print("[probe] files, as akd sees them:")
    for k, v in r["files"].items():
        print(f"   {'present' if v['exists'] else 'MISSING'}  {v['path']}")
    for label, key in (("vphone-systemhook.log", "systemhookLog"),
                       ("vphone-systemhook-spawn.log", "spawnLog"),
                       ("anisette_remote.log (tweak)", "tweakLog")):
        v = r[key]
        if "error" in v:
            print(f"[probe] {label}: {v['error']}")
            continue
        print(f"[probe] {label}: {v['lines']} lines, last ones:")
        for line in v["tail"]:
            print("   " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
