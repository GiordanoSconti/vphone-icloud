#!/usr/bin/env python3
"""What akd itself sees: the files the tweak injection depends on, from inside akd.
(read-only)

RootHide's dual view means a jailbroken shell and a system daemon can see different
copies of the same path, so this asks akd. It attaches with Frida and reports, from
akd's filesystem view:

  - whether <jbroot>/.tweak-daemons (the SystemHook switch), the TweakLoader, the
    tweak in TweakInject and the tweak's plist exist;
  - which loader <jbroot>/usr/lib/TweakLoader.dylib is: ElleKit's libinjector (a
    symlink; scans <jbroot>/usr/lib/TweakInject) or this repository's own
    guest/TweakLoader build (a regular file; scans a folder no process has, so it
    loads nothing);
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
// A fixed-size, NUL-padded C string field.
function cstr(p, max) {
  const b = new Uint8Array(p.readByteArray(max));
  let out = '';
  for (let i = 0; i < b.length && b[i] !== 0; i++) out += String.fromCharCode(b[i]);
  return out;
}
function safely(label, fn) {
  try { return fn(); } catch (e) { return label + ' failed: ' + e.message; }
}
// Why dyld may refuse DYLD_INSERT_LIBRARIES in this process.
function mainSegments() {
  const main = Process.enumerateModules()[0];
  const base = main.base;
  const ncmds = base.add(16).readU32();
  let p = base.add(32);
  const names = [];
  for (let i = 0; i < ncmds; i++) {
    const cmd = p.readU32(), size = p.add(4).readU32();
    if (cmd === 0x19) names.push(cstr(p.add(8), 16)); // LC_SEGMENT_64, segname[16], NUL-padded
    p = p.add(size);
  }
  return { path: main.path, segments: names };
}
function execTimeEnv(needle) {
  // sysctl KERN_PROCARGS2: the environment the kernel copied at exec, before
  // dyld pruned anything.
  const sysctl = new NativeFunction(sym('sysctl'), 'int', ['pointer', 'uint', 'pointer', 'pointer', 'pointer', 'size_t']);
  const mib = Memory.alloc(12);
  mib.writeInt(1); mib.add(4).writeInt(49); mib.add(8).writeInt(Process.id); // CTL_KERN, KERN_PROCARGS2, pid
  const sizeP = Memory.alloc(8);
  if (sysctl(mib, 3, NULL, sizeP, NULL, 0) !== 0) return 'sysctl size failed';
  const size = sizeP.readU64().toNumber();
  const buf = Memory.alloc(size);
  sizeP.writeU64(size);
  if (sysctl(mib, 3, buf, sizeP, NULL, 0) !== 0) return 'sysctl read failed';
  const bytes = new Uint8Array(buf.readByteArray(size));
  let text = '';
  for (let i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
  const at = text.indexOf(needle);
  if (at < 0) return 'absent';
  const end = text.indexOf('\0', at);
  return text.substring(at, end < 0 ? text.length : end);
}
// BSD file flags (struct stat, 64-bit inodes: st_flags at +116). An immutable or
// restricted flag on a file is what makes the host's replace of it fail with EPERM.
function fileFlags(path) {
  const st = new NativeFunction(sym('stat'), 'int', ['pointer', 'pointer']);
  const buf = Memory.alloc(256);
  if (st(Memory.allocUtf8String(path), buf) !== 0) return 'stat failed';
  const flags = buf.add(116).readU32();
  const names = [];
  if (flags & 0x00000002) names.push('uchg (UF_IMMUTABLE)');
  if (flags & 0x00000001) names.push('nodump');
  if (flags & 0x00000004) names.push('uappnd');
  if (flags & 0x00008000) names.push('hidden');
  if (flags & 0x00020000) names.push('schg (SF_IMMUTABLE)');
  if (flags & 0x00040000) names.push('sappnd');
  if (flags & 0x00080000) names.push('restricted (SF_RESTRICTED)');
  if (flags & 0x00400000) names.push('dataless');
  return '0x' + flags.toString(16) + (names.length ? ' = ' + names.join(', ') : ' (none)');
}
function dyldPolicy() {
  const f = sym('amfi_check_dyld_policy_self');
  if (!f) return 'symbol not found';
  const fn = new NativeFunction(f, 'int', ['uint64', 'pointer']);
  const out = Memory.alloc(8);
  const rc = fn(0, out);
  return rc === 0 ? '0x' + out.readU64().toString(16) : 'rc=' + rc;
}
// Which loader sits at <jbroot>/usr/lib/TweakLoader.dylib. ElleKit (RootHide fork)
// installs it as a symlink to usr/lib/ellekit/libinjector.dylib, which scans
// jbroot("/usr/lib/TweakInject/"). This repository's own guest/TweakLoader build is a
// regular file that scans /var/jb/Library/MobileSubstrate/DynamicLibraries -- a folder
// no process has -- and so returns at once, in every process, without a log line.
function loaderIdentity(path) {
  const readlink = new NativeFunction(sym('readlink'), 'ssize_t', ['pointer', 'pointer', 'size_t']);
  const buf = Memory.alloc(1024);
  const n = Number(readlink(Memory.allocUtf8String(path), buf, 1023));
  const link = n > 0 ? buf.readUtf8String(n) : null;
  const substrateDir = contains(path, '/var/jb/Library/MobileSubstrate/DynamicLibraries');
  const tweakInjectDir = contains(path, '/usr/lib/TweakInject/');
  let kind;
  if (substrateDir === true) kind = "this repository's guest/TweakLoader build (scans /var/jb/Library/MobileSubstrate/DynamicLibraries: loads nothing)";
  else if (tweakInjectDir === true) kind = 'ElleKit libinjector (scans <jbroot>/usr/lib/TweakInject)';
  else if (typeof substrateDir === 'string') kind = substrateDir;
  else kind = 'unknown build (neither folder name in it)';
  return { symlinkTo: link, kind: kind };
}
// The tweak folder as this process can read it, and the tweak's filter plist.
function tweakInject(root) {
  const dir = root + '/usr/lib/TweakInject';
  const out = { dir: dir, entries: [], plist: null };
  try {
    const names = File.readAllText ? null : null;
  } catch (e) {}
  // Frida has no directory listing: probe the names we expect.
  for (const name of ['AnisetteRemote.dylib', 'AnisetteRemote.plist']) {
    const path = dir + '/' + name;
    const readable = access(Memory.allocUtf8String(path), 4) === 0; // R_OK
    out.entries.push({ name: name, exists: exists(path), readable: readable });
  }
  try { out.plist = File.readAllText(dir + '/AnisetteRemote.plist'); } catch (e) { out.plist = 'unreadable: ' + e.message; }
  return out;
}
rpc.exports = {
  dlopenTweak(path) {
    const dlopen = new NativeFunction(sym('dlopen'), 'pointer', ['pointer', 'int']);
    const dlerror = new NativeFunction(sym('dlerror'), 'pointer', []);
    const before = Process.enumerateModules().length;
    const handle = dlopen(Memory.allocUtf8String(path), 2 | 8); // RTLD_NOW | RTLD_GLOBAL
    const err = dlerror();
    return {
      handle: handle.toString(),
      error: err.isNull() ? null : err.readUtf8String(),
      modulesBefore: before,
      modulesAfter: Process.enumerateModules().length,
      loaded: Process.enumerateModules().some(m => m.path === path || m.path.endsWith('/AnisetteRemote.dylib')),
    };
  },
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
      mainSegments: safely('segments', mainSegments),
      insertAtExec: safely('procargs', () => execTimeEnv('DYLD_INSERT_LIBRARIES=')),
      dyldPolicy: safely('dyld policy', dyldPolicy),
      tweakInject: safely('tweakinject', () => tweakInject(root)),
      loader: safely('loader', () => loaderIdentity(paths.tweakLoader)),
      flags: {
        systemHook: safely('flags', () => fileFlags('/usr/lib/SystemHook-vphone.dylib')),
        launchdHook: safely('flags', () => fileFlags('/usr/lib/launchdhook-vphone.dylib')),
      },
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
    ap.add_argument("--dlopen-tweak", action="store_true",
                    help="also dlopen the tweak inside the process and report handle/dlerror (loads it for real)")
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
        d = None
        if a.dlopen_tweak:
            d = script.exports_sync.dlopen_tweak(r["root"] + "/usr/lib/TweakInject/AnisetteRemote.dylib")
    finally:
        try:
            session.detach()
        except Exception:
            pass

    print(f"[probe] {a.process} pid={r['pid']}")
    print(f"[probe] bootstrap root: {r['root']} ({'VPHONE_JB_ROOT' if r['rootFromEnv'] else 'fallback, env unset'})")
    print(f"[probe] DYLD_INSERT_LIBRARIES now (environ, after dyld's pruning): {r['dyldInsert'] or 'unset'}")
    print(f"[probe] DYLD_INSERT_LIBRARIES at exec (KERN_PROCARGS2): {r['insertAtExec']}")
    print(f"[probe] amfi_check_dyld_policy_self in {a.process}: {r['dyldPolicy']}  (0x17f = every DYLD_ variable allowed)")
    ms = r['mainSegments']
    if isinstance(ms, dict):
        segs = ms['segments']
        print(f"[probe] segments of {ms['path']}: {' '.join(segs)}")
        print(f"[probe] __RESTRICT segment (makes dyld ignore DYLD_ variables): {'YES' if any('RESTRICT' in x.upper() for x in segs) else 'no'}")
    else:
        print(f"[probe] segments: {ms}")
    print(f"[probe] hook modules loaded in {a.process}: {r['loadedHookModules'] or 'none'}")
    print(f"[probe] SystemHook on disk is the patched build (has '.tweak-daemons'): {r['systemHookIsPatchedBuild']}")
    ld = r.get("loader")
    if isinstance(ld, dict):
        link = f"symlink -> {ld['symlinkTo']}" if ld["symlinkTo"] else "regular file, not ElleKit's symlink"
        print(f"[probe] TweakLoader on disk: {ld['kind']}  ({link})")
    else:
        print(f"[probe] TweakLoader on disk: {ld}")
    print(f"[probe] BSD flags: SystemHook-vphone.dylib {r['flags']['systemHook']}; launchdhook-vphone.dylib {r['flags']['launchdHook']}")
    ti = r.get("tweakInject")
    if isinstance(ti, dict):
        print(f"[probe] {ti['dir']}:")
        for e in ti["entries"]:
            print(f"   {'present' if e['exists'] else 'MISSING'} {'readable' if e['readable'] else 'NOT readable'}  {e['name']}")
        print("[probe] AnisetteRemote.plist as akd reads it: " + (ti["plist"] or "").strip().replace("\n", " ")[:400])
    else:
        print(f"[probe] TweakInject: {ti}")
    if d is not None:
        print(f"[probe] dlopen of the tweak inside {a.process}: handle={d['handle']} error={d['error']} loaded={d['loaded']} modules {d['modulesBefore']}->{d['modulesAfter']}")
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
