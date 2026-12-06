#!/usr/bin/env python3
"""Read-only trace of the App Store's Anisette path in guest accountsd.

Logs calls to AMSAnisette, AMSAnisetteProvisionTask, AMSAnisetteSyncTask, the
exported functions of CoreADI (the client side of adid), and the NSErrors created in the AMS / ADI / AuthKit domains.
Nothing is changed and no value is printed: header and dictionary values are
shown as lengths, data as lengths, URLs without their query.

Needs a guest where Frida can enter accountsd (docs/STATUS.md, "Frida in
sandbox-filtered daemons"). Start it, try the store sign-in once, stop with
Ctrl-C.

  ams_anisette_trace.py --host 192.168.64.10:27042
  ams_anisette_trace.py --host 192.168.64.10:27042 --process accountsd --out deploy/diag/ams_anisette_trace.log
  # the FairPlay (Mescal) session as well:
  ams_anisette_trace.py --host 192.168.64.10:27042 --classes AMSAnisette,AMSMescal,AMSMescalSession --exports ''
"""
from __future__ import annotations
import argparse, datetime, sys, time
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const objc_getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const object_getClass = new NativeFunction(g('object_getClass'), P, [P]);
const object_getClassName = new NativeFunction(g('object_getClassName'), P, [P]);
const copyMethods = new NativeFunction(g('class_copyMethodList'), P, [P, P]);
const methodName = new NativeFunction(g('method_getName'), P, [P]);
const methodImp = new NativeFunction(g('method_getImplementation'), P, [P]);
const methodEnc = new NativeFunction(g('method_getTypeEncoding'), P, [P]);
const selName = new NativeFunction(g('sel_getName'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const respondsTo = new NativeFunction(g('class_respondsToSelector'), 'bool', [P, P]);
const freeFn = new NativeFunction(g('free'), 'void', [P]);
const msgSend = g('objc_msgSend');
const msgP = new NativeFunction(msgSend, P, [P, P]);
const msgPP = new NativeFunction(msgSend, P, [P, P, P]);
const msgPU = new NativeFunction(msgSend, P, [P, P, 'uint64']);
const msgU = new NativeFunction(msgSend, 'uint64', [P, P]);
const msgI = new NativeFunction(msgSend, 'int64', [P, P]);
const SELS = {};
const sel = (s) => SELS[s] || (SELS[s] = selReg(Memory.allocUtf8String(s)));
function log(s) { send({ event: 'log', msg: s }); }

function cls(o) { return object_getClassName(o).readUtf8String(); }
function has(o, s) { return respondsTo(object_getClass(o), sel(s)); }
function str(o) { return msgP(o, sel('UTF8String')).readUtf8String(); }
function plain(s) { return /^[\w.\-:\/ ]{1,100}$/.test(s) ? '"' + s + '"' : '<str len=' + s.length + '>'; }

// An argument typed '@' is only treated as an object when its isa is a class
// the runtime knows. A struct passed by value shifts the registers, and calling
// into the runtime with whatever sits there kills the process (seen: accountsd,
// EXC_ARM_PAC_FAIL in object_getClassName).
let KNOWN = null;
const MASKS = [ptr('0x0000000ffffffff8'), ptr('0x007ffffffffffff8')];
function loadKnown() {
  KNOWN = new Set();
  const copyClassList = new NativeFunction(g('objc_copyClassList'), P, [P]);
  const cnt = Memory.alloc(4);
  const list = copyClassList(cnt); const n = cnt.readU32();
  for (let i = 0; i < n; i++) {
    const c = list.add(i * Process.pointerSize).readPointer();
    KNOWN.add(c.toString());
    KNOWN.add(object_getClass(c).strip().toString());
  }
  freeFn(list);
}
function isObject(o) {
  if (KNOWN === null) loadKnown();
  if (o.shr(63).toInt32() === 1) return true; // tagged pointer
  let isa;
  try { isa = o.readPointer(); } catch (e) { return false; }
  for (let i = 0; i < MASKS.length; i++) if (KNOWN.has(isa.and(MASKS[i]).toString())) return true;
  return false;
}

function describe(o, depth) {
  try {
    if (o.isNull()) return 'nil';
    if (!isObject(o)) return '<not an object ' + o + '>';
    const c = cls(o);
    if (has(o, 'UTF8String')) return plain(str(o));
    if (has(o, 'bytes') && has(o, 'length')) return '<data len=' + msgU(o, sel('length')) + '>';
    if (has(o, 'domain') && has(o, 'code') && has(o, 'userInfo')) {
      let s = 'NSError ' + str(msgP(o, sel('domain'))) + ' ' + msgI(o, sel('code'));
      const ui = msgP(o, sel('userInfo'));
      if (!ui.isNull() && (depth || 0) < 3) {
        const u = msgPP(ui, sel('objectForKey:'), nsstr('NSUnderlyingError'));
        if (!u.isNull()) s += ' <- ' + describe(u, (depth || 0) + 1);
      }
      return s;
    }
    if (has(o, 'allKeys') && has(o, 'objectForKey:')) {
      const keys = msgP(o, sel('allKeys')); const n = Number(msgU(keys, sel('count')));
      const out = [];
      for (let i = 0; i < n && i < 40; i++) {
        const k = msgPU(keys, sel('objectAtIndex:'), i);
        const v = msgPP(o, sel('objectForKey:'), k);
        let len = '?';
        try { if (has(v, 'length')) len = '' + msgU(v, sel('length')); else len = cls(v); } catch (e) {}
        out.push((has(k, 'UTF8String') ? str(k) : cls(k)) + '(' + len + ')');
      }
      return '{' + out.join(', ') + '}';
    }
    if (has(o, 'URL') && has(o, 'HTTPMethod')) {
      const u = msgP(o, sel('URL'));
      const a = u.isNull() ? '?' : str(msgP(u, sel('absoluteString'))).split('?')[0];
      const m = msgP(o, sel('HTTPMethod'));
      let more = '';
      if ((depth || 0) === 0) {
        try {
          const b = has(o, 'HTTPBody') ? msgP(o, sel('HTTPBody')) : NULL;
          more += ' body=' + (b.isNull() ? 'none' : msgU(b, sel('length')));
          const h = has(o, 'allHTTPHeaderFields') ? msgP(o, sel('allHTTPHeaderFields')) : NULL;
          if (!h.isNull()) more += ' headers=' + describe(h, 1);
        } catch (e) {}
      }
      return (m.isNull() ? '?' : str(m)) + ' ' + a + more;
    }
    if (has(o, 'statusCode')) return '<' + c + ' status=' + msgI(o, sel('statusCode')) + '>';
    if (c.indexOf('Number') >= 0 || c.indexOf('Boolean') >= 0) return str(msgP(o, sel('description')));
    return '<' + c + '>';
  } catch (e) { return '<? ' + e + '>'; }
}
const NSSTR = {};
function nsstr(s) {
  if (NSSTR[s]) return NSSTR[s];
  const c = objc_getClass(Memory.allocUtf8String('NSString'));
  const r = msgPP(c, sel('stringWithUTF8String:'), Memory.allocUtf8String(s));
  msgP(r, sel('retain'));
  return (NSSTR[s] = r);
}

// "@48@0:8@16q24^@32" -> ['@', '@', ':', '@', 'q', '^@']
function types(enc) {
  const out = []; let i = 0;
  while (i < enc.length) {
    const ch = enc[i];
    if (/[0-9]/.test(ch)) { i++; continue; }
    if ('rnNoORV'.indexOf(ch) >= 0) { i++; continue; }
    if (ch === '{' || ch === '(' || ch === '[') {
      const open = ch, close = { '{': '}', '(': ')', '[': ']' }[ch]; let d = 0, j = i;
      for (; j < enc.length; j++) { if (enc[j] === open) d++; else if (enc[j] === close && --d === 0) break; }
      out.push('{'); i = j + 1; continue;
    }
    if (ch === '^') { out.push('^' + (enc[i + 1] || '')); i += 2; continue; }
    if (ch === '@' && enc[i + 1] === '?') { out.push('@?'); i += 2; continue; }
    out.push(ch); i++;
  }
  return out;
}
function scalar(t, v) {
  if (t === 'B' || t === 'c') return (v.toInt32() & 0xff) ? 'YES' : 'NO';
  if (t === 'i' || t === 'I' || t === 'l' || t === 'L') return '' + v.toInt32();
  if (t === 'q' || t === 'Q') return '' + int64(v.toString()).toString();
  return v.toString();
}

// Text of a server answer, for error answers only (status >= 400). Not UTF-8: hex.
const msgInit = new NativeFunction(msgSend, P, [P, P, P, 'uint64']);
function bodyText(d) {
  try {
    const n = Number(msgU(d, sel('length')));
    if (!n) return 'empty';
    const c = objc_getClass(Memory.allocUtf8String('NSString'));
    const t = msgInit(msgP(c, sel('alloc')), sel('initWithData:encoding:'), d, 4);
    if (!t.isNull()) {
      const text = str(t).replace(/[\w.+-]+@[\w.-]+/g, '<email>').replace(/\s+/g, ' ');
      return JSON.stringify(text.slice(0, 600));
    }
    const bytes = new Uint8Array(msgP(d, sel('bytes')).readByteArray(Math.min(n, 160)));
    let hex = ''; bytes.forEach((b) => { hex += ('0' + b.toString(16)).slice(-2); });
    return 'hex ' + hex + (n > 160 ? '...' : '');
  } catch (e) { return '<? ' + e + '>'; }
}
// Extra line for chosen selectors, built from the arguments on entry.
const EXTRA = {
  'verificationPromiseForTask:data:type:bag:': (args) => {
    const task = args[2], data = args[3];
    if (task.isNull() || !isObject(task) || !has(task, 'response')) return null;
    const r = msgP(task, sel('response'));
    if (r.isNull() || !has(r, 'statusCode')) return null;
    const status = Number(msgI(r, sel('statusCode')));
    let url = '?';
    try { url = str(msgP(msgP(r, sel('URL')), sel('absoluteString'))).split('?')[0]; } catch (e) {}
    let line = '   answer ' + status + ' ' + url;
    try { line += ' headers=' + describe(msgP(r, sel('allHeaderFields')), 1); } catch (e) {}
    if (status >= 400 && !data.isNull() && isObject(data)) line += ' body=' + bodyText(data);
    return line;
  }
};

let hooked = 0;
function traceMethod(className, prefix, m) {
  const name = selName(methodName(m)).readUtf8String();
  const encP = methodEnc(m); if (encP.isNull()) return;
  const t = types(encP.readUtf8String());
  const ret = t[0], argT = t.slice(3);
  const label = prefix + '[' + className + ' ' + name + ']';
  try {
    Interceptor.attach(methodImp(m), {
      onEnter(args) {
        this.outs = [];
        const parts = [];
        for (let i = 0; i < argT.length; i++) {
          const a = args[2 + i], ty = argT[i];
          if (ty === '@') parts.push(describe(a));
          else if (ty === '@?') parts.push(a.isNull() ? 'nil-block' : 'block');
          else if (ty === '^@') { this.outs.push(a); parts.push('out'); }
          else if (ty[0] === '^' || ty === '{') parts.push('ptr');
          else parts.push(scalar(ty, a));
        }
        if (className === 'AMSMescalFairPlay') { const t = Process.getCurrentThreadId(); INFP[t] = (INFP[t] || 0) + 1; this.fp = t; }
        if (name === 'signData:bag:' || className === 'AMSMescalFairPlay') ARMED_UNTIL = Date.now() + 3000;
        log('-> ' + label + ' (' + parts.join(', ') + ')');
        if (EXTRA[name]) { try { const x = EXTRA[name](args); if (x) log(x); } catch (e) { log('   extra failed: ' + e); } }
      },
      onLeave(rv) {
        if (this.fp !== undefined) INFP[this.fp]--;
        let r = '';
        if (ret === '@') r = describe(rv);
        else if (ret !== 'v') r = scalar(ret, rv);
        const outs = [];
        (this.outs || []).forEach((p) => {
          try { if (!p.isNull()) { const o = p.readPointer(); if (!o.isNull()) outs.push(describe(o)); } } catch (e) {}
        });
        log('<- ' + label + (ret === 'v' ? '' : ' = ' + r) + (outs.length ? '  out: ' + outs.join(' | ') : ''));
      }
    });
    hooked++;
  } catch (e) { log('skip ' + label + ': ' + e); }
}
function traceClass(className) {
  const c = objc_getClass(Memory.allocUtf8String(className));
  if (c.isNull()) { log('class not loaded: ' + className); return; }
  [[object_getClass(c), '+'], [c, '-']].forEach(([k, prefix]) => {
    const cnt = Memory.alloc(4);
    const list = copyMethods(k, cnt); const n = cnt.readU32();
    for (let i = 0; i < n; i++) {
      const m = list.add(i * Process.pointerSize).readPointer();
      const name = selName(methodName(m)).readUtf8String();
      if (name === '.cxx_destruct' || name === 'bag' || name === 'account' || name === 'type' || name === 'data') continue;
      traceMethod(className, prefix, m);
    }
    if (!list.isNull()) freeFn(list);
  });
}
function traceErrors(pattern) {
  const re = new RegExp(pattern);
  const c = objc_getClass(Memory.allocUtf8String('NSError'));
  const cnt = Memory.alloc(4);
  const list = copyMethods(c, cnt); const n = cnt.readU32();
  for (let i = 0; i < n; i++) {
    const m = list.add(i * Process.pointerSize).readPointer();
    if (selName(methodName(m)).readUtf8String() !== 'initWithDomain:code:userInfo:') continue;
    Interceptor.attach(methodImp(m), {
      onEnter(args) {
        try {
          if (args[2].isNull() || !isObject(args[2])) return;
          const d = str(args[2]);
          if (!re.test(d)) return;
          let extra = '';
          const ui = args[4];
          if (!ui.isNull() && isObject(ui)) {
            ['NSLocalizedDescription', 'NSLocalizedFailureReason', 'AMSDescription'].forEach((k) => {
              const v = msgPP(ui, sel('objectForKey:'), nsstr(k));
              if (!v.isNull() && has(v, 'UTF8String')) {
                const t = str(v);
                extra += ' ' + k + '=' + (t.indexOf('@') >= 0 ? '<str len=' + t.length + '>' : JSON.stringify(t.slice(0, 140)));
              }
            });
            const u = msgPP(ui, sel('objectForKey:'), nsstr('NSUnderlyingError'));
            if (!u.isNull()) extra += ' <- ' + describe(u, 1);
          }
          log('NSError created: ' + d + ' ' + int64(args[3].toString()).toString() + extra);
        } catch (e) {}
      }
    });
    hooked++;
  }
  if (!list.isNull()) freeFn(list);
}
// Every exported function of a module: name on entry, return value as int32 on exit.
// For C libraries with no ObjC surface (CoreADI: the client side of adid).
function traceExports(pattern) {
  const re = new RegExp(pattern);
  Process.enumerateModules().forEach((mod) => {
    if (!re.test(mod.name)) return;
    let n = 0;
    mod.enumerateExports().forEach((e) => {
      if (e.type !== 'function' || n >= 300) return;
      const label = mod.name + '!' + e.name;
      try {
        Interceptor.attach(e.address, {
          onEnter() { log('-> ' + label); },
          onLeave(rv) { log('<- ' + label + ' = ' + rv.toInt32()); }
        });
        n++; hooked++;
      } catch (err) {}
    });
    log('module ' + mod.name + ': ' + n + ' exported functions traced');
  });
}
// Which device properties are read while the Mescal session builds its buffer.
// Key names only, never values. '*' marks a read made from inside an
// AMSMescalFairPlay method on the same thread.
const INFP = {};
let ARMED_UNTIL = 0;
function traceDeviceKeys() {
  const seen = {};
  function note(kind, key) {
    if (Date.now() > ARMED_UNTIL) return;
    const tid = Process.getCurrentThreadId();
    const k = kind + ' ' + key + (INFP[tid] > 0 ? ' *' : '');
    if (seen[k]) return; seen[k] = 1;
    log('   devkey ' + k);
  }
  const cf = (p) => { try { return (!p.isNull() && isObject(p) && has(p, 'UTF8String')) ? str(p) : '?'; } catch (e) { return '?'; } };
  const cs = (p) => { try { return p.isNull() ? '?' : p.readUtf8String(); } catch (e) { return '?'; } };
  const spec = [
    ['MGCopyAnswer', 0, cf], ['MGCopyAnswerWithError', 0, cf], ['MGGetBoolAnswer', 0, cf],
    ['MGGetSInt32Answer', 0, cf], ['MGGetSInt64Answer', 0, cf], ['MGCopyMultipleAnswers', -1, null],
    ['IOServiceMatching', 0, cs], ['IOServiceNameMatching', 0, cs],
    ['IORegistryEntryCreateCFProperty', 1, cf], ['IORegistryEntrySearchCFProperty', 2, cf],
    ['sysctlbyname', 0, cs], ['IOServiceOpen', -1, null],
  ];
  let n = 0;
  spec.forEach(([name, idx, rd]) => {
    let addr = null;
    try { addr = Module.getGlobalExportByName(name); } catch (e) { return; }
    try {
      Interceptor.attach(addr, { onEnter(args) { note(name, idx < 0 ? '(call)' : rd(args[idx])); } });
      n++; hooked++;
    } catch (e) {}
  });
  log('device-key probes: ' + n);
}

rpc.exports = {
  devkeys() { traceDeviceKeys(); return true; },
  modules(pattern) {
    const re = new RegExp(pattern, 'i');
    return Process.enumerateModules().filter((m) => re.test(m.name)).map((m) => m.name);
  },
  start(classes, errorPattern, exportPattern, classPattern, loadPaths) {
    // accountsd loads its store plug-ins on first use: right after a restart the
    // classes are not there yet. Load the framework they live in, as the plug-in
    // would, so the hooks are in place before the first call.
    (loadPaths || []).forEach((path) => {
      const missing = classes.some((c) => objc_getClass(Memory.allocUtf8String(c)).isNull());
      if (!missing) return;
      try { Module.load(path); log('loaded ' + path); } catch (e) { log('could not load ' + path + ': ' + e); }
    });
    loadKnown();
    classes.forEach(traceClass);
    if (classPattern) {
      const re = new RegExp(classPattern);
      const copyClassList = new NativeFunction(g('objc_copyClassList'), P, [P]);
      const className = new NativeFunction(g('class_getName'), P, [P]);
      const cnt = Memory.alloc(4);
      const list = copyClassList(cnt); const n = cnt.readU32();
      const names = [];
      for (let i = 0; i < n; i++) {
        const nm = className(list.add(i * Process.pointerSize).readPointer()).readUtf8String();
        if (re.test(nm) && classes.indexOf(nm) < 0) names.push(nm);
      }
      freeFn(list);
      log('classes matching /' + classPattern + '/: ' + names.length + (names.length > 40 ? ' (first 40 traced)' : '') + ': ' + names.slice(0, 40).join(', '));
      names.slice(0, 40).forEach(traceClass);
    }
    if (errorPattern) traceErrors(errorPattern);
    if (exportPattern) traceExports(exportPattern);
    return { frida: Frida.version, hooked };
  }
};
"""

CLASSES = ["AMSAnisette", "AMSAnisetteProvisionTask", "AMSAnisetteSyncTask"]
ERRORS = "AMS|ADI|AKAnisette|AKUnderlying|AKAuthentication|AuthKit|SSError|FairPlay"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="accountsd")
    ap.add_argument("--out", default="")
    ap.add_argument("--classes", default=",".join(CLASSES))
    ap.add_argument("--load", default="/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices",
                    help="frameworks to load when a traced class is missing (comma separated, '' for none)")
    ap.add_argument("--devkeys", action="store_true",
                    help="log which MobileGestalt / IOKit / sysctl keys are read while the Mescal session works (names only)")
    ap.add_argument("--class-regex", default="", help="also trace every ObjC class whose name matches (first 40)")
    ap.add_argument("--exports", default="^CoreADI$", help="regex of module names whose exported functions are traced ('' for none)")
    a = ap.parse_args()
    out = open(a.out, "a", buffering=1) if a.out else None

    def emit(line: str) -> None:
        line = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3] + " " + line
        print(line, flush=True)
        if out:
            out.write(line + "\n")

    def on_message(msg, _data):
        if msg.get("type") == "send":
            emit(msg["payload"].get("msg", str(msg["payload"])))
        else:
            emit("[script] " + str(msg.get("description") or msg))

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    s.on("detached", lambda reason, *_: emit(f"[detached] {reason}"))
    sc = s.create_script(JS)
    sc.on("message", on_message)
    sc.load()
    before = set(sc.exports_sync.modules("."))
    emit("[trace] loaded modules matching ADI|FairPlay|CoreFP|Mescal|Anisette: " + ", ".join(sc.exports_sync.modules("ADI|FairPlay|Anisette|adid|CoreFP|Mescal")))
    r = sc.exports_sync.start([c for c in a.classes.split(",") if c], ERRORS, a.exports, a.class_regex,
                              [x for x in a.load.split(",") if x])
    if a.devkeys:
        sc.exports_sync.devkeys()
    emit(f"[trace] {a.host}/{a.process} frida={r['frida']} hooks={r['hooked']} - try the sign-in once, Ctrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        try:
            new = sorted(set(sc.exports_sync.modules(".")) - before)
            emit("[trace] modules loaded during the trace: " + (", ".join(new) if new else "none"))
        except Exception as e:
            emit(f"[trace] module list failed: {e}")
    finally:
        try:
            s.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
