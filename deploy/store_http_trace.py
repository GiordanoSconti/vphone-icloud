#!/usr/bin/env python3
"""Read-only HTTP + error trace for a store process (default itunesstored).

Shows which storefront request fails and how, to find what signing the
storefront uses (the fp_sap bridge's Mescal/type-2 path is not it). Logs
request URL path, method, header NAMES with value lengths, body length; and
responses with status, error domain:code and the body text of failures. Never
prints header or body values; masks emails.

Run with the Mescal bridge on accountsd still active (so sign-in stays valid):
  store_http_trace.py --host 192.168.64.10:27042 --process itunesstored --out deploy/diag/store_http_trace.log
"""
from __future__ import annotations
import argparse, datetime, sys, time
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const sreg = new NativeFunction(g('sel_registerName'), P, [P]);
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const ogc = new NativeFunction(g('object_getClass'), P, [P]);
const respondsTo = new NativeFunction(g('class_respondsToSelector'), 'bool', [P, P]);
const copyClassList = new NativeFunction(g('objc_copyClassList'), P, [P]);
const freeFn = new NativeFunction(g('free'), 'void', [P]);
const msg = g('objc_msgSend');
const mP = new NativeFunction(msg, P, [P, P]);
const mPP = new NativeFunction(msg, P, [P, P, P]);
const mPU = new NativeFunction(msg, P, [P, P, 'uint64']);
const mU = new NativeFunction(msg, 'uint64', [P, P]);
const mI = new NativeFunction(msg, 'int64', [P, P]);
const S = {};
const sel = (s) => S[s] || (S[s] = sreg(Memory.allocUtf8String(s)));
const cls = (n) => getClass(Memory.allocUtf8String(n));
function log(s) { send(s); }
function has(o, s) { try { return !o.isNull() && respondsTo(ogc(o), sel(s)); } catch (e) { return false; } }
function cstr(p) { try { return p.isNull() ? null : mP(p, sel('UTF8String')).readUtf8String(); } catch (e) { return null; } }
function sstr(o) { try { return has(o, 'UTF8String') ? cstr(o) : null; } catch (e) { return null; } }
function mask(s) { return s ? s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g, '<email>') : s; }

let KNOWN = null;
function known() { if (KNOWN) return KNOWN; KNOWN = new Set(); const c = Memory.alloc(4); const l = copyClassList(c); const n = c.readU32(); for (let i = 0; i < n; i++) { const k = l.add(i * Process.pointerSize).readPointer(); KNOWN.add(k.toString()); } freeFn(l); return KNOWN; }
function isObj(o) { try { if (o.isNull()) return false; if (o.shr(63).toInt32() === 1) return true; return known().has(o.readPointer().and(ptr('0xffffffff8')).toString()) || known().has(o.readPointer().toString()); } catch (e) { return false; } }

function reqLine(req, tag) {
  try {
    const u = mP(req, sel('URL')); const url = u.isNull() ? '?' : (sstr(mP(u, sel('absoluteString'))) || '?');
    const m = mP(req, sel('HTTPMethod')); const meth = m.isNull() ? '?' : (sstr(m) || '?');
    let hs = '';
    const h = has(req, 'allHTTPHeaderFields') ? mP(req, sel('allHTTPHeaderFields')) : NULL;
    if (!h.isNull() && has(h, 'allKeys')) {
      const keys = mP(h, sel('allKeys')); const n = Number(mU(keys, sel('count'))); const parts = [];
      for (let i = 0; i < n; i++) { const k = mPU(keys, sel('objectAtIndex:'), i); const v = mPP(h, sel('objectForKey:'), k); let len = '?'; try { if (has(v, 'length')) len = Number(mU(v, sel('length'))); } catch (e) {} parts.push((sstr(k) || '?') + '(' + len + ')'); }
      hs = ' headers={' + parts.join(', ') + '}';
    }
    let bl = 0; try { const b = has(req, 'HTTPBody') ? mP(req, sel('HTTPBody')) : NULL; if (!b.isNull()) bl = Number(mU(b, sel('length'))); } catch (e) {}
    log(tag + ' ' + meth + ' ' + mask(url.split('?')[0]) + ' body=' + bl + hs);
  } catch (e) { log(tag + ' reqline err ' + e); }
}

function bodyText(d) {
  try {
    const n = Number(mU(d, sel('length'))); if (!n) return 'empty';
    const c = cls('NSString');
    const f = new NativeFunction(msg, P, [P, P, P, 'uint64']);
    const t = f(mP(c, sel('alloc')), sel('initWithData:encoding:'), d, 4);
    if (!t.isNull()) { const s = sstr(t); if (s) return JSON.stringify(mask(s).replace(/\s+/g, ' ').slice(0, 500)); }
    return '<binary ' + n + '>';
  } catch (e) { return '<? ' + e + '>'; }
}

const ATT = {};
function hookBlock(cb) {
  try {
    if (cb.isNull()) return;
    const invoke = cb.add(2 * Process.pointerSize).readPointer().strip();
    const key = invoke.toString(); if (ATT[key]) return; ATT[key] = 1;
    Interceptor.attach(invoke, { onEnter(a) {
      try {
        const data = a[1], resp = a[2], err = a[3];
        let status = '?', url = '';
        if (!resp.isNull() && has(resp, 'statusCode')) { status = Number(mI(resp, sel('statusCode'))); try { url = mask((sstr(mP(mP(resp, sel('URL')), sel('absoluteString'))) || '').split('?')[0]); } catch (e) {} }
        let ed = '';
        if (!err.isNull() && isObj(err) && has(err, 'domain')) ed = ' ERR=' + (sstr(mP(err, sel('domain'))) || '?') + ':' + Number(mI(err, sel('code')));
        let body = '';
        if (typeof status === 'number' && status >= 400 && !data.isNull() && isObj(data)) body = ' body=' + bodyText(data);
        log('HTTP<- ' + status + ' ' + (url || '?') + ed + body);
      } catch (e) { log('resp err ' + e); }
    } });
  } catch (e) {}
}

rpc.exports = {
  start(errRe, responsesOnly) {
    const re = new RegExp(errRe);
    const NSUS = cls('NSURLSession');
    [['- dataTaskWithRequest:completionHandler:', 2, 3], ['- dataTaskWithRequest:', 2, -1],
     ['- uploadTaskWithRequest:fromData:completionHandler:', 2, 4], ['- dataTaskWithURL:completionHandler:', -1, 2]].forEach(([s, ri, ci]) => {
      const m = mPP(NSUS, sel('instanceMethodForSelector:'), sel(s));
      if (m.isNull()) return;
      Interceptor.attach(m, { onEnter(a) { try { if (ri >= 0 && !responsesOnly) reqLine(a[ri], 'HTTP->'); if (ci >= 0) hookBlock(a[ci]); } catch (e) {} } });
    });
    // NSError creation for store-ish domains
    const NSE = cls('NSError');
    const init = mPP(NSE, sel('instanceMethodForSelector:'), sel('initWithDomain:code:userInfo:'));
    if (!init.isNull()) Interceptor.attach(init, { onEnter(a) { try { if (a[2].isNull() || !isObj(a[2])) return; const d = sstr(a[2]); if (d && re.test(d)) { let extra = ''; const ui = a[4]; if (!ui.isNull() && isObj(ui) && has(ui, 'objectForKey:')) { const v = mPP(ui, sel('objectForKey:'), mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String('NSLocalizedDescription'))); if (!v.isNull() && has(v, 'UTF8String')) extra = ' ' + JSON.stringify(mask(sstr(v)).slice(0, 140)); } log('NSError ' + d + ':' + a[3].toInt32() + extra); } } catch (e) {} } });
    return { ok: true };
  }
};
"""

ERRS = "SS|Store|AMS|ADI|FairPlay|ITunes|MZ|Anisette|Auth"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="itunesstored")
    ap.add_argument("--out", default="")
    ap.add_argument("--responses-only", action="store_true",
                    help="do not introspect requests (that crashed the App Store app); log responses only")
    a = ap.parse_args()
    out = open(a.out, "a", buffering=1) if a.out else None

    def emit(s: str) -> None:
        s = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3] + " " + s
        print(s, flush=True)
        if out:
            out.write(s + "\n")

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    s.on("detached", lambda r, *_: emit(f"[detached] {r}"))
    sc = s.create_script(JS)
    sc.on("message", lambda m, _d: emit(m["payload"] if m.get("type") == "send" else "[script] " + str(m.get("description") or m)))
    sc.load()
    sc.exports_sync.start(ERRS, a.responses_only)
    emit(f"[store-http] {a.host}/{a.process} - tap Retry in the App Store, Ctrl-C to stop")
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
