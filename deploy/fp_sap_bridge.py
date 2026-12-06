#!/usr/bin/env python3
"""Mescal (FairPlay SAP) session bridge: guest accountsd -> real iPhone.

The store refuses the SAP setup message the guest's fairplayd builds
(signSapSetup answers "Error"). The same class on the real phone builds one the
store knows. This forwards the operations of one class, AMSMescalFairPlay, from
the guest's accountsd to the phone's accountsd: open, exchange, sign, verify,
teardown. The guest still makes every network request itself.

Scope: request signing for the store session only, the same idea as the
anisette and absinthe bridges. It does not touch the FairPlay kernel driver or
any content-key operation.

Nothing is printed but operation names, lengths and error codes.

  fp_sap_bridge.py --guest 192.168.64.10:27042 --phone 192.168.0.216:27042
  # needs a guest where Frida can enter accountsd (docs/STATUS.md). Start it,
  # try the store sign-in once, stop with Ctrl-C.
"""
from __future__ import annotations
import argparse, datetime, queue, sys, time
import frida
from fp_sap_engine import JS as PHONE_JS

GUEST_JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const getMethod = new NativeFunction(g('class_getInstanceMethod'), P, [P, P]);
const methodImp = new NativeFunction(g('method_getImplementation'), P, [P]);
const msg = g('objc_msgSend');
const mP = new NativeFunction(msg, P, [P, P]);
const mPP = new NativeFunction(msg, P, [P, P, P]);
const mPq = new NativeFunction(msg, P, [P, P, 'int64']);
const mU = new NativeFunction(msg, 'uint64', [P, P]);
const mInitB64 = new NativeFunction(msg, P, [P, P, P, 'uint64']);
const mErr = new NativeFunction(msg, P, [P, P, P, 'int64', P]);
const S = {};
const sel = (s) => S[s] || (S[s] = selReg(Memory.allocUtf8String(s)));
const cls = (n) => getClass(Memory.allocUtf8String(n));
function log(s) { send({ t: 'log', msg: s }); }
function nsstr(s) { return mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String(s)); }
function b64Of(d) {
  if (d.isNull()) return '';
  const s = mPq(d, sel('base64EncodedStringWithOptions:'), 0);
  return mP(s, sel('UTF8String')).readUtf8String();
}
function len(d) { return d.isNull() ? 0 : Number(mU(d, sel('length'))); }
function cstr(p) { try { return p.isNull() ? null : mP(p, sel('UTF8String')).readUtf8String(); } catch (e) { return null; } }
function urlOf(req) { try { const u = mP(req, sel('URL')); if (u.isNull()) return ''; return cstr(mP(u, sel('absoluteString'))) || ''; } catch (e) { return ''; } }
const mSetObj = new NativeFunction(msg, 'void', [P, P, P, P]);
function dataFromB64(b64) {
  const d = mInitB64(mP(cls('NSData'), sel('alloc')), sel('initWithBase64EncodedString:options:'), nsstr(b64), 0);
  return d.isNull() ? d : mP(d, sel('autorelease'));
}
function mkErr() { return mErr(cls('NSError'), sel('errorWithDomain:code:userInfo:'), nsstr('AMSErrorDomain'), 0, NULL); }

let N = 0;
function call(op, payload) {
  const id = ++N;
  send(Object.assign({ t: 'fp', id, op }, payload));
  let r = null;
  recv('fp-' + id, (m) => { r = m; }).wait();
  return r || { ok: false };
}

const MAP = {};      // guest object -> session id on the phone
const KEEP = [];     // keep callbacks alive
const C = cls('AMSMescalFairPlay');
function impOf(name) {
  const m = getMethod(C, sel(name));
  return m.isNull() ? null : methodImp(m);
}
let installed = 0;

function hookInit(name) {
  const imp = impOf(name); if (!imp) return;
  Interceptor.attach(imp, {
    onEnter(a) { this.mtype = a[2].toInt32(); },
    onLeave(rv) {
      if (rv.isNull() || MAP[rv.toString()] !== undefined) return;
      const r = call('open', { mtype: this.mtype });
      if (r.ok) { MAP[rv.toString()] = r.id; log('open type=' + this.mtype + ' -> phone session ' + r.id); }
      else log('open on the phone FAILED (' + (r.err || r.why) + '): this session stays local');
    }
  });
  installed++;
}
function replData(name, op) {
  const imp = impOf(name); if (!imp) return;
  const orig = new NativeFunction(imp, P, [P, P, P, P]);
  const cb = new NativeCallback((self, _cmd, data, errp) => {
    const sid = MAP[self.toString()];
    if (sid === undefined) return orig(self, _cmd, data, errp);
    const r = call(op, { sid, b64: b64Of(data) });
    log(op + ' in=' + len(data) + ' -> ' + (r.ok ? 'out=' + r.len : 'FAILED ' + (r.err || r.why)));
    if (r.ok) {
      // the last leg of the exchange legitimately returns empty data
      if (!r.out) return mP(cls('NSData'), sel('data'));
      const d = dataFromB64(r.out); if (!d.isNull()) return d;
    }
    if (!errp.isNull()) errp.writePointer(mkErr());
    return NULL;
  }, P, [P, P, P, P]);
  KEEP.push(cb, orig); Interceptor.replace(imp, cb); installed++;
}
function replVerify() {
  let imp = impOf('verifySignature:forData:error:');
  if (imp) {
    const orig = new NativeFunction(imp, 'bool', [P, P, P, P, P]);
    const cb = new NativeCallback((self, _cmd, sig, data, errp) => {
      const sid = MAP[self.toString()];
      if (sid === undefined) return orig(self, _cmd, sig, data, errp);
      const r = call('verify', { sid, sig: b64Of(sig), b64: b64Of(data) });
      log('verify sig=' + len(sig) + ' data=' + len(data) + ' -> ' + (r.ok ? 'YES' : 'NO ' + (r.err || '')));
      if (!r.ok && !errp.isNull()) errp.writePointer(mkErr());
      return r.ok ? 1 : 0;
    }, 'bool', [P, P, P, P, P]);
    KEEP.push(cb, orig); Interceptor.replace(imp, cb); installed++;
  }
  imp = impOf('verifyPrimeSignature:error:');
  if (imp) {
    const orig = new NativeFunction(imp, 'bool', [P, P, P, P]);
    const cb = new NativeCallback((self, _cmd, sig, errp) => {
      const sid = MAP[self.toString()];
      if (sid === undefined) return orig(self, _cmd, sig, errp);
      const r = call('verifyPrime', { sid, sig: b64Of(sig) });
      log('verifyPrime sig=' + len(sig) + ' -> ' + (r.ok ? 'YES' : 'NO ' + (r.err || '')));
      if (!r.ok && !errp.isNull()) errp.writePointer(mkErr());
      return r.ok ? 1 : 0;
    }, 'bool', [P, P, P, P]);
    KEEP.push(cb, orig); Interceptor.replace(imp, cb); installed++;
  }
  imp = impOf('isComplete');
  if (imp) {
    const orig = new NativeFunction(imp, 'bool', [P, P]);
    const cb = new NativeCallback((self, _cmd) => {
      const sid = MAP[self.toString()];
      if (sid === undefined) return orig(self, _cmd);
      const r = call('complete', { sid });
      log('isComplete -> ' + (r.complete ? 'YES' : 'NO'));
      return r.complete ? 1 : 0;
    }, 'bool', [P, P]);
    KEEP.push(cb, orig); Interceptor.replace(imp, cb); installed++;
  }
}
function hookDealloc() {
  const imp = impOf('dealloc'); if (!imp) return;
  Interceptor.attach(imp, {
    onEnter(a) {
      const k = a[0].toString(); const sid = MAP[k];
      if (sid === undefined) return;
      delete MAP[k];
      call('teardown', { sid }); log('teardown phone session ' + sid);
    }
  });
  installed++;
}
rpc.exports = {
  install(loadPath) {
    if (C.isNull() && loadPath) { try { Module.load(loadPath); } catch (e) {} }
    if (cls('AMSMescalFairPlay').isNull()) return { ok: false, why: 'AMSMescalFairPlay not loaded in the guest process' };
    hookInit('initWithMescalType:logKey:error:');
    hookInit('initWithMescalType:error:');
    replData('exchangeData:error:', 'exchange');
    replData('signData:error:', 'sign');
    replData('primingSignatureForData:error:', 'prime');
    replVerify();
    // Type 2 (store machine) Anisette: borrow the phone's headers instead of
  // provisioning the guest. Replace the return of +[AMSAnisette
  // _headersForRequest:account:type:] for type 2.
  (function hookAnisette2() {
    const amc = cls('AMSAnisette');
    const getClassMethod = new NativeFunction(g('class_getClassMethod'), P, [P, P]);
    const m = getClassMethod(amc, sel('_headersForRequest:account:type:'));
    if (m.isNull()) { log('anisette2: method not found'); return; }
    Interceptor.attach(methodImp(m), {
      onEnter(a) { this.ty = a[4].toInt32(); this.url = urlOf(a[2]); },
      onLeave(rv) {
        if (this.ty !== 2) return;
        const r = call('anisette2', { url: this.url });
        if (!r.ok || !r.headers) { log('anisette2 url=' + this.url + ' -> phone FAILED ' + (r.err || r.why || '')); return; }
        const names = Object.keys(r.headers);
        const dict = mP(cls('NSMutableDictionary'), sel('dictionary'));
        names.forEach((k) => mSetObj(dict, sel('setObject:forKey:'), nsstr(r.headers[k]), nsstr(k)));
        log('anisette2 url=' + this.url + ' -> injected [' + names.join(',') + ']');
        rv.replace(dict);
      }
    });
    installed++;
  })();
  hookDealloc();
    return { ok: true, installed };
  }
};
"""

AMS = "/System/Library/PrivateFrameworks/AppleMediaServices.framework/AppleMediaServices"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--guest", required=True)
    ap.add_argument("--phone", required=True)
    ap.add_argument("--phone-process", default="accountsd")
    ap.add_argument("--processes", default="accountsd,appstored,amsengagementd,AppStore",
                    help="guest processes to bridge (comma separated)")
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    out = open(a.out, "a", buffering=1) if a.out else None
    lock = __import__("threading").Lock()

    def emit(line: str) -> None:
        line = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3] + " " + line
        with lock:
            print(line, flush=True)
            if out:
                out.write(line + "\n")

    mgr = frida.get_device_manager()
    phone = mgr.add_remote_device(a.phone)
    ps = phone.attach(a.phone_process)
    psc = ps.create_script(PHONE_JS)
    psc.load()
    api = psc.exports_sync
    if not api.probe().get("present"):
        emit("[bridge] AMSMescalFairPlay is not loaded in the phone process")
        return 1
    ps.on("detached", lambda reason, *_: emit(f"[phone detached] {reason}"))

    # one phone engine, shared; every guest op is serialized through this lock
    api_lock = __import__("threading").Lock()

    def handle(p: dict) -> dict:
        op = p["op"]
        with api_lock:
            if op == "open":
                return api.open(p["mtype"])
            if op in ("exchange", "sign", "prime"):
                return getattr(api, op)(p["sid"], p.get("b64", ""))
            if op == "verify":
                return api.verify(p["sid"], p.get("sig", ""), p.get("b64", ""))
            if op == "verifyPrime":
                return api.verify_prime(p["sid"], p.get("sig", ""))
            if op == "complete":
                return api.complete(p["sid"])
            if op == "teardown":
                return api.teardown(p["sid"])
            if op == "anisette2":
                return api.anisette2(p.get("url", ""))
        return {"ok": False, "why": "unknown op " + op}

    guest = mgr.add_remote_device(a.guest)
    work: "queue.Queue" = queue.Queue()
    scripts = {}   # name -> script (currently attached)
    blocked = {}   # name -> reason (attach refused with a real error; do not retry)

    def make_handler(name):
        def on_message(m, _data):
            if m.get("type") != "send":
                emit(f"[{name} script] " + str(m.get("description") or m))
                return
            pl = m["payload"]
            if pl.get("t") == "log":
                emit(f"[{name}] " + pl["msg"])
            elif pl.get("t") == "fp":
                work.put((name, pl))
        return on_message

    def on_detached(name):
        def cb(reason, *_):
            emit(f"[{name} detached] {reason}")
            scripts.pop(name, None)  # let it re-attach when the process respawns
        return cb

    def attach_one(name: str) -> None:
        if name in scripts or name in blocked:
            return
        try:
            gs = guest.attach(name)
        except frida.ProcessNotFoundError:
            return  # not running yet; try again later
        except Exception as e:  # attach refused/killed it (anti-debug) — stop retrying
            blocked[name] = str(e)
            emit(f"[bridge] {name}: cannot attach, will not retry ({e})")
            return
        try:
            gsc = gs.create_script(GUEST_JS)
            gsc.on("message", make_handler(name))
            gs.on("detached", on_detached(name))
            gsc.load()
            r = gsc.exports_sync.install(AMS)
        except Exception as e:
            blocked[name] = str(e)
            emit(f"[bridge] {name}: install failed, will not retry ({e})")
            return
        if not r.get("ok"):
            blocked[name] = r.get("why")
            emit(f"[bridge] {name}: {r.get('why')}")
            return
        scripts[name] = gsc
        emit(f"[bridge] {name}: {r['installed']} hooks")

    names = [n.strip() for n in a.processes.split(",") if n.strip()]
    for name in names:
        attach_one(name)
    if not scripts:
        emit("[bridge] no guest process bridged yet; will keep trying as they start. Ctrl-C to stop")
    else:
        emit(f"[bridge] guest {a.guest} -> phone {a.phone}: bridging {list(scripts)}. Lazily-started "
             f"processes are attached when they appear. Ctrl-C to stop")

    tick = 0
    try:
        while True:
            try:
                name, p = work.get(timeout=0.5)
            except queue.Empty:
                tick += 1
                if tick % 6 == 0:  # ~every 3s, pick up newly-started processes
                    for n in names:
                        attach_one(n)
                continue
            try:
                res = handle(p)
            except Exception as e:
                res = {"ok": False, "why": f"bridge: {e}"}
                emit(f"[bridge] {name} {p.get('op')} failed: {e}")
            try:
                if name in scripts:
                    scripts[name].post({"type": f"fp-{p['id']}", **res})
            except Exception as e:
                emit(f"[bridge] reply to {name} failed: {e}")
    except KeyboardInterrupt:
        pass
    finally:
        for gsc in list(scripts.values()):
            try:
                gsc.unload()
            except Exception:
                pass
        try:
            ps.detach()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
