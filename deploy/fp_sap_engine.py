#!/usr/bin/env python3
"""Phone-side FairPlay SAP (Mescal) engine, and its self-test.

B (see docs/STATUS.md): the guest's accountsd cannot build a FairPlay SAP
setup buffer the store accepts, because its SEP has no FairPlay identity. The
real iPhone can. This drives -[AMSMescalFairPlay ...] in the phone's accountsd
over Frida so its real SEP does the SAP work; the guest side (built later)
forwards each operation here.

This file alone does NOT sign in or touch the account. --selftest only opens a
SAP session on the phone and asks for a priming signature over dummy bytes, to
prove the phone engine answers. Values are never printed: only lengths.

Raw objc runtime (no frida-objc-bridge): the phone frida-server drops large
scripts, as objc_map.py already relies on.

  fp_sap_engine.py --host 192.168.0.216:27042 --process accountsd --selftest
"""
from __future__ import annotations
import argparse, base64, sys
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const object_getClass = new NativeFunction(g('object_getClass'), P, [P]);
const respondsTo = new NativeFunction(g('class_respondsToSelector'), 'bool', [P, P]);
const msg = g('objc_msgSend');
const S = {};
const sel = (s) => S[s] || (S[s] = selReg(Memory.allocUtf8String(s)));
const mP = new NativeFunction(msg, P, [P, P]);
const mPP = new NativeFunction(msg, P, [P, P, P]);
const mPq = new NativeFunction(msg, P, [P, P, 'int64']);
const mPpp = new NativeFunction(msg, P, [P, P, P, P]);
const mPppp = new NativeFunction(msg, 'bool', [P, P, P, P, P]);
const mPpl = new NativeFunction(msg, P, [P, P, P, 'uint64']);
const mU = new NativeFunction(msg, 'uint64', [P, P]);
const mB = new NativeFunction(msg, 'bool', [P, P]);

function cls(n) { return getClass(Memory.allocUtf8String(n)); }
function has(o, s) { return !o.isNull() && respondsTo(object_getClass(o), sel(s)); }
function nsdata(bytes) { // bytes: ArrayBuffer
  const buf = Memory.alloc(bytes.byteLength || 1);
  if (bytes.byteLength) buf.writeByteArray(bytes);
  return mPpl(cls('NSData'), sel('dataWithBytes:length:'), buf, bytes.byteLength);
}
function dataToB64(d) {
  if (d.isNull()) return null;
  const s = mPq(d, sel('base64EncodedStringWithOptions:'), 0);
  return s.isNull() ? null : mP(s, sel('UTF8String')).readUtf8String();
}
const mInitB64 = new NativeFunction(msg, P, [P, P, P, 'uint64']);
const mHeaders = new NativeFunction(msg, P, [P, P, P, P, 'int64']);
function b64ToData(b64) {
  const s = mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String(b64));
  return mInitB64(mP(cls('NSData'), sel('alloc')), sel('initWithBase64EncodedString:options:'), s, 0);
}
function errDesc(p) {
  try {
    const e = p.readPointer();
    if (e.isNull()) return null;
    const d = mP(e, sel('domain')); const c = mU(e, sel('code'));
    return (d.isNull() ? '?' : mP(d, sel('UTF8String')).readUtf8String()) + ':' + c;
  } catch (x) { return 'errreadfail'; }
}

const SESS = {};
let NEXT = 1;

function callDataSel(obj, selName, inData) {
  const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
  const out = mPpp(obj, sel(selName), inData, errp);
  return { out, err: errDesc(errp) };
}

rpc.exports = {
  probe() {
    const c = cls('AMSMescalFairPlay');
    return { present: !c.isNull(),
             initSel: has(mP(c, sel('alloc')), 'initWithMescalType:error:') ? 'initWithMescalType:error:'
                      : 'initWithMescalType:logKey:error:' };
  },
  open(type) {
    const c = cls('AMSMescalFairPlay');
    if (c.isNull()) return { ok: false, why: 'AMSMescalFairPlay not loaded' };
    const init2 = new NativeFunction(msg, P, [P, P, 'int64', P]);
    const init3 = new NativeFunction(msg, P, [P, P, 'int64', P, P]);
    let errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    let obj = NULL, used = null;
    // try the 2-arg init first
    try { obj = init2(mP(c, sel('alloc')), sel('initWithMescalType:error:'), type, errp); used = 'initWithMescalType:error:'; } catch (e) { obj = NULL; }
    if (obj.isNull()) {
      errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
      const lk = mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String('fpsap-bridge'));
      try { obj = init3(mP(c, sel('alloc')), sel('initWithMescalType:logKey:error:'), type, lk, errp); used = 'initWithMescalType:logKey:error:'; } catch (e) { obj = NULL; }
    }
    if (obj.isNull()) return { ok: false, why: 'init returned nil', err: errDesc(errp) };
    const id = NEXT++; SESS[id] = obj;
    return { ok: true, id, via: used };
  },
  prime(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const inData = b64 ? b64ToData(b64) : nsdata(new ArrayBuffer(0));
    const r = callDataSel(obj, 'primingSignatureForData:error:', inData);
    return { ok: !r.out.isNull(), err: r.err, out: dataToB64(r.out), len: r.out.isNull() ? 0 : Number(mU(r.out, sel('length'))) };
  },
  exchange(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const r = callDataSel(obj, 'exchangeData:error:', b64ToData(b64));
    return { ok: !r.out.isNull(), err: r.err, out: dataToB64(r.out), len: r.out.isNull() ? 0 : Number(mU(r.out, sel('length'))) };
  },
  sign(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const r = callDataSel(obj, 'signData:error:', b64ToData(b64));
    return { ok: !r.out.isNull(), err: r.err, out: dataToB64(r.out), len: r.out.isNull() ? 0 : Number(mU(r.out, sel('length'))) };
  },
  verify(id, sigB64, dataB64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const f = new NativeFunction(msg, 'bool', [P, P, P, P, P]);
    const ok = f(obj, sel('verifySignature:forData:error:'), b64ToData(sigB64), b64ToData(dataB64), errp);
    return { ok: !!ok, err: errDesc(errp) };
  },
  verifyPrime(id, sigB64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const f = new NativeFunction(msg, 'bool', [P, P, P, P]);
    const ok = f(obj, sel('verifyPrimeSignature:error:'), b64ToData(sigB64), errp);
    return { ok: !!ok, err: errDesc(errp) };
  },
  complete(id) { const o = SESS[id]; return { complete: o ? !!mB(o, sel('isComplete')) : null }; },
  teardown(id) { const o = SESS[id]; if (o) { try { mP(o, sel('_teardownSession')); } catch (e) {} delete SESS[id]; } return { ok: true }; },

  anisette2(urlStr) {
    const amc = cls('AMSAnisette'); if (amc.isNull()) return { ok: false, why: 'AMSAnisette not loaded' };
    const url = mPP(cls('NSURL'), sel('URLWithString:'), mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String(urlStr)));
    const req = mPP(cls('NSMutableURLRequest'), sel('requestWithURL:'), url);
    let dict;
    try { dict = mHeaders(amc, sel('_headersForRequest:account:type:'), req, NULL, 2); }
    catch (e) { return { ok: false, why: 'call threw ' + e }; }
    if (dict.isNull()) return { ok: false, why: 'returned nil' };
    const keys = mP(dict, sel('allKeys')); const n = Number(mU(keys, sel('count'))); const h = {};
    for (let i = 0; i < n; i++) {
      const k = mPq(keys, sel('objectAtIndex:'), i);
      const v = mPP(dict, sel('objectForKey:'), k);
      const kn = mP(k, sel('UTF8String')).readUtf8String();
      let vv = null; try { if (has(v, 'UTF8String')) vv = mP(v, sel('UTF8String')).readUtf8String(); } catch (e) {}
      if (vv !== null) h[kn] = vv;
    }
    return { ok: true, headers: h };
  },
  cachedCert() {
    // the public SAP setup certificate this device already has in its AMS cache
    try {
      const c = cls('AMSMescalSession');
      if (!c.isNull()) {
        const sess = mP(c, sel('defaultSession'));
        if (has(sess, '_cachedCertData')) {
          const d = mP(sess, sel('_cachedCertData'));
          if (!d.isNull()) return { via: '_cachedCertData', len: Number(mU(d, sel('length'))), b64: dataToB64(d) };
        }
      }
    } catch (e) {}
    return { via: null, len: 0, b64: null };
  },
  fpdiProbe() {
    const c = cls('AMSFairPlayDeviceIdentitySession');
    return { present: !c.isNull() };
  },
  fpdiOpen(level) {
    const c = cls('AMSFairPlayDeviceIdentitySession');
    if (c.isNull()) return { ok: false, why: 'AMSFairPlayDeviceIdentitySession not loaded' };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const init = new NativeFunction(msg, P, [P, P, 'int64', P]);
    let obj = NULL;
    try { obj = init(mP(c, sel('alloc')), sel('initWithLevel:error:'), level, errp); } catch (e) { return { ok: false, why: 'init threw ' + e }; }
    if (obj.isNull()) return { ok: false, why: 'init nil', err: errDesc(errp) };
    const id = NEXT++; SESS[id] = obj;
    let sidv = null; try { sidv = Number(mU(obj, sel('fpdiSessionId'))); } catch (e) {}
    return { ok: true, id, fpdiSessionId: sidv };
  },
  fpdiCreation(id) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const out = mPP(obj, sel('creationDataWithError:'), errp);
    return { ok: !out.isNull(), err: errDesc(errp), out: dataToB64(out), len: out.isNull() ? 0 : Number(mU(out, sel('length'))) };
  },
  fpdiInit(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const out = mPpp(obj, sel('initializationDataWithCreationResponseData:error:'), b64ToData(b64), errp);
    return { ok: !out.isNull(), err: errDesc(errp), out: dataToB64(out), len: out.isNull() ? 0 : Number(mU(out, sel('length'))) };
  },
  fpdiSetup(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const ok = mPppp(obj, sel('setupSessionWithInitializationResponseData:error:'), b64ToData(b64), errp);
    return { ok: !!ok, err: errDesc(errp) };
  },
  fpdiSign(id, b64) {
    const obj = SESS[id]; if (!obj) return { ok: false, why: 'no session ' + id };
    const errp = Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
    const out = mPpp(obj, sel('signatureForData:error:'), b64ToData(b64), errp);
    return { ok: !out.isNull(), err: errDesc(errp), out: dataToB64(out), len: out.isNull() ? 0 : Number(mU(out, sel('length'))) };
  }
};
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="accountsd")
    ap.add_argument("--type", type=int, default=1, help="Mescal type (1 = default/auth)")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--cert-test", action="store_true",
                    help="feed the device's own cached SAP setup certificate to exchangeData: (no network, no account)")
    a = ap.parse_args()
    a.type_set = "--type" in sys.argv

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    sc = s.create_script(JS)
    sc.load()
    api = sc.exports_sync

    probe = api.probe()
    print(f"[fp] {a.host}/{a.process}: AMSMescalFairPlay present={probe.get('present')}")
    if not probe.get("present"):
        print("[fp] class not loaded in this process")
        return 1

    if a.cert_test:
        c = api.cachedCert()
        print(f"[fp] cached setup cert: via={c.get('via')} len={c.get('len')}")
        if not c.get("b64"):
            print("[fp] no cached certificate on this device (open the App Store once on it, then retry)")
            return 3
        o = api.open(a.type)
        print(f"[fp] open(type={a.type}): ok={o.get('ok')} via={o.get('via')} err={o.get('err')}")
        if not o.get("ok"):
            return 2
        x = api.exchange(o["id"], c["b64"])
        print(f"[fp] exchange(cert) -> len={x.get('len')} err={x.get('err')} complete={api.complete(o['id']).get('complete')}")
        api.teardown(o["id"])
        print("[fp] RESULT:", "phone builds the SAP setup message from the certificate" if (x.get("len") or 0) > 0
              else "phone did not build a message")
        return 0

    if a.selftest:
        empty = base64.b64encode(b"").decode()
        dummy = base64.b64encode(b"\x01" * 16).decode()
        produced = False
        for t in (a.type,) if a.type_set else (0, 1, 2, 3, 4, 5):
            o = api.open(t)
            if not o.get("ok"):
                print(f"[fp] type={t}: open failed err={o.get('err')} why={o.get('why')}")
                continue
            sid = o["id"]
            comp = api.complete(sid).get("complete")
            pe = api.prime(sid, empty)
            pd = api.prime(sid, dummy)
            xe = api.exchange(sid, empty)
            xd = api.exchange(sid, dummy)
            print(f"[fp] type={t} isComplete={comp} "
                  f"prime(0)->{pe.get('len')}/{pe.get('err')} "
                  f"prime(16)->{pd.get('len')}/{pd.get('err')} "
                  f"exch(0)->{xe.get('len')}/{xe.get('err')} "
                  f"exch(16)->{xd.get('len')}/{xd.get('err')}")
            if max(pe.get('len') or 0, pd.get('len') or 0, xe.get('len') or 0, xd.get('len') or 0) > 0:
                produced = True
            api.teardown(sid)
        fp = api.fpdiProbe()
        print(f"[fp] AMSFairPlayDeviceIdentitySession present={fp.get('present')}")
        if fp.get("present"):
            for lvl in (0, 1, 2, 3):
                o = api.fpdiOpen(lvl)
                if not o.get("ok"):
                    print(f"[fp] fpdi level={lvl}: open failed err={o.get('err')} why={o.get('why')}")
                    continue
                cr = api.fpdiCreation(o["id"])
                print(f"[fp] fpdi level={lvl} sessId={o.get('fpdiSessionId')} "
                      f"creationData -> len={cr.get('len')} err={cr.get('err')}")
                if (cr.get("len") or 0) > 0:
                    produced = True
                api.teardown(o["id"])
        print("[fp] RESULT:", "an operation produced a local FairPlay buffer -> engine usable"
              if produced else "no operation produced a local buffer with dummy input")
    return 0


if __name__ == "__main__":
    sys.exit(main())
