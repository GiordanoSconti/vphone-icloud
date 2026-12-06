#!/usr/bin/env python3
"""Phone-side probe for the store's type 2 Anisette (machine) headers.

The guest's store sign-in now gets through FairPlay SAP (fp_sap_bridge) but
then fails provisioning the machine ADI: AMSErrorDomain 307 "Anisette
Provisioning Failed". Instead of provisioning the guest (the adid path that
locked the account before), the plan is to borrow the type 2 Anisette the phone
already has, the way the akd agent borrows type 1.

This only checks whether the phone can produce those headers on demand. It
calls +[AMSAnisette _headersForRequest:account:type:] with type 2 and reports
the header NAMES and value LENGTHS only (never the values, they identify the
machine). No network, no account change.

  adi2_engine.py --host 192.168.0.216:27042 --process accountsd --probe
"""
from __future__ import annotations
import argparse, sys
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
const cls = (n) => getClass(Memory.allocUtf8String(n));
const mP = new NativeFunction(msg, P, [P, P]);
const mPP = new NativeFunction(msg, P, [P, P, P]);
const mPU = new NativeFunction(msg, P, [P, P, 'uint64']);
const mU = new NativeFunction(msg, 'uint64', [P, P]);
const mHeaders = new NativeFunction(msg, P, [P, P, P, P, 'int64']); // _headersForRequest:account:type:
function nsstr(s) { return mPP(cls('NSString'), sel('stringWithUTF8String:'), Memory.allocUtf8String(s)); }
function cstr(p) { try { return p.isNull() ? null : mP(p, sel('UTF8String')).readUtf8String(); } catch (e) { return null; } }
function has(o, s) { return !o.isNull() && respondsTo(object_getClass(o), sel(s)); }

rpc.exports = {
  probe(urlStr, type) {
    const amc = cls('AMSAnisette');
    if (amc.isNull()) return { ok: false, why: 'AMSAnisette not loaded' };
    const url = mPP(cls('NSURL'), sel('URLWithString:'), nsstr(urlStr));
    const req = mPP(cls('NSMutableURLRequest'), sel('requestWithURL:'), url);
    if (req.isNull()) return { ok: false, why: 'could not build request' };
    let dict;
    try { dict = mHeaders(amc, sel('_headersForRequest:account:type:'), req, NULL, type); }
    catch (e) { return { ok: false, why: 'call threw ' + e }; }
    if (dict.isNull()) return { ok: false, why: 'returned nil', type };
    if (!has(dict, 'allKeys')) return { ok: false, why: 'not a dictionary (' + cstr(mP(mP(dict, sel('class')), sel('description'))) + ')' };
    const keys = mP(dict, sel('allKeys'));
    const n = Number(mU(keys, sel('count')));
    const out = [];
    for (let i = 0; i < n; i++) {
      const k = mPU(keys, sel('objectAtIndex:'), i);
      const v = mPP(dict, sel('objectForKey:'), k);
      let len = '?';
      try { if (has(v, 'length')) len = Number(mU(v, sel('length'))); else if (has(v, 'UTF8String')) len = (cstr(v) || '').length; } catch (e) {}
      out.push({ name: cstr(k), len });
    }
    return { ok: true, type, headers: out };
  }
};
"""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="accountsd")
    ap.add_argument("--url", default="https://auth.itunes.apple.com/auth/v1/native")
    ap.add_argument("--probe", action="store_true")
    a = ap.parse_args()

    dev = frida.get_device_manager().add_remote_device(a.host)
    s = dev.attach(a.process)
    sc = s.create_script(JS)
    sc.load()
    api = sc.exports_sync
    for t in (1, 2):
        r = api.probe(a.url, t)
        if r.get("ok"):
            hs = ", ".join(f"{h['name']}({h['len']})" for h in r["headers"])
            print(f"[adi2] type {t}: {hs or '(empty dict)'}")
        else:
            print(f"[adi2] type {t}: FAILED ({r.get('why')})")
    print("[adi2] note: X-Apple-AMD / X-Apple-AMD-M present on type 2 means the phone can be the source")
    return 0


if __name__ == "__main__":
    sys.exit(main())
