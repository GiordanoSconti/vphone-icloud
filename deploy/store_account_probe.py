#!/usr/bin/env python3
"""Read-only: shape of the Accounts store (types, account properties, credential)
on the phone or the guest. Prints key names, classes and lengths only — never
values (identifiers are UUIDs; usernames/DSIDs/tokens are shown as lengths).
Raw objc runtime only (works on the phone's frida-server).

  store_account_probe.py --host 192.168.0.216:27042 --spawn com.apple.Preferences
  store_account_probe.py --host 192.168.64.10:27042 --process Preferences
"""
from __future__ import annotations
import argparse, json, sys, time
import frida

JS = r"""
const g = (n) => Module.getGlobalExportByName(n);
const P = 'pointer';
const getClass = new NativeFunction(g('objc_getClass'), P, [P]);
const selReg = new NativeFunction(g('sel_registerName'), P, [P]);
const objGetClass = new NativeFunction(g('object_getClass'), P, [P]);
const className = new NativeFunction(g('class_getName'), P, [P]);
const ms = g('objc_msgSend');
const m0 = new NativeFunction(ms, P, [P, P]);
const m1 = new NativeFunction(ms, P, [P, P, P]);
const m2 = new NativeFunction(ms, P, [P, P, P, P]);
const mUL = new NativeFunction(ms, 'ulong', [P, P]);
const mIdx = new NativeFunction(ms, P, [P, P, 'ulong']);
const mB = new NativeFunction(ms, 'bool', [P, P]);
const mB1 = new NativeFunction(ms, 'bool', [P, P, P]);
const S = (n) => selReg(Memory.allocUtf8String(n));
const C = (n) => getClass(Memory.allocUtf8String(n));
const cls = (o) => className(objGetClass(o)).readUtf8String();
const resp = (o, s) => !o.isNull() && mB1(o, S('respondsToSelector:'), S(s));
const NS = (s) => m1(C('NSString'), S('stringWithUTF8String:'), Memory.allocUtf8String(s));
const str = (o) => { if (o.isNull()) return null; const u = m0(o, S('UTF8String')); return u.isNull() ? null : u.readUtf8String(); };
const isKind = (o, c) => !o.isNull() && mB1(o, S('isKindOfClass:'), C(c));
function shape(o) {
  if (o.isNull()) return 'nil';
  const c = cls(o);
  if (isKind(o, 'NSString')) return c + ' len=' + Number(mUL(o, S('length')));
  if (isKind(o, 'NSData')) return c + ' len=' + Number(mUL(o, S('length')));
  if (isKind(o, 'NSArray') || isKind(o, 'NSSet') || isKind(o, 'NSDictionary')) return c + ' count=' + Number(mUL(o, S('count')));
  if (isKind(o, 'NSNumber')) return c;
  if (isKind(o, 'NSDate')) return c;
  return c;
}
function arr(o) { const out = []; if (o.isNull()) return out; const n = Number(mUL(o, S('count'))); for (let i = 0; i < n; i++) out.push(mIdx(o, S('objectAtIndex:'), i)); return out; }
function dictShape(d) {
  const out = {};
  if (d.isNull() || !isKind(d, 'NSDictionary')) return out;
  for (const k of arr(m0(d, S('allKeys')))) out[str(m0(k, S('description')))] = shape(m1(d, S('objectForKey:'), k));
  return out;
}
rpc.exports = {
  probe(typeIds) {
    const res = { frida: Frida.version, types: [], accounts: [] };
    const store = m0(m0(C('ACAccountStore'), S('alloc')), S('init'));
    if (store.isNull()) return { error: 'ACAccountStore init nil' };
    if (resp(store, 'allAccountTypes')) for (const t of arr(m0(store, S('allAccountTypes')))) res.types.push(str(m0(t, S('identifier'))));
    for (const tid of typeIds) {
      const type = m1(store, S('accountTypeWithAccountTypeIdentifier:'), NS(tid));
      if (type.isNull()) { res.accounts.push({ type: tid, note: 'type not present' }); continue; }
      const accts = arr(m1(store, S('accountsWithAccountType:'), type));
      if (!accts.length) { res.accounts.push({ type: tid, note: '0 accounts' }); continue; }
      for (const a of accts) {
        const info = { type: tid, identifier: str(m0(a, S('identifier'))) };
        info.username = shape(m0(a, S('username')));
        if (resp(a, 'isActive')) info.active = mB(a, S('isActive'));
        if (resp(a, 'isAuthenticated')) info.authenticated = mB(a, S('isAuthenticated'));
        info.parent = resp(a, 'parentAccount') ? shape(m0(a, S('parentAccount'))) : '?';
        info.properties = dictShape(m0(a, S('accountProperties')));
        let cred = ptr(0);
        if (resp(store, 'credentialForAccount:error:')) {
          const ep = Memory.alloc(8); ep.writePointer(ptr(0));
          cred = m2(store, S('credentialForAccount:error:'), a, ep);
          const e = ep.readPointer();
          if (!e.isNull()) info.credentialError = cls(e) + ' code=' + Number(mUL(e, S('code')));
        } else info.credentialAccess = 'no credentialForAccount:error:';
        info.credential = shape(cred);
        if (!cred.isNull()) {
          if (resp(cred, 'credentialType')) info.credentialType = str(m0(cred, S('credentialType')));
          for (const s of ['password', 'token', 'oauthToken', 'oauthRefreshToken']) if (resp(cred, s)) info['cred.' + s] = shape(m0(cred, S(s)));
          if (resp(cred, 'credentialItems')) info.credentialItems = dictShape(m0(cred, S('credentialItems')));
        }
        res.accounts.push(info);
      }
    }
    return res;
  }
};
"""

TYPES = [
    "com.apple.account.iTunesStore",
    "com.apple.account.iTunesStore.sandbox",
    "com.apple.account.AppleAccount",
    "com.apple.account.AppleIDAuthentication",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--process", default="")
    ap.add_argument("--pid", type=int, default=0)
    ap.add_argument("--spawn", default="")
    a = ap.parse_args()
    dev = frida.get_device_manager().add_remote_device(a.host)
    spawned = 0
    if a.spawn:
        spawned = dev.spawn([a.spawn]); target = spawned
    elif a.pid:
        target = a.pid
    elif a.process:
        target = a.process
    else:
        raise SystemExit("serve --process, --pid o --spawn")
    s = dev.attach(target)
    try:
        sc = s.create_script(JS); sc.load()
        if spawned:
            dev.resume(spawned); time.sleep(2.0)
        r = sc.exports_sync.probe(TYPES)
    finally:
        try: s.detach()
        except Exception: pass
    print(json.dumps(r, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    sys.exit(main())
