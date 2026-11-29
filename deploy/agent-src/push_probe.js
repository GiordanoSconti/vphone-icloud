// Read-only probe: where does akd keep the APNs push token, and what is it?
// Run against the guest akd and the real-phone akd (deploy/push_probe.sh).
import ObjC from 'frida-objc-bridge';

function str(v) {
  if (v === null || v === undefined) return null;
  try {
    const o = (v instanceof ObjC.Object) ? v : new ObjC.Object(v);
    if (o.isKindOfClass_(ObjC.classes.NSData)) {
      const n = o.length();
      const b = o.bytes().readByteArray(Math.min(n, 64));
      const hex = Array.from(new Uint8Array(b)).map((x) => ('0' + x.toString(16)).slice(-2)).join('');
      return 'data:' + n + ':' + hex;
    }
    return 'str:' + o.toString();
  } catch (e) { return 'err:' + e; }
}

function surface() {
  const out = [];
  Object.keys(ObjC.classes).forEach((n) => {
    if (!/^AK.*Push|^APSConnection$|^AKDevice$/.test(n)) return;
    let ms = [];
    try { ms = ObjC.classes[n].$ownMethods.filter((m) => /token|push|aps/i.test(m)); } catch (e) {}
    if (ms.length) out.push({ cls: n, methods: ms });
  });
  return out;
}

function tokens() {
  const res = {};
  const tryObj = (label, obj) => {
    if (!obj) return;
    ['publicAPSTokenString', 'publicAPSToken', 'pushToken', 'publicToken', 'apsToken'].forEach((sel) => {
      try {
        if (obj.respondsToSelector_(ObjC.selector(sel))) res[label + '.' + sel] = str(obj[sel]());
      } catch (e) { res[label + '.' + sel] = 'err:' + e; }
    });
  };
  const H = ObjC.classes.AKAppleIDPushHelperService;
  if (H) {
    let svc = null;
    ['sharedService', 'sharedInstance', 'sharedHelper'].forEach((s) => {
      if (svc) return;
      try { if (H.respondsToSelector_(ObjC.selector(s))) svc = H[s](); } catch (e) {}
    });
    if (svc) tryObj('AKAppleIDPushHelperService', svc);
    else res['AKAppleIDPushHelperService'] = 'no shared accessor; class methods: ' +
      H.$ownMethods.filter((m) => m[0] === '+').join(', ');
  } else res['AKAppleIDPushHelperService'] = 'class missing';
  const D = ObjC.classes.AKDevice;
  if (D) { try { tryObj('AKDevice.currentDevice', D.currentDevice()); } catch (e) { res['AKDevice'] = 'err:' + e; } }
  return res;
}

rpc.exports = { surface, tokens };
