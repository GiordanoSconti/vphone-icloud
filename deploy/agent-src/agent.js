// AnisetteRemote AuthKit hooks as a Frida agent (Frida 17, bundled ObjC bridge).
// Faithful port of guest/AnisetteRemote.tweak/AnisetteRemote.m, but running inside
// Frida's (trusted, r-x) agent instead of a dlopen'd dylib that AMFI denies execute.
import ObjC from 'frida-objc-bridge';

let SNAP = null;      // latest snapshot pushed from host
const KEEP = [];      // keep NativeCallbacks alive for process lifetime
const HOOKED = {};    // idempotency
let INSTALLED = false;

const P = 'pointer';

function log(s) { send({ event: 'log', msg: s }); }

let CALLS = 0;
function tap(n) { log('CALL #' + (++CALLS) + ' ' + n + ' (snap=' + (SNAP && SNAP.mdM ? 'yes' : 'no') + ')'); }

function nsstr(s) {
  if (s === null || s === undefined || s === '') return null;
  return ObjC.classes.NSString.stringWithString_(s);
}

function applyIvars(objHandle) {
  if (!SNAP) return;
  try {
    const o = new ObjC.Object(objHandle);
    if (SNAP.mdM) o.setValue_forKey_(SNAP.mdM, 'machineID');
    if (SNAP.md) o.setValue_forKey_(SNAP.md, 'oneTimePassword');
    if (SNAP.mdRinfo) {
      const n = ObjC.classes.NSNumber.numberWithLongLong_(parseInt(SNAP.mdRinfo, 10) || 0);
      o.setValue_forKey_(n, 'routingInfo');
    }
  } catch (e) { log('applyIvars err ' + e); }
}

function makeAnisette() {
  if (!SNAP || !SNAP.mdM || !SNAP.md) return null;
  const cls = ObjC.classes.AKAnisetteData;
  if (!cls) { log('AKAnisetteData missing'); return null; }
  try {
    const d = cls.alloc().init();
    applyIvars(d.handle);
    return d;
  } catch (e) { log('makeAnisette err ' + e); return null; }
}

function headerDict() {
  const m = ObjC.classes.NSMutableDictionary.dictionary();
  const put = (k, v) => { if (v) m.setObject_forKey_(v, k); };
  if (SNAP) {
    put('X-Apple-I-MD', SNAP.md);
    put('X-Apple-I-MD-M', SNAP.mdM);
    put('X-Apple-I-MD-LU', SNAP.mdLu);
    put('X-Apple-I-MD-RINFO', SNAP.mdRinfo);
    put('X-MMe-Client-Info', SNAP.clientInfo);
    put('X-Mme-Device-Id', SNAP.deviceId);
    put('X-Apple-I-Client-Time', SNAP.clientTime);
  }
  return m;
}

// Invoke an existing ObjC block pointer. Layout: isa,flags,reserved,invoke(@16).
function callBlock(blockPtr, argTypes, args) {
  if (blockPtr.isNull()) return;
  // arm64e: the invoke pointer is signed; re-sign it for NativeFunction (was EXC_ARM_PAC_FAIL in akd).
  const invoke = blockPtr.add(2 * Process.pointerSize).readPointer().strip().sign();
  const fn = new NativeFunction(invoke, 'void', ['pointer'].concat(argTypes));
  fn.apply(null, [blockPtr].concat(args));
}

// Replace -[cls sel] with a NativeCallback of explicit ABI.
// makeFn(origFn, args) -> return value (non-void).
function hook(clsName, selName, retType, argTypes, makeFn) {
  const key = clsName + '|' + selName;
  if (HOOKED[key]) return false;
  const c = ObjC.classes[clsName];
  if (!c) { log('no class ' + clsName); return false; }
  const m = c['- ' + selName];
  if (!m) { log('no method -[' + clsName + ' ' + selName + ']'); return false; }
  const orig = m.implementation;
  const origFn = new NativeFunction(orig, retType, argTypes);
  const cb = new NativeCallback(function () {
    const args = Array.prototype.slice.call(arguments);
    try { return makeFn(origFn, args); }
    catch (e) { log('hook ' + key + ' err ' + e); return origFn.apply(null, args); }
  }, retType, argTypes);
  KEEP.push(cb);
  m.implementation = cb;
  HOOKED[key] = true;
  log('hooked -[' + clsName + ' ' + selName + ']');
  return true;
}

function installHooks() {
  if (!ObjC.available) { log('ObjC not available'); return; }
  log('installing hooks; snapshot=' + (SNAP ? 'yes' : 'none'));

  const CTRL = 'AKAnisetteProvisioningController';

  // Bypass orig when a snapshot is present: serve fabricated anisette directly
  // instead of letting akd attempt (and fail) real provisioning on this guest.
  hook(CTRL, 'anisetteDataWithError:', P, [P, P, P], (orig, a) => {
    tap('anisetteDataWithError:');
    if (SNAP && SNAP.mdM) {
      const made = makeAnisette();
      log('  -> makeAnisette ' + (made ? 'ok' : 'FAIL'));
      if (made) { if (!a[2].isNull()) a[2].writePointer(ptr(0)); return made.handle; }
    }
    const data = orig(a[0], a[1], a[2]);
    if (SNAP && SNAP.mdM && !data.isNull()) { applyIvars(data); if (!a[2].isNull()) a[2].writePointer(ptr(0)); }
    return data;
  });

  hook(CTRL, 'anisetteDataForURLRequest:error:', P, [P, P, P, P], (orig, a) => {
    tap('anisetteDataForURLRequest:error:');
    if (SNAP && SNAP.mdM) {
      const made = makeAnisette();
      log('  -> makeAnisette ' + (made ? 'ok' : 'FAIL'));
      if (made) { if (!a[3].isNull()) a[3].writePointer(ptr(0)); return made.handle; }
    }
    const data = orig(a[0], a[1], a[2], a[3]);
    if (SNAP && SNAP.mdM && !data.isNull()) { applyIvars(data); if (!a[3].isNull()) a[3].writePointer(ptr(0)); }
    return data;
  });

  const fetchError = (orig, a) => {
    tap('fetchAnisetteDataAndProvisionIfNecessary:error:');
    if (SNAP && SNAP.mdM) {
      const made = makeAnisette();
      log('  -> makeAnisette ' + (made ? 'ok' : 'FAIL'));
      if (made) { if (!a[3].isNull()) a[3].writePointer(ptr(0)); return made.handle; }
    }
    const data = orig(a[0], a[1], a[2], a[3]);
    if (SNAP && SNAP.mdM && !data.isNull()) { applyIvars(data); if (!a[3].isNull()) a[3].writePointer(ptr(0)); }
    return data;
  };
  hook(CTRL, 'fetchAnisetteDataAndProvisionIfNecessary:error:', P, [P, P, 'bool', P], fetchError);
  hook(CTRL, '_fetchAnisetteDataAndProvisionIfNecessary:error:', P, [P, P, 'bool', P], fetchError);

  const completionMade = (orig, a, blockIdx) => {
    tap('anisetteData*Completion (blockIdx=' + blockIdx + ')');
    const block = a[blockIdx];
    if (SNAP && SNAP.mdM && !block.isNull()) {
      const made = makeAnisette();
      log('  -> makeAnisette ' + (made ? 'ok' : 'FAIL') + '; firing completion block');
      callBlock(block, [P, P], [made ? made.handle : ptr(0), ptr(0)]);
      return;
    }
    log('  -> no snap/block; calling orig');
    return orig.apply(null, a);
  };
  hook(CTRL, 'anisetteDataWithCompletion:', 'void', [P, P, P], (o, a) => completionMade(o, a, 2));
  hook(CTRL, 'anisetteDataForURLRequest:completion:', 'void', [P, P, P, P], (o, a) => completionMade(o, a, 3));
  hook(CTRL, 'fetchAnisetteDataAndProvisionIfNecessary:withCompletion:', 'void', [P, P, 'bool', P], (o, a) => completionMade(o, a, 3));
  hook(CTRL, '_fetchAnisetteDataAndProvisionIfNecessary:withCompletion:', 'void', [P, P, 'bool', P], (o, a) => completionMade(o, a, 3));

  hook(CTRL, 'provisionWithCompletion:', 'void', [P, P, P], (orig, a) => {
    tap('provisionWithCompletion:');
    if (SNAP && SNAP.mdM && !a[2].isNull()) { callBlock(a[2], [P], [ptr(0)]); return; }
    return orig(a[0], a[1], a[2]);
  });

  // ---- AKDevice ----
  const DEV = 'AKDevice';
  const strGetter = (field) => (orig, a) => {
    if (SNAP && SNAP[field]) { const s = nsstr(SNAP[field]); if (s) { log('AKDevice.' + field + ' -> snap'); return s.handle; } }
    return orig(a[0], a[1]);
  };
  hook(DEV, 'uniqueDeviceIdentifier', P, [P, P], strGetter('deviceId'));
  hook(DEV, 'serverFriendlyDescription', P, [P, P], strGetter('clientInfo'));
  hook(DEV, 'localUserUUID', P, [P, P], strGetter('localUserUUID'));
  hook(DEV, 'serialNumber', P, [P, P], strGetter('serialNumber'));
  hook(DEV, 'isStrongDeviceIdentitySupported', 'bool', [P, P], () => { log('isStrongDeviceIdentitySupported -> NO'); return 0; });

  // ---- NSMutableURLRequest header injection ----
  const REQ = 'NSMutableURLRequest';
  const setHdr = (selfHandle, key, val) => {
    if (!val) return;
    try { new ObjC.Object(selfHandle).setValue_forHTTPHeaderField_(val, key); } catch (e) {}
  };
  hook(REQ, 'ak_addAnisetteHeaders', 'void', [P, P], (orig, a) => {
    tap('ak_addAnisetteHeaders');
    orig(a[0], a[1]);
    if (!SNAP) return;
    setHdr(a[0], 'X-Apple-I-MD', SNAP.md); setHdr(a[0], 'X-Apple-I-MD-M', SNAP.mdM);
    setHdr(a[0], 'X-Apple-I-MD-LU', SNAP.mdLu); setHdr(a[0], 'X-Apple-I-MD-RINFO', SNAP.mdRinfo);
    setHdr(a[0], 'X-MMe-Client-Info', SNAP.clientInfo); setHdr(a[0], 'X-Mme-Device-Id', SNAP.deviceId);
    setHdr(a[0], 'X-Apple-I-Client-Time', SNAP.clientTime);
  });
  hook(REQ, 'ak_addClientInfoHeader', 'void', [P, P], (orig, a) => { orig(a[0], a[1]); if (SNAP) setHdr(a[0], 'X-MMe-Client-Info', SNAP.clientInfo); });
  hook(REQ, 'ak_addDeviceUDIDHeader', 'void', [P, P], (orig, a) => { orig(a[0], a[1]); if (SNAP) setHdr(a[0], 'X-Mme-Device-Id', SNAP.deviceId); });
  hook(REQ, 'ak_addLocalUserUUIDHashHeader', 'void', [P, P], (orig, a) => { orig(a[0], a[1]); if (SNAP) setHdr(a[0], 'X-Apple-I-MD-LU', SNAP.mdLu); });
  hook(REQ, 'ak_addDeviceSerialNumberHeader', 'void', [P, P], (orig, a) => { orig(a[0], a[1]); if (SNAP) setHdr(a[0], 'X-Apple-I-SRL-NO', SNAP.serialNumber); });
  hook(REQ, 'aa_addClientInfoHeaders', 'void', [P, P], (orig, a) => {
    orig(a[0], a[1]);
    if (!SNAP) return;
    setHdr(a[0], 'X-MMe-Client-Info', SNAP.clientInfo); setHdr(a[0], 'X-Mme-Device-Id', SNAP.deviceId);
  });

  // ---- Strong Device Identity / BAA: steer away ----
  hook('AKStrongDeviceIdentitySigner',
    '_shouldExcludeBAAForProcessName:requestHostName:completion:', 'void', [P, P, P, P, P],
    (orig, a) => {
      log('_shouldExcludeBAA -> YES');
      if (!a[4].isNull()) { callBlock(a[4], ['bool', P], [1, ptr(0)]); return; }
      return orig.apply(null, a);
    });

  const BAA = 'AKBAAAttestationData';
  // AKBAAAttestationData is what akd hands to other processes (Settings,
  // appleaccountd) for their own requests. It carries machineID, oneTimePassword
  // and routingInfo as fields; on this guest akd leaves them empty, the client
  // logs "Encountered incomplete Anisette info { M: (null), O: (null) }", sends its
  // iCloud request without them and gets 401. Fill the fields from the snapshot
  // wherever the object is built, read or encoded for XPC.
  const fillBAA = (handle) => {
    if (!SNAP || !SNAP.mdM || !SNAP.md || handle.isNull()) return;
    try {
      const o = new ObjC.Object(handle);
      o.setMachineID_(nsstr(SNAP.mdM));
      o.setOneTimePassword_(nsstr(SNAP.md));
      o.setRoutingInfo_(uint64(String(parseInt(SNAP.mdRinfo, 10) || 0)));
    } catch (e) { log('fillBAA err ' + e); }
  };
  hook(BAA, 'updateFromAnisetteData:', 'void', [P, P, P], (orig, a) => {
    let use = a[2];
    if (SNAP && SNAP.mdM) { const made = makeAnisette(); if (made) use = made.handle; }
    orig(a[0], a[1], use);
    fillBAA(a[0]);
  });
  let BAA_ENC = 0;
  hook(BAA, 'encodeWithCoder:', 'void', [P, P, P], (orig, a) => {
    fillBAA(a[0]);
    if (++BAA_ENC <= 5) log('BAA encodeWithCoder: fields filled from snapshot');
    orig(a[0], a[1], a[2]);
  });
  hook(BAA, 'allHeaders', P, [P, P], (orig, a) => {
    fillBAA(a[0]);
    const h = orig(a[0], a[1]);
    if (SNAP && SNAP.mdM) {
      try {
        // Still nil with the fields set (seen on a first sign-in after a
        // sign-out, before fillBAA existed): serve the snapshot headers.
        if (h.isNull()) { log('allHeaders: orig returned nil -> snapshot headers'); return headerDict().handle; }
        const d = new ObjC.Object(h);
        if (d && d.isKindOfClass_(ObjC.classes.NSDictionary)) {
          const m = ObjC.classes.NSMutableDictionary.dictionaryWithDictionary_(d);
          m.addEntriesFromDictionary_(headerDict());
          return m.handle;
        }
      } catch (e) { log('allHeaders err ' + e); }
    }
    return h;
  });

  // ---- Push token: the guest has none (apsd not activated) and Apple rejects
  // postdata with ec=-800012 "Push token is invalid". Serve the real phone's.
  const PUSH = 'AKAppleIDPushHelperService';
  hook(PUSH, 'publicAPSTokenString', P, [P, P], (orig, a) => {
    if (SNAP && SNAP.pushToken) {
      const t = nsstr(SNAP.pushToken);
      if (t) { log('publicAPSTokenString -> phone token'); return t.handle; }
    }
    const r = orig(a[0], a[1]);
    log('publicAPSTokenString -> orig ' + (r.isNull() ? 'nil' : 'value') + ' (no phone token in snapshot)');
    return r;
  });
  hook(PUSH, '_publicAPSToken', P, [P, P], (orig, a) => {
    const r = orig(a[0], a[1]);   // observe only: type unverified, do not replace
    let cls = 'nil';
    try { if (!r.isNull()) cls = new ObjC.Object(r).$className; } catch (e) { cls = '?'; }
    log('_publicAPSToken called -> ' + cls);
    return r;
  });

  // ---- AKNativeAnisetteService: the engine akd ACTUALLY uses on this VM. ----
  // The AKAnisetteProvisioningController we hook above is a facade; akd routes
  // AKAnisetteProvisioningService -> _nativeAnisetteService -> local ADI, which
  // fails with AKUnderlyingADIErrors -45017 (no real provisioning on the guest).
  // Serve the remote snapshot here so the local ADI is never consulted.
  const NAS = 'AKNativeAnisetteService';
  hook(NAS, '_tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:', P, [P, P, P], (orig, a) => {
    tap('NAS _tq_anisetteDataWithRoutingInfoForLastKnownDSIDWithError:');
    if (SNAP && SNAP.mdM) {
      const made = makeAnisette();
      log('  -> makeAnisette ' + (made ? 'ok' : 'FAIL'));
      if (made) { if (!a[2].isNull()) a[2].writePointer(ptr(0)); return made.handle; }
    }
    return orig(a[0], a[1], a[2]);
  });
  hook(NAS, '_tq_anisetteDataForDSID:withError:', P, [P, P, P, P], (orig, a) => {
    tap('NAS _tq_anisetteDataForDSID:withError:');
    if (SNAP && SNAP.mdM) {
      const made = makeAnisette();
      if (made) { if (!a[3].isNull()) a[3].writePointer(ptr(0)); return made.handle; }
    }
    return orig(a[0], a[1], a[2], a[3]);
  });
  hook(NAS, 'fetchAnisetteDataAndProvisionIfNecessary:withCompletion:', 'void', [P, P, 'bool', P], (o, a) => completionMade(o, a, 3));
  hook(NAS, 'legacyAnisetteDataForDSID:withCompletion:', 'void', [P, P, P, P], (o, a) => completionMade(o, a, 3));
  hook(NAS, '_isProcessExemptedFromVMBAA', 'bool', [P, P], () => { log('_isProcessExemptedFromVMBAA -> YES'); return 1; });

  installNetTrace();
  // traceAnisetteSurface();  // disabled: surface mapped; cutting akd load that hung Preferences

  INSTALLED = true;
  log('hooks installed: ' + Object.keys(HOOKED).length);
}

// Enumerate every Anisette/ADI/Provision ObjC class, dump its methods once, and
// read-only trace first invocation of each — reveals akd's real anisette entry
// point (the method that dives into the failing C/ADI path).
let ANIS_TRACED = false;
function traceAnisetteSurface() {
  if (ANIS_TRACED) return;
  const seen = {};
  try {
    Object.keys(ObjC.classes).forEach((cn) => {
      if (!/Anisette/.test(cn)) return;
      const c = ObjC.classes[cn];
      let methods;
      try { methods = c.$ownMethods; } catch (e) { return; }
      const inst = methods.filter((s) => s[0] === '-');
      log('ANIS-CLASS ' + cn + ': ' + inst.join(', '));
      methods.forEach((sel) => {
        try {
          const m = c[sel];
          Interceptor.attach(m.implementation, {
            onEnter() {
              const k = cn + sel;
              if (!seen[k]) { seen[k] = 1; log('ANIS-CALL ' + sel[0] + '[' + cn + ' ' + sel.slice(2) + ']'); }
            }
          });
        } catch (e) {}
      });
    });
    ANIS_TRACED = true;
    log('anisette-surface trace installed');
  } catch (e) { log('anis-surface err ' + e); }
}

// Trace + inject anisette headers on Apple auth requests. GSA sign-in
// (fetchAuthMode) never hit ak_addAnisetteHeaders in practice, so we stamp
// the snapshot onto the mutable request at the NSURLSession boundary.
let NET_TRACED = false;
let LAST_GSA = 0;   // last time an Apple auth request left akd
function dumpHdrs(req) {
  try {
    const h = req.allHTTPHeaderFields();
    if (!h) return 'hdrs=<none>';
    const keys = ['X-Apple-I-MD', 'X-Apple-I-MD-M', 'X-Apple-I-MD-LU', 'X-Apple-I-MD-RINFO',
      'X-MMe-Client-Info', 'X-Mme-Device-Id', 'X-Apple-I-Client-Time', 'User-Agent'];
    const parts = [];
    keys.forEach((k) => {
      const v = h.objectForKey_(k);
      if (v) {
        let s = v.toString();
        if (s.length > 28) s = s.slice(0, 28) + '…';
        parts.push(k + '=' + s);
      } else {
        parts.push(k + '=MISSING');
      }
    });
    return parts.join(' | ');
  } catch (e) { return 'hdrs-err ' + e; }
}
function injectSnapHdrs(req) {
  if (!SNAP || !SNAP.mdM) return false;
  try {
    // Only mutate if the request is already mutable (GSA uses NSMutableURLRequest).
    if (!req.isKindOfClass_(ObjC.classes.NSMutableURLRequest)) return false;
    const put = (k, v) => { if (v) req.setValue_forHTTPHeaderField_(v, k); };
    put('X-Apple-I-MD', SNAP.md);
    put('X-Apple-I-MD-M', SNAP.mdM);
    put('X-Apple-I-MD-LU', SNAP.mdLu);
    put('X-Apple-I-MD-RINFO', SNAP.mdRinfo);
    put('X-MMe-Client-Info', SNAP.clientInfo);
    put('X-Mme-Device-Id', SNAP.deviceId);
    put('X-Apple-I-Client-Time', SNAP.clientTime);
    if (SNAP.serialNumber) put('X-Apple-I-SRL-NO', SNAP.serialNumber);
    return true;
  } catch (e) { log('injectSnapHdrs err ' + e); return false; }
}
// Log the body of failing (status >= 400) Apple responses delivered via the
// session delegate. Successful bodies are not logged here (they carry tokens).
const DELEG_HOOKED = {};
function hookDelegateBody(sess) {
  const d = sess.delegate();
  if (!d) return;
  const cn = d.$className;
  if (DELEG_HOOKED[cn]) return;
  DELEG_HOOKED[cn] = true;
  const c = ObjC.classes[cn];
  const m = c && c['- URLSession:dataTask:didReceiveData:'];
  if (!m) { log('delegate ' + cn + ' has no didReceiveData'); return; }
  Interceptor.attach(m.implementation, {
    onEnter(a) {
      try {
        const task = new ObjC.Object(a[3]);
        const resp = task.response();
        if (!resp) return;
        const st = resp.statusCode();
        if (st < 400) return;
        const data = new ObjC.Object(a[4]);
        const str = ObjC.classes.NSString.alloc().initWithData_encoding_(data, 4);
        log('ERR-BODY status=' + st + ' ' + resp.URL().absoluteString().toString() + ' : ' +
          (str ? str.toString().replace(/\s+/g, ' ').slice(0, 900) : '<binary ' + data.length() + '>'));
      } catch (e) { log('errbody err ' + e); }
    }
  });
  log('delegate body hook on ' + cn);
}

function installNetTrace() {
  if (NET_TRACED) return;
  try {
    const ATTACHED_INVOKES = {};
    const attachResp = (cbPtr, url) => {
      try {
        if (!cbPtr || cbPtr.isNull()) return;
        const invoke = cbPtr.add(2 * Process.pointerSize).readPointer();
        const key = invoke.toString();
        if (ATTACHED_INVOKES[key]) return;
        ATTACHED_INVOKES[key] = true;
        Interceptor.attach(invoke, {
          onEnter(a2) {
            try {
              const data = a2[1], response = a2[2], error = a2[3];
              let status = '?', elen = 0, edesc = '', body = '';
              if (response && !response.isNull()) {
                const r = new ObjC.Object(response);
                if (r.respondsToSelector_(ObjC.selector('statusCode'))) status = r.statusCode();
              }
              if (error && !error.isNull()) {
                const e = new ObjC.Object(error);
                edesc = e.domain().toString() + ':' + e.code() + ' ' + e.localizedDescription().toString();
              }
              if (data && !data.isNull()) {
                const d = new ObjC.Object(data);
                elen = d.length();
                try {
                  const s = ObjC.classes.NSString.alloc().initWithData_encoding_(d, 4); // NSUTF8
                  if (s && !s.isNull()) body = s.toString().slice(0, 600);
                } catch (e) {}
              }
              log('HTTP<- status=' + status + ' len=' + elen + (edesc ? ' ERR=' + edesc : ''));
              if (body) log('  body: ' + body.replace(/\s+/g, ' '));
            } catch (e) { log('resp-trace err ' + e); }
          }
        });
      } catch (e) { log('attachResp err ' + e); }
    };
    const targets = [
      ['NSURLSession', '- dataTaskWithRequest:completionHandler:', 2, 3],
      ['NSURLSession', '- dataTaskWithRequest:', 2, -1],
      ['NSURLSession', '- uploadTaskWithRequest:fromData:completionHandler:', 2, 4],
    ];
    let n = 0;
    targets.forEach(([clsName, sel, reqIdx, cbIdx]) => {
      const c = ObjC.classes[clsName];
      const m = c && c[sel];
      if (!m) return;
      Interceptor.attach(m.implementation, {
        onEnter(args) {
          try {
            const req = new ObjC.Object(args[reqIdx]);
            const url = req.URL().absoluteString().toString();
            if (!/apple|icloud|grandslam|gsa|idmsa|albert|akd/i.test(url)) return;
            const injected = /gsas?\.apple\.com|idmsa\.apple\.com|appleid\.apple\.com|setup\.icloud\.com/i.test(url)
              ? injectSnapHdrs(req) : false;
            LAST_GSA = Date.now();
            log('HTTP-> ' + url + (injected ? ' [injected]' : '') + ' via ' + sel + (cbIdx >= 0 ? ' (block)' : ' (delegate)'));
            log('  ' + dumpHdrs(req));
            try {
              const hh = req.allHTTPHeaderFields();
              if (hh) log('  hdr-names: ' + hh.allKeys().componentsJoinedByString_(',').toString());
            } catch (e) {}
            try { hookDelegateBody(new ObjC.Object(args[0])); } catch (e) { log('deleg err ' + e); }
            if (/postdata|GsService2$/i.test(url)) {
              try {
                const b = req.HTTPBody();
                if (b) {
                  const pl = ObjC.classes.NSPropertyListSerialization.propertyListWithData_options_format_error_(b, 0, NULL, NULL);
                  log('REQ-BODY(' + b.length() + '): ' + (pl ? pl.description().toString().replace(/\s+/g, ' ').slice(0, 3000) : '<unparsed>'));
                } else log('REQ-BODY: <none/stream>');
              } catch (e) { log('reqbody err ' + e); }
            }
            if (cbIdx >= 0) attachResp(args[cbIdx], url);
          } catch (e) { log('nettrace err ' + e); }
        }
      });
      n++;
    });
    // Capture the GSA response regardless of block vs delegate dispatch, by
    // watching where akd decodes response plists (fetchAuthMode returns a plist
    // whose Status dict carries Apple's real error code/message).
    const attachClassMethod = (clsName, sel, dataIdx) => {
      try {
        const c = ObjC.classes[clsName];
        const m = c && c['+ ' + sel];
        if (!m) return;
        Interceptor.attach(m.implementation, {
          onEnter(args) {
            try {
              const d = new ObjC.Object(args[dataIdx]);
              if (!d || d.isNull() || typeof d.length !== 'function') return;
              const len = d.length();
              if (!len || len > 8000) return;
              const s = ObjC.classes.NSString.alloc().initWithData_encoding_(d, 4);
              const str = s && !s.isNull() ? s.toString() : '';
              if ((Date.now() - LAST_GSA < 90000) || /Status|GsService|authType|\bec\b|\bem\b|ptm\b|Error|protocol/i.test(str)) {
                log('RESP-PLIST(' + len + '): ' + str.slice(0, 700).replace(/\s+/g, ' '));
              }
            } catch (e) {}
          }
        });
      } catch (e) { log('attachClassMethod err ' + e); }
    };
    attachClassMethod('NSPropertyListSerialization', 'propertyListWithData:options:format:error:', 2);
    attachClassMethod('NSJSONSerialization', 'JSONObjectWithData:options:error:', 2);

    // C-level CoreFoundation plist parse (akd/GSA path).
    try {
      const pCreate = Module.findGlobalExportByName('CFPropertyListCreateWithData');
      const pLen = Module.findGlobalExportByName('CFDataGetLength');
      const pPtr = Module.findGlobalExportByName('CFDataGetBytePtr');
      if (pCreate && pLen && pPtr) {
        const CFLen = new NativeFunction(pLen, 'long', ['pointer']);
        const CFPtr = new NativeFunction(pPtr, 'pointer', ['pointer']);
        Interceptor.attach(pCreate, {
          onEnter(args) {
            try {
              const cfData = args[1];
              if (cfData.isNull()) return;
              const len = CFLen(cfData);
              if (len <= 0 || len > 8000) return;
              const str = CFPtr(cfData).readUtf8String(Math.min(len, 3000)) || '';
              if ((Date.now() - LAST_GSA < 90000) || /Status|GsService|authType|<key>ec<|<key>em<|protocol|grandslam/i.test(str)) {
                log('CFPLIST(' + len + '): ' + str.slice(0, 800).replace(/\s+/g, ' '));
              }
            } catch (e) {}
          }
        });
      }
    } catch (e) { log('cfplist hook err ' + e); }

    // Catch the NSError akd produces for the sign-in (filtered to auth domains).
    const BT_SEEN = {};
    const errLogger = function (args, domIdx, codeIdx, ctx) {
      try {
        const dom = new ObjC.Object(args[domIdx]).toString();
        if (!/AKAuthentication|GSAuth|grandslam|AppleID|com\.apple\.accounts|CoreDAV|AuthKit|Anisette|ADI|ids|GS|NSURLError|CFNetwork|NSPOSIXError/i.test(dom)) return;
        const code = args[codeIdx].toInt32();
        let info = '';
        try { const ui = new ObjC.Object(args[codeIdx + 1]); if (ui && !ui.isNull()) info = ui.description().toString().slice(0, 300); } catch (e) {}
        log('NSError ' + dom + ' code=' + code + (info ? ' ' + info.replace(/\s+/g, ' ') : ''));
        // On the anisette/ADI failure, capture the call site (once per unique code).
        if (ctx && /Anisette|ADI|AKAuthentication/i.test(dom)) {
          const key = dom + code;
          if (!BT_SEEN[key]) {
            BT_SEEN[key] = true;
            try {
              const bt = Thread.backtrace(ctx, Backtracer.ACCURATE)
                .slice(0, 16).map((a) => {
                  let mod = '?';
                  try { const m = Process.findModuleByAddress(a); if (m) mod = m.name + '+0x' + a.sub(m.base).toString(16); } catch (e) {}
                  return mod + '  ' + DebugSymbol.fromAddress(a).toString();
                });
              log('  BT[' + dom + ' ' + code + ']:\n    ' + bt.join('\n    '));
            } catch (e) { log('  BT err ' + e); }
          }
        }
      } catch (e) {}
    };
    try {
      const em = ObjC.classes.NSError['+ errorWithDomain:code:userInfo:'];
      if (em) Interceptor.attach(em.implementation, { onEnter(a) { errLogger(a, 2, 3, this.context); } });
      const im = ObjC.classes.NSError['- initWithDomain:code:userInfo:'];
      if (im) Interceptor.attach(im.implementation, { onEnter(a) { errLogger(a, 2, 3, this.context); } });
    } catch (e) { log('nserror hook err ' + e); }

    // Status + headers of every Apple response, whatever path delivered it.
    try {
      const sc = ObjC.classes.NSHTTPURLResponse['- statusCode'];
      const SEEN_RESP = {};
      Interceptor.attach(sc.implementation, {
        onEnter(a) { this.self = a[0]; },
        onLeave(ret) {
          try {
            const k = this.self.toString();
            if (SEEN_RESP[k]) return;
            const r = new ObjC.Object(this.self);
            const url = r.URL().absoluteString().toString();
            if (!/apple|icloud/i.test(url)) return;
            SEEN_RESP[k] = 1;
            let hd = '';
            try { hd = r.allHeaderFields().description().toString().replace(/\s+/g, ' ').slice(0, 900); } catch (e) {}
            log('HTTP<- status=' + ret.toInt32() + ' ' + url);
            if (hd) log('  resp-hdrs: ' + hd);
          } catch (e) {}
        }
      });
    } catch (e) { log('statusCode hook err ' + e); }

    NET_TRACED = true;
    log('net-trace+inject+resp+plist+err installed on ' + n + ' selectors');
  } catch (e) { log('net-trace install err ' + e); }
}

rpc.exports = {
  setsnapshot(snap) { SNAP = snap; if (!INSTALLED) installHooks(); return true; },
  install() { installHooks(); return Object.keys(HOOKED).length; },
  status() { return { installed: INSTALLED, count: Object.keys(HOOKED).length, haveSnap: !!SNAP }; },
};

log('agent loaded; ObjC available=' + ObjC.available);
