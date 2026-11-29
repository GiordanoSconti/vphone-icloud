// Guest Preferences: Absinthe/NAC proxy.
// mode 'context' (default): keep AppleAccount's own flow (cert fetch, session
//   POST, completions, `session` property) and proxy only the three
//   AAAbsintheContext NAC operations to an AAAbsintheContext on the real phone.
// mode 'signer': replace -[AAAbsintheSigner signatureForData:completion:] (old).
import ObjC from 'frida-objc-bridge';

let SEQ = 0;
function log(m) { send({ event: 'log', msg: '[guest-absinthe] ' + m }); }

function nsdataToBuf(h) {
  if (h.isNull()) return { buf: new ArrayBuffer(0), n: 0, kind: 'nil' };
  const o = new ObjC.Object(h);
  if (!o.isKindOfClass_(ObjC.classes.NSData)) return { buf: null, n: 0, kind: o.$className };
  const n = o.length();
  return { buf: n > 0 ? o.bytes().readByteArray(n) : new ArrayBuffer(0), n, kind: 'NSData' };
}
function bufToNSData(buf) {
  const n = buf ? buf.byteLength : 0;
  const mem = Memory.alloc(Math.max(n, 1));
  if (n) mem.writeByteArray(buf);
  return ObjC.classes.NSData.dataWithBytes_length_(mem, n);
}
function mkError(msg) {
  const ui = ObjC.classes.NSDictionary.dictionaryWithObject_forKey_(msg, 'NSLocalizedDescription');
  return ObjC.classes.NSError.errorWithDomain_code_userInfo_('AbsintheBridge', -1, ui);
}

// Synchronous round-trip to the host (blocks only the calling app thread).
function rpcHost(payload, buf) {
  const id = ++SEQ;
  let reply = null, rdata = null;
  const op = recv('nac-result-' + id, (m, d) => { reply = m; rdata = d; });
  payload.id = id;
  send(payload, buf);
  op.wait();
  return { reply, rdata };
}

const PHONE_CTX = {}; // guest context ptr -> phone context id
function phoneCtxFor(selfPtr) {
  const k = selfPtr.toString();
  if (PHONE_CTX[k]) return PHONE_CTX[k];
  const { reply } = rpcHost({ event: 'nac', op: 'new' }, null);
  if (!reply || !reply.ok) throw new Error('phone context: ' + (reply ? reply.error : 'no reply'));
  PHONE_CTX[k] = reply.ctx;
  log('guest ctx ' + k + ' -> phone ctx ' + reply.ctx);
  return reply.ctx;
}

function installContext() {
  const C = ObjC.classes.AAAbsintheContext;
  if (!C) { log('AAAbsintheContext missing'); return false; }

  // observe init (does the guest even get a context object?)
  const mi = C['- init'];
  const origInit = new NativeFunction(mi.implementation, 'pointer', ['pointer', 'pointer']);
  mi.implementation = ObjC.implement(mi, function (self, sel) {
    const r = origInit(self, sel);
    log('-[AAAbsintheContext init] -> ' + (r.isNull() ? 'nil' : 'ok'));
    return r;
  });

  const sels = C.$ownMethods.filter((s) => /^- [A-Za-z0-9]{12}:error:$/.test(s));
  sels.forEach((full) => {
    const m = C[full];
    const sel = full.slice(2);
    const kind = m.returnType === 'bool' ? 'bool' : 'data';
    const orig = m.implementation;
    const origFn = new NativeFunction(orig, kind === 'bool' ? 'bool' : 'pointer', ['pointer', 'pointer', 'pointer', 'pointer']);
    m.implementation = ObjC.implement(m, function (self, _sel, arg, errPtr) {
      try {
        const a = nsdataToBuf(arg);
        if (a.buf === null) {
          log(sel + ' arg is ' + a.kind + ' (not NSData) -> original');
          return origFn(self, _sel, arg, errPtr);
        }
        const ctx = phoneCtxFor(self);
        const t0 = Date.now();
        const { reply, rdata } = rpcHost({ event: 'nac', op: 'call', ctx, sel, kind }, a.buf);
        if (!reply || !reply.ok) {
          log(sel + ' in=' + a.n + ' B -> PHONE ERROR ' + (reply ? reply.error : 'no reply'));
          if (!errPtr.isNull()) errPtr.writePointer(mkError('phone: ' + (reply ? reply.error : 'no reply')));
          return kind === 'bool' ? 0 : ptr(0);
        }
        if (kind === 'bool') {
          log(sel + ' in=' + a.n + ' B -> ' + reply.value + ' (' + (Date.now() - t0) + ' ms)');
          return reply.value ? 1 : 0;
        }
        const out = bufToNSData(rdata);
        log(sel + ' in=' + a.n + ' B -> out=' + (rdata ? rdata.byteLength : 0) + ' B (' + (Date.now() - t0) + ' ms)');
        return out;
      } catch (e) {
        log(sel + ' hook err ' + e);
        if (!errPtr.isNull()) errPtr.writePointer(mkError('bridge: ' + e));
        return kind === 'bool' ? 0 : ptr(0);
      }
    });
    log('proxied -[AAAbsintheContext ' + sel + '] (' + kind + ')');
  });
  return sels.length > 0;
}

rpc.exports = {
  install(mode) {
    if ((mode || 'context') === 'context') return installContext();
    log('signer mode removed; use context');
    return false;
  }
};
