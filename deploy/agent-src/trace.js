// Read-only network + error tracer for the post-login iCloud service layer
// (accountsd / cloudd / apsd / identityservicesd). No behavior hooks.
import ObjC from 'frida-objc-bridge';

let PROC = 'proc';
function log(s) { send({ event: 'log', msg: '[' + PROC + '] ' + s }); }

function bodyText(dataHandle, max) {
  try {
    const d = new ObjC.Object(dataHandle);
    if (!d || d.isNull() || typeof d.length !== 'function') return null;
    const n = d.length();
    if (!n) return null;
    const s = ObjC.classes.NSString.alloc().initWithData_encoding_(d, 4); // UTF8
    if (s && !s.isNull()) return s.toString().replace(/\s+/g, ' ').slice(0, max || 900);
    return '<binary ' + n + '>';
  } catch (e) { return 'bodyerr ' + e; }
}

const IS_APPLE = /apple|icloud|gateway|setup|mesu|aps|fmip|gsa|idms|ckdatabase|caldav|carddav|mail|me\.com/i;

function install() {
  if (!ObjC.available) { log('ObjC not available'); return; }

  // Outbound requests
  const ATT = {};
  const targets = [
    ['NSURLSession', '- dataTaskWithRequest:completionHandler:', 2, 3],
    ['NSURLSession', '- dataTaskWithRequest:', 2, -1],
    ['NSURLSession', '- uploadTaskWithRequest:fromData:completionHandler:', 2, 4],
  ];
  const attachResp = (cbPtr) => {
    try {
      if (!cbPtr || cbPtr.isNull()) return;
      const invoke = cbPtr.add(2 * Process.pointerSize).readPointer();
      const key = invoke.toString();
      if (ATT[key]) return; ATT[key] = 1;
      Interceptor.attach(invoke, {
        onEnter(a) {
          try {
            const data = a[1], response = a[2], error = a[3];
            let status = '?', edesc = '';
            if (response && !response.isNull()) {
              const r = new ObjC.Object(response);
              if (r.respondsToSelector_(ObjC.selector('statusCode'))) status = r.statusCode();
            }
            if (error && !error.isNull()) {
              const e = new ObjC.Object(error);
              edesc = e.domain().toString() + ':' + e.code();
            }
            log('HTTP<- status=' + status + (edesc ? ' ERR=' + edesc : ''));
            if (status !== '?' && status >= 400 && data && !data.isNull()) {
              const b = bodyText(data, 900); if (b) log('  err-body: ' + b);
            }
          } catch (e) { log('resp err ' + e); }
        }
      });
    } catch (e) {}
  };
  let n = 0;
  targets.forEach(([cn, sel, reqIdx, cbIdx]) => {
    const c = ObjC.classes[cn]; const m = c && c[sel];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter(args) {
        try {
          const req = new ObjC.Object(args[reqIdx]);
          const url = req.URL().absoluteString().toString();
          if (!IS_APPLE.test(url)) return;
          let method = '?'; try { method = req.HTTPMethod().toString(); } catch (e) {}
          log('HTTP-> ' + method + ' ' + url);
          // Header names with value lengths only (never the values): shows
          // whether identity headers such as X-Apple-I-MD are present at all.
          try {
            const h = req.allHTTPHeaderFields();
            if (h && !h.isNull()) {
              const ks = h.allKeys(); const out = [];
              for (let i = 0; i < ks.count(); i++) {
                const k = ks.objectAtIndex_(i);
                out.push(k.toString() + '(' + h.objectForKey_(k).toString().length + ')');
              }
              log('  hdrs: ' + out.sort().join(' '));
            }
          } catch (e) {}
          if (cbIdx >= 0) attachResp(args[cbIdx]);
        } catch (e) {}
      }
    });
    n++;
  });

  // Status on delegate path (no completion block)
  try {
    const sc = ObjC.classes.NSHTTPURLResponse['- statusCode'];
    const SEEN = {};
    Interceptor.attach(sc.implementation, {
      onEnter(a) { this.self = a[0]; },
      onLeave(ret) {
        try {
          const k = this.self.toString(); if (SEEN[k]) return;
          const r = new ObjC.Object(this.self);
          const url = r.URL().absoluteString().toString();
          if (!IS_APPLE.test(url)) return; SEEN[k] = 1;
          log('HTTP<- status=' + ret.toInt32() + ' ' + url);
        } catch (e) {}
      }
    });
  } catch (e) { log('statusCode hook err ' + e); }

  // Identity headers, whenever they are set on a request (name and value
  // length only). They can be added after the task is created, where the
  // 'hdrs:' line above does not see them.
  try {
    const sv = ObjC.classes.NSMutableURLRequest['- setValue:forHTTPHeaderField:'];
    Interceptor.attach(sv.implementation, {
      onEnter(a) {
        try {
          const f = new ObjC.Object(a[3]).toString();
          if (!/^X-Apple-I-MD|^X-Mme-Device-Id|^X-Apple-I-SRL|^X-Apple-HB|BAA/i.test(f)) return;
          const v = a[2].isNull() ? null : new ObjC.Object(a[2]).toString();
          log('  set ' + f + ' len=' + (v === null ? 'nil' : v.length));
        } catch (e) {}
      }
    });
  } catch (e) { log('setValue hook err ' + e); }

  // Response plists / json (small, likely to carry service error codes)
  const attachClassParse = (cn, sel, dataIdx) => {
    try {
      const c = ObjC.classes[cn]; const m = c && c['+ ' + sel];
      if (!m) return;
      Interceptor.attach(m.implementation, {
        onEnter(args) {
          try {
            const d = new ObjC.Object(args[dataIdx]);
            if (!d || d.isNull() || typeof d.length !== 'function') return;
            const len = d.length(); if (!len || len > 6000) return;
            const s = bodyText(args[dataIdx], 700);
            if (s && /error|status|icloud|cloudkit|serverError|reason|APS|push|unavailable|ec\b|em\b/i.test(s)) log('PARSE(' + len + '): ' + s);
          } catch (e) {}
        }
      });
    } catch (e) {}
  };
  attachClassParse('NSPropertyListSerialization', 'propertyListWithData:options:format:error:', 2);
  attachClassParse('NSJSONSerialization', 'JSONObjectWithData:options:error:', 2);

  // NSError creation (service-layer domains)
  const DOM = /CloudKit|CKError|cloudd|accounts|iCloud|icloud|IDS|identityservices|APS|apsd|CFNetwork|NSURLError|AOSAccount|AppleAccount|Account|Mobileme|MMCS|setup|GSAuth|Authentication|Dav|CoreDAV/;
  const errLog = (args, domIdx, codeIdx) => {
    try {
      const dom = new ObjC.Object(args[domIdx]).toString();
      if (!DOM.test(dom)) return;
      const code = args[codeIdx].toInt32();
      let info = '';
      try { const ui = new ObjC.Object(args[codeIdx + 1]); if (ui && !ui.isNull()) info = ui.description().toString().replace(/\s+/g, ' ').slice(0, 260); } catch (e) {}
      log('NSError ' + dom + ' code=' + code + (info ? ' ' + info : ''));
    } catch (e) {}
  };
  try {
    const em = ObjC.classes.NSError['+ errorWithDomain:code:userInfo:'];
    if (em) Interceptor.attach(em.implementation, { onEnter(a) { errLog(a, 2, 3); } });
    const im = ObjC.classes.NSError['- initWithDomain:code:userInfo:'];
    if (im) Interceptor.attach(im.implementation, { onEnter(a) { errLog(a, 2, 3); } });
  } catch (e) { log('nserror hook err ' + e); }

  log('trace installed on ' + n + ' url selectors');
}

rpc.exports = { start(name) { PROC = name || 'proc'; install(); return true; } };
log('trace agent loaded; ObjC=' + ObjC.available);
