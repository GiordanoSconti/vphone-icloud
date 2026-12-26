#!/usr/bin/env python3
"""BAA identity over HTTP: mint the real phone's "Basic Attestation User Sub CA" chain and
sign with its SEP key, on demand, via identityservicesd (which carries
com.apple.private.deviceidentity.client). The guest's SEP-less StoreKit relays commerce/bio
device attestation here.

    GET  /v1/baa/issue?label=<kc>&validity=<n>   -> {ok, leaf_b64, inter_b64}
    POST /v1/baa/sign?algo=message256            body: raw bytes -> {ok, sig_b64, len}
    GET  /health -> {ok}

Keeps the issued SecKeyRef alive between issue and sign. Only lengths are logged.
    python3 deploy/baa_identity_bridge.py --phone 192.168.0.216:27042 --port 6979
"""
from __future__ import annotations
import argparse, json, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

def _ia5(der, tag):
    import re as _re
    m=_re.search(b'\x16\x04'+tag+b'\x04(.)', der)
    if not m: return None
    ln=m.group(1)[0]; return der[m.end():m.end()+ln].decode('latin1','replace')

def _int_after(der, label):
    i=der.find(label)
    if i<0: return None
    j=i+len(label)
    if j+1>=len(der) or der[j]!=0x02: return None
    ln=der[j+1]; return der[j+2:j+2+ln]

def parse_identity(leaf_b64):
    import base64 as _b64
    der=_b64.b64decode(leaf_b64)
    serial=_ia5(der,b'srnm'); udid=_ia5(der,b'udid'); imei=_ia5(der,b'imei')
    chip=_int_after(der,b'CHIP'); ecid=_int_after(der,b'ECID')
    guid=None
    if chip and ecid:
        guid='%08X-%016X'%(int.from_bytes(chip,'big'), int.from_bytes(ecid,'big'))
    return {'serial':serial,'guid':guid,'udid':udid,'imei':imei,
            'chip':(chip.hex().upper() if chip else None),'ecid':(ecid.hex().upper() if ecid else None)}
import frida

DEFAULT_PORT = 6979
PHONE_JS = r"""
'use strict';
function gx(n){ try{if(Module.findGlobalExportByName){const p=Module.findGlobalExportByName(n);if(p)return p;}}catch(e){}
  try{if(Module.findExportByName){const p=Module.findExportByName(null,n);if(p)return p;}}catch(e){} return null; }
const P='pointer';
const getClass=new NativeFunction(gx('objc_getClass'),P,[P]);
const selReg=new NativeFunction(gx('sel_registerName'),P,[P]);
const object_getClassName=new NativeFunction(gx('object_getClassName'),P,[P]);
const class_respondsToSelector=new NativeFunction(gx('class_respondsToSelector'),'bool',[P,P]);
const object_getClass=new NativeFunction(gx('object_getClass'),P,[P]);
const msg=gx('objc_msgSend');
const m0=new NativeFunction(msg,P,[P,P]);
const mU=new NativeFunction(msg,'uint64',[P,P]);
const mB64=new NativeFunction(msg,P,[P,P,'uint64']);
const m1=new NativeFunction(msg,P,[P,P,P]);
const msgSet=new NativeFunction(msg,'void',[P,P,P,P]);
const mIdx=new NativeFunction(msg,P,[P,P,'uint64']);
const mData=new NativeFunction(msg,P,[P,P,P,'ulong']);
const mNum=new NativeFunction(msg,P,[P,P,'int']);
const S=(n)=>selReg(Memory.allocUtf8String(n));
const C=(n)=>getClass(Memory.allocUtf8String(n));
const cstr=(o)=>{ try{ if(o.isNull())return null; const u=m0(o,S('UTF8String')); return u.isNull()?null:u.readUtf8String(); }catch(e){ return null; } };
const responds=(o,s)=>{ try{ return class_respondsToSelector(object_getClass(o),S(s)); }catch(e){ return false; } };
const K=(n)=>{ try{ const a=gx(n); return (a&&!a.isNull())?a.readPointer():NULL; }catch(e){ return NULL; } };
const mkstr=(x)=>m1(C('NSString'),S('stringWithUTF8String:'),Memory.allocUtf8String(x));
function b64(o){ try{ if(o.isNull()||!responds(o,'base64EncodedStringWithOptions:'))return null; const s=mB64(o,S('base64EncodedStringWithOptions:'),0); return s.isNull()?null:cstr(s); }catch(e){ return null; } }
function looksPtr(p){ try{ return !p.isNull() && p.compare(ptr('0x1000'))>0 && p.compare(ptr('0x8000000000000000'))<0; }catch(e){ return false; } }
['/System/Library/PrivateFrameworks/DeviceIdentity.framework/DeviceIdentity'].forEach(p=>{try{Module.load(p);}catch(e){}});
const SecCertificateCopyData=new NativeFunction(gx('SecCertificateCopyData'),P,[P]);
const SecKeyCreateSignature=new NativeFunction(gx('SecKeyCreateSignature'),P,[P,P,P,P]);
const IssueFn=new NativeFunction(gx('DeviceIdentityIssueClientCertificateWithCompletion'),'void',[P,P,P]);
const SecACCreate=(function(){ const f=gx('SecAccessControlCreateWithFlags'); return f?new NativeFunction(f,P,[P,P,'uint64',P]):null; })();
const globalQ=(function(){ const g=gx('dispatch_get_global_queue'); return g?new NativeFunction(g,P,['long','ulong'])(0,0):NULL; })();

let gKey=NULL;           // retained SecKeyRef (SEP)
let gLeafB64=null;       // last issued leaf (b64) for drop-in /v1/baa/sign
let pending=null;        // {resolve,reject}
const objc_retain=new NativeFunction(gx('objc_retain'),P,[P]);

const invoke=new NativeCallback(function(blk,a1,a2,a3,a4){
  try{
    if(looksPtr(a3)){ let em=''; try{ em=cstr(m0(a3,S('description'))); }catch(e){} if(pending){ pending.resolve({ok:false,why:'issue error '+(em||'(nil desc)')}); pending=null; } return; }
    let leaf=null,inter=null;
    if(looksPtr(a2)&&responds(a2,'count')){ const n=Number(mU(a2,S('count')));
      if(n>0){ const c0=mIdx(a2,S('objectAtIndex:'),0); const d0=SecCertificateCopyData(c0); if(!d0.isNull()) leaf=b64(d0); }
      if(n>1){ const c1=mIdx(a2,S('objectAtIndex:'),1); const d1=SecCertificateCopyData(c1); if(!d1.isNull()) inter=b64(d1); } }
    if(looksPtr(a1)){ gKey=objc_retain(a1); }   // keep the SEP key for signing
    if(leaf) gLeafB64=leaf;
    if(pending){ pending.resolve({leaf:leaf,inter:inter,haveKey:!gKey.isNull()}); pending=null; }
  }catch(e){ if(pending){ pending.resolve({ok:false,why:'completion '+e}); pending=null; } }
},'void',[P,P,P,P,P]);
const desc=Memory.alloc(16); desc.writePointer(NULL); desc.add(8).writePointer(ptr(32));
const block=Memory.alloc(32);
block.writePointer(gx('_NSConcreteGlobalBlock')); block.add(8).writeU32(0x10000000); block.add(12).writeU32(0);
block.add(16).writePointer(invoke); block.add(24).writePointer(desc);

rpc.exports={
  issue:function(label,validity,oids,ackey,acprot,acflags){
    return new Promise(function(resolve,reject){
      pending={resolve:resolve,reject:reject};
      try{
        const opts=m0(C('NSMutableDictionary'),S('dictionary'));
        const setq=(v,k)=>{ if(!v.isNull()&&!k.isNull()) msgSet(opts,S('setObject:forKey:'),v,k); };
        setq(mkstr(label||'com.vphone.commerce.baa'), K('kMAOptionsBAAKeychainLabel'));
        setq(mNum(C('NSNumber'),S('numberWithInt:'),validity||144000), K('kMAOptionsBAAValidity'));
        const arr=m0(C('NSMutableArray'),S('array'));
        (oids||['1.2.840.113635.100.10.1','1.2.840.113635.100.8.7']).forEach(function(o){ m1(arr,S('addObject:'),mkstr(o)); });
        setq(arr, K('kMAOptionsBAAOIDSToInclude'));
        if(acprot){
          const prot=K(acprot);
          const errp=Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
          const ac= SecACCreate? SecACCreate(NULL, prot, acflags||0, errp): NULL;
          if(!ac||ac.isNull()){ let e=''; try{ e=cstr(m0(errp.readPointer(),S('description'))); }catch(x){} pending=null; resolve({ok:false,why:'SecAC nil prot='+acprot+' flags='+(acflags||0)+' '+e}); return; }
          let kobj= ackey? K(ackey): NULL;
          if(!kobj||kobj.isNull()) kobj=mkstr((ackey||'kMAOptionsBAAAccessControls').replace(/^kMAOptionsBAA/,''));
          setq(ac, kobj);
        }
        IssueFn(globalQ, opts, block);
      }catch(e){ pending=null; resolve({ok:false,why:'issue call '+e}); }
      setTimeout(function(){ if(pending){ pending.resolve({ok:false,why:'timeout 30s'}); pending=null; } }, 30000);
    });
  },
  syms:function(sub){ const out=[]; try{ const m=Module.load('/System/Library/PrivateFrameworks/DeviceIdentity.framework/DeviceIdentity'); try{ m.enumerateExports().forEach(function(e){ if(e.name.indexOf(sub)>=0) out.push('E:'+e.name); }); }catch(x){ out.push('ex:'+x); } try{ m.enumerateSymbols().forEach(function(e){ if(e.name.indexOf(sub)>=0) out.push('S:'+e.name); }); }catch(x){ out.push('sx:'+x); } }catch(e){ return {ok:false,why:''+e}; } return {ok:true,syms:out.slice(0,300)}; },
  sign:function(hex,algoName){
    try{
      if(gKey.isNull()) return {ok:false,why:'no key; call issue first'};
      const n=hex.length/2; const buf=Memory.alloc(n>0?n:1);
      for(let i=0;i<n;i++) buf.add(i).writeU8(parseInt(hex.substr(i*2,2),16));
      const data=mData(C('NSData'),S('dataWithBytes:length:'),buf,n);
      const algo=K(algoName==='digest256'?'kSecKeyAlgorithmECDSASignatureDigestX962SHA256':'kSecKeyAlgorithmECDSASignatureMessageX962SHA256');
      const errp=Memory.alloc(Process.pointerSize); errp.writePointer(NULL);
      const sig=SecKeyCreateSignature(gKey,algo,data,errp);
      if(sig.isNull()||!responds(sig,'length')){ let e=''; try{ e=cstr(m0(errp.readPointer(),S('description'))); }catch(x){} return {ok:false,why:'sign nil '+e}; }
      return {ok:true,sig:b64(sig),len:Number(mU(sig,S('length'))),cert:gLeafB64};
    }catch(e){ return {ok:false,why:'sign '+e}; }
  }
};
"""
_p={'script':None}; _lock=threading.Lock()
def connect(phone,proc):
    dev=frida.get_device_manager().add_remote_device(phone)
    pid=int(proc) if str(proc).isdigit() else proc
    sc=dev.attach(pid).create_script(PHONE_JS); sc.load(); _p['script']=sc
    print(f"[baa-id] linked phone {phone} ({proc})",flush=True)
def call(phone,proc,fn,*a):
    with _lock:
        for att in range(3):
            try:
                if _p['script'] is None: connect(phone,proc)
                return getattr(_p['script'].exports_sync,fn)(*a)
            except Exception as e:
                print(f"[phone] {fn} failed ({e}); reconnect {att+1}/3",flush=True); _p['script']=None; time.sleep(0.5)
        return {'ok':False,'why':'phone link down'}
class H(BaseHTTPRequestHandler):
    phone='192.168.0.216:27042'; proc='identityservicesd'; sign_oid='1.2.840.113635.100.8.7'
    def log_message(self,f,*a): sys.stderr.write("[baa-id] "+(f%a)+"\n")
    def _s(self,code,obj):
        b=json.dumps(obj).encode(); self.send_response(code)
        self.send_header('Content-Type','application/json'); self.send_header('Content-Length',str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u=urlparse(self.path); q=parse_qs(u.query)
        if u.path=='/health': return self._s(200,{'ok':True})
        if u.path=='/v1/baa/syms':
            r=call(self.phone,self.proc,'syms',q.get('q',['AccessControl'])[0])
            return self._s(200,{**(r if isinstance(r,dict) else {'ok':False,'why':str(r)})})
        if u.path=='/v1/baa/identity':
            r=call(self.phone,self.proc,'issue','com.vphone.commerce.baa',144000,['1.2.840.113635.100.10.1',self.sign_oid],None,'kSecAttrAccessibleWhenUnlockedThisDeviceOnly',0x40000000)
            leaf=(r.get('leaf') if isinstance(r,dict) else None)
            if not leaf: return self._s(502,{'ok':False,'why':'no leaf'})
            try: ident=parse_identity(leaf)
            except Exception as e: return self._s(502,{'ok':False,'why':'parse '+str(e)})
            print(f"[baa] identity serial={ident.get('serial')} guid={ident.get('guid')}",flush=True)
            return self._s(200,{'ok':True,**ident})
        if u.path=='/v1/baa/issue':
            label=q.get('label',['com.vphone.commerce.baa'])[0]; validity=int(q.get('validity',['144000'])[0])
            oids=q.get('oids',[None])[0]; oids=oids.split(',') if oids else None
            ackey=q.get('ackey',[None])[0]; acprot=q.get('acprot',[None])[0]
            acf=q.get('acflags',[None])[0]; acflags=int(acf,0) if acf else 0
            r=call(self.phone,self.proc,'issue',label,validity,oids,ackey,acprot,acflags)
            ok=isinstance(r,dict) and r.get('leaf'); print(f"[baa] issue label={label} -> leaf={bool(r.get('leaf') if isinstance(r,dict) else 0)} inter={bool(r.get('inter') if isinstance(r,dict) else 0)}",flush=True)
            return self._s(200 if ok else 502,{'ok':bool(ok),**(r if isinstance(r,dict) else {'why':str(r)})})
        return self._s(404,{'ok':False,'error':'not found'})
    def do_POST(self):
        u=urlparse(self.path); q=parse_qs(u.query)
        if u.path!='/v1/baa/sign': return self._s(404,{'ok':False,'error':'not found'})
        n=int(self.headers.get('Content-Length','0')); data=self.rfile.read(n) if n else b''
        algo=q.get('algo',['digest256' if len(data)==32 else 'message256'])[0]
        r=call(self.phone,self.proc,'sign',data.hex(),algo)
        if isinstance(r,dict) and not r.get('ok') and 'no key' in str(r.get('why','')):
            call(self.phone,self.proc,'issue','com.vphone.commerce.baa',144000,['1.2.840.113635.100.10.1',self.sign_oid],None,'kSecAttrAccessibleWhenUnlockedThisDeviceOnly',0x40000000)
            r=call(self.phone,self.proc,'sign',data.hex(),algo)
        print(f"[baa] sign {len(data)}B -> {'ok '+str(r.get('len')) if isinstance(r,dict) and r.get('ok') else 'ERR'}",flush=True)
        return self._s(200 if isinstance(r,dict) and r.get('ok') else 502, r if isinstance(r,dict) else {'ok':False})
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--phone',default='192.168.0.216:27042')
    ap.add_argument('--phone-process',default='identityservicesd'); ap.add_argument('--bind',default='0.0.0.0'); ap.add_argument('--port',type=int,default=DEFAULT_PORT)
    ap.add_argument('--sign-oid',default='1.2.840.113635.100.8.7')
    a=ap.parse_args(); H.phone=a.phone; H.proc=a.phone_process; H.sign_oid=a.sign_oid
    print(f"[baa-id] connecting phone {a.phone} ({a.phone_process})…",flush=True)
    try: connect(a.phone,a.phone_process)
    except Exception as e: print(f"[baa-id] initial connect failed: {e}",flush=True)
    srv=ThreadingHTTPServer((a.bind,a.port),H); print(f"[baa-id] serving on {a.bind}:{a.port}",flush=True)
    try: srv.serve_forever()
    except KeyboardInterrupt: print("\n[baa-id] stop",flush=True)
if __name__=='__main__': main()
