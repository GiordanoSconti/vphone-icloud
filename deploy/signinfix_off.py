#!/usr/bin/env python3
# signinfix_off.py (VPhoneCliAKD) — neutralize libsigninfix in a running app so
# the Apple ID / sign-in sheet can present. Robust against re-install:
#   1) restore the swizzled IMPs to their saved originals (g*Orig)
#   2) set the install flags (gPresent/gPresentFunnel/gSignInWillAppear) to 1 so
#      vpImageAdded->vpInstall won't re-swizzle when the sign-in framework loads.
# Leaves the AMS store-auth chain (gAMSLaunch) alone. In-memory, reversible by
# relaunching the app. GUEST only.
#   python3 deploy/signinfix_off.py --proc Preferences
#   python3 deploy/signinfix_off.py --proc AppStore
import sys, argparse, frida
JS = r"""
'use strict';
function gx(n){ try{if(Module.findGlobalExportByName){var p=Module.findGlobalExportByName(n);if(p)return p;}}catch(e){}
  try{if(Module.findExportByName){var p=Module.findExportByName(null,n);if(p)return p;}}catch(e){} return null; }
var P='pointer';
var getClass=new NativeFunction(gx('objc_getClass'),P,[P]);
var nsClass=gx('NSClassFromString');
var sel=new NativeFunction(gx('sel_registerName'),P,[P]);
var cim=new NativeFunction(gx('class_getInstanceMethod'),P,[P,P]);
var mgi=new NativeFunction(gx('method_getImplementation'),P,[P]);
var msi=new NativeFunction(gx('method_setImplementation'),P,[P,P]);
function S(n){return sel(Memory.allocUtf8String(n));}
function clsByName(n){
  if(n.indexOf('.')>=0 && nsClass){ try{ var f=new NativeFunction(nsClass,P,[P]); var strCls=getClass(Memory.allocUtf8String('NSString')); // build NSString
      // simpler: use objc_getClass won't work for Swift; use NSClassFromString via a CFString
  }catch(e){} }
  return getClass(Memory.allocUtf8String(n));
}
// Swift class lookup via NSClassFromString(@"Module.Class")
var strWithUTF8=null;
(function(){ try{ var NSString=getClass(Memory.allocUtf8String('NSString')); var msg=new NativeFunction(gx('objc_msgSend'),P,[P,P,P]);
  strWithUTF8=function(s){ return msg(NSString, S('stringWithUTF8String:'), Memory.allocUtf8String(s)); }; }catch(e){} })();
function anyClass(n){
  var c=getClass(Memory.allocUtf8String(n)); if(c && !c.isNull()) return c;
  if(nsClass && strWithUTF8){ try{ var f=new NativeFunction(nsClass,P,[P]); var r=f(strWithUTF8(n)); if(r && !r.isNull()) return r; }catch(e){} }
  return ptr(0);
}

var mod=null;
Process.enumerateModules().forEach(function(m){ if(/libsigninfix/i.test(m.name)) mod=m; });
if(!mod){ send({t:'log',m:'libsigninfix NOT loaded in this process'}); }
else {
  send({t:'log',m:'libsigninfix @ '+mod.base+' size '+mod.size});
  var sym={};
  try{ mod.enumerateSymbols().forEach(function(s){ sym[s.name]=s.address; var n=s.name[0]==='_'?s.name.slice(1):('_'+s.name); sym[n]=s.address; }); }catch(e){ send({t:'log',m:'enumSymbols err '+e}); }
  ['gPresent','gPresentOrig','gPresentFunnel','gPresentFunnelOrig','gSignInWillAppear','gSignInWillAppearOrig','gAMSLaunch','gGKAuthShow','gGKAuthShowSwift'].forEach(function(n){
    var a=sym[n]||sym['_'+n]; send({t:'log',m:'sym '+n+' = '+(a?a:'NOT FOUND')}); });

  function restore(clsName, selName, origSymName){
    var c=anyClass(clsName); if(!c||c.isNull()){ send({t:'log',m:'restore: class '+clsName+' not present'}); return false; }
    var m=cim(c,S(selName)); if(m.isNull()){ send({t:'log',m:'restore: no -['+clsName+' '+selName+']'}); return false; }
    var oa=sym[origSymName]||sym['_'+origSymName]; if(!oa){ send({t:'log',m:'restore: no sym '+origSymName}); return false; }
    var orig=oa.readPointer(); if(orig.isNull()){ send({t:'log',m:'restore: '+origSymName+' is NULL (not yet swizzled)'}); return false; }
    var cur=mgi(m); msi(m, orig);
    send({t:'log',m:'restored -['+clsName+' '+selName+']  '+cur+' -> '+orig});
    return true;
  }
  restore('UIViewController','presentViewController:animated:completion:','gPresentOrig');
  restore('UIViewController','_presentViewController:modalSourceViewController:presentationController:animationController:interactionController:handoffData:completion:','gPresentFunnelOrig');
  restore('AppleIDSetupUI.SignInOptionsViewController','viewWillAppear:','gSignInWillAppearOrig');

  // Set install flags to 1 so vpImageAdded->vpInstall won't re-swizzle.
  ['gPresent','gPresentFunnel','gSignInWillAppear'].forEach(function(n){
    var a=sym[n]||sym['_'+n]; if(a){ try{ a.writeInt(1); send({t:'log',m:'flag '+n+' set=1 (block re-install)'}); }catch(e){ send({t:'log',m:'flag '+n+' write err '+e}); } }
    else send({t:'log',m:'flag '+n+' NOT FOUND (cannot block re-install)'}); });
  send({t:'log',m:'=== libsigninfix neutralized; riprova il foglio di login ==='});
}
"""
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--target',default='192.168.64.11:27042'); ap.add_argument('--proc',default='Preferences')
    a=ap.parse_args()
    dev=frida.get_device_manager().add_remote_device(a.target)
    try: pid=dev.get_process(a.proc).pid
    except Exception as e: print('[off] no %r: %s (apri l app prima)'%(a.proc,e)); sys.exit(1)
    sess=dev.attach(pid); sc=sess.create_script(JS)
    def on(m,d):
        if m.get('type')=='send': print('[off]',m['payload'].get('m'),flush=True)
        elif m.get('type')=='error': print('[js error]',m.get('description'),flush=True)
    sc.on('message',on); sc.load(); print('[off] done on %s pid=%d — ora tocca Accedi (NON chiudere questo)'%(a.proc,pid),flush=True); sys.stdin.read()
if __name__=='__main__': main()
