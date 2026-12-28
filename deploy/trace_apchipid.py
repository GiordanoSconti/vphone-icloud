#!/usr/bin/env python3
# trace_apchipid.py (VPhoneCliAKD) — locate where the guest reports ApChipID.
# Read-only. Reads IODeviceTree:/chosen and :/ via IOKit from a benign userland
# process, so we know whether chip-id/ECID/board-id live in /chosen (iBoot-set)
# or only at the device-tree root, and what the live values are. GUEST only.
#   python3 deploy/trace_apchipid.py --proc mediaserverd
import sys, argparse, frida
JS = r"""
'use strict';
function ex(mod,n){ try{return Module.findExportByName(mod,n);}catch(e){return null;} }
var IORegistryEntryFromPath = new NativeFunction(ex('IOKit','IORegistryEntryFromPath'),'uint32',['uint32','pointer']);
var IORegistryEntryCreateCFProperty = new NativeFunction(ex('IOKit','IORegistryEntryCreateCFProperty'),'pointer',['uint32','pointer','pointer','uint32']);
var IOObjectRelease = new NativeFunction(ex('IOKit','IOObjectRelease'),'uint32',['uint32']);
var CFStringCreateWithCString = new NativeFunction(ex('CoreFoundation','CFStringCreateWithCString'),'pointer',['pointer','pointer','uint32']);
var CFGetTypeID = new NativeFunction(ex('CoreFoundation','CFGetTypeID'),'pointer',['pointer']);
var CFDataGetTypeID = new NativeFunction(ex('CoreFoundation','CFDataGetTypeID'),'pointer',[]);
var CFDataGetLength = new NativeFunction(ex('CoreFoundation','CFDataGetLength'),'long',['pointer']);
var CFDataGetBytePtr = new NativeFunction(ex('CoreFoundation','CFDataGetBytePtr'),'pointer',['pointer']);
var CFNumberGetTypeID = new NativeFunction(ex('CoreFoundation','CFNumberGetTypeID'),'pointer',[]);
var CFNumberGetValue = new NativeFunction(ex('CoreFoundation','CFNumberGetValue'),'int',['pointer','long','pointer']);
var CFRelease = new NativeFunction(ex('CoreFoundation','CFRelease'),'void',['pointer']);
var kCFStringEncodingUTF8=0x08000100;
function cfstr(s){ return CFStringCreateWithCString(ptr(0), Memory.allocUtf8String(s), kCFStringEncodingUTF8); }
function entry(path){
  // kIOMainPortDefault = 0 on modern iOS
  return IORegistryEntryFromPath(0, cfstr(path));
}
function readProp(e, key){
  var k=cfstr(key);
  var v=IORegistryEntryCreateCFProperty(e, k, ptr(0), 0);
  if(v.isNull()){ return null; }
  var tid=CFGetTypeID(v).toString();
  var out=null;
  if(tid===CFDataGetTypeID().toString()){
    var n=CFDataGetLength(v).toNumber(); var p=CFDataGetBytePtr(v);
    var bytes=[]; for(var i=0;i<n;i++) bytes.push(p.add(i).readU8());
    out={type:'data', len:n, hex:bytes.map(function(b){return ('0'+b.toString(16)).slice(-2);}).join('')};
  } else if(tid===CFNumberGetTypeID().toString()){
    var buf=Memory.alloc(8); CFNumberGetValue(v, 4 /*kCFNumberSInt64Type*/, buf);
    out={type:'number', val:'0x'+buf.readU64().toString(16)};
  } else { out={type:'other('+tid+')'}; }
  CFRelease(v);
  return out;
}
function dump(path, keys){
  var e=entry(path);
  if(e===0 || e===null){ send({t:'log',m:'cannot open '+path}); return; }
  keys.forEach(function(k){
    var r=readProp(e,k);
    send({t:'log',m:'  '+path+'  '+k+' = '+(r?JSON.stringify(r):'(absent)')});
  });
  IOObjectRelease(e);
}
var KEYS=['chip-id','unique-chip-id','board-id','die-id','chip-revision','security-domain','product-type','platform-name'];
send({t:'log',m:'=== IODeviceTree:/chosen ==='});
dump('IODeviceTree:/chosen', KEYS);
send({t:'log',m:'=== IODeviceTree:/ (root) ==='});
dump('IODeviceTree:/', KEYS);
send({t:'log',m:'=== IODeviceTree:/chosen/manifest-properties ==='});
dump('IODeviceTree:/chosen/manifest-properties', ['ApChipID','ApECID','ApBoardID','BORD','CHIP','ECID']);
send({t:'log',m:'=== done (chip-id little-endian: 15 80 -> 0x8015) ==='});
"""
def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--target',default='192.168.64.11:27042'); ap.add_argument('--proc',default='mediaserverd')
    a=ap.parse_args()
    dev=frida.get_device_manager().add_remote_device(a.target)
    try: pid=dev.get_process(a.proc).pid
    except Exception as e: print('[chipid] no %r: %s (prova --proc powerd / locationd)'%(a.proc,e)); sys.exit(1)
    sess=dev.attach(pid); sc=sess.create_script(JS)
    def on(m,d):
        if m.get('type')=='send': print('[chipid]',m['payload'].get('m'),flush=True)
        elif m.get('type')=='error': print('[js error]',m.get('description'),flush=True)
    sc.on('message',on); sc.load(); print('[chipid] done on %s pid=%d'%(a.proc,pid),flush=True)
if __name__=='__main__': main()
