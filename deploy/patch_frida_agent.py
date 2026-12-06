#!/usr/bin/env python3
"""Patch frida-agent.dylib so Frida can stay in guest daemons whose sandbox
profile denies mach_vm_remap (seen: adid, fairplayd.H2 on the vphone guest).

Stopgap, tied to how frida 17.31.0 is compiled. It does not help where the
sandbox denies other calls Frida needs (accountsd: thread_resume). See
docs/STATUS.md, "Frida in sandbox-filtered daemons".

What Frida does: once per process it allocates a page, makes it r-x, remaps it
with mach_vm_remap and looks at the protection of the copy. If the copy is not
r-x it concludes code changes must be requested from an attached debugger
(brk #1337). When the sandbox denies the call (kernel log: "deny(1) syscall-mig
317"), the remap fails, Frida frees address 0 (EXC_GUARD in hardened tasks) and
then takes the debugger path with no debugger attached (EXC_BREAKPOINT).

What this changes, in each architecture slice:
  1. the probe result is always "no debugger needed"   (cinc x1,xN,ne -> mov x1,xN)
  2. the remapped address is not freed                 (bl -> nop)

Usage:
  scp root@<guest>:/usr/lib/frida-1.0/frida-agent.dylib frida-agent.orig.dylib
  python3 deploy/patch_frida_agent.py frida-agent.orig.dylib frida-agent.patched.dylib
  codesign -f -s - frida-agent.patched.dylib
  # keep the original in the guest, copy the patched file over it, restart frida-server
"""
from __future__ import annotations
import struct
import sys

ANCHOR = bytes.fromhex("28a78052" "080000b9")  # mov w8,#0x539 ; str w8,[x0]
NOP = 0xD503201F
WINDOW = 0x100


def u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def is_bl(x):
    return x >> 26 == 0x25


def is_ldr_x1_sp(x):
    return x & 0xFFC003FF == 0xF94003E1


def patch_site(d: bytearray, a: int) -> str:
    bics = None
    for o in range(a, a + WINDOW, 4):
        if u32(d, o) & 0xFFE0FC1F == 0x6A20001F:  # bics wzr, wA, wB
            bics = o
            break
    if bics is None:
        return "probe not recognised"
    nxt = u32(d, bics + 4)
    if nxt & 0xFFE0FFFF == 0xAA0003E1:  # mov x1, xN
        return "already patched"
    rn = (nxt >> 5) & 31
    mov = 0xAA0003E1 | (rn << 16)
    if not (nxt & 0xFFE0FC1F == 0x9A800401 and (nxt >> 16) & 31 == rn and (nxt >> 12) & 15 == 0):
        return "probe result instruction not recognised"
    loads = [o for o in range(a, bics, 4) if is_ldr_x1_sp(u32(d, o))]
    if len(loads) < 2:
        return "deallocate sequence not recognised"
    first, second = loads[-2], loads[-1]
    calls = [o for o in range(first, second, 4) if is_bl(u32(d, o))]
    if not calls:
        return "deallocate call not recognised"
    struct.pack_into("<I", d, calls[-1], NOP)
    struct.pack_into("<I", d, bics + 4, mov)
    return "patched (free at +%#x, result at +%#x)" % (calls[-1] - a, bics + 4 - a)


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    d = bytearray(open(src, "rb").read())
    sites = []
    o = d.find(ANCHOR)
    while o != -1:
        if o % 4 == 0:
            sites.append(o)
        o = d.find(ANCHOR, o + 4)
    if not sites:
        print("no probe found: not a frida-agent this script knows")
        return 1
    ok = True
    for a in sites:
        r = patch_site(d, a)
        print("file offset %#x: %s" % (a, r))
        ok = ok and r.startswith(("patched", "already"))
    if not ok:
        print("nothing written")
        return 1
    open(dst, "wb").write(d)
    print("written:", dst, "- now sign it: codesign -f -s -", dst)
    return 0


if __name__ == "__main__":
    sys.exit(main())
