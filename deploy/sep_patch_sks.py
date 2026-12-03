#!/usr/bin/env python3
"""Patch the SEP keystore app (sks) of a vphone600 SEP firmware so that a
passcode can be set in a vphone-cli guest.

usage: sep_patch_sks.py [options] <sep-firmware.img4|im4p|raw> <out>

Without options it applies the fix and nothing else. How to install the
result, and how to go back: docs/PASSCODE.md. How the fix was found:
docs/SEP-PASSCODE-NOTES.md.

The fix
    For a non-empty secret, the change-secret worker (0x12e48c) sets flag
    bit 28 on the new keybag when 0x1333cc() says so. Bit 28 selects key
    derivation type 8 (0x118060), whose last step is 0x158ad4 -> 0xf4294 /
    0x1588e8: driver operation 0x4e2e with a 64-byte context kept in the bag.
    That step does not work in the VM, 0x118320 returns 0 and change-secret
    answers -5 (e00002ce). A bag without a passcode uses type 5 (0x158a00,
    operation 0x4e24), which works. The patch

        0x12e740  csel w9, w9, wzr, ne   ->   mov w9, wzr

    never sets bit 28, so a bag with a passcode keeps derivation type 5.

sks checks an HMAC-SHA256 (all-zero key) of its __text at start-up, stored in
__TEXT,__fipspost_hmac; the script recomputes it, as vphone-cli does for its
own SEPD patch (SEPResearchBoardPatcher.swift).

The script only writes if the input is the build it was written against
(cloudOS 26.4 23E5207q, sep-firmware.vphone600.RELEASE): the stock HMAC and
every instruction it replaces must match. The output has the length of the
input. An IMG4 or IM4P stays well-formed, but its payload no longer matches
the signed manifest; the vphone-cli boot chain loads it anyway.

Options (for investigation, not for normal use)
  --no-fix     do not apply the fix
  --slot       0x11e0d4 `bl 0x1134a0` -> `mov w0, #0`: never allocate a
               passcode slot. Only affects bags on the flag-bit-14 path, which
               this guest does not use; kept because it was the first attempt.
  --diag       make the worker say which check fails. Each check normally
               ends in the same rc -5; here each one leaves through one of the
               worker's own error stubs, and the shared -5 becomes -9:
                 0x12e774 new bag init         -1   e00002bc
                 0x12e80c old secret           -11  e00002c2
                 0x12e828 bag+0x1f4 check      -2   e00002e2
                 0x12e898 new secret           -24  e007c018
                 0x12eb7c class-key rewrap     -12  e00002e6
                 0x12ebcc class-key rewrap #2  -8   e007c008
                 0x12ed90 0x12d41c             -3   e00002f0
                 any other check               -9   e007c009
               e00002ce with --diag installed means that firmware is not the
               one running.
  --diag-rc8   instead of a fixed code for the new-secret check, return the
               code of 0x125554 itself (stub 0x12f300), with two of its -1
               sites renumbered:
                 -30  e007c01e  0x11a3a8: wrap step in 0x11a234 returned 0
                 -31  e007c01f  0x1257c8: bag not on the bit-14 path, 0x118320 failed
                 -22  e007c016  0x11a234: derivation or 0x158a00 failed
                 -14  e00002d8  0x11a234: 0xf1e5c refused
                 -10  e007c00a  0x11e160: derived length is not 0x20
               With --diag as well, a raw code can coincide with the fixed code
               of another check; the five above cannot.
The diagnostic stubs skip the worker's clean-up: each failed attempt leaks one
bag object in sks until the next reboot. Do not keep a --diag build installed.
"""
import hashlib, hmac, struct, sys

# (address, stock word, new word)
FIX = [(0x12e740, 0x1a9f1129, 0x2a1f03e9)]          # csel w9, w9, wzr, ne -> mov w9, wzr
SLOT = [(0x11e0d4, 0x97ffd4f3, 0x52800000)]         # bl 0x1134a0 -> mov w0, #0
DEFAULT_RC = [(0x12efa8, 0x12800096, 0x12800116)]   # movn w22, #4 -> #8   (-5 -> -9)
RC8_WORDS = [(0x11a3a8, 0x12800016, 0x128003b6),    # movn w22, #0 -> #29
             (0x1257c8, 0x12800000, 0x128003c0)]    # movn w0,  #0 -> #30

CLEANUP = 0x12ee8c
# branch site -> error stub; stub -> the word expected there
DIAG = {0x12e774: 0x12f344, 0x12e80c: 0x12f308, 0x12e828: 0x12f34c, 0x12e898: 0x12f32c,
        0x12eb7c: 0x12f334, 0x12ebcc: 0x12f33c, 0x12ed90: 0x12f318}
RC8 = {0x12e898: 0x12f300}
STUBS = {0x12f344: 0x12800016, 0x12f308: 0x12800156, 0x12f34c: 0x12800036, 0x12f32c: 0x128002f6,
         0x12f334: 0x12800176, 0x12f33c: 0x128000f6, 0x12f318: 0x12800056, 0x12f300: 0x2a0003f6}


def payload_range(d):
    if b'IM4P' in d[:64]:          # a bare IM4P, or an IMG4 that wraps one
        i = d.index(b'\x04\x83', d.index(b'sepi'))
        n = int.from_bytes(d[i + 2:i + 5], 'big')
        return i + 5, i + 5 + n
    return 0, len(d)


def sections(m):
    out = {}
    ncmds = struct.unpack_from('<I', m, 16)[0]
    o = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', m, o)
        if cmd == 0x19:
            for i in range(struct.unpack_from('<I', m, o + 64)[0]):
                s = o + 72 + i * 80
                name = m[s + 16:s + 32].rstrip(b'\0').decode() + ',' + m[s:s + 16].rstrip(b'\0').decode()
                out[name] = (struct.unpack_from('<Q', m, s + 32)[0], struct.unpack_from('<Q', m, s + 40)[0],
                             struct.unpack_from('<I', m, s + 48)[0])
        o += size
    return out


def retarget(word, at, old, new):
    """Re-encode a b / b.cond / cbz / cbnz / tbz / tbnz at `at` from target `old` to `new`."""
    def sx(v, bits):
        return v - (1 << bits) if v >> (bits - 1) else v
    if word >> 26 == 0b000101:                                   # b
        lo, bits = 0, 26
    elif word >> 24 == 0x54 or (word >> 25) & 0x3f == 0b011010:  # b.cond, cbz/cbnz
        lo, bits = 5, 19
    elif (word >> 25) & 0x3f == 0b011011:                        # tbz/tbnz
        lo, bits = 5, 14
    else:
        sys.exit('0x%x: %08x is not a branch; not the expected build' % (at, word))
    mask = ((1 << bits) - 1) << lo
    if at + sx((word & mask) >> lo, bits) * 4 != old:
        sys.exit('0x%x: branch does not go to 0x%x; not the expected build' % (at, old))
    off = (new - at) // 4
    if not -(1 << (bits - 1)) <= off < (1 << (bits - 1)):
        sys.exit('0x%x: 0x%x out of range' % (at, new))
    return (word & ~mask) | ((off & ((1 << bits) - 1)) << lo)


def main(src, dst, fix=True, slot=False, diag=False, rc8=False):
    d = bytearray(open(src, 'rb').read())
    lo, hi = payload_range(d)
    p = d[lo:hi]
    if p[0x103c:0x104c] != b'Built by legion2':
        sys.exit('legion2 marker not at 0x103c: unknown layout')
    napps, nlibs = struct.unpack_from('<II', p, 0x1360)
    for i in range(napps + nlibs):
        o = 0x1368 + i * 0xa4
        pt, st = struct.unpack_from('<2Q', p, o)
        if p[o + 0x78:o + 0x88].decode('latin1').strip() == 'sks':
            break
    else:
        sys.exit('no sks entry in the app table')
    text = bytearray(p[pt:pt + st])
    if text[:4] != b'\xcf\xfa\xed\xfe':
        sys.exit('sks: no Mach-O at its text part')
    sec = sections(bytes(text))
    t_vm, t_size, t_off = sec['__TEXT,__text']
    h_vm, h_size, h_off = sec.get('__TEXT,__fipspost_hmac', (0, 0, 0))
    if h_size != 32 or h_off + 32 > st or t_off + t_size > st:
        sys.exit('sks: __text / __fipspost_hmac not where expected')
    zero = b'\0' * 32
    if hmac.new(zero, bytes(text[t_off:t_off + t_size]), hashlib.sha256).digest() != bytes(text[h_off:h_off + 32]):
        sys.exit('sks: stock HMAC does not match __text: not the expected build, or already modified')

    at = lambda vm: vm - t_vm + t_off
    word = lambda vm: struct.unpack_from('<I', text, at(vm))[0]
    words = (FIX if fix else []) + (SLOT if slot else []) + (DEFAULT_RC if diag or rc8 else []) + (RC8_WORDS if rc8 else [])
    branches = {**(DIAG if diag else {}), **(RC8 if rc8 else {})}
    if not words and not branches:
        sys.exit('nothing to do')
    for vm, stock, new in words:
        if word(vm) != stock:
            sys.exit('sks: 0x%x holds %08x, expected %08x; not the expected build' % (vm, word(vm), stock))
    for stub in set(branches.values()):
        if word(stub) != STUBS[stub]:
            sys.exit('sks: stub at 0x%x is not the expected one; not the expected build' % stub)
    changed = [(vm, new) for vm, stock, new in words]
    changed += [(vm, retarget(word(vm), vm, CLEANUP, stub)) for vm, stub in branches.items()]
    for vm, new in sorted(changed):
        print('  0x%x: %08x -> %08x' % (vm, word(vm), new))
        struct.pack_into('<I', text, at(vm), new)
    text[h_off:h_off + 32] = hmac.new(zero, bytes(text[t_off:t_off + t_size]), hashlib.sha256).digest()
    print('payload sha256 before: ' + hashlib.sha256(bytes(p)).hexdigest())
    d[lo + pt:lo + pt + st] = text
    print('payload sha256 after:  ' + hashlib.sha256(bytes(d[lo:hi])).hexdigest())
    open(dst, 'wb').write(d)
    print('applied: ' + ', '.join(n for n, on in (('fix', fix), ('slot', slot), ('diag', diag), ('diag-rc8', rc8)) if on))
    print('wrote %s, %d bytes, sha256 %s' % (dst, len(d), hashlib.sha256(d).hexdigest()))


if __name__ == '__main__':
    opts = {'--no-fix', '--slot', '--diag', '--diag-rc8'}
    given = {a for a in sys.argv[1:] if a.startswith('--')}
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if len(args) != 2 or given - opts:
        sys.exit(__doc__)
    main(args[0], args[1], fix='--no-fix' not in given, slot='--slot' in given,
         diag='--diag' in given, rc8='--diag-rc8' in given)
