#!/usr/bin/env python3
"""Split a cleartext 64-bit SEP firmware (im4p or raw) into its apps.

usage: sep_split.py <sep-firmware.im4p|raw> <outdir>

Each app is written as <name>.macho = __TEXT + stored __DATA (LINKEDIT is not
in the firmware; its range is left as zeros).  Layout of the legion2 table was
read from sep-firmware.vphone600.RELEASE (10 apps + 1 shared lib, 0xa4-byte
entries, count at 0x1360); other builds may differ, so the script checks the
magic of every app and stops if the table does not line up.
"""
import struct, sys, os

def payload(d):
    if d[7:11] == b'IM4P' or b'IM4P' in d[:16]:
        i = d.index(b'\x04\x83', d.index(b'sepi'))
        n = int.from_bytes(d[i + 2:i + 5], 'big')
        return d[i + 5:i + 5 + n]
    return d

def main(src, out):
    p = payload(open(src, 'rb').read())
    if p[0x103c:0x104c] != b'Built by legion2':
        sys.exit('legion2 marker not at 0x103c: unknown layout')
    napps, nlibs = struct.unpack_from('<II', p, 0x1360)
    os.makedirs(out, exist_ok=True)
    for i in range(napps + nlibs):
        o = 0x1368 + i * 0xa4
        pt, st, pd, sd, virt, entry = struct.unpack_from('<6Q', p, o)
        name = p[o + 0x78:o + 0x88].decode('latin1').strip()
        if p[pt:pt + 4] != b'\xcf\xfa\xed\xfe':
            sys.exit(f'entry {i} ({name!r}): no Mach-O at {pt:#x}')
        blob = p[pt:pt + st] + p[pd:pd + sd]
        fn = os.path.join(out, name + '.macho')
        open(fn, 'wb').write(blob)
        print(f'{name:18} text@{pt:#x}+{st:#x} data@{pd:#x}+{sd:#x} vm={virt:#x} entry={entry:#x} -> {fn}')

if __name__ == '__main__':
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
