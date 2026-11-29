#!/usr/bin/env python3
"""Disassemble the __TEXT,__text section of a SEP app split by sep_split.py
(or any thin arm64 Mach-O) at its own virtual addresses.

usage: sep_disasm.py <app.macho> [out.dis]

Needs an objdump that knows aarch64 (GNU binutils, or llvm-objdump via
OBJDUMP=llvm-objdump is NOT supported: the flags differ). The output is plain
`objdump -D` text: "<addr>:\t<insn>" lines, addresses as used in the notes.
"""
import os, struct, subprocess, sys, tempfile

def text_section(d):
    if d[:4] != b'\xcf\xfa\xed\xfe':
        sys.exit('not a thin 64-bit Mach-O')
    ncmds = struct.unpack_from('<I', d, 16)[0]
    o = 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<II', d, o)
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = d[o + 8:o + 24].rstrip(b'\0')
            nsects = struct.unpack_from('<I', d, o + 64)[0]
            for i in range(nsects):
                s = o + 72 + i * 80
                sect = d[s:s + 16].rstrip(b'\0')
                addr, sz = struct.unpack_from('<QQ', d, s + 32)
                off = struct.unpack_from('<I', d, s + 48)[0]
                if segname == b'__TEXT' and sect == b'__text':
                    return addr, off, sz
        o += size
    sys.exit('no __TEXT,__text section')

def main():
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    d = open(sys.argv[1], 'rb').read()
    addr, off, sz = text_section(d)
    print(f'__text: vm={addr:#x} fileoff={off:#x} size={sz:#x}', file=sys.stderr)
    with tempfile.NamedTemporaryFile(suffix='.bin', delete=False) as t:
        t.write(d[off:off + sz])
    try:
        cmd = [os.environ.get('OBJDUMP', 'objdump'), '-D', '--no-show-raw-insn', '-b', 'binary', '-m', 'aarch64',
               f'--adjust-vma={addr:#x}', t.name]
        out = open(sys.argv[2], 'w') if len(sys.argv) == 3 else sys.stdout
        subprocess.run(cmd, stdout=out, check=True)
    finally:
        os.unlink(t.name)

if __name__ == '__main__':
    main()
