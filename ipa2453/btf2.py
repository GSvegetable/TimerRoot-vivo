#!/usr/bin/env python3
"""BTF reader with correct kind sizes (every standard BTF kind).

Usage:  python3 btf2.py [/sys/kernel/btf/vmlinux]
Prints struct cred / task_struct / k_itimer layout.
"""
import struct, sys

KIND_INT, KIND_PTR, KIND_ARRAY = 1, 2, 3
KIND_STRUCT, KIND_UNION = 4, 5
KIND_ENUM, KIND_FWD = 6, 7
KIND_FUNC_PROTO, KIND_VAR, KIND_DATASEC = 13, 14, 15
KIND_DECL_TAG, KIND_ENUM64 = 17, 19


class Btf(object):
    def __init__(self, path):
        d = open(path, 'rb').read()
        magic, ver, flags, hl, to, tl, so, sl = struct.unpack_from('<HBBIIIII', d, 0)
        if magic != 0xeb9f:
            raise SystemExit('not a BTF blob: magic=%#x' % magic)
        self.types = d[hl + to:hl + to + tl]
        self.strs = d[hl + so:hl + so + sl]
        self.tl = tl
        self.off = {}
        self.kind = {}
        self.size = {}
        self.vlen = {}
        self.name = {}
        off = 0
        tid = 1
        t = self.types
        while off + 12 <= tl:
            name_off, info, size = struct.unpack_from('<III', t, off)
            k = (info >> 24) & 0x1f
            vlen = info & 0xffff
            self.off[tid] = off
            self.kind[tid] = k
            self.size[tid] = size
            self.vlen[tid] = vlen
            self.name[tid] = self.str_at(name_off)
            if k == KIND_INT:
                extra = 4
            elif k == KIND_ARRAY:
                extra = 12
            elif k in (KIND_STRUCT, KIND_UNION):
                extra = vlen * 12
            elif k == KIND_ENUM:
                extra = vlen * 8
            elif k == KIND_FUNC_PROTO:
                extra = vlen * 8
            elif k == KIND_VAR:
                extra = 4
            elif k == KIND_DATASEC:
                extra = vlen * 12
            elif k == KIND_DECL_TAG:
                extra = 8
            elif k == KIND_ENUM64:
                extra = vlen * 12
            else:
                extra = 0
            off += 12 + extra
            tid += 1
        self.walk_end = off
        self.ntypes = tid - 1
        self.structs = {}
        for i in range(1, tid):
            if self.kind[i] in (KIND_STRUCT, KIND_UNION) and self.name[i]:
                self.structs.setdefault(self.name[i], i)

    def str_at(self, o):
        e = self.strs.index(b'\x00', o)
        return self.strs[o:e].decode('utf-8', 'replace')

    def members(self, tid):
        out = []
        if self.kind[tid] not in (KIND_STRUCT, KIND_UNION):
            return out
        base = self.off[tid] + 12
        for i in range(self.vlen[tid]):
            n, t, b = struct.unpack_from('<III', self.types, base + i * 12)
            out.append((self.str_at(n), t, b // 8, b % 8))
        return out


def main(path):
    b = Btf(path)
    print('types=%d walk_end=%#x type_len=%#x %s' %
          (b.ntypes, b.walk_end, b.tl,
           'OK' if b.walk_end == b.tl else 'DESYNC'))
    for nm in ('cred', 'task_struct', 'k_itimer', 'lsm_blob_sizes',
               'task_security_struct'):
        tid = b.structs.get(nm)
        if not tid:
            print('\nstruct %-22s NOT FOUND' % nm)
            continue
        print('\nstruct %-22s sizeof=%#x' % (nm, b.size[tid]))
        for (mn, mt, mo, bit) in b.members(tid):
            print('    %-22s off=%#-6x%s' % (mn, mo, (' bitfield %d' % bit) if bit else ''))


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else '/sys/kernel/btf/vmlinux')
