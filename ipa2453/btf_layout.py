import struct, sys

PATH = sys.argv[1] if len(sys.argv) > 1 else '/sys/kernel/btf/vmlinux'
d = open(PATH, 'rb').read()
magic, ver, flags, hl, to, tl, so, sl = struct.unpack_from('<HBBIIIII', d, 0)
assert magic == 0xeb9f, 'not a BTF blob'
types = d[hl + to:hl + to + tl]
strs = d[hl + so:hl + so + sl]

def s(o):
    e = strs.index(b'\0', o)
    return strs[o:e].decode('utf-8', 'replace')

EXTRA = {1: 4, 2: 0, 3: 12, 6: 8, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
         13: 8, 14: 8, 15: 4, 16: 12, 17: 0, 18: 8, 19: 0, 20: 12}

def kind(info):
    return (info >> 24) & 0x1f

def vlen(info):
    return info & 0xffff

def type_at(id_):
    off, cur = 0, 1
    while off + 12 <= tl:
        name, info, size = struct.unpack_from('<III', types, off)
        if cur == id_:
            return off, name, info, size
        k = kind(info)
        step = (vlen(info) * 12) if k in (4, 5) else (EXTRA.get(k, 0) * max(vlen(info), 1) if k in (6, 13, 14, 16, 20) else EXTRA.get(k, 0))
        off += 12 + step
        cur += 1
    return None

def members(off, depth=0):
    name, info, size = struct.unpack_from('<III', types, off)
    k, vl = kind(info), vlen(info)
    if k not in (4, 5):
        return []
    out = []
    base = off + 12
    for i in range(vl):
        mname, mtype, moff = struct.unpack_from('<III', types, base + i * 12)
        out.append((s(mname), mtype, moff // 8, size))
        if depth and s(mname) == '':
            t = type_at(mtype)
            if t:
                out.extend(members(t[0], depth - 1))
    return out

def find_struct(name):
    off = 0
    while off + 12 <= tl:
        tname, info, size = struct.unpack_from('<III', types, off)
        if kind(info) in (4, 5) and s(tname) == name:
            return off, size
        k = kind(info)
        step = (vlen(info) * 12) if k in (4, 5) else (EXTRA.get(k, 0) * max(vlen(info), 1) if k in (6, 13, 14, 16, 20) else EXTRA.get(k, 0))
        off += 12 + step
    return None

WANT = {
    'cred': ['usage', 'uid', 'gid', 'suid', 'sgid', 'euid', 'egid', 'fsuid', 'fsgid',
             'cap_inheritable', 'cap_permitted', 'cap_effective', 'cap_bset',
             'cap_ambient', 'securebits', 'user', 'user_ns', 'ucounts',
             'group_info', 'security'],
    'task_struct': ['cred', 'real_cred', 'security'],
    'k_itimer': ['node', 'it', 'rb_node'],
}

for tname, keys in WANT.items():
    r = find_struct(tname)
    if not r:
        print('struct %s: NOT FOUND' % tname)
        continue
    off, size = r
    print('struct %s (size %#x):' % (tname, size))
    mem = dict((m[0], (m[2], m[3])) for m in members(off, 2))
    for k in keys:
        if k in mem:
            print('    %-18s %#x' % (k, mem[k][0]))
        else:
            print('    %-18s -' % k)
