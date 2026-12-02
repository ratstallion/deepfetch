"""Hostile NTFS fixtures for tests: 4 KiB clusters, 1 KiB records, MFT at cluster 4. From the Images review."""
import struct
CL, RS, MFT_LCN = 4096, 1024, 4
def boot(cpr=-10):
    b = bytearray(512)
    b[0:3] = b"\xeb\x52\x90"; b[3:11] = b"NTFS    "
    struct.pack_into("<HB", b, 0x0B, 512, 8)
    struct.pack_into("<Q", b, 0x30, MFT_LCN)
    struct.pack_into("<b", b, 0x40, cpr)
    b[510:512] = b"\x55\xaa"
    return bytes(b)
def runs(pairs):
    """pairs: (length, lcn delta or None)."""
    out = bytearray()
    for length, delta in pairs:
        lb = length.to_bytes((length.bit_length() + 8) // 8, "little")
        if delta is None:
            out += bytes([len(lb)]) + lb
        else:
            ob = delta.to_bytes((delta.bit_length() + 8) // 8 or 1, "little", signed=True)
            out += bytes([len(lb) | len(ob) << 4]) + lb + ob
    return bytes(out) + b"\0"
def nonres(atype, rl, size, init=None, vcn=0, last=0, flags=0, cunit=0):
    rl = rl + bytes(-len(rl) % 8)
    a = bytearray(0x40) + rl
    struct.pack_into("<IIBBHHH", a, 0, atype, len(a), 1, 0, 0x40, flags, 0)
    struct.pack_into("<QQHH", a, 0x10, vcn, last, 0x40, cunit)
    struct.pack_into("<QQQ", a, 0x28, size, size, size if init is None else init)
    return bytes(a)
def resident(atype, value):
    a = bytearray(0x18) + value + bytes(-len(value) % 8)
    struct.pack_into("<IIBBHHHIH", a, 0, atype, len(a), 0, 0, 0, 0, 0, len(value), 0x18)
    return bytes(a)
def filename(parent, pseq, name, ns=1):
    n = name.encode("utf-16-le")
    v = bytearray(0x42) + n
    struct.pack_into("<Q", v, 0, parent | pseq << 48); v[0x40] = len(name); v[0x41] = ns
    return resident(0x30, bytes(v))
def record(attrs, seq=1, flags=1, base=0):
    r = bytearray(RS)
    r[0:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 0x30, 3)
    body = b"".join(attrs) + struct.pack("<I", 0xFFFFFFFF)
    used = 0x38 + len(body) + 4
    struct.pack_into("<HHHHII", r, 0x10, seq, 1, 0x38, flags, used, RS)
    r[0x20:0x26] = base.to_bytes(6, "little")
    r[0x38:0x38 + len(body)] = body
    usn = b"\x01\x00"
    r[0x30:0x32] = usn
    for i in (1, 2):
        end = i * 512
        r[0x30 + 2 * i:0x32 + 2 * i] = r[end - 2:end]
        r[end - 2:end] = usn
    return bytes(r)
def volume(records, total_clusters=64, cpr=-10):
    img = bytearray(total_clusters * CL)
    img[0:512] = boot(cpr)
    for i, rec in enumerate(records):
        o = MFT_LCN * CL + i * RS
        img[o:o + RS] = rec
    return img
