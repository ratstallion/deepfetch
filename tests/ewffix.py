"""Hostile EWF1 fixtures for tests: a minimal single-segment writer. From the Images review."""
import struct, zlib
SIG = b"EVF\x09\x0d\x0a\xff\x00"
def desc(kind, nxt, size):
    d = kind.ljust(16, b"\0") + struct.pack("<QQ", nxt, size) + bytes(40)
    return d + struct.pack("<I", zlib.adler32(d))
def volume(count, per_chunk, sector, sectors):
    v = bytearray(1052)
    struct.pack_into("<IIIQ", v, 4, count, per_chunk, sector, sectors)
    struct.pack_into("<I", v, 1048, zlib.adler32(bytes(v[:1048])))
    return bytes(v)
def build(chunks, *, per_chunk=64, sector=512, sectors=None, count=None):
    """chunks: list of (stored bytes, compressed flag)."""
    sectors = sectors if sectors is not None else len(chunks) * per_chunk
    count = count if count is not None else len(chunks)
    out = bytearray(SIG + b"\x01" + struct.pack("<H", 1) + b"\0\0")
    # volume
    pos = len(out)
    vol = volume(count, per_chunk, sector, sectors)
    out += desc(b"volume", pos + 76 + len(vol), 76 + len(vol)) + vol
    # sectors
    pos = len(out)
    data = b"".join(c for c, _ in chunks)
    sec_start = pos
    out += desc(b"sectors", pos + 76 + len(data), 76 + len(data)) + data
    # table
    pos = len(out)
    entries = bytearray()
    off = sec_start + 76
    for c, comp in chunks:
        entries += struct.pack("<I", off | (1 << 31 if comp else 0))
        off += len(c)
    th = struct.pack("<I4xQ4x", len(chunks), 0)
    th += struct.pack("<I", zlib.adler32(th))
    body = th + entries + struct.pack("<I", zlib.adler32(bytes(entries)))
    out += desc(b"table", pos + 76 + len(body), 76 + len(body)) + body
    pos = len(out)
    out += desc(b"done", pos, 76)
    return bytes(out)
def raw_chunk(data):
    return data + struct.pack("<I", zlib.adler32(data))

def build_segments(chunk_lists, *, per_chunk=64, sector=512, sectors=None):
    """One segment per list in chunk_lists. Volume in segment 1, next/done at each end."""
    total = sum(len(c) for c in chunk_lists)
    sectors = sectors if sectors is not None else total * per_chunk
    segs = []
    for n, chunks in enumerate(chunk_lists):
        out = bytearray(SIG + b"\x01" + struct.pack("<H", n + 1) + b"\0\0")
        if n == 0:
            pos = len(out); vol = volume(total, per_chunk, sector, sectors)
            out += desc(b"volume", pos + 76 + len(vol), 76 + len(vol)) + vol
        pos = len(out); data = b"".join(c for c, _ in chunks); sec_start = pos
        out += desc(b"sectors", pos + 76 + len(data), 76 + len(data)) + data
        pos = len(out); entries = bytearray(); off = sec_start + 76
        for c, comp in chunks:
            entries += struct.pack("<I", off | (1 << 31 if comp else 0)); off += len(c)
        th = struct.pack("<I4xQ4x", len(chunks), 0); th += struct.pack("<I", zlib.adler32(th))
        body = th + entries + struct.pack("<I", zlib.adler32(bytes(entries)))
        out += desc(b"table", pos + 76 + len(body), 76 + len(body)) + body
        pos = len(out)
        out += desc(b"done" if n == len(chunk_lists) - 1 else b"next", pos, 76)
        segs.append(bytes(out))
    return segs
