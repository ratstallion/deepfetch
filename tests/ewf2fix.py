"""A minimal Ex01 (EWF2) segment writer for hostile-input tests, laid out the way
libewf writes one: header, device information, case data, sector data, sector
table, then next or done. Each section's 64-byte descriptor follows its data."""

import struct
import zlib

SIG2 = b"EVF2\r\n\x81\x00"
DEVICE, CASE, SECTORS, TABLE, MD5, KEYS, NEXT, DONE = 0x1, 0x2, 0x3, 0x4, 0x8, 0xB, 0xD, 0xF


def desc(kind: int, prev: int, size: int, flags: int = 0) -> bytes:
    d = struct.pack("<IIQQII", kind, flags, prev, size, 64, 0) + bytes(28)
    return d + struct.pack("<I", zlib.adler32(d))


def meta(fields: dict) -> bytes:
    """A device information or case data section: zlib of UTF-16 text with a BOM."""
    text = "1\nmain\n" + "\t".join(fields) + "\n" + "\t".join(str(v) for v in fields.values()) + "\n\n"
    return zlib.compress(b"\xff\xfe" + text.encode("utf-16-le"))


def raw_chunk(data: bytes) -> tuple[bytes, int]:
    """An uncompressed chunk with its Adler-32 (flag 2)."""
    return data + struct.pack("<I", zlib.adler32(data)), 2


def pattern(value: int) -> tuple[int, int]:
    """A pattern fill chunk (flags 1 and 4)."""
    return value, 5


def build(chunks, *, per_chunk=64, sector=512, sectors=None, count=None, number=1, method=1, last=True, first=0,
          device=None, case=None, case_raw=None, section_flags=0, extra=()) -> bytes:
    """One segment. `chunks` holds (stored bytes, flags) or pattern(value) pairs.
    `extra` is (kind, data) sections placed before the next or done section.
    `case_raw` replaces the packed case data section."""
    sectors = sectors if sectors is not None else len(chunks) * per_chunk
    count = count if count is not None else len(chunks)
    out = bytearray(SIG2 + bytes([2, 1]) + struct.pack("<HI", method, number) + bytes(16))
    prev = 0

    def section(kind: int, data: bytes, flags: int = 0) -> None:
        nonlocal prev
        data = data + bytes(-len(data) % 16)
        out.extend(data)
        pos = len(out)
        out.extend(desc(kind, prev, len(data), flags))
        prev = pos

    section(DEVICE, meta(device or {"ts": sectors, "bp": sector}), section_flags)
    section(CASE, case_raw if case_raw is not None else meta(case or {"tb": count, "sb": per_chunk}))
    start = len(out)
    data, entries = bytearray(), bytearray()
    for stored, flags in chunks:
        if flags == 5:
            entries += struct.pack("<QII", stored, 8, 5)
            continue
        entries += struct.pack("<QII", start + len(data), len(stored), flags)
        data += stored + bytes(-len(stored) % 16)
    section(SECTORS, bytes(data))
    head = struct.pack("<QII", first, len(chunks), 0)
    table = head + struct.pack("<I", zlib.adler32(head)) + bytes(12)
    table += bytes(entries) + struct.pack("<I", zlib.adler32(bytes(entries))) + bytes(12)
    section(TABLE, table)
    for kind, payload in extra:
        section(kind, payload)
    section(DONE if last else NEXT, b"")
    return bytes(out)
