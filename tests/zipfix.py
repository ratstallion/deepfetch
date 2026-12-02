"""Zip fixture builders for tests.

`make` writes an Archive with stdlib zipfile. `split` and `join` take an Archive
apart into its body (local headers and data), central directory entries and
comment, and put it back, so tests can patch central fields, write Zip64 end
records, or grow a local header without hand-writing whole Archives.
"""

from __future__ import annotations

import io
import struct
import zipfile

CDH = struct.Struct("<IHHHHHHIIIHHHHHII")
FIELDS = ("made_by", "needed", "flags", "method", "time", "date", "crc", "csize", "usize",
          "nlen", "xlen", "clen", "disk", "iattr", "eattr", "lho")


class _Unseekable:
    """A write-only stream, so zipfile writes data descriptors."""

    def __init__(self) -> None:
        self.buf = io.BytesIO()

    def write(self, b: bytes) -> int:
        return self.buf.write(b)

    def flush(self) -> None:
        pass


def make(members, *, compression=zipfile.ZIP_STORED, force_zip64=False, stream=False, comment=b"") -> bytes:
    """An Archive of `members`: (name or ZipInfo, bytes) pairs. `stream=True` writes to a
    non-seekable stream, so every Member gets a data descriptor."""
    out = _Unseekable() if stream else io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=compression) as zf:
        for name, data in members:
            if isinstance(name, zipfile.ZipInfo):
                name.compress_type = compression
                info = name
            else:
                info = zipfile.ZipInfo(name, date_time=(2024, 5, 17, 13, 45, 30))
                info.create_system = 0  # zipfile picks 0 on Windows and 3 (Unix) elsewhere
                info.compress_type = compression
            if info.filename.endswith("/") and not data:
                zf.writestr(info, b"")
                continue
            with zf.open(info, "w", force_zip64=force_zip64) as f:
                f.write(data)
        zf.comment = comment
    return (out.buf if stream else out).getvalue()


def split(data: bytes):
    """(body, entries, comment) of a classic, unprefixed Archive. Each entry is a dict of
    the central fields plus `name`, `extra` and `comment` bytes."""
    eocd = data.rfind(b"PK\x05\x06")
    _, _, _, _, count, cd_size, cd_offset, clen = struct.unpack_from("<IHHHHIIH", data, eocd)
    entries, pos = [], cd_offset
    for _ in range(count):
        values = CDH.unpack_from(data, pos)
        e = dict(zip(FIELDS, values[1:]))
        p = pos + 46
        e["name"] = data[p : p + e["nlen"]]
        e["extra"] = data[p + e["nlen"] : p + e["nlen"] + e["xlen"]]
        e["comment"] = data[p + e["nlen"] + e["xlen"] : p + e["nlen"] + e["xlen"] + e["clen"]]
        entries.append(e)
        pos = p + e["nlen"] + e["xlen"] + e["clen"]
    return data[:cd_offset], entries, data[eocd + 22 : eocd + 22 + clen]


def join(body: bytes, entries, comment: bytes = b"", *, zip64_end=False, count=None, disk=0) -> bytes:
    """Write the central directory and end records after `body`. `zip64_end` writes a Zip64
    end record and locator and saturates the classic fields. `count` overrides the entry
    count in the end records. `disk` sets the classic end record's disk number."""
    cd = b"".join(
        CDH.pack(0x02014B50, *[len(e["name"]) if f == "nlen" else len(e["extra"]) if f == "xlen"
                               else len(e["comment"]) if f == "clen" else e[f] for f in FIELDS])
        + e["name"] + e["extra"] + e["comment"]
        for e in entries
    )
    n = len(entries) if count is None else count
    out = body + cd
    if zip64_end:
        rec_off = len(out)
        out += struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, 0, 0, n, n, len(cd), len(body))
        out += struct.pack("<IIQI", 0x07064B50, 0, rec_off, 1)
        out += struct.pack("<IHHHHIIH", 0x06054B50, disk, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment))
    else:
        out += struct.pack("<IHHHHIIH", 0x06054B50, disk, 0, n & 0xFFFF, n & 0xFFFF, len(cd), len(body), len(comment))
    return out + comment


def zip64_extra(**values) -> bytes:
    """A Zip64 extra (0x0001) holding the given fields in usize, csize, lho, disk order."""
    body = b"".join(struct.pack("<I" if f == "disk" else "<Q", values[f])
                    for f in ("usize", "csize", "lho", "disk") if f in values)
    return struct.pack("<HH", 1, len(body)) + body


def grow_local_extra(data: bytes, name: bytes, n: int) -> bytes:
    """Add an n-byte padding extra to one Member's local header, leaving the central
    entry alone, and shift every later offset."""
    body, entries, comment = split(data)
    target = next(e for e in entries if e["name"] == name)
    lho = target["lho"]
    nlen, xlen = struct.unpack_from("<HH", body, lho + 26)
    pad = struct.pack("<HH", 0xCAFE, n - 4) + b"\0" * (n - 4)
    head = bytearray(body[lho : lho + 30])
    struct.pack_into("<H", head, 28, xlen + n)
    at = lho + 30 + nlen + xlen
    body = body[:lho] + bytes(head) + body[lho + 30 : at] + pad + body[at:]
    for e in entries:
        if e["lho"] > lho:
            e["lho"] += n
    return join(body, entries, comment)


def span(data: bytes, part_size: int, *, zip64_end: bool = False) -> list[bytes]:
    """Cut a classic, unprefixed Archive into the Parts of a spanned Archive (APPNOTE
    8.5): the first Part starts with the PK\x07\x08 marker, Members and their data
    may cross Parts, each entry holds its disk and the offset on it, and the central
    directory and end records sit on the last Part."""
    body, entries, comment = split(data)
    stream = b"PK\x07\x08" + body
    parts = [stream[i:i + part_size] for i in range(0, len(stream), part_size)]
    starts = [0]
    for p in parts:
        starts.append(starts[-1] + len(p))
    for e in entries:
        at = e["lho"] + 4
        disk = max(i for i in range(len(parts)) if starts[i] <= at)
        e["disk"], e["lho"] = disk, at - starts[disk]
    cd = b"".join(
        CDH.pack(0x02014B50, *[len(e["name"]) if f == "nlen" else len(e["extra"]) if f == "xlen"
                               else len(e["comment"]) if f == "clen" else e[f] for f in FIELDS])
        + e["name"] + e["extra"] + e["comment"]
        for e in entries
    )
    last, n, d = parts[-1], len(entries), len(parts) - 1
    tail = last + cd
    if zip64_end:
        rec = len(tail)
        tail += struct.pack("<IQHHIIQQQQ", 0x06064B50, 44, 45, 45, d, d, n, n, len(cd), len(last))
        tail += struct.pack("<IIQI", 0x07064B50, d, rec, len(parts))
        tail += struct.pack("<IHHHHIIH", 0x06054B50, d, d, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment))
    else:
        tail += struct.pack("<IHHHHIIH", 0x06054B50, d, d, n, n, len(cd), len(last), len(comment))
    return parts[:-1] + [tail + comment]
