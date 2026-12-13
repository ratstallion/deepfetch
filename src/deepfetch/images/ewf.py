"""EWF (EnCase .E01 and .Ex01) segment scanner and EwfContainer, in pure Python
(Ex01 in ADR 0014).

An E01 Image is one or more segment files (.E01, .E02, ...), read as one `Parts`.
Each segment starts with a 13-byte file header and a chain of 76-byte section
descriptors. The `volume` (or `disk`) section gives the media geometry, and each
`table` section lists where its chunks are stored. A chunk is either a zlib
stream or the raw bytes followed by their Adler-32.

`scan_ewf` reads only the descriptors, the volume section and each table's
24-byte header: a few small requests per segment. A table's entries load on
first use, as their raw bytes, and each chunk's offset and size are worked out
when it is looked up. Tables stay cached up to _TABLE_BYTES of entries per Image:
every table of a 500 GB Image (15M chunks of 32 KiB, 4 bytes each). `table2`
sections are copies of `table` and are not read. SMART .s01 is out of scope.

An Ex01 Image (EWF2, EnCase 7 and later) has the same shape with other structures:
a 32-byte file header, section descriptors of 64 bytes that follow their data and
point back to the one before, so a segment is walked from its end, and `sector
table` sections that list each chunk's offset, size and flags. The geometry is in
the compressed `device information` and `case data` sections. A chunk is a zlib
or bzip2 stream, raw bytes with or without an Adler-32, or an 8-byte pattern
repeated (pattern fill). Encrypted Ex01 raises.
Both versions share EwfContainer, which learns the version from the signature.

A logical evidence file (L01, or Lx01 on EWF2) is the same container whose media
is the collected files laid end to end. Its file list, the `ltree` section (L01)
or section type 0x20 (Lx01), is UTF-16 text that `deepfetch.archives.l01` reads; the scan
here only finds it and takes the media size from its `rec` category.

A layout (`encode_layout`, `decode_layout`) is the scan's result and every
segment's key, ETag and size as compact bytes a caller stores. A container primed
with one (`EwfContainer.prime`) mounts with no HEAD and no section read.
"""

from __future__ import annotations

import asyncio
import bisect
import bz2
import struct
import sys
import zlib
from array import array
from collections import OrderedDict
from typing import AsyncIterator

import msgspec
from isal import isal_zlib

from ..errors import CorruptData, EncryptedMember, InvalidArchive, MemberMismatch
from ..models import EwfLayer, Seek, SourceObject, SourceSeries, series_digest, series_keys
from ..parts import Parts
from ..source import read_exact
from ..storage.base import ByteSource

SIGNATURE = b"EVF\x09\x0d\x0a\xff\x00"
HEADER = 13  # signature, fields start, segment number (u16), fields end
DESCRIPTOR = 76
VOLUME = 1052  # EWF-E01 volume section data
TABLE_HEADER = 24

# Bytes read at each descriptor: enough for the volume section or a table header,
# so following the chain costs one request per section.
_PEEK = DESCRIPTOR + VOLUME
_SCAN_CONCURRENCY = 16  # segments scanned at once
_TABLE_BYTES = 64 << 20  # most bytes of cached tables per Image
_TABLE_OVERHEAD = 256  # about the bytes a cached table holds besides its entries
_AHEAD = 3  # runs a read loads ahead of the one it yields
_MAX_RUN = 8 << 20  # largest coalesced chunk read, and most media bytes one run decodes
# A loaded chunk's stored size holds its flags in the top three bits.
_COMPRESSED = 1 << 31
_PATTERN = 1 << 30  # Ex01 pattern fill: the offset slot holds the 8-byte pattern
_UNCHECKED = 1 << 29  # Ex01 raw chunk stored with no Adler-32
_SIZE = _UNCHECKED - 1

SIGNATURE2 = b"EVF2\r\n\x81\x00"
LOGICAL = (b"LVF\x09\x0d\x0a\xff\x00", b"LEF2\r\n\x81\x00")  # L01 and Lx01
LTREE_HEADER = 48  # L01 ltree header: MD5 of the text, text size, Adler-32 of the header
HEADER2 = 32  # signature, version, compression method, segment number, set GUID
DESCRIPTOR2 = 64
TABLE2_HEADER = 32  # 20 bytes and 12 of padding
_WINDOW2 = 64 << 10  # bytes each Ex01 scan request reaches back
_MAX_META = 1 << 20  # largest device information or case data section, packed or not
_MAX_ENTRIES = 1 << 20  # most chunks in one Ex01 sector table
_MAX_CHUNK = 16 << 20  # largest Ex01 chunk; EnCase writes at most 1024 sectors of 4 KiB
# Ex01 section types.
_DEVICE, _CASE, _TABLE, _MD5, _SHA1, _KEYS, _NEXT, _DONE = 0x1, 0x2, 0x4, 0x8, 0x9, 0xB, 0xD, 0xF
_SINGLE_FILES = 0x20  # Lx01 file list


class Ltree:
    """Where a logical evidence file's file list lies: `at` is the Parts offset of
    the text, `size` its length in bytes, `hashed` the bytes from `at` its `md5`
    covers (the text plus anything after it), `md5` None when the Image stores
    none, and `version` 1 (UTF-16LE, no byte order mark) or 2 (UTF-16 after a byte
    order mark, followed by its Adler-32)."""

    __slots__ = ("at", "size", "hashed", "md5", "version")

    def __init__(self, at: int, size: int, hashed: int, md5: bytes | None, version: int):
        self.at, self.size, self.hashed, self.md5, self.version = at, size, hashed, md5, version


class TableInfo:
    """Where one `table` section's entries live. `first` is its first chunk number,
    `count` its entry count, `at` the Parts offset of the entries, `base` the
    table base offset, `seg_start` the segment's Parts offset and `bounds` the
    segment's descriptor offsets (plus its size), which end each table's last chunk.
    `footer` is True when the section holds an Adler-32 of the entries. An Ex01
    table has `bounds` None and `seg_size`, the segment's size, instead."""

    __slots__ = ("first", "count", "at", "base", "seg_start", "bounds", "footer", "seg_size")

    def __init__(self, first: int, count: int, at: int, base: int, seg_start: int, bounds: list[int] | None,
                 footer: bool, seg_size: int = 0):
        self.first, self.count, self.at, self.base = first, count, at, base
        self.seg_start, self.bounds, self.footer, self.seg_size = seg_start, bounds, footer, seg_size


class EwfFacts:
    """Media facts from a scan: `size` (media bytes), `chunk` (bytes per chunk),
    `chunk_count`, and the per-table metadata in chunk order. `version` is 1 for
    E01 and 2 for Ex01, `method` the Ex01 compression method (1 zlib, 2 bzip2), and
    `md5` and `sha1` the media hashes the Image stores, as hex, or None, and `info`
    its acquisition fields (see `_INFO_NAMES`). `ltree` is set for a logical
    evidence file (L01, Lx01): its file list."""

    def __init__(self, size: int, chunk: int, chunk_count: int, tables: list[TableInfo], *, version: int = 1,
                 method: int = 1, md5: str | None = None, sha1: str | None = None,
                 info: dict[str, str] | None = None, ltree: Ltree | None = None):
        self.size, self.chunk, self.chunk_count, self.tables = size, chunk, chunk_count, tables
        self.version, self.method, self.md5, self.sha1 = version, method, md5, sha1
        self.info, self.ltree = info or {}, ltree
        self.firsts = [t.first for t in tables]

    def table_of(self, i: int) -> int:
        """The index in `tables` of the table holding chunk i."""
        return bisect.bisect_right(self.firsts, i) - 1


class ChunkTable:
    """One loaded E01 table: its raw entries, 4 bytes per chunk. `entry(k)` works
    out chunk k's Parts offset and stored size, so a load costs no Python loop over
    the entries."""

    __slots__ = ("info", "entries")

    def __init__(self, info: TableInfo, entries: array):
        self.info, self.entries = info, entries

    @property
    def nbytes(self) -> int:
        return _TABLE_OVERHEAD + 4 * len(self.entries)

    def entry(self, k: int) -> tuple[int, int]:
        """(Parts offset, stored size with _COMPRESSED) of the table's chunk k. The
        stored size runs to the next entry, and for the last entry to the next
        section descriptor in the segment."""
        t, e = self.info, self.entries
        flags = e[k]
        off = t.base + (flags & 0x7FFFFFFF)
        if k + 1 < t.count:
            end = t.base + (e[k + 1] & 0x7FFFFFFF)
        else:
            b = bisect.bisect_right(t.bounds, off)
            end = t.bounds[b] if b < len(t.bounds) else off
        if not off < end <= off + _SIZE:
            raise InvalidArchive(f"EWF chunk {t.first + k} has {end - off} stored bytes")
        return t.seg_start + off, (end - off) | (flags & _COMPRESSED)


_ENTRY2 = struct.Struct("<QII")


class ChunkTable2:
    """One loaded Ex01 sector table: its raw entries, 16 bytes per chunk, each the
    chunk's segment offset (or its fill pattern), stored size and flags: 1
    compressed, 2 followed by an Adler-32, 4 pattern fill. `entry(k)` returns
    (Parts offset or pattern, stored size with _COMPRESSED, _PATTERN or
    _UNCHECKED). `limit` bounds a stored size."""

    __slots__ = ("info", "raw", "limit")

    def __init__(self, info: TableInfo, raw: bytes, limit: int):
        self.info, self.raw, self.limit = info, raw, limit

    @property
    def nbytes(self) -> int:
        return _TABLE_OVERHEAD + len(self.raw)

    def entry(self, k: int) -> tuple[int, int]:
        t = self.info
        off, size, flags = _ENTRY2.unpack_from(self.raw, 16 * k)
        if flags & 5 == 5:
            return off, _PATTERN
        if not 0 < size <= self.limit or off < HEADER2 or off + size > t.seg_size:
            raise InvalidArchive(f"Ex01 chunk {t.first + k}: {size} stored bytes at {off} in a segment of "
                                 f"{t.seg_size}")
        return t.seg_start + off, size | (_COMPRESSED if flags & 1 else 0) | (0 if flags & 3 else _UNCHECKED)


def _check(data: bytes, stored: int, what: str) -> None:
    if zlib.adler32(data) != stored:
        raise CorruptData(f"EWF {what} checksum mismatch")


async def _scan_segment(parts: Parts, n: int, seg_start: int, seg_end: int) -> dict:
    """Walk one segment's sections. Returns {"version", "volume", "tables", ...}:
    the geometry if this segment has it, and the tables in segment order."""
    seg_size = seg_end - seg_start
    head = await parts.get(seg_start, seg_start + min(HEADER + _PEEK, seg_size))
    if len(head) < HEADER:
        raise InvalidArchive("EWF segment is shorter than its header")
    if head[:8] in (SIGNATURE2, LOGICAL[1]):
        return await _scan_segment2(parts, n, seg_start, seg_size, head)
    if head[:8] not in (SIGNATURE, LOGICAL[0]):
        raise InvalidArchive(f"EWF segment {n + 1} has no EVF signature")
    number = struct.unpack_from("<H", head, 9)[0]
    if number != n + 1:
        raise InvalidArchive(f"EWF source object {n + 1} is segment {number}")
    volume, tables, bounds = None, [], []
    found: dict = {"md5": None, "sha1": None, "info": None, "ltree": None, "logical": head[:8] == LOGICAL[0]}
    pos, buf = HEADER, head[HEADER:]
    while True:
        if len(buf) < DESCRIPTOR:
            raise InvalidArchive(f"EWF segment {n + 1}: section descriptor at {pos} is cut short")
        desc = buf[:DESCRIPTOR]
        _check(desc[:72], struct.unpack_from("<I", desc, 72)[0], f"segment {n + 1} section descriptor at {pos}")
        kind = desc[:16].rstrip(b"\0")
        nxt, size = struct.unpack_from("<QQ", desc, 16)
        bounds.append(pos)
        data = buf[DESCRIPTOR:]
        if kind in (b"volume", b"disk"):
            if len(data) < VOLUME:
                raise InvalidArchive(f"EWF segment {n + 1}: volume section is cut short")
            _check(data[:VOLUME - 4], struct.unpack_from("<I", data, VOLUME - 4)[0], "volume section")
            count, per_chunk, sector, sectors = struct.unpack_from("<IIIQ", data, 4)
            volume = {"chunk_count": count, "chunk": per_chunk * sector, "size": sectors * sector}
        elif kind == b"table":
            if len(data) < TABLE_HEADER:
                raise InvalidArchive(f"EWF segment {n + 1}: table header is cut short")
            _check(data[:20], struct.unpack_from("<I", data, 20)[0], "table header")
            count, base = struct.unpack_from("<I4xQ", data)
            footer = size >= DESCRIPTOR + TABLE_HEADER + 4 * count + 4
            tables.append(TableInfo(0, count, seg_start + pos + DESCRIPTOR + TABLE_HEADER, base, seg_start, bounds,
                                    footer))
        elif kind in (b"hash", b"digest") and len(data) >= 36:
            # hash: MD5; digest: MD5 then SHA-1. An all-zero hash means none was computed.
            found["md5"] = data[:16].hex() if any(data[:16]) else found["md5"]
            if kind == b"digest" and any(data[16:36]):
                found["sha1"] = data[16:36].hex()
        elif kind in (b"header2", b"header") and found["info"] is None and DESCRIPTOR < size <= _MAX_META:
            # The acquisition fields: zlib text, UTF-16 in header2. EnCase writes header2 first.
            raw = data[: size - DESCRIPTOR] if len(data) >= size - DESCRIPTOR else await parts.get(
                seg_start + pos + DESCRIPTOR, seg_start + pos + size)
            found["info"] = _e01_info(raw)
        elif kind == b"ltree" and found["logical"]:
            if len(data) < LTREE_HEADER:
                raise InvalidArchive(f"L01 segment {n + 1}: ltree header is cut short")
            header = bytearray(data[:LTREE_HEADER])
            header[24:28] = bytes(4)  # the checksum covers the header with itself zeroed
            _check(bytes(header), struct.unpack_from("<I", data, 24)[0], "ltree header")
            text = struct.unpack_from("<Q", data, 16)[0]
            if text > size - DESCRIPTOR - LTREE_HEADER:
                raise InvalidArchive(f"L01 segment {n + 1}: ltree of {text} bytes in a section of {size}")
            md5 = data[:16] if any(data[:16]) else None
            found["ltree"] = Ltree(seg_start + pos + DESCRIPTOR + LTREE_HEADER, text, text, md5, 1)
        if kind in (b"done", b"next") or nxt == pos:
            if isinstance(parts, _MemberSegment) and kind != b"done":
                raise InvalidArchive("a nested EWF image must be a complete single segment")
            break
        if not pos < nxt < seg_size:
            raise InvalidArchive(f"EWF segment {n + 1}: section at {pos} points to {nxt}")
        pos = nxt
        buf = await parts.get(seg_start + pos, seg_start + min(pos + _PEEK, seg_size))
    bounds.append(seg_size)
    return {"version": 1, "volume": volume, "tables": tables, **found}


_SECTION_LIMIT = 1_000


async def last_section(parts: Parts, seg_size: int) -> bytes:
    """The type of an E01 segment's last section, found by walking its section chain
    from the start. For segments whose tail is not a section descriptor, such as
    those with text appended after `done`. One small GET per section."""
    pos, seen = HEADER, 0
    while True:
        if pos + DESCRIPTOR > seg_size:
            raise InvalidArchive(f"EWF section descriptor at {pos} runs past the segment's {seg_size} bytes")
        desc = await parts.get(pos, pos + DESCRIPTOR)
        _check(desc[:72], struct.unpack_from("<I", desc, 72)[0], f"section descriptor at {pos}")
        kind, nxt = desc[:16].rstrip(b"\0"), struct.unpack_from("<Q", desc, 16)[0]
        if kind in (b"done", b"next") or nxt == pos:
            return kind
        seen += 1
        # A real segment has a few dozen sections; the cap bounds the GETs (review 08).
        if not pos < nxt < seg_size or seen > _SECTION_LIMIT:
            raise InvalidArchive(f"EWF section at {pos} points to {nxt}")
        pos = nxt


class _Backward:
    """Reads of one Ex01 segment as its sections are walked from the end. A read
    that misses the kept bytes fetches from up to _WINDOW2 before its end, so the
    small sections before it usually arrive in the same request. Keeps the
    segment's head and the last fetch only."""

    def __init__(self, parts: Parts, n: int, seg_start: int, seg_size: int, head: bytes):
        self.parts, self.n, self.seg_start, self.seg_size = parts, n, seg_start, seg_size
        self.head, self.last, self.last_at = head, b"", 0

    async def get(self, a: int, b: int) -> bytes:
        if not 0 <= a <= b <= self.seg_size:
            raise InvalidArchive(f"Ex01 segment {self.n + 1}: bytes {a} to {b} lie outside its {self.seg_size}")
        if b <= len(self.head):
            return self.head[a:b]
        if self.last_at <= a and b <= self.last_at + len(self.last):
            return self.last[a - self.last_at : b - self.last_at]
        lo = min(a, max(0, b - _WINDOW2))
        self.last, self.last_at = await self.parts.get(self.seg_start + lo, self.seg_start + b), lo
        return self.last[a - lo : b - lo]


def _unpack(data: bytes, method: int, limit: int, what: str) -> bytes:
    """Decompress an Ex01 metadata section with the segment's method, at most `limit` bytes."""
    try:
        if method == 1:
            out = zlib.decompressobj().decompress(data, limit + 1)
        elif method == 2:
            out = bz2.BZ2Decompressor().decompress(data, limit + 1)
        else:
            out = data
    except (zlib.error, OSError, EOFError) as e:
        raise CorruptData(f"Ex01 {what} does not decode") from e
    if len(out) > limit:
        raise InvalidArchive(f"Ex01 {what} is larger than {limit} bytes")
    return out


def _fields(data: bytes, method: int, what: str) -> dict[str, str]:
    """The attributes of the "main" object in a device information or case data
    section: a compressed UTF-16 text whose lines are the object count, "main",
    the tab-separated tags and the tab-separated values."""
    raw = _unpack(data, method, _MAX_META, what)
    try:
        text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-16-le")
    except UnicodeDecodeError as e:
        raise InvalidArchive(f"Ex01 {what} is not UTF-16 text") from e
    lines = [line.rstrip("\r") for line in text.split("\n")]
    if "main" not in lines or lines.index("main") + 2 >= len(lines):
        raise InvalidArchive(f"Ex01 {what} has no main object")
    i = lines.index("main")
    return dict(zip(lines[i + 1].split("\t"), lines[i + 2].split("\t")))


# Acquisition fields by their EWF tags (E01 header, header2 and Ex01 case data).
_INFO_NAMES = {"c": "case_number", "cn": "case_number", "n": "evidence_number", "en": "evidence_number",
               "a": "description", "nm": "description", "e": "examiner", "ex": "examiner", "t": "notes",
               "nt": "notes", "av": "software_version", "ov": "os", "os": "os", "m": "acquired",
               "u": "system_date", "md": "model", "sn": "serial_number", "l": "device_label"}


def _info(fields: dict[str, str]) -> dict[str, str]:
    """The acquisition fields of a main object that hold a value, by readable name."""
    return {_INFO_NAMES[k]: v.strip() for k, v in fields.items() if k in _INFO_NAMES and v.strip()}


def _e01_info(data: bytes) -> dict[str, str] | None:
    """The acquisition fields of an E01 header or header2 section, or None when it
    does not decode: a broken header must not stop the media from reading."""
    try:
        raw = zlib.decompressobj().decompress(data, _MAX_META)
        text = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("latin-1")
    except (zlib.error, UnicodeDecodeError):
        return None
    lines = [line.rstrip("\r") for line in text.split("\n")]
    if "main" not in lines or lines.index("main") + 2 >= len(lines):
        return None
    i = lines.index("main")
    return _info(dict(zip(lines[i + 1].split("\t"), lines[i + 2].split("\t"))))


def _number(fields: dict[str, str], tag: str, what: str) -> int:
    """A positive integer attribute of at most 20 digits, or InvalidArchive."""
    value = fields.get(tag, "").strip()
    number = int(value) if value.isascii() and value.isdigit() and len(value) <= 20 else 0
    if number <= 0:
        raise InvalidArchive(f"Ex01 {what} has no valid {tag!r}: {value[:40]!r}")
    return number


def _hash(data: bytes, n: int, what: str) -> str:
    """An Ex01 hash section: n hash bytes and their Adler-32."""
    if len(data) < n + 4:
        raise InvalidArchive(f"Ex01 {what} section is cut short")
    _check(data[:n], struct.unpack_from("<I", data, n)[0], f"{what} section")
    return data[:n].hex()


async def _scan_segment2(parts: Parts, n: int, seg_start: int, seg_size: int, head: bytes) -> dict:
    """Walk one Ex01 segment from its last section descriptor back to the first.
    A segment usually costs two requests, the head (already read) and one window
    at the end, plus one per further sector table."""
    if seg_size < HEADER2 + DESCRIPTOR2:
        raise InvalidArchive(f"Ex01 segment {n + 1} is too small")
    major, method, number = struct.unpack_from("<BxHI", head, 8)
    if major != 2:
        raise InvalidArchive(f"Ex01 segment {n + 1} has format version {major}")
    if number != n + 1:
        raise InvalidArchive(f"EWF source object {n + 1} is segment {number}")
    if method not in (0, 1, 2):
        raise InvalidArchive(f"Ex01 segment {n + 1} names compression method {method}")
    w = _Backward(parts, n, seg_start, seg_size, head)
    logical = head[:8] == LOGICAL[1]
    out = {"version": 2, "method": method, "volume": None, "tables": [], "md5": None, "sha1": None,
           "ltree": None, "logical": logical}
    device = case = None
    pos, last = seg_size - DESCRIPTOR2, True
    while True:
        desc = await w.get(pos, pos + DESCRIPTOR2)
        _check(desc[:60], struct.unpack_from("<I", desc, 60)[0], f"Ex01 segment {n + 1} section descriptor at {pos}")
        kind, flags, prev, size, desc_size = struct.unpack_from("<IIQQI", desc)
        start = prev + DESCRIPTOR2 if prev else HEADER2
        if desc_size != DESCRIPTOR2 or 0 < prev < HEADER2 or start > pos or size > pos - start:
            raise InvalidArchive(f"Ex01 segment {n + 1}: section descriptor at {pos} is not consistent")
        if flags & 2 or kind == _KEYS:
            raise EncryptedMember(f"Ex01 segment {n + 1} is encrypted by EnCase, which deepfetch does not read",
                                  password_helps=False)
        if last and isinstance(parts, _MemberSegment) and kind == _NEXT:
            raise InvalidArchive("a nested EWF image must be a complete single segment")
        if last != (kind in (_NEXT, _DONE)):
            raise InvalidArchive(f"Ex01 segment {n + 1} does not end in exactly one next or done section")
        if kind == _DEVICE and device is None or kind == _CASE and case is None:
            if size > _MAX_META:
                raise InvalidArchive(f"Ex01 segment {n + 1}: metadata section of {size} bytes")
            fields = _fields(await w.get(start, start + size), method, f"segment {n + 1} section {kind}")
            if kind == _DEVICE:
                device = fields
            else:
                case = fields
        elif kind == _TABLE:
            if size < TABLE2_HEADER:
                raise InvalidArchive(f"Ex01 segment {n + 1}: sector table at {start} is cut short")
            header = await w.get(start, start + 20)
            _check(header[:16], struct.unpack_from("<I", header, 16)[0], "Ex01 sector table header")
            first, count = struct.unpack_from("<QI", header)
            if count > _MAX_ENTRIES or TABLE2_HEADER + 16 * count + 4 > size:
                raise InvalidArchive(f"Ex01 segment {n + 1}: sector table of {count} entries in {size} bytes")
            out["tables"].append(TableInfo(first, count, seg_start + start + TABLE2_HEADER, 0, seg_start, None,
                                           True, seg_size))
        elif kind in (_MD5, _SHA1):
            name, length = ("md5", 16) if kind == _MD5 else ("sha1", 20)
            out[name] = _hash(await w.get(start, start + min(size, 64)), length, name.upper())
        elif kind == _SINGLE_FILES and logical:
            pad = struct.unpack_from("<I", desc, 28)[0]
            if pad + 4 > size:
                raise InvalidArchive(f"Lx01 segment {n + 1}: file list of {size} bytes has {pad} of padding")
            # The text, its Adler-32, then padding. The descriptor's MD5 covers all three (data flag 1).
            out["ltree"] = Ltree(seg_start + start, size - pad - 4, size, desc[32:48] if flags & 1 else None, 2)
        if prev == 0:
            break
        pos, last = prev, False
    out["tables"].reverse()
    out["info"] = _info(case) if case is not None else None
    if device is not None and case is not None:
        sector = _number(device, "bp", "device information")
        per_chunk = _number(case, "sb", "case data")
        # An Lx01 leaves `ts` and `tb` empty: scan_ewf counts the chunks and reads the size from the file list.
        out["volume"] = {"size": 0 if logical else _number(device, "ts", "device information") * sector,
                         "chunk": per_chunk * sector,
                         "chunk_count": 0 if logical else _number(case, "tb", "case data")}
    return out


async def scan_ewf(parts: Parts) -> EwfFacts:
    """Read every segment's sections and return the media facts. Segments are
    scanned in parallel. An E01 section costs one request of at most 1128 bytes,
    and an Ex01 segment about two requests. Table entries are not read here."""
    starts = await parts.starts()
    sem = asyncio.Semaphore(_SCAN_CONCURRENCY)

    async def one(n: int):
        async with sem:
            return await _scan_segment(parts, n, starts[n], starts[n + 1])

    results = await asyncio.gather(*(one(n) for n in range(len(starts) - 1)))
    version, logical = results[0]["version"], results[0]["logical"]
    if any(r["version"] != version for r in results):
        raise InvalidArchive("EWF Image mixes E01 and Ex01 segments")
    if any(r["logical"] != logical for r in results):
        raise InvalidArchive("EWF Image mixes logical (L01, Lx01) and media segments")
    volume = next((r["volume"] for r in results if r["volume"] is not None), None)
    if volume is None:
        raise InvalidArchive("EWF Image has no volume section" if version == 1 else
                             "Ex01 Image has no device information and case data")
    tables, first = [], 0
    for r in results:
        for t in r["tables"]:
            if version == 2 and t.first != first:
                raise InvalidArchive(f"Ex01 sector table starts at chunk {t.first}, not {first}")
            t.first = first
            tables.append(t)
            first += t.count
    ltree = None
    if logical:
        found = [r["ltree"] for r in results if r["ltree"] is not None]
        if len(found) != 1:
            raise InvalidArchive(f"logical evidence file has {len(found)} file lists, not 1")
        from ..archives.l01 import media_size

        ltree = found[0]
        volume = {**volume, "chunk_count": first, "size": await media_size(parts, ltree)}
    if first != volume["chunk_count"]:
        raise InvalidArchive(f"EWF tables list {first} chunks, the volume section {volume['chunk_count']}")
    if (volume["chunk"] <= 0 or volume["size"] > volume["chunk_count"] * volume["chunk"]
            or version == 2 and volume["chunk"] > _MAX_CHUNK):
        raise InvalidArchive(f"EWF volume of {volume['size']} bytes does not fit {volume['chunk_count']} chunks "
                             f"of {volume['chunk']} bytes")
    md5 = next((r["md5"] for r in reversed(results) if r["md5"]), None)
    sha1 = next((r["sha1"] for r in reversed(results) if r["sha1"]), None)
    info = next((r["info"] for r in results if r["info"]), None)
    if version == 1:
        return EwfFacts(volume["size"], volume["chunk"], volume["chunk_count"], tables, md5=md5, sha1=sha1,
                        info=info, ltree=ltree)
    methods = {r["method"] for r in results}
    if len(methods) != 1:
        raise InvalidArchive(f"Ex01 segments name different compression methods: {sorted(methods)}")
    return EwfFacts(volume["size"], volume["chunk"], volume["chunk_count"], tables, version=2,
                    method=methods.pop(), md5=md5, sha1=sha1, info=info, ltree=ltree)


async def load_table(parts: Parts, t: TableInfo, chunk: int = 0) -> ChunkTable | ChunkTable2:
    """Read one table's entries and their checksum, if any, in one request. The
    entries are kept raw: each chunk's offset and size are worked out on lookup.
    `chunk` (bytes per chunk) bounds an Ex01 chunk's stored size."""
    if t.bounds is None:
        n = t.count
        raw = await parts.get(t.at, t.at + 16 * n + 4)
        _check(raw[: 16 * n], struct.unpack_from("<I", raw, 16 * n)[0], "Ex01 sector table entries")
        return ChunkTable2(t, raw[: 16 * n], 2 * chunk + 4096)  # deflate and bzip2 never grow a chunk this much
    raw = await parts.get(t.at, t.at + 4 * t.count + 4 * t.footer)
    if t.footer:
        _check(raw[: 4 * t.count], struct.unpack_from("<I", raw, 4 * t.count)[0], "table entries")
    entries = array("I", raw[: 4 * t.count])
    if sys.byteorder == "big":
        entries.byteswap()
    return ChunkTable(t, entries)


def decode_chunk(stored: bytes, compressed: bool, want: int, i: int, *, method: int = 1,
                 checked: bool = True, extra: int = 0) -> bytes:
    """A chunk's media bytes: zlib-decoded (zlib checks its Adler-32), bzip2-decoded
    (bzip2 checks its CRC) for an Ex01 with `method` 2, or the raw bytes checked
    against the trailing Adler-32. An unchecked raw chunk is exactly its bytes.
    Up to `extra` bytes past `want` are decoded, checked and dropped: the media of
    a logical evidence file ends inside its last chunk, which holds more."""
    most = want + extra
    if compressed and method == 2:
        d = bz2.BZ2Decompressor()
        try:
            out = d.decompress(stored, most + 1)
        except (OSError, EOFError) as e:
            raise CorruptData(f"EWF chunk {i} does not decode") from e
        if len(out) > most or not d.eof:
            raise CorruptData(f"EWF chunk {i} does not decode to {want} bytes")
    elif compressed and method != 1:
        raise CorruptData(f"EWF chunk {i} is compressed but the Image names no compression method")
    elif not compressed and not checked:
        out = stored
    elif compressed:
        d = isal_zlib.decompressobj()  # about twice zlib's speed; checks the Adler-32 too
        try:
            out = d.decompress(stored, most + 1)  # bounded: a chunk never decodes past its size
        except (zlib.error, isal_zlib.error) as e:
            raise CorruptData(f"EWF chunk {i} does not decode") from e
        if len(out) > most or not d.eof:
            raise CorruptData(f"EWF chunk {i} does not decode to {want} bytes")
    else:
        n = want if not extra else min(len(stored) - 4, most)  # a logical tail: every stored byte but the sum
        out = stored[:n]
        if n < want or len(stored) < n + 4 or zlib.adler32(out) != struct.unpack_from("<I", stored, n)[0]:
            raise CorruptData(f"EWF chunk {i} checksum mismatch")
    if not want <= len(out) <= most:
        raise CorruptData(f"EWF chunk {i} decodes to {len(out)} bytes, not {want}")
    return out[:want] if len(out) > want else out


LAYOUT_MAGIC = b"dfl1"
_MAX_LAYOUT = 64 << 20  # most bytes a layout decompresses to


class _LTable(msgspec.Struct, array_like=True):
    """One chunk table in a layout: entry count, offset of the entries in the
    segment, table base offset (E01) and whether an Adler-32 follows the entries."""

    count: int
    at: int
    base: int
    footer: bool


class _LSegment(msgspec.Struct, array_like=True):
    """One segment in a layout: its object's key, ETag and size, its section
    descriptor offsets (E01; None for Ex01) and its chunk tables in order."""

    key: str
    etag: str
    size: int
    bounds: list[int] | None
    tables: list[_LTable]


class _LDoc(msgspec.Struct, array_like=True):
    """A layout as stored, after LAYOUT_MAGIC and zlib: the root a pointer reads
    (its series or source objects), the segments, and the EwfFacts fields."""

    root: SourceSeries | tuple[SourceObject, ...]
    segments: list[_LSegment]
    size: int
    chunk: int
    chunk_count: int
    version: int
    method: int
    md5: str | None
    sha1: str | None
    info: dict[str, str]
    ltree: tuple[int, int, int, bytes | None, int] | None  # Ltree's fields in order


_layout_encoder = msgspec.msgpack.Encoder()
_layout_decoder = msgspec.msgpack.Decoder(_LDoc)


class EwfLayout:
    """A decoded layout: `root`, the series or source tuple it was taken for (the
    client's key), `objects`, every segment with its ETag and size, and `facts`."""

    __slots__ = ("root", "objects", "facts")

    def __init__(self, root, objects: tuple[SourceObject, ...], facts: EwfFacts):
        self.root, self.objects, self.facts = root, objects, facts


def encode_layout(root: SourceSeries | tuple[SourceObject, ...], parts: Parts, facts: EwfFacts) -> bytes:
    """The layout of a mounted Image as bytes: LAYOUT_MAGIC, then zlib (whose
    Adler-32 catches corruption) of a msgpack _LDoc. `parts` has resolved its
    objects and sizes, as it has once `facts` is known."""
    starts = parts._starts
    tables: list[list[_LTable]] = [[] for _ in parts.source]
    bounds: list[list[int] | None] = [None if facts.version == 2 else [] for _ in parts.source]
    for t in facts.tables:
        n = bisect.bisect_right(starts, t.at) - 1
        tables[n].append(_LTable(t.count, t.at - t.seg_start, t.base, t.footer))
        if t.bounds is not None:
            bounds[n] = t.bounds[:-1]  # the last bound is the segment's size, stored once
    segments = [_LSegment(o.key, o.etag, starts[n + 1] - starts[n], bounds[n], tables[n])
                for n, o in enumerate(parts.source)]
    lt = facts.ltree
    doc = _LDoc(root, segments, facts.size, facts.chunk, facts.chunk_count, facts.version, facts.method,
                facts.md5, facts.sha1, facts.info,
                None if lt is None else (lt.at, lt.size, lt.hashed, lt.md5, lt.version))
    return LAYOUT_MAGIC + zlib.compress(_layout_encoder.encode(doc), 9)


def decode_layout(blob: bytes) -> EwfLayout:
    """The layout `encode_layout` wrote. ValueError for bytes that are cut short,
    corrupt, of another version, or not consistent: segments that are not the
    root's objects (for a series, keys from its naming and pairs that match its
    digest), or tables that do not fit their segments or the chunk count."""
    if not isinstance(blob, (bytes, bytearray, memoryview)) or bytes(blob[:4]) != LAYOUT_MAGIC:
        raise ValueError(f"not a deepfetch EWF layout: does not start with {LAYOUT_MAGIC!r}")
    try:
        z = zlib.decompressobj()
        raw = z.decompress(bytes(blob[4:]), _MAX_LAYOUT)
        if not z.eof or z.unused_data:
            raise ValueError("EWF layout is cut short, too large or followed by other bytes")
        doc = _layout_decoder.decode(raw)
    except (zlib.error, msgspec.DecodeError) as e:
        raise ValueError(f"EWF layout does not decode: {e}") from None
    return EwfLayout(doc.root, _layout_objects(doc), _layout_facts(doc))


def _layout_objects(doc: _LDoc) -> tuple[SourceObject, ...]:
    """The segments' objects with their sizes, checked against the root."""
    segs = doc.segments
    if isinstance(doc.root, SourceSeries):
        s = doc.root
        if s.count != len(segs):
            raise ValueError(f"EWF layout lists {len(segs)} segments for a series of {s.count}")
        keys = series_keys(s.first, s.count, s.naming)  # ValueError for a bad naming
        if [g.key for g in segs] != keys or series_digest([(g.key, g.etag) for g in segs]) != s.digest:
            raise ValueError("EWF layout segments do not match its series digest")
        return tuple(SourceObject(bucket=s.bucket, key=g.key, etag=g.etag, size=g.size) for g in segs)
    if len(segs) != len(doc.root) or not segs or any(
            (o.key, o.etag) != (g.key, g.etag) or o.size not in (None, g.size) for o, g in zip(doc.root, segs)):
        raise ValueError("EWF layout segments are not its source objects")
    return tuple(msgspec.structs.replace(o, size=g.size) for o, g in zip(doc.root, segs))


def _layout_facts(doc: _LDoc) -> EwfFacts:
    """The EwfFacts a scan would return, rebuilt from the layout, with its checks."""
    if doc.version not in (1, 2) or doc.method not in (0, 1, 2) or doc.chunk <= 0 or not (
            0 <= doc.size <= doc.chunk_count * doc.chunk):
        raise ValueError("EWF layout geometry is not valid")
    tables, first, start = [], 0, 0
    for n, g in enumerate(doc.segments):
        if g.size < 0 or (g.bounds is None) != (doc.version == 2) or g.bounds is not None and (
                sorted(g.bounds) != g.bounds or g.bounds and not 0 <= g.bounds[0] <= g.bounds[-1] < g.size):
            raise ValueError(f"EWF layout segment {n + 1} is not consistent")
        bounds = None if g.bounds is None else [*g.bounds, g.size]  # shared by the segment's tables, as scan does
        for t in g.tables:
            entries = (16 if doc.version == 2 else 4) * t.count
            if t.count < 0 or t.base < 0 or not 0 <= t.at <= g.size - entries:
                raise ValueError(f"EWF layout segment {n + 1} has a table outside it")
            tables.append(TableInfo(first, t.count, start + t.at, t.base, start, bounds, t.footer, g.size))
            first += t.count
        start += g.size
    if first != doc.chunk_count:
        raise ValueError(f"EWF layout tables list {first} chunks, not {doc.chunk_count}")
    lt = doc.ltree
    return EwfFacts(doc.size, doc.chunk, doc.chunk_count, tables, version=doc.version, method=doc.method,
                    md5=doc.md5, sha1=doc.sha1, info=doc.info, ltree=None if lt is None else Ltree(*lt))


class _MemberSegment:
    """One complete segment held inside another format, with member-relative offsets."""

    def __init__(self, parent: ByteSource):
        if parent.size is None:
            raise InvalidArchive("a nested EWF image needs a seekable member of known size")
        self.parent = parent

    async def starts(self):
        if not self.parent.seekable:
            # Stored AES members resolve their method on the first read.
            await read_exact(self.parent, 0, 1, "nested EWF segment")
            if not self.parent.seekable:
                raise InvalidArchive("a nested EWF image needs a seekable member of known size")
        return (0, self.parent.size)

    async def get(self, start: int, end: int) -> bytes:
        return await read_exact(self.parent, start, end, "nested EWF segment")


class EwfContainer:
    """A mounted EWF Image (ADR 0007). The segment scan runs once, on the first
    read, and is cached with the container. Loaded chunk tables (_TABLE_BYTES of
    entries, and `tables` at most when given) and decoded chunks (`chunks` at most)
    are kept in LRUs shared by every EwfMedia the container opens. Concurrent reads
    that need the same table or the same run of chunks wait for one load instead
    of each reading it."""

    def __init__(self, parts: Parts | ByteSource, *, chunks: int = 64, tables: int | None = None):
        self.parts = parts if isinstance(parts, Parts) else _MemberSegment(parts)
        self._facts: EwfFacts | None = None
        self._scan: asyncio.Future | None = None
        self._tables: OrderedDict[int, ChunkTable | ChunkTable2] = OrderedDict()
        self._chunks: OrderedDict[int, bytes] = OrderedDict()
        self._max_tables, self._max_chunks = tables, chunks
        self._table_bytes = 0  # bytes of entries in the cached tables
        self._loading: dict[int, asyncio.Future] = {}  # table number -> its load in flight
        self._running: dict[int, asyncio.Future] = {}  # first chunk -> its run in flight

    async def facts(self) -> EwfFacts:
        """The scan result, computed once however many reads wait for it."""
        if self._facts is None:
            if self._scan is None:
                self._scan = asyncio.ensure_future(scan_ewf(self.parts))
            try:
                self._facts = await asyncio.shield(self._scan)
            except BaseException:
                if self._scan.done():
                    self._scan = None  # a failed scan is retried by the next read
                raise
        return self._facts

    def prime(self, layout: EwfLayout) -> None:
        """Take the facts and the segments' sizes from `layout` (decode_layout), on a
        container no read has used: the mount then HEADs no segment and reads no
        section chain. Each GET still sends the ETag the layout lists (If-Match),
        so a segment replaced since the layout was taken raises ObjectChanged on its
        first read, and EwfMedia.read still checks the Layer's size and chunk."""
        self.parts.prime(layout.objects)
        self._facts = layout.facts

    @property
    def nbytes(self) -> int:
        """About the bytes the caches hold: table entries, plus decoded chunks."""
        return self._table_bytes + sum(map(len, self._chunks.values()))

    def open(self, layer: EwfLayer) -> EwfMedia:
        """A ByteSource over the media bytes. No I/O until the first read."""
        return EwfMedia(self, layer)

    def open_stored(self, layer: EwfLayer) -> EwfMedia:
        """The same as `open`: the media has no other stored form."""
        return self.open(layer)

    async def _entry(self, facts: EwfFacts, i: int) -> tuple[int, int]:
        """(Parts offset or fill pattern, stored size with its flags) of chunk i."""
        n = facts.table_of(i)
        table = self._tables.get(n)
        if table is None:
            table = await _shared(self._loading, n, lambda: load_table(self.parts, facts.tables[n], facts.chunk))
            if n not in self._tables:
                self._tables[n] = table
                self._table_bytes += table.nbytes
            # At most _TABLE_BYTES of entries, and `tables` tables when set, keeping the newest.
            while len(self._tables) > 1 and (self._table_bytes > _TABLE_BYTES or self._max_tables is not None
                                             and len(self._tables) > self._max_tables):
                self._table_bytes -= self._tables.popitem(last=False)[1].nbytes
        else:
            self._tables.move_to_end(n)
        return table.entry(i - facts.tables[n].first)

    def _cached(self, i: int) -> bytes | None:
        data = self._chunks.get(i)
        if data is not None:
            self._chunks.move_to_end(i)
        return data

    def _keep(self, i: int, data: bytes) -> None:
        self._chunks[i] = data
        if len(self._chunks) > self._max_chunks:
            self._chunks.popitem(last=False)

    async def _fetch_run(self, facts: EwfFacts, i: int, last: int) -> list[bytes]:
        """Decode chunk i and the uncached chunks after it, up to `last`, whose
        stored bytes follow on in storage, past at most 15 bytes of Ex01 alignment
        padding: one Parts read for the run, of at most _MAX_RUN stored bytes and
        _MAX_RUN media bytes, decoded in a worker thread. A pattern fill chunk
        reads nothing."""
        return await _shared(self._running, i, lambda: self._load_run(facts, i, last))

    async def _load_run(self, facts: EwfFacts, i: int, last: int) -> list[bytes]:
        off, size = await self._entry(facts, i)
        if size & _PATTERN:
            want = min(facts.chunk, facts.size - i * facts.chunk)
            data = (off.to_bytes(8, "little") * (want // 8 + 1))[:want]
            self._keep(i, data)
            return [data]
        run = [(off, size)]
        end = off + (size & _SIZE)
        j = i + 1
        most = i + max(1, _MAX_RUN // facts.chunk)  # tiny stored chunks can decode to far more
        while j <= last and j < most and j not in self._chunks and end - off < _MAX_RUN:
            o, s = await self._entry(facts, j)
            if s & _PATTERN or not end <= o < end + 16:
                break
            run.append((o, s))
            end = o + (s & _SIZE)
            j += 1
        raw = await self.parts.get(off, end)

        def decode() -> list[bytes]:
            out = []
            for k, (o, s) in enumerate(run):
                n = i + k
                want = min(facts.chunk, facts.size - n * facts.chunk)
                extra = facts.chunk - want if facts.ltree is not None else 0
                out.append(decode_chunk(raw[o - off : o - off + (s & _SIZE)], bool(s & _COMPRESSED), want, n,
                                        method=facts.method, checked=not s & _UNCHECKED, extra=extra))
            return out

        # zlib, isal and bz2 release the GIL, so runs of several reads decode in parallel.
        out = await asyncio.to_thread(decode) if len(run) > 1 else decode()
        for k, data in enumerate(out):
            self._keep(i + k, data)
        return out


async def _shared(inflight: dict, key, load):
    """The result of `load()`, run once for every caller that asks for `key` while
    it is in flight. A failure reaches each waiter and is not kept."""
    task = inflight.get(key)
    if task is None:
        task = inflight[key] = asyncio.ensure_future(load())
        task.add_done_callback(lambda _: inflight.pop(key, None))
    return await asyncio.shield(task)


class EwfMedia:
    """The media bytes of an EWF Image (storage.base.ByteSource). A read fetches
    only the chunks covering its range. The first read checks the Layer's size
    and chunk against the volume section."""

    def __init__(self, container: EwfContainer, layer: EwfLayer):
        self._c = container
        self._layer = layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). The hints do nothing: every
        chunk decodes on its own."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        facts = await self._c.facts()
        if (facts.size, facts.chunk) != (self._layer.size, self._layer.chunk):
            raise MemberMismatch(
                f"EWF media is {facts.size} bytes in chunks of {facts.chunk}, the Layer says "
                f"{self._layer.size} in chunks of {self._layer.chunk}")
        end = min(end, self.size)
        if start >= end:
            return
        chunk = facts.chunk
        i, last = start // chunk, (end - 1) // chunk
        # Runs ahead of the one being yielded load in the background, up to _AHEAD of
        # them, each starting a full run later. A run that stops early (a gap in
        # storage, a pattern fill) leaves chunks between, which load on demand.
        step = max(1, _MAX_RUN // chunk)
        ahead: dict[int, asyncio.Future] = {}
        next_start = i + step
        try:
            while i <= last:
                while len(ahead) < _AHEAD and next_start <= min(last, i + _AHEAD * step):
                    j = next_start
                    next_start += step
                    if self._c._cached(j) is None:
                        ahead[j] = asyncio.ensure_future(self._c._fetch_run(facts, j, min(last, j + step - 1)))
                if i in ahead:
                    run = await ahead.pop(i)
                elif (data := self._c._cached(i)) is not None:
                    run = [data]
                else:
                    stop = next(iter(ahead), last + 1)
                    run = await self._c._fetch_run(facts, i, stop - 1)
                # A run shared with another read (_shared) may go past this read's last chunk.
                for data in run[: last - i + 1]:
                    base = i * chunk
                    piece = data[max(start - base, 0) : end - base]
                    if piece:
                        yield piece
                    i += 1
                for j in [j for j in ahead if j < i]:  # passed by a longer run: not needed
                    ahead.pop(j).cancel()
        finally:
            for task in ahead.values():
                task.cancel()
            await asyncio.gather(*ahead.values(), return_exceptions=True)
