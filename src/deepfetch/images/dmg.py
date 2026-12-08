"""Apple disk images (DMG): UDIF and sparseimage, read as the media they hold.

A `dmg` Layer is the media, as a `vdisk` Layer is for a virtual disk: the
partition table (an Apple Partition Map, GPT or MBR) and Filesystems below it
are read as on any disk.

A UDIF image ends in a 512-byte `koly` trailer that points to an XML property
list. Its `resource-fork` `blkx` entries each hold a `mish` block table: chunks
of 40 bytes that map a run of media sectors to zeros, stored bytes, or one
compressed stream (ADC, zlib, bzip2, LZFSE or LZMA). A mount reads the trailer
and the property list once and keeps every table's chunks as raw bytes with a
sorted array of their first sectors, so a lookup is a binary search. Decoded
chunks are cached up to _CACHE_BYTES.

A sparseimage (`sprs`) is a 4 KiB header with a band table, then the bands in
the order they were first written. A band the table does not name is zeros.

Encrypted images (`encrcdsa` at the start, `cdsaencr` at the end) raise
InvalidArchive. Sparse bundles are folders of band objects and are not read.
"""

from __future__ import annotations

import asyncio
import bisect
import bz2
import lzma
import plistlib
import struct
import zlib
from array import array
from collections import OrderedDict
from typing import AsyncIterator

from isal import isal_zlib

from ..codecs.adc import adc_decompress
from ..codecs.applelz import lzfse_decompress
from ..errors import CorruptData, InvalidArchive, MemberMismatch
from ..models import DmgLayer, Seek
from ..source import read_exact
from ..storage.base import ByteSource
from .ewf import _shared

KOLY, SPARSE = b"koly", b"sprs"
ENCRYPTED_HEAD, ENCRYPTED_TAIL = b"encrcdsa", b"cdsaencr"
SECTOR = 512
TRAILER = 512
_ZEROS = bytes(1 << 20)
_RUN = 8 << 20  # largest stored read, and most media bytes one run of chunks decodes
_MAX_PLIST = 64 << 20  # largest property list read and parsed
_MAX_CHUNK = 64 << 20  # largest decoded chunk; hdiutil writes 1 MiB
_CACHE_BYTES = 32 << 20  # most decoded chunk bytes cached per image

# UDIF chunk types.
ZERO, RAW, IGNORE, COMMENT, END = 0x00000000, 0x00000001, 0x00000002, 0x7FFFFFFE, 0xFFFFFFFF
ADC, ZLIB, BZIP2, LZFSE, LZMA = 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008
_COMPRESSED = (ADC, ZLIB, BZIP2, LZFSE, LZMA)
_CHUNK = struct.Struct(">IIQQQQ")  # type, comment, first sector, sectors, stored offset, stored size

_SPARSE_HEADER = 4096
_SPARSE_SLOTS = (_SPARSE_HEADER - 64) // 4  # band table entries the header holds


def is_dmg_head(head: bytes) -> bool:
    """Whether the first bytes name a DMG: a sparseimage, or an encrypted image.
    A UDIF image is known only by its trailer (`dmg_kind`)."""
    return head[:4] == SPARSE or head[:8] == ENCRYPTED_HEAD


def dmg_kind(head: bytes, tail: bytes) -> str | None:
    """`sparse` or `udif` from the first bytes and the last 512, or None.
    InvalidArchive for an encrypted image."""
    if head[:8] == ENCRYPTED_HEAD or ENCRYPTED_TAIL in tail:
        raise InvalidArchive("an encrypted DMG, which deepfetch does not read")
    if head[:4] == SPARSE:
        return "sparse"
    if len(tail) == TRAILER and tail[:4] == KOLY:
        return "udif"
    return None


def _read(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "DMG")


class _Udif:
    """A UDIF image's map: `starts[k]` is the first media sector of chunk k and
    `entries[40k : 40k + 40]` its raw table entry, in sector order. Zero, ignore
    and data chunks only: comments and terminators are dropped. `base` is the data
    fork offset that stored offsets count from."""

    def __init__(self, size: int, base: int, starts: array, entries: bytes):
        self.size, self.base, self.starts, self.entries = size, base, starts, entries

    @property
    def nbytes(self) -> int:
        return len(self.entries) + self.starts.itemsize * len(self.starts)

    def chunk(self, k: int) -> tuple[int, int, int, int]:
        """(type, sectors, parent offset, stored size) of chunk k."""
        kind, _, _, count, off, n = _CHUNK.unpack_from(self.entries, 40 * k)
        return kind, count, self.base + off, n


async def _udif(parent: ByteSource) -> _Udif:
    """Read the trailer and the property list, and merge every blkx table into one
    map of the media by sector."""
    if parent.size is None or parent.size < TRAILER:
        raise InvalidArchive("UDIF image without a koly trailer")
    koly = await _read(parent, parent.size - TRAILER, parent.size)
    if koly[:4] != KOLY:
        raise InvalidArchive("UDIF image has no koly trailer")
    version, _, _, _, base = struct.unpack_from(">IIIQQ", koly, 4)
    segments, = struct.unpack_from(">I", koly, 60)
    xml_at, xml_len = struct.unpack_from(">QQ", koly, 216)
    sectors, = struct.unpack_from(">Q", koly, 492)
    if version != 4:
        raise InvalidArchive(f"UDIF trailer version {version} is not 4")
    if segments > 1:
        raise InvalidArchive(f"a UDIF image in {segments} segments, which deepfetch does not read")
    if not 0 < xml_len <= _MAX_PLIST:
        raise InvalidArchive(f"UDIF property list of {xml_len} bytes is out of range")
    try:
        plist = plistlib.loads(await _read(parent, xml_at, xml_at + xml_len))
        tables = [t["Data"] for t in plist["resource-fork"]["blkx"]]
    except Exception as e:  # plistlib raises ExpatError, RecursionError and others on hostile input
        raise InvalidArchive("UDIF property list has no blkx tables") from e
    heads = []
    for t in tables:
        if not isinstance(t, bytes) or len(t) < 204 or t[:4] != b"mish":
            raise InvalidArchive("UDIF blkx entry is not a mish block table")
        first, = struct.unpack_from(">Q", t, 8)
        data_offset, = struct.unpack_from(">Q", t, 24)
        n, = struct.unpack_from(">I", t, 200)
        if 204 + 40 * n > len(t):
            raise InvalidArchive(f"UDIF block table of {n} chunks runs past its {len(t)} bytes")
        if data_offset:  # each chunk's offset counts from the table's DataOffset, as 7-Zip reads it
            t = bytearray(t)
            for k in range(n):
                off, = struct.unpack_from(">Q", t, 204 + 40 * k + 24)
                struct.pack_into(">Q", t, 204 + 40 * k + 24, off + data_offset)
        heads.append((first, n, bytes(t)))
    heads.sort(key=lambda h: h[0])
    starts, entries, end = array("Q"), bytearray(), 0
    for first, n, t in heads:
        for k, (kind, _, sec, count, off, stored) in enumerate(_CHUNK.iter_unpack(t[204 : 204 + 40 * n])):
            if kind == END:
                break
            if kind == COMMENT or count == 0:
                continue
            if kind not in (ZERO, RAW, IGNORE, *_COMPRESSED):
                raise InvalidArchive(f"UDIF chunk type {kind:#010x} is not one deepfetch reads")
            at = first + sec
            if at < end or at + count > sectors:
                raise InvalidArchive(f"UDIF chunk at sector {at} of {count} sectors overlaps another or runs "
                                     f"past the {sectors} sectors of the media")
            if kind == RAW and stored < count * SECTOR:
                raise InvalidArchive(f"UDIF raw chunk at sector {at} stores {stored} bytes of {count} sectors")
            if kind in _COMPRESSED and (count * SECTOR > _MAX_CHUNK or stored > 2 * count * SECTOR + 4096):
                raise InvalidArchive(f"UDIF chunk at sector {at}: {stored} bytes that decode to {count} sectors")
            starts.append(at)
            entries += t[204 + 40 * k : 244 + 40 * k]
            end = at + count
    return _Udif(sectors * SECTOR, base, starts, bytes(entries))


class _Sparse:
    """A sparseimage's map: `band` bytes per band, and the slot in the file of
    each band that is stored."""

    def __init__(self, size: int, band: int, slots: dict[int, int]):
        self.size, self.band, self.slots = size, band, slots
        self.nbytes = 64 * len(slots)


async def _sparse(parent: ByteSource) -> _Sparse:
    """The 4 KiB header (big-endian): sectors per band at 8, media sectors at 16,
    and from 64 the band table, whose slot k names the band (from 1; 0 for none)
    stored at 4096 + k bands."""
    head = await _read(parent, 0, _SPARSE_HEADER)
    per_band, = struct.unpack_from(">I", head, 8)
    sectors, = struct.unpack_from(">I", head, 16)
    if not 0 < per_band <= 1 << 19 or sectors == 0:
        raise InvalidArchive(f"sparseimage of {sectors} sectors in bands of {per_band} is not valid")
    bands = -(-sectors // per_band)
    if parent.size is not None and parent.size > _SPARSE_HEADER + _SPARSE_SLOTS * per_band * SECTOR:
        # The header's table names 1008 stored bands; where a larger image keeps the
        # rest is not described, so such an image is refused, not read as zeros.
        raise InvalidArchive(f"sparseimage stores more than the {_SPARSE_SLOTS} bands its header table names")
    slots: dict[int, int] = {}
    for k, b in enumerate(struct.unpack_from(f">{_SPARSE_SLOTS}I", head, 64)):
        if b == 0:
            continue
        if b > bands or b - 1 in slots:
            raise InvalidArchive(f"sparseimage band table slot {k} names band {b} of {bands}, or names it twice")
        slots[b - 1] = k
    return _Sparse(sectors * SECTOR, per_band * SECTOR, slots)


class DmgContainer:
    """A mounted DMG (ADR 0007). The first read reads its trailer and tables, or
    its header, once. Decoded UDIF chunks are kept in an LRU of _CACHE_BYTES."""

    def __init__(self, parent: ByteSource, kind: str):
        self._parent, self._kind = parent, kind
        self._map: _Udif | _Sparse | None = None
        self._lock = asyncio.Lock()
        self._chunks: OrderedDict[int, bytes] = OrderedDict()
        self._cached = 0  # bytes in _chunks
        self._running: dict[int, asyncio.Future] = {}  # first chunk -> its run in flight

    async def mapping(self) -> _Udif | _Sparse:
        async with self._lock:
            if self._map is None:
                if self._kind not in ("udif", "sparse"):
                    raise InvalidArchive(f"DMG kind {self._kind!r} is not udif or sparse")
                self._map = await (_udif if self._kind == "udif" else _sparse)(self._parent)
            return self._map

    @property
    def nbytes(self) -> int:
        """About the bytes the map and the decoded chunks hold."""
        return (self._map.nbytes if self._map is not None else 0) + self._cached

    def open(self, layer: DmgLayer) -> DmgMedia:
        """A ByteSource over the media bytes. No I/O until the first read."""
        return DmgMedia(self, layer)

    def open_stored(self, layer: DmgLayer) -> DmgMedia:
        """The same as `open`: the media has no other stored form."""
        return self.open(layer)

    async def chunk(self, m: _Udif, k: int, last: int) -> bytes:
        """The decoded bytes of compressed chunk k. A miss decodes k and the
        uncached compressed chunks up to `last` stored right after it, from one read."""
        data = self._chunks.get(k)
        if data is not None:
            self._chunks.move_to_end(k)
            return data
        return (await _shared(self._running, k, lambda: self._load_run(m, k, last)))[0]

    async def _load_run(self, m: _Udif, k: int, last: int) -> list[bytes]:
        kind, count, off, n = m.chunk(k)
        run, end, media = [(k, kind, count, off, n)], off + n, count * SECTOR
        j = k + 1
        while j <= last and j not in self._chunks and end - off < _RUN and media < _RUN:
            kind, count, o, n = m.chunk(j)
            if kind not in _COMPRESSED or o != end:
                break
            run.append((j, kind, count, o, n))
            end, media, j = o + n, media + count * SECTOR, j + 1
        raw = await _read(self._parent, off, end)
        out = [_decode(kind, raw[o - off : o - off + n], count * SECTOR, i) for i, kind, count, o, n in run]
        for (i, *_), data in zip(run, out):
            self._chunks[i] = data
            self._cached += len(data)
        while len(self._chunks) > 1 and self._cached > _CACHE_BYTES:
            self._cached -= len(self._chunks.popitem(last=False)[1])
        return out


def _decode(kind: int, stored: bytes, want: int, k: int) -> bytes:
    """One compressed chunk, which must decode to exactly `want` bytes."""
    try:
        if kind == ADC:
            out = adc_decompress(stored, want)
        elif kind == LZFSE:
            out = lzfse_decompress(stored, want)
        else:
            d = {ZLIB: isal_zlib.decompressobj, BZIP2: bz2.BZ2Decompressor, LZMA: lzma.LZMADecompressor}[kind]()
            out = d.decompress(stored, want + 1)  # bounded: a chunk never decodes past its size
            if not d.eof:
                raise CorruptData(f"UDIF chunk {k} does not end where its stored bytes do")
    except (zlib.error, isal_zlib.error, OSError, EOFError, lzma.LZMAError) as e:
        raise CorruptData(f"UDIF chunk {k} does not decode") from e
    if len(out) != want:
        raise CorruptData(f"UDIF chunk {k} decodes to {len(out)} bytes, not {want}")
    return out


class DmgMedia:
    """The media bytes of a DMG (storage.base.ByteSource). A read fetches only the
    chunks or bands covering its range. The first read checks the Layer's size
    against the image's."""

    def __init__(self, container: DmgContainer, layer: DmgLayer):
        self._c, self._layer = container, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield [start, min(end, size)). The hints do nothing."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        m = await self._c.mapping()
        if m.size != self._layer.size:
            raise MemberMismatch(f"DMG media is {m.size} bytes, the Layer says {self._layer.size}")
        end = min(end, m.size)
        pieces = self._udif(m, start, end) if isinstance(m, _Udif) else self._sparse(m, start, end)
        async for piece in pieces:
            yield piece

    async def _udif(self, m: _Udif, start: int, end: int) -> AsyncIterator[bytes]:
        if start >= end:
            return
        last = bisect.bisect_right(m.starts, (end - 1) // SECTOR) - 1
        pos = start
        while pos < end:
            k = bisect.bisect_right(m.starts, pos // SECTOR) - 1
            kind, count, off, _ = m.chunk(k) if k >= 0 else (ZERO, 0, 0, 0)
            first = m.starts[k] * SECTOR if k >= 0 else 0
            stop = first + count * SECTOR
            if pos >= stop:  # a gap no chunk maps: zeros up to the next chunk
                kind, stop = ZERO, m.starts[k + 1] * SECTOR if k + 1 < len(m.starts) else m.size
            n = min(end, stop) - pos
            if kind in (ZERO, IGNORE):
                for i in range(0, n, len(_ZEROS)):
                    yield _ZEROS[: min(len(_ZEROS), n - i)]
            elif kind == RAW:
                at = off + pos - first
                for i in range(0, n, _RUN):
                    yield await _read(self._c._parent, at + i, at + min(n, i + _RUN))
            else:
                data = await self._c.chunk(m, k, last)
                yield data[pos - first : pos - first + n]
            pos += n

    async def _sparse(self, m: _Sparse, start: int, end: int) -> AsyncIterator[bytes]:
        pos = start
        while pos < end:
            b, lo = divmod(pos, m.band)
            n = min(end - pos, m.band - lo, _RUN)
            slot = m.slots.get(b)
            if slot is None:
                for i in range(0, n, len(_ZEROS)):
                    yield _ZEROS[: min(len(_ZEROS), n - i)]
            else:
                at = _SPARSE_HEADER + slot * m.band + lo
                yield await _read(self._c._parent, at, at + n)
            pos += n
