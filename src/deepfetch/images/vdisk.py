"""Virtual disks: VHD (fixed and dynamic), VHDX, and VMDK (monolithic sparse and
streamOptimized), read as the media they hold (docs/spec/1.0.md).

A `vdisk` Layer is the media, as an `ewf` Layer is for an E01: the partition
table and Filesystems below it are read as on any disk. A mount reads the
headers and the block table once; a read maps each block of its range to stored
bytes, zeros (not allocated), or for streamOptimized VMDK a compressed grain.
Differencing disks and VMDKs whose data is in other files raise InvalidArchive:
they need another object.
"""

from __future__ import annotations

import asyncio
import struct
import uuid
import zlib
from typing import AsyncIterator

from ..errors import CorruptData, InvalidArchive, MemberMismatch
from ..models import Seek, VdiskLayer
from ..source import read_exact
from ..storage.base import ByteSource

VHD_COOKIE, VHDX_SIG, VMDK_MAGIC = b"conectix", b"vhdxfile", b"KDMV"
_ZEROS = bytes(1 << 20)
_RUN = 8 << 20  # largest stored read
_MAX_TABLE = 64 << 20  # largest block table read into memory
_MAX_GRAIN = 1 << 15  # largest VMDK grain, in sectors (16 MiB); VMware writes 128


def vdisk_kind(head: bytes) -> str | None:
    """`vhd` (a dynamic VHD starts with its footer copy), `vhdx` or `vmdk`, or None.
    A fixed VHD is raw media with a footer at the end, so it reads as a raw disk."""
    if head[:8] == VHD_COOKIE:
        return "vhd"
    if head[:8] == VHDX_SIG:
        return "vhdx"
    if head[:4] == VMDK_MAGIC:
        return "vmdk"
    return None


def _read(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "virtual disk")


class _Map:
    """The block map of a mounted virtual disk: `block` bytes per block, and per
    block a stored offset, None (zeros), or for VMDK grains a ("z", offset) of a
    compressed grain."""

    def __init__(self, size: int, block: int, offsets: list, compressed: bool = False):
        self.size, self.block, self.offsets, self.compressed = size, block, offsets, compressed


async def _vhd(parent: ByteSource) -> _Map:
    """A dynamic VHD: footer copy at 0, dynamic header at its data offset, then the
    block allocation table of big-endian sector numbers. Each block's data follows
    its sector bitmap. Bits of the bitmap are not consulted: a dynamic disk's
    unwritten sectors are zeros in the block."""
    footer = await _read(parent, 0, 512)
    stored = struct.unpack_from(">I", footer, 64)[0]
    if (~sum(footer[:64] + bytes(4) + footer[68:]) & 0xFFFFFFFF) != stored:
        raise CorruptData("VHD footer checksum mismatch")
    data_offset, = struct.unpack_from(">Q", footer, 16)
    size, = struct.unpack_from(">Q", footer, 48)
    disk_type, = struct.unpack_from(">I", footer, 60)
    if disk_type == 4:
        raise InvalidArchive("a differencing VHD needs its parent disk, which deepfetch does not read")
    if disk_type != 3:
        raise InvalidArchive(f"VHD disk type {disk_type} with a footer at its start is not a dynamic disk")
    dyn = await _read(parent, data_offset, data_offset + 1024)
    if dyn[:8] != b"cxsparse":
        raise InvalidArchive("VHD dynamic header has no cxsparse cookie")
    table, = struct.unpack_from(">Q", dyn, 16)
    entries, block = struct.unpack_from(">II", dyn, 28)
    if not 0 < block <= 256 << 20 or block % 512 or entries * 4 > _MAX_TABLE or entries * block < size:
        raise InvalidArchive(f"VHD block table of {entries} blocks of {block} bytes does not fit {size} bytes")
    bat = struct.unpack(f">{entries}I", await _read(parent, table, table + 4 * entries))
    bitmap = -(-block // 512 // 8 // 512) * 512
    return _Map(size, block, [None if s == 0xFFFFFFFF else s * 512 + bitmap for s in bat])


_BAT = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
_METADATA = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")
_FILE_PARAMS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
_DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
_SECTOR_SIZE = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")


def _crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc = _CRC32C[(crc ^ b) & 0xFF] ^ crc >> 8
    return crc ^ 0xFFFFFFFF


_CRC32C = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = _c >> 1 ^ 0x82F63B78 if _c & 1 else _c >> 1
    _CRC32C.append(_c)


def _checked(raw: bytes, sig: bytes, what: str) -> bool:
    """Whether `raw` starts with `sig` and its CRC-32C at offset 4 holds."""
    return raw[:4] == sig and _crc32c(raw[:4] + bytes(4) + raw[8:]) == struct.unpack_from("<I", raw, 4)[0]


async def _vhdx(parent: ByteSource) -> _Map:
    """A VHDX: two headers and two region tables (the first valid one is used), the
    metadata region for the block size, disk size and sector size, and the BAT,
    which puts a sector bitmap entry after each chunk of payload entries. A log that
    the disk was not closed with is not replayed."""
    raw = await _read(parent, 0, 320 << 10)
    headers = [raw[o : o + 4096] for o in (64 << 10, 128 << 10)]
    if not any(_checked(h, b"head", "header") for h in headers):
        raise CorruptData("VHDX has no valid header")
    regions = next((raw[o : o + (64 << 10)] for o in (192 << 10, 256 << 10)
                    if _checked(raw[o : o + (64 << 10)], b"regi", "region table")), None)
    if regions is None:
        raise CorruptData("VHDX has no valid region table")
    count = struct.unpack_from("<I", regions, 8)[0]
    found = {}
    for k in range(min(count, 2047)):
        e = regions[16 + 32 * k : 48 + 32 * k]
        found[uuid.UUID(bytes_le=e[:16])] = struct.unpack_from("<QI", e, 16)
    if _BAT not in found or _METADATA not in found:
        raise InvalidArchive("VHDX region table has no BAT or metadata region")
    moff, mlen = found[_METADATA]
    meta = await _read(parent, moff, moff + min(mlen, 1 << 20))
    if meta[:8] != b"metadata":
        raise InvalidArchive("VHDX metadata region has no metadata signature")
    items = {}
    for k in range(struct.unpack_from("<H", meta, 10)[0]):
        e = meta[32 + 32 * k : 64 + 32 * k]
        off, n = struct.unpack_from("<II", e, 16)
        items[uuid.UUID(bytes_le=e[:16])] = meta[off : off + n]
    try:
        block, flags = struct.unpack_from("<II", items[_FILE_PARAMS])
        size = struct.unpack_from("<Q", items[_DISK_SIZE])[0]
        sector = struct.unpack_from("<I", items[_SECTOR_SIZE])[0]
    except (KeyError, struct.error):
        raise InvalidArchive("VHDX metadata lacks file parameters, disk size or sector size") from None
    if flags & 2:
        raise InvalidArchive("a differencing VHDX needs its parent disk, which deepfetch does not read")
    if not 0 < block <= 256 << 20 or block & (block - 1) or sector not in (512, 4096):
        raise InvalidArchive(f"VHDX block size {block} or sector size {sector} is not valid")
    blocks = -(-size // block)
    ratio = (1 << 23) * sector // block
    boff, blen = found[_BAT]
    n = blocks + (blocks - 1) // ratio
    if 8 * n > min(blen, _MAX_TABLE):
        raise InvalidArchive(f"VHDX BAT of {blen} bytes cannot map {blocks} blocks")
    bat = struct.unpack(f"<{n}Q", await _read(parent, boff, boff + 8 * n))
    offsets = []
    for i in range(blocks):
        entry = bat[i + i // ratio]
        state = entry & 7
        if state in (6, 7):  # fully or partially present
            offsets.append((entry >> 20) << 20)
        elif state in (0, 1, 2, 3):  # not present, undefined, zero, unmapped: zeros
            offsets.append(None)
        else:
            raise CorruptData(f"VHDX BAT entry {i} has state {state}")
    return _Map(size, block, offsets)


_GD_AT_END = 0xFFFFFFFFFFFFFFFF


async def _vmdk(parent: ByteSource) -> _Map:
    """A hosted sparse VMDK: the header, the grain directory and its grain tables.
    streamOptimized disks keep the real header in a footer and store each grain
    deflated behind a 12-byte marker."""
    head = await _read(parent, 0, 512)
    magic, version, flags, capacity, grain, _do, _ds, per_gt, _rgd, gd = struct.unpack_from("<4sIIQQQQIQQ", head)
    if gd == _GD_AT_END:
        if parent.size is None or parent.size < 1536:
            raise InvalidArchive("streamOptimized VMDK without a footer")
        head = await _read(parent, parent.size - 1024, parent.size - 512)
        magic, version, flags, capacity, grain, _do, _ds, per_gt, _rgd, gd = struct.unpack_from("<4sIIQQQQIQQ", head)
    if magic != VMDK_MAGIC:
        raise InvalidArchive("VMDK sparse header has no KDMV magic")
    compressed = bool(flags & 1 << 16)
    if compressed and struct.unpack_from("<H", head, 77)[0] != 1:
        raise InvalidArchive("VMDK compression algorithm is not deflate")
    if not 0 < grain <= _MAX_GRAIN or not per_gt or per_gt > 1 << 16:
        raise InvalidArchive(f"VMDK grains of {grain} sectors in tables of {per_gt} are not valid")
    block = grain * 512
    size = capacity * 512
    grains = -(-capacity // grain)
    tables = -(-grains // per_gt)
    if 4 * grains > _MAX_TABLE:
        raise InvalidArchive(f"VMDK of {grains} grains is too large to map")
    directory = struct.unpack(f"<{tables}I", await _read(parent, gd * 512, gd * 512 + 4 * tables))
    offsets: list = []
    for t, gt in enumerate(directory):
        want = min(per_gt, grains - t * per_gt)
        if gt == 0:
            offsets += [None] * want
            continue
        entries = struct.unpack(f"<{want}I", await _read(parent, gt * 512, gt * 512 + 4 * want))
        offsets += [None if s in (0, 1) else s * 512 for s in entries]  # 1: a grain of zeros
    return _Map(size, block, offsets, compressed)


class VdiskContainer:
    """A mounted virtual disk (ADR 0007). The first read reads its headers and
    block table once."""

    def __init__(self, parent: ByteSource, kind: str):
        self._parent, self._kind = parent, kind
        self._map: _Map | None = None
        self._lock = asyncio.Lock()

    async def mapping(self) -> _Map:
        async with self._lock:
            if self._map is None:
                self._map = await {"vhd": _vhd, "vhdx": _vhdx, "vmdk": _vmdk}[self._kind](self._parent)
            return self._map

    def open(self, layer: VdiskLayer) -> VdiskMedia:
        return VdiskMedia(self, layer)

    def open_stored(self, layer: VdiskLayer) -> VdiskMedia:
        return self.open(layer)


class VdiskMedia:
    """The media bytes of a virtual disk (storage.base.ByteSource)."""

    def __init__(self, container: VdiskContainer, layer: VdiskLayer):
        self._c, self._layer = container, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield [start, min(end, size)): stored blocks that follow each other are
        read together, up to 8 MiB; unallocated blocks are zeros."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        m = await self._c.mapping()
        if m.size != self._layer.size:
            raise MemberMismatch(f"virtual disk is {m.size} bytes, the Layer says {self._layer.size}")
        end = min(end, m.size)
        pos = start
        while pos < end:
            i = pos // m.block
            off = m.offsets[i] if i < len(m.offsets) else None
            lo = pos - i * m.block
            if off is None:
                n = min(end - pos, m.block - lo)
                for k in range(0, n, len(_ZEROS)):
                    yield _ZEROS[: min(len(_ZEROS), n - k)]
                pos += n
                continue
            if m.compressed:
                data = await _grain(self._c._parent, off, m.block, i)
                n = min(end - pos, m.block - lo)
                yield data[lo : lo + n]
                pos += n
                continue
            # Extend over the blocks stored right after this one, up to _RUN in all.
            n = min(end, (i + 1) * m.block, pos + _RUN) - pos
            j = i + 1
            while (pos + n < end and n < _RUN and pos + n == (j * m.block) and j < len(m.offsets)
                   and m.offsets[j] is not None and m.offsets[j] == off + (j - i) * m.block):
                n = min(end, (j + 1) * m.block, pos + _RUN) - pos
                j += 1
            yield await _read(self._c._parent, off + lo, off + lo + n)
            pos += n


async def _grain(parent: ByteSource, off: int, block: int, i: int) -> bytes:
    """A streamOptimized grain: its marker (LBA, compressed size), then zlib data
    that decodes to exactly one grain."""
    marker = await _read(parent, off, off + 12)
    lba, n = struct.unpack_from("<QI", marker)
    if n > 2 * block + 4096:
        raise CorruptData(f"VMDK grain {i} claims {n} compressed bytes")
    d = zlib.decompressobj()
    try:
        data = d.decompress(await _read(parent, off + 12, off + 12 + n), block + 1)
    except zlib.error as e:
        raise CorruptData(f"VMDK grain {i} does not decode") from e
    if len(data) != block:
        data += bytes(block - len(data)) if d.eof and len(data) < block else b""
    if len(data) != block:
        raise CorruptData(f"VMDK grain {i} decodes to {len(data)} bytes, not {block}")
    return data
