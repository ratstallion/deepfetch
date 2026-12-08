"""Virtual disks: VHD (fixed, dynamic and differencing), VHDX (dynamic and
differencing, with its log replayed), and VMDK (monolithic sparse, streamOptimized,
descriptor files with FLAT, VMFS, SPARSE and ZERO extents, and snapshot chains),
read as the media they hold (docs/spec/1.0.md).

A `vdisk` Layer is the media, as an `ewf` Layer is for an E01: the partition
table and Filesystems below it are read as on any disk. A mount reads each
object's headers and block tables once; a read maps each block of its range to
stored bytes, zeros, the parent disk's bytes, or for streamOptimized VMDK a
compressed grain.

A disk can need other storage objects: a differencing disk its parent, a VMDK
descriptor its extents. A pointer's `source` lists them in a fixed order: each
disk's own objects (a VMDK descriptor, then its extents in descriptor order),
child disk first, then each parent up the chain. The mount reads them by
position, each through its own Parts. A scan finds them by the name the disk
records (`find`) and checks each parent is the one the child records: a VHD by
its unique ID, a VHDX by its DataWriteGuid, a VMDK by its CID. A fetch mounts a
parent only when a read reaches it. A chain or extent list inside another format
raises InvalidArchive: a pointer names storage objects, not Members.

A VHDX whose active header names a log is read with the log's newest valid
sequence of entries laid over the file's bytes, in memory (MS-VHDX 2.3).
"""

from __future__ import annotations

import asyncio
import bisect
import collections
import re
import struct
import uuid
import zlib
from typing import AsyncIterator, Awaitable, Callable

from ..codecs.crc32c import crc32c
from ..errors import CorruptData, InvalidArchive, MemberMismatch
from ..models import Seek, VdiskLayer
from ..parts import Parts
from ..source import read_all, read_exact
from ..storage.base import ByteSource

VHD_COOKIE, VHDX_SIG, VMDK_MAGIC = b"conectix", b"vhdxfile", b"KDMV"
VMDK_DESCRIPTOR = b"# Disk DescriptorFile"
_ZEROS = bytes(1 << 20)
_RUN = 8 << 20  # largest stored read
_MAX_TABLE = 64 << 20  # largest block table read into memory
_MAX_ENTRIES = _MAX_TABLE // 4  # block map entries one mount holds, across every object
_MAX_GRAIN = 1 << 15  # largest VMDK grain, in sectors (16 MiB); VMware writes 128
_MAX_PARENTS = 16
_MAX_EXTENTS = 1024
_MAX_DESCRIPTOR = 1 << 20
_MAX_LOG = 16 << 20  # largest VHDX log replayed; Hyper-V writes 1 MiB
_BITMAP_CACHE = 8 << 20  # sector bitmap bytes a mount keeps
_HEAD = 64 << 10  # first read of a VMDK: its header and, as qemu and VMware write it, its descriptor
_Z = -1  # a block map entry for zeros, whatever a parent holds

# (recorded name, what it is) -> the storage object, as a one-object Parts
Find = Callable[[str, str], Awaitable[ByteSource]]


def vdisk_kind(head: bytes) -> str | None:
    """`vhd` (a dynamic or differencing VHD starts with its footer copy), `vhdx` or
    `vmdk` (a sparse file or a text descriptor), or None. A fixed VHD is raw media
    with a footer at the end, so it reads as a raw disk."""
    if head[:8] == VHD_COOKIE:
        return "vhd"
    if head[:8] == VHDX_SIG:
        return "vhdx"
    if head[:4] == VMDK_MAGIC or head.startswith(VMDK_DESCRIPTOR):
        return "vmdk"
    return None


def _read(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "virtual disk")


def _where(src: ByteSource) -> str:
    """The storage object `src` reads, for errors."""
    if isinstance(src, Parts) and len(src.source) == 1:
        return f"s3://{src.source[0].bucket}/{src.source[0].key}"
    return "the disk"


async def _size(src: ByteSource) -> int:
    """The size of one object: known, or HEADed once."""
    if getattr(src, "size", None) is not None:
        return src.size
    if isinstance(src, Parts):
        return (await src.starts())[-1]
    raise InvalidArchive("a virtual disk of unknown size")


class _Extent:
    """Bytes [start, start + size) of a disk, stored in `src` in blocks of `block`
    bytes: per block a stored offset, None (absent: the parent's bytes, or zeros
    without a parent), or _Z (zeros). A flat extent is one block. `compressed`
    marks streamOptimized grains. In a differencing VHD or VHDX, `bitmap(i, off)`
    is where block i's sector bitmap of `bitmap_len` bytes lies, for the blocks in
    `partial` (every stored block when None); a sector whose bit is clear reads
    from the parent."""

    __slots__ = ("start", "size", "src", "block", "offsets", "compressed", "bitmap", "bitmap_len", "partial",
                 "sector", "msb")

    def __init__(self, start: int, size: int, src: ByteSource | None, block: int, offsets: list,
                 compressed: bool = False):
        self.start, self.size, self.src, self.block, self.offsets = start, size, src, block, offsets
        self.compressed = compressed
        self.bitmap: Callable[[int, int], int] | None = None
        self.bitmap_len, self.partial, self.sector, self.msb = 0, None, 512, False


class _Disk:
    """One disk of a chain: its extents in address order and, for a child, the
    identity its parent must have (`parent_id`), how to learn the parent's
    recorded name (`parent_name`), and once mounted the parent itself."""

    def __init__(self, family: str, size: int, extents: list[_Extent], own_id=None):
        self.family, self.size, self.extents, self.own_id = family, size, extents, own_id
        self.starts = [e.start for e in extents]
        self.parent_id = None
        self.parent_name: Callable[[], Awaitable[str]] | None = None
        self.parent: _Disk | None = None
        self.depth = 0


class _Objects:
    """The storage objects a mount reads, in pointer order. A scan's `find` adds
    the next one by the name the disk records when the pointer has no more."""

    def __init__(self, items: list[ByteSource], find: Find | None):
        self.items, self.find, self.used, self.entries = items, find, 0, 0
        self.nbytes = 0  # VHDX log overlays held in memory

    async def take(self, recorded: Callable[[], Awaitable[str]], what: str) -> ByteSource:
        if self.used == len(self.items):
            if self.find is None:
                raise InvalidArchive(f"the virtual disk needs its {what}, another storage object: a differencing "
                                     "disk or VMDK extent inside another format is not read")
            self.items.append(await self.find(await recorded(), what))
        self.used += 1
        return self.items[self.used - 1]

    def count(self, n: int) -> None:
        """Count `n` block map entries against the mount's limit."""
        self.entries += n
        if self.entries > _MAX_ENTRIES:
            raise InvalidArchive(f"virtual disk block tables of more than {_MAX_ENTRIES} entries")


async def _split(parent: ByteSource) -> list[ByteSource]:
    """The objects of a root Parts, each as its own Parts, so a disk reads each by
    position; any other parent is one object."""
    if isinstance(parent, Parts) and (len(parent.source) > 1 or parent.series is not None):
        if not parent.source:
            await parent.starts()  # a series: HEAD its objects
        return [Parts(parent.reader, (obj,)) for obj in parent.source]
    return [parent]


def _named(name: str) -> Callable[[], Awaitable[str]]:
    async def get() -> str:
        return name
    return get


# VHD


def _vhd_footer_ok(footer: bytes) -> bool:
    stored = struct.unpack_from(">I", footer, 64)[0]
    return (~sum(footer[:64] + bytes(4) + footer[68:]) & 0xFFFFFFFF) == stored


async def _vhd(src: ByteSource, objs: _Objects, below: bool) -> _Disk:
    """A dynamic or differencing VHD: footer copy at 0, dynamic header at its data
    offset, then the block allocation table of big-endian sector numbers. Each
    block's data follows its sector bitmap. A dynamic disk's unwritten sectors are
    zeros in the block; a differencing disk reads a sector whose bitmap bit is clear
    from its parent. A parent can be a fixed VHD: its bytes before the footer."""
    head = await read_all(src, 0, 1536)
    if head[:8] != VHD_COOKIE or len(head) < 512:
        if below:
            return await _vhd_fixed(src)
        raise InvalidArchive("VHD has no footer copy at its start")
    footer = head[:512]
    if not _vhd_footer_ok(footer):
        raise CorruptData("VHD footer checksum mismatch")
    data_offset, = struct.unpack_from(">Q", footer, 16)
    size, = struct.unpack_from(">Q", footer, 48)
    disk_type, = struct.unpack_from(">I", footer, 60)
    if disk_type not in (3, 4):
        raise InvalidArchive(f"VHD disk type {disk_type} with a footer at its start is not a dynamic disk")
    dyn = head[data_offset : data_offset + 1024]
    if len(dyn) < 1024:
        dyn = await _read(src, data_offset, data_offset + 1024)
    if dyn[:8] != b"cxsparse":
        raise InvalidArchive("VHD dynamic header has no cxsparse cookie")
    table, = struct.unpack_from(">Q", dyn, 16)
    entries, block = struct.unpack_from(">II", dyn, 28)
    if not 0 < block <= 256 << 20 or block % 512 or entries * 4 > _MAX_TABLE or entries * block < size:
        raise InvalidArchive(f"VHD block table of {entries} blocks of {block} bytes does not fit {size} bytes")
    objs.count(entries)
    bat = struct.unpack(f">{entries}I", await _read(src, table, table + 4 * entries))
    bitmap = -(-block // 512 // 8 // 512) * 512
    ext = _Extent(0, size, src, block, [None if s == 0xFFFFFFFF else s * 512 + bitmap for s in bat])
    disk = _Disk("vhd", size, [ext], own_id=footer[68:84])
    if disk_type == 4:
        ext.bitmap, ext.bitmap_len, ext.msb = (lambda i, off: off - bitmap), -(-block // 512 // 8), True
        disk.parent_id = dyn[40:56]
        disk.parent_name = lambda: _vhd_parent_name(src, dyn)
    return disk


async def _vhd_fixed(src: ByteSource) -> _Disk:
    """A fixed VHD as a parent: its bytes before the 512-byte footer at its end."""
    n = await _size(src)
    if n < 512:
        raise InvalidArchive(f"{_where(src)} is too small to be a VHD")
    footer = await _read(src, n - 512, n)
    if footer[:8] != VHD_COOKIE or struct.unpack_from(">I", footer, 60)[0] != 2:
        raise InvalidArchive(f"{_where(src)} is not a VHD")
    if not _vhd_footer_ok(footer):
        raise CorruptData("VHD footer checksum mismatch")
    size, = struct.unpack_from(">Q", footer, 48)
    if size > n - 512:
        raise InvalidArchive(f"fixed VHD of {size} bytes in an object of {n}")
    return _Disk("vhd", size, [_Extent(0, size, src, max(size, 1), [0])], own_id=footer[68:84])


async def _vhd_parent_name(src: ByteSource, dyn: bytes) -> str:
    """The parent's name: the relative locator, else the absolute one, else the
    dynamic header's parent name."""
    locators = {}
    for k in range(8):
        code, _space, length, _r, offset = struct.unpack_from(">4sIIIQ", dyn, 576 + 24 * k)
        locators.setdefault(code, (offset, min(length, 64 << 10)))
    for code in (b"W2ru", b"W2ku"):
        if code in locators and locators[code][1]:
            offset, length = locators[code]
            name = (await _read(src, offset, offset + length)).decode("utf-16-le", "replace").rstrip("\0")
            if name:
                return name
    return dyn[64:576].decode("utf-16-be", "replace").rstrip("\0")


# VHDX

_BAT = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
_METADATA = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")
_FILE_PARAMS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
_DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
_SECTOR_SIZE = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
_PARENT_LOCATOR = uuid.UUID("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")


def _checked(raw: bytes, sig: bytes) -> bool:
    """Whether `raw` starts with `sig` and its CRC-32C at offset 4 holds."""
    return raw[:4] == sig and crc32c(raw[:4] + bytes(4) + raw[8:]) == struct.unpack_from("<I", raw, 4)[0]


async def _vhdx(src: ByteSource, objs: _Objects) -> _Disk:
    """A VHDX: two headers (the valid one with the higher sequence number is
    active), its log replayed when the active header names one, two region tables
    (the first valid one is used), the metadata region for the block size, disk
    size, sector size and a differencing disk's parent locator, and the BAT, which
    puts a sector bitmap entry after each chunk of payload entries."""
    raw = await _read(src, 0, 320 << 10)
    if raw[:8] != VHDX_SIG:
        raise InvalidArchive(f"{_where(src)} is not a VHDX")
    headers = [h for h in (raw[o : o + 4096] for o in (64 << 10, 128 << 10)) if _checked(h, b"head")]
    if not headers:
        raise CorruptData("VHDX has no valid header")
    header = max(headers, key=lambda h: struct.unpack_from("<Q", h, 8)[0])
    if any(header[48:64]):  # LogGuid: the log holds writes not yet in the file
        src = await _replay(src, header)
        objs.nbytes += src.nbytes
        raw = src.patch(bytearray(raw), 0)
    regions = next((raw[o : o + (64 << 10)] for o in (192 << 10, 256 << 10)
                    if _checked(raw[o : o + (64 << 10)], b"regi")), None)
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
    meta = await _read(src, moff, moff + min(mlen, 1 << 20))
    if meta[:8] != b"metadata":
        raise InvalidArchive("VHDX metadata region has no metadata signature")
    items = {}
    for k in range(min(struct.unpack_from("<H", meta, 10)[0], (len(meta) - 32) // 32)):
        e = meta[32 + 32 * k : 64 + 32 * k]
        off, n = struct.unpack_from("<II", e, 16)
        if off + n > len(meta):
            raise InvalidArchive(f"VHDX metadata item {k} runs past the metadata read")
        items[uuid.UUID(bytes_le=e[:16])] = meta[off : off + n]
    try:
        block, flags = struct.unpack_from("<II", items[_FILE_PARAMS])
        size = struct.unpack_from("<Q", items[_DISK_SIZE])[0]
        sector = struct.unpack_from("<I", items[_SECTOR_SIZE])[0]
    except (KeyError, struct.error):
        raise InvalidArchive("VHDX metadata lacks file parameters, disk size or sector size") from None
    if not 1 << 20 <= block <= 256 << 20 or block & (block - 1) or sector not in (512, 4096):
        raise InvalidArchive(f"VHDX block size {block} or sector size {sector} is not valid")
    differencing = bool(flags & 2)
    blocks = -(-size // block)
    ratio = (1 << 23) * sector // block
    chunks = -(-blocks // ratio)
    n = chunks * (ratio + 1) if differencing else blocks + (blocks - 1) // ratio
    boff, blen = found[_BAT]
    if 8 * n > min(blen, _MAX_TABLE):
        raise InvalidArchive(f"VHDX BAT of {blen} bytes cannot map {blocks} blocks")
    objs.count(blocks)
    bat = struct.unpack(f"<{n}Q", await _read(src, boff, boff + 8 * n))
    offsets: list = []
    partial: set[int] = set()
    for i in range(blocks):
        entry = bat[i + i // ratio]
        state = entry & 7
        if state in (6, 7):  # fully or partially present
            offsets.append((entry >> 20) << 20)
            if state == 7 and differencing:
                partial.add(i)
        elif state == 0:  # not present: the parent's bytes, or zeros
            offsets.append(None)
        elif state in (1, 2, 3):  # undefined, zero, unmapped: zeros
            offsets.append(_Z)
        else:
            raise CorruptData(f"VHDX BAT entry {i} has state {state}")
    ext = _Extent(0, size, src, block, offsets)
    disk = _Disk("vhdx", size, [ext], own_id=uuid.UUID(bytes_le=header[32:48]))
    if differencing:
        bitmaps = [(e >> 20) << 20 if e & 7 == 6 else None for e in bat[ratio :: ratio + 1]]
        if any(bitmaps[i // ratio] is None for i in partial):
            raise CorruptData("VHDX partially present block has no sector bitmap block")
        per = block // sector // 8
        ext.bitmap = lambda i, off: bitmaps[i // ratio] + (i % ratio) * per
        ext.bitmap_len, ext.partial, ext.sector = per, partial, sector
        locator = _vhdx_locator(items.get(_PARENT_LOCATOR))
        try:
            disk.parent_id = {uuid.UUID(locator[k]) for k in ("parent_linkage", "parent_linkage2") if k in locator}
        except ValueError:
            raise InvalidArchive("VHDX parent locator has a parent_linkage that is not a GUID") from None
        name = locator.get("relative_path") or locator.get("absolute_win32_path")
        if not disk.parent_id or not name:
            raise InvalidArchive("VHDX parent locator lacks parent_linkage or a parent path")
        disk.parent_name = _named(name)
    return disk


def _vhdx_locator(item: bytes | None) -> dict[str, str]:
    """The key-value pairs of a VHDX parent locator."""
    if item is None or len(item) < 20:
        raise InvalidArchive("differencing VHDX has no parent locator")
    out = {}
    for k in range(struct.unpack_from("<H", item, 18)[0]):
        if 32 + 12 * k > len(item):
            break
        ko, vo, kl, vl = struct.unpack_from("<IIHH", item, 20 + 12 * k)
        out[item[ko : ko + kl].decode("utf-16-le", "replace")] = item[vo : vo + vl].decode("utf-16-le", "replace")
    return out


class _LogEntry:
    """A valid VHDX log entry: where it lies, its sequence number, the tail it
    names, its file offsets, and its writes in order as (offset, 4 KiB of data or
    None for zeros, length)."""

    __slots__ = ("off", "length", "tail", "seq", "flushed", "last", "writes")

    def __init__(self, off, length, tail, seq, flushed, last, writes):
        self.off, self.length, self.tail, self.seq = off, length, tail, seq
        self.flushed, self.last, self.writes = flushed, last, writes


def _log_entry(log: bytes, off: int, guid: bytes) -> tuple[_LogEntry | None, int]:
    """The log entry at `off` and the bytes its checksum covered, or None when no
    valid entry starts there. An entry may wrap past the end of the log."""
    size = len(log)
    if log[off : off + 4] != b"loge":
        return None, 0
    crc, length, tail, seq, count, _r, g, flushed, last = struct.unpack_from("<IIIQII16sQQ", log, off + 4)
    head = -(-(64 + 32 * count) // 4096) * 4096
    if g != guid or not 0 < length <= size or length % 4096 or tail % 4096 or tail >= size or head > length:
        return None, 0
    raw = log[off : off + length] if off + length <= size else log[off:] + log[: off + length - size]
    if crc32c(raw[:4] + bytes(4) + raw[8:]) != crc:
        return None, length
    writes, at = [], head
    for k in range(count):
        sig, extra, offset, dseq = struct.unpack_from("<4s12sQQ", raw, 64 + 32 * k)
        if dseq != seq or offset % 4096:
            return None, length
        if sig == b"zero":
            n, = struct.unpack_from("<Q", extra, 4)
            if n % 4096:
                return None, length
            writes.append((offset, None, n))
        elif sig == b"desc":
            sector = raw[at : at + 4096]
            if len(sector) < 4096 or sector[:4] != b"data":
                return None, length
            if struct.unpack_from("<I", sector, 4)[0] << 32 | struct.unpack_from("<I", sector, 4092)[0] != seq:
                return None, length
            writes.append((offset, extra[4:12] + sector[8:4092] + extra[:4], 4096))
            at += 4096
        else:
            return None, length
    return _LogEntry(off, length, tail, seq, flushed, last, writes), length


def _active_sequence(entries: dict[int, _LogEntry], size: int) -> list[_LogEntry] | None:
    """The newest valid sequence (MS-VHDX 2.3.3): entries whose sequence numbers
    rise by one, each starting where the one before ends, from the entry the last
    one names as its tail up to that last one. None when there is none."""
    after = {}
    for off, e in entries.items():
        nxt = entries.get((off + e.length) % size)
        if nxt is not None and nxt.seq == e.seq + 1:
            after[off] = nxt.off
    best = None
    for start in entries.keys() - set(after.values()):
        run = [entries[start]]
        while run[-1].off in after and len(run) <= len(entries):
            run.append(entries[after[run[-1].off]])
        last = run[-1]
        first = next((k for k, e in enumerate(run) if e.off == last.tail), None)
        if first is not None and (best is None or last.seq > best[-1].seq):
            best = run[first:]
    return best


async def _replay(src: ByteSource, header: bytes) -> _Overlay:
    """The VHDX file's bytes with its log's active sequence laid over them."""
    guid = header[48:64]
    length, offset = struct.unpack_from("<IQ", header, 68)
    if not 0 < length <= _MAX_LOG or length % (1 << 20) or offset % (1 << 20) or offset < 1 << 20:
        raise InvalidArchive(f"VHDX log of {length} bytes at {offset} is not valid or is past {_MAX_LOG} bytes")
    log = await _read(src, offset, offset + length)
    entries, off, checked = {}, 0, 0
    while off < length:
        entry, n = _log_entry(log, off, guid)
        checked += n
        if checked > 4 * length:
            raise CorruptData("VHDX log has too many entries that fail their checksum")
        if entry is None:
            off += 4096
        else:
            entries[off] = entry
            off += entry.length  # valid entries do not overlap
    run = _active_sequence(entries, length)
    if run is None:
        raise CorruptData("VHDX log needs replay but holds no valid sequence of entries")
    fsize = await _size(src)
    if run[-1].flushed > fsize:
        raise CorruptData(f"VHDX file of {fsize} bytes is shorter than its log's flushed size {run[-1].flushed}")
    pages: dict[int, bytes] = {}
    zeros: list[tuple[int, int]] = []
    end = max(fsize, run[-1].last)
    for e in run:
        for at, data, n in e.writes:
            end = max(end, at + n)
            if data is None:
                if n // 4096 < len(pages):  # pages are 4 KiB aligned: drop the few the range can hold
                    for page in range(at, at + n, 4096):
                        pages.pop(page, None)
                else:
                    for page in [p for p in pages if at <= p < at + n]:
                        del pages[page]
                zeros.append((at, at + n))
            else:
                pages[at] = data
    return _Overlay(src, pages, zeros, fsize, end)


class _Overlay:
    """A VHDX file's bytes with replayed log writes over them (storage.base.ByteSource):
    4 KiB pages of data, which are newer than any zero range under them, and zero
    ranges. Bytes past the stored file, up to the log's last file offset, are zeros."""

    def __init__(self, src: ByteSource, pages: dict[int, bytes], zeros: list[tuple[int, int]], stored: int,
                 size: int):
        self._src, self._pages, self._keys = src, pages, sorted(pages)
        merged: list[list[int]] = []
        for s, e in sorted(zeros):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        self._zeros, self._zstarts = merged, [s for s, _ in merged]
        self._stored, self.size, self.seekable = stored, size, True
        self.nbytes = 4096 * len(pages)

    def _touches(self, start: int, end: int) -> bool:
        k = bisect.bisect_left(self._keys, start - 4095)
        if k < len(self._keys) and self._keys[k] < end:
            return True
        z = bisect.bisect_right(self._zstarts, start) - 1
        return any(self._zeros[j][0] < end and self._zeros[j][1] > start
                   for j in (z, z + 1) if 0 <= j < len(self._zeros))

    def patch(self, data: bytearray, start: int) -> bytes:
        """`data`, the file's bytes from `start`, with the log's writes applied."""
        end = start + len(data)
        z = max(bisect.bisect_right(self._zstarts, start) - 1, 0)
        for s, e in self._zeros[z:]:
            if s >= end:
                break
            if e > start:
                data[max(s, start) - start : min(e, end) - start] = bytes(min(e, end) - max(s, start))
        for k in range(bisect.bisect_left(self._keys, start - 4095), len(self._keys)):
            at = self._keys[k]
            if at >= end:
                break
            lo, hi = max(at, start), min(at + 4096, end)
            data[lo - start : hi - start] = self._pages[at][lo - at : hi - at]
        return bytes(data)

    async def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        end = min(end, self.size)
        if start >= end:
            return
        if end <= self._stored and not self._touches(start, end):
            async for chunk in self._src.read(start, end):
                yield chunk
            return
        data = bytearray(await _read(self._src, start, min(end, self._stored)) if start < self._stored else b"")
        data += bytes(end - start - len(data))
        yield self.patch(data, start)


# VMDK

_GD_AT_END = 0xFFFFFFFFFFFFFFFF
_EXTENT_LINE = re.compile(r'(RW|RDONLY|NOACCESS)\s+(\d+)\s+(\w+)(?:\s+"([^"]*)"(?:\s+(\d+))?)?\s*$')


def _descriptor(text: str) -> tuple[dict[str, str], list[tuple[int, str, str | None, int]]]:
    """A VMDK descriptor's fields and its extents as (sectors, type, file name, offset)."""
    fields, extents = {}, []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _EXTENT_LINE.match(line)
        if m:
            extents.append((int(m[2]), m[3].upper(), m[4], int(m[5] or 0)))
        else:
            key, eq, value = line.partition("=")
            if eq:
                fields[key.strip()] = value.strip().strip('"')
    return fields, extents


def _cid(fields: dict[str, str], key: str) -> int | None:
    try:
        return int(fields[key], 16)
    except (KeyError, ValueError):
        return None


async def _grains(src: ByteSource, head: bytes, objs: _Objects) -> tuple[_Extent, str]:
    """A hosted sparse VMDK file: the header, the grain directory and its grain
    tables, as an extent of its capacity, and its embedded descriptor (empty for
    none). streamOptimized files keep the real header in a footer and store each
    grain deflated behind a 12-byte marker. A grain table entry of 0 is a grain
    not allocated, 1 a grain of zeros."""
    magic, version, flags, capacity, grain, do, ds, per_gt, _rgd, gd = struct.unpack_from("<4sIIQQQQIQQ", head)
    if gd == _GD_AT_END:
        if src.size is None or src.size < 1536:
            raise InvalidArchive("streamOptimized VMDK without a footer")
        head = await _read(src, src.size - 1024, src.size - 512)
        magic, version, flags, capacity, grain, _do, _ds, per_gt, _rgd, gd = struct.unpack_from("<4sIIQQQQIQQ", head)
    if magic != VMDK_MAGIC:
        raise InvalidArchive("VMDK sparse header has no KDMV magic")
    compressed = bool(flags & 1 << 16)
    if compressed and struct.unpack_from("<H", head, 77)[0] != 1:
        raise InvalidArchive("VMDK compression algorithm is not deflate")
    if not 0 < grain <= _MAX_GRAIN or not per_gt or per_gt > 1 << 16:
        raise InvalidArchive(f"VMDK grains of {grain} sectors in tables of {per_gt} are not valid")
    block = grain * 512
    grains = -(-capacity // grain)
    tables = -(-grains // per_gt)
    if 4 * grains > _MAX_TABLE:
        raise InvalidArchive(f"VMDK of {grains} grains is too large to map")
    objs.count(grains)
    text = ""
    if do and ds:
        if ds > _MAX_DESCRIPTOR // 512:
            raise InvalidArchive(f"VMDK embedded descriptor of {ds} sectors")
        raw = head[do * 512 : (do + ds) * 512] if (do + ds) * 512 <= len(head) else b""
        text = (raw or await _read(src, do * 512, (do + ds) * 512)).split(b"\0", 1)[0].decode("utf-8", "replace")
    directory = struct.unpack(f"<{tables}I", await _read(src, gd * 512, gd * 512 + 4 * tables))
    offsets: list = []
    for t, gt in enumerate(directory):
        want = min(per_gt, grains - t * per_gt)
        if gt == 0:
            offsets += [None] * want
            continue
        entries = struct.unpack(f"<{want}I", await _read(src, gt * 512, gt * 512 + 4 * want))
        offsets += [None if s == 0 else _Z if s == 1 else s * 512 for s in entries]
    return _Extent(0, capacity * 512, src, block, offsets, compressed), text


async def _vmdk(src: ByteSource, objs: _Objects) -> _Disk:
    """A VMDK: a hosted sparse file, whose embedded descriptor names its CID and
    any parent, or a text descriptor whose extents are the objects after it."""
    head = await read_all(src, 0, _HEAD)
    if head[:4] == VMDK_MAGIC:
        if len(head) < 512:
            raise InvalidArchive("VMDK sparse header is short")
        ext, text = await _grains(src, head, objs)
        fields, _ = _descriptor(text)
        disk = _Disk("vmdk", ext.size, [ext])
    elif head.startswith(VMDK_DESCRIPTOR):
        if len(head) == _HEAD:
            n = await _size(src)
            if n > _MAX_DESCRIPTOR:
                raise InvalidArchive(f"VMDK descriptor of {n} bytes")
            head = await _read(src, 0, n)
        fields, extents = _descriptor(head.split(b"\0", 1)[0].decode("utf-8", "replace"))
        if not extents or len(extents) > _MAX_EXTENTS:
            raise InvalidArchive(f"VMDK descriptor with {len(extents)} extents; deepfetch reads 1 to {_MAX_EXTENTS}")
        disk = _Disk("vmdk", 0, await _extents(extents, objs))
        disk.size = sum(e.size for e in disk.extents)
    else:
        raise InvalidArchive(f"{_where(src)} is not a VMDK")
    disk.own_id = _cid(fields, "CID")
    parent = _cid(fields, "parentCID")
    if parent is not None and parent != 0xFFFFFFFF:
        if not fields.get("parentFileNameHint"):
            raise InvalidArchive("VMDK has a parentCID but no parentFileNameHint")
        disk.parent_id, disk.parent_name = parent, _named(fields["parentFileNameHint"])
    return disk


async def _extents(lines: list[tuple[int, str, str | None, int]], objs: _Objects) -> list[_Extent]:
    """The extents a VMDK descriptor lists, each from the next storage object:
    FLAT and VMFS hold raw bytes at an offset, SPARSE a hosted sparse file, ZERO
    no object."""
    out, start = [], 0
    for sectors, kind, name, offset in lines:
        size = sectors * 512
        if kind not in ("FLAT", "VMFS", "SPARSE", "ZERO"):
            raise InvalidArchive(f"VMDK extent type {kind} is not read")
        if kind != "ZERO" and not name:
            raise InvalidArchive(f"VMDK {kind} extent names no file")
        if size == 0:
            continue
        if kind == "ZERO":
            out.append(_Extent(start, size, None, size, [_Z]))
        else:
            src = await objs.take(_named(name), "extent")
            if kind == "SPARSE":
                head = await read_all(src, 0, _HEAD)
                if head[:4] != VMDK_MAGIC or len(head) < 512:
                    raise InvalidArchive(f"VMDK SPARSE extent {_where(src)} is not a sparse file")
                ext, _ = await _grains(src, head, objs)
                ext.start, ext.size = start, size
                out.append(ext)
            else:
                out.append(_Extent(start, size, src, size, [offset * 512]))
        start += size
    return out


# The mount


async def _open(src: ByteSource, family: str, objs: _Objects, below: bool) -> _Disk:
    if family == "vhd":
        return await _vhd(src, objs, below)
    if family == "vhdx":
        return await _vhdx(src, objs)
    return await _vmdk(src, objs)


class VdiskContainer:
    """A mounted virtual disk (ADR 0007). The first read mounts the disk the first
    object holds; a parent is mounted when a read first reaches it, or at once by
    `mapping(chain=True)`, as a scan does. `find` is a scan's way to the objects
    the disk names (module docstring)."""

    def __init__(self, parent: ByteSource, kind: str, find: Find | None = None):
        self._parent, self._kind, self._find = parent, kind, find
        self._map: _Disk | None = None
        self._objs: _Objects | None = None
        self._lock = asyncio.Lock()
        self._bitmaps: collections.OrderedDict = collections.OrderedDict()
        self._bitmap_bytes = 0

    @property
    def nbytes(self) -> int:
        # About 36 bytes per block map entry (a list slot and an int) besides bitmaps and log overlays.
        return self._bitmap_bytes + (self._objs.nbytes + 36 * self._objs.entries if self._objs is not None else 0)

    async def mapping(self, chain: bool = False) -> _Disk:
        """The top disk, and with `chain` every parent below it."""
        async with self._lock:
            if self._map is None:
                self._objs = _Objects(await _split(self._parent), self._find)
                first = await self._objs.take(_named(""), "first object")
                self._map = await self._mounted(await _open(first, self._kind, self._objs, False))
            disk = self._map
            while chain and disk is not None:
                disk = await self._below(disk)
            return self._map

    async def parent_of(self, disk: _Disk) -> _Disk | None:
        """The parent of `disk`, mounted on first use; None for a disk with none."""
        if disk.parent is None and disk.parent_id is not None:
            async with self._lock:
                await self._below(disk)
        return disk.parent

    async def _below(self, disk: _Disk) -> _Disk | None:
        """Mount the parent of `disk` from the next objects and check it is the one
        the child records. Called with the lock held."""
        if disk.parent is None and disk.parent_id is not None:
            if disk.depth == _MAX_PARENTS:
                raise InvalidArchive(f"a virtual disk chain of more than {_MAX_PARENTS} parents")
            used = self._objs.used
            try:
                src = await self._objs.take(disk.parent_name, "parent disk")
                parent = await _open(src, disk.family, self._objs, True)
                own = parent.own_id
                ids = disk.parent_id if isinstance(disk.parent_id, set) else {disk.parent_id}
                if own not in ids:
                    raise InvalidArchive(f"parent disk {_where(src)} is not the one the {disk.family} child records "
                                         f"as {await disk.parent_name()!r}")
                parent.depth = disk.depth + 1
                disk.parent = await self._mounted(parent)
            except BaseException:
                self._objs.used = used  # a failed mount is retried from the same object
                raise
        return disk.parent

    async def _mounted(self, disk: _Disk) -> _Disk:
        """`disk`, after checking that a chain's last disk used every object."""
        if disk.parent_id is None and self._objs.used < len(self._objs.items):
            raise InvalidArchive(f"the virtual disk reads {self._objs.used} storage objects, "
                                 f"but the pointer names {len(self._objs.items)}: a virtual disk split into "
                                 "numbered objects is not read")
        return disk

    def open(self, layer: VdiskLayer) -> VdiskMedia:
        return VdiskMedia(self, layer)

    def open_stored(self, layer: VdiskLayer) -> VdiskMedia:
        return self.open(layer)

    async def read(self, disk: _Disk, start: int, end: int) -> AsyncIterator[bytes]:
        """Yield [start, min(end, disk size)) of `disk`, extent by extent."""
        end = min(end, disk.size)
        while start < end:
            k = bisect.bisect_right(disk.starts, start) - 1
            e = disk.extents[k]
            stop = min(end, e.start + e.size)
            async for chunk in self._extent(disk, e, start, stop):
                yield chunk
            start = stop

    async def _from_parent(self, disk: _Disk, start: int, end: int) -> AsyncIterator[bytes]:
        """[start, end) of the parent of `disk`; zeros without one, or past its end."""
        parent = await self.parent_of(disk) if disk.parent_id is not None else None
        if parent is not None and start < parent.size:
            stop = min(end, parent.size)
            async for chunk in self.read(parent, start, stop):
                yield chunk
            start = stop
        for k in range(start, end, len(_ZEROS)):
            yield _ZEROS[: min(len(_ZEROS), end - k)]

    async def _extent(self, disk: _Disk, m: _Extent, start: int, end: int) -> AsyncIterator[bytes]:
        """[start, end) of `disk`, inside extent `m`: stored blocks that follow
        each other are read together, up to 8 MiB; absent and zero blocks that
        follow each other are one range."""
        base, pos, end = m.start, start - m.start, end - m.start
        block, offsets = m.block, m.offsets
        count = len(offsets)
        while pos < end:
            i = pos // block
            off = offsets[i] if i < count else None
            lo = pos - i * block
            if off is None or off == _Z:
                j = i + 1
                while j * block < end and (offsets[j] if j < count else None) == off:
                    j += 1
                n = min(end, j * block) - pos
                if off is None and disk.parent_id is not None:
                    async for chunk in self._from_parent(disk, base + pos, base + pos + n):
                        yield chunk
                else:
                    for k in range(0, n, len(_ZEROS)):
                        yield _ZEROS[: min(len(_ZEROS), n - k)]
                pos += n
                continue
            if m.compressed:
                data = await _grain(m.src, off, block, i)
                n = min(end - pos, block - lo)
                yield data[lo : lo + n]
                pos += n
                continue
            if m.bitmap is not None and (m.partial is None or i in m.partial):
                n = min(end - pos, block - lo)
                async for chunk in self._partial(disk, m, i, off, lo, n):
                    yield chunk
                pos += n
                continue
            # Extend over the blocks stored right after this one, up to _RUN in all.
            n = min(end, (i + 1) * block, pos + _RUN) - pos
            j = i + 1
            while (pos + n < end and n < _RUN and pos + n == j * block and j < count
                   and offsets[j] is not None and offsets[j] == off + (j - i) * block
                   and (m.bitmap is None or (m.partial is not None and j not in m.partial))):
                n = min(end, (j + 1) * block, pos + _RUN) - pos
                j += 1
            yield await _read(m.src, off + lo, off + lo + n)
            pos += n

    async def _partial(self, disk: _Disk, m: _Extent, i: int, off: int, lo: int, n: int) -> AsyncIterator[bytes]:
        """Bytes [lo, lo + n) of block i of a differencing disk: runs of sectors
        whose bitmap bit is set from the block, the rest from the parent."""
        bitmap = await self._bitmap(m, i, off)
        sector, at = m.sector, m.start + i * m.block
        for a, b, present in _runs(bitmap, lo // sector, -(-(lo + n) // sector), m.msb):
            s, t = max(a * sector, lo), min(b * sector, lo + n)
            if not present:
                async for chunk in self._from_parent(disk, at + s, at + t):
                    yield chunk
                continue
            for k in range(s, t, _RUN):
                yield await _read(m.src, off + k, off + min(k + _RUN, t))

    async def _bitmap(self, m: _Extent, i: int, off: int) -> bytes:
        """Block i's sector bitmap, from a cache of at most _BITMAP_CACHE bytes."""
        key = (id(m), i)
        bitmap = self._bitmaps.get(key)
        if bitmap is not None:
            self._bitmaps.move_to_end(key)
            return bitmap
        at = m.bitmap(i, off)
        bitmap = await _read(m.src, at, at + m.bitmap_len)
        self._bitmaps[key] = bitmap
        self._bitmap_bytes += len(bitmap)
        while self._bitmap_bytes > _BITMAP_CACHE:
            self._bitmap_bytes -= len(self._bitmaps.popitem(last=False)[1])
        return bitmap


def _runs(bitmap: bytes, first: int, last: int, msb: bool):
    """(start, end, bit) for each run of equal bits over sectors [first, last).
    VHD numbers a byte's bits from the most significant, VHDX from the least."""

    def bit(s: int) -> int:
        return bitmap[s >> 3] >> (7 - (s & 7) if msb else s & 7) & 1

    a, cur, s = first, bit(first), first + 1
    while s < last:
        if not s & 7:  # skip whole bytes of the current bit
            full, j = 0xFF if cur else 0, s >> 3
            while (j + 1) << 3 <= last and bitmap[j] == full:
                j += 1
            if j << 3 > s:
                s = j << 3
                continue
        if bit(s) != cur:
            yield a, s, cur
            a, cur = s, cur ^ 1
        s += 1
    yield a, last, cur


class VdiskMedia:
    """The media bytes of a virtual disk (storage.base.ByteSource)."""

    def __init__(self, container: VdiskContainer, layer: VdiskLayer):
        self._c, self._layer = container, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield [start, min(end, size))."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        disk = await self._c.mapping()
        if disk.size != self._layer.size:
            raise MemberMismatch(f"virtual disk is {disk.size} bytes, the Layer says {self._layer.size}")
        # One extent, as every disk but a VMDK descriptor has, skips a generator per read.
        chunks = (self._c.read(disk, start, end) if len(disk.extents) > 1
                  else self._c._extent(disk, disk.extents[0], start, min(end, disk.size)))
        async for chunk in chunks:
            yield chunk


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
