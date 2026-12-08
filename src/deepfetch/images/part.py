"""MBR and GPT partition tables and PartitionContainer.

`scan_partitions` yields one PartitionRecord per partition: MBR primaries, the
logical partitions in an extended partition's EBR chain, or the GPT entries when
the MBR is protective (type ee). Numbering follows Linux: primaries 1 to 4,
logicals from 5, GPT entries by slot from 1. The extended partition itself is not
a record: its bytes are the EBR chain, not a Filesystem. Sectors are 512 bytes.

`PartitionContainer.open` returns a slice of the parent. Its first read walks the
table again and compares the entry's CRC-32 (`ecrc`) with the Layer's.
"""

from __future__ import annotations

import struct
import uuid
import zlib
from typing import AsyncIterator

from ..errors import CorruptData, InvalidArchive, MemberMismatch
from ..models import PartitionLayer, PartitionRecord, Seek
from ..source import read_exact, short_read
from ..storage.base import ByteSource

SECTOR = 512
EXTENDED = (0x05, 0x0F, 0x85)
GPT_PROTECTIVE = 0xEE
MAX_LOGICALS = 1024  # an EBR chain longer than this is a loop or garbage
MAX_GPT_ENTRIES = 16384 * 128  # bytes of GPT entry array read at most

# OEM names at offset 3 of Filesystem boot sectors, which also end in 55 aa.
BOOT_OEM = (b"NTFS    ", b"MSDOS5.0", b"MSWIN4.1", b"mkfs.fat", b"EXFAT   ")


def _entries(sector: bytes) -> list[tuple[bytes, int, int, int, int]]:
    """The four 16-byte entries of an MBR or EBR: (raw, boot flag, type, first LBA, sectors)."""
    out = []
    for k in range(4):
        raw = sector[446 + 16 * k : 462 + 16 * k]
        boot, ptype, lba, count = raw[0], raw[4], *struct.unpack_from("<II", raw, 8)
        out.append((raw, boot, ptype, lba, count))
    return out


def is_partition_table(sector0: bytes) -> bool:
    """True when sector 0 ends in 55 aa, is not a Filesystem boot sector, and holds
    at least one used entry, with every used entry sane: boot flag 00 or 80, a
    start past sector 0 and a size that fits in 32-bit LBAs."""
    if len(sector0) < SECTOR or sector0[510:512] != b"\x55\xaa" or sector0[3:11] in BOOT_OEM:
        return False
    used = 0
    for raw, boot, ptype, lba, count in _entries(sector0):
        if ptype == 0 and count == 0:
            continue
        if boot not in (0x00, 0x80) or ptype == 0 or lba == 0 or count == 0 or lba + count > 1 << 32:
            return False
        used += 1
    return used > 0


def _read(parent: ByteSource, start: int, n: int):
    return read_exact(parent, start, start + n, "partition table")


async def scan_partitions(parent: ByteSource) -> AsyncIterator[PartitionRecord]:
    """Yield every partition of the MBR or GPT disk in `parent`, in table order.
    Costs one read for sectors 0 and 1, one per EBR, and one for a GPT entry array."""
    head = await _read(parent, 0, 2 * SECTOR)
    if not is_partition_table(head[:SECTOR]):
        raise InvalidArchive("no MBR partition table in sector 0")
    primaries = _entries(head)
    if any(p[2] == GPT_PROTECTIVE for p in primaries):
        async for rec in _gpt(parent, head[SECTOR:]):
            yield rec
        return
    for k, (raw, _, ptype, lba, count) in enumerate(primaries):
        if ptype == 0 or count == 0:
            continue
        if ptype in EXTENDED:
            async for rec in _logicals(parent, lba):
                yield rec
            continue
        yield _record(k + 1, lba, count, raw, f"{ptype:02x}")


def _record(index: int, lba: int, count: int, raw: bytes, ptype: str, name: str = "") -> PartitionRecord:
    return PartitionRecord(kind="container", index=index, start=lba * SECTOR, size=count * SECTOR,
                           ecrc=zlib.crc32(raw), type=ptype, name=name)


async def _logicals(parent: ByteSource, ext: int) -> AsyncIterator[PartitionRecord]:
    """Follow the EBR chain from the extended partition at LBA `ext`. A logical's
    start is relative to its EBR, the next EBR's to `ext`."""
    ebr, index, seen = ext, 5, set()
    while ebr not in seen and len(seen) < MAX_LOGICALS:
        seen.add(ebr)
        sector = await _read(parent, ebr * SECTOR, SECTOR)
        if sector[510:512] != b"\x55\xaa":
            raise InvalidArchive(f"EBR at sector {ebr} has no 55 aa signature")
        (raw, _, ptype, lba, count), link = _entries(sector)[:2]
        if ptype != 0 and count != 0:
            yield _record(index, ebr + lba, count, raw, f"{ptype:02x}")
            index += 1
        if link[2] not in EXTENDED or link[4] == 0:
            return
        ebr = ext + link[3]


async def _gpt(parent: ByteSource, header: bytes) -> AsyncIterator[PartitionRecord]:
    """The GPT at LBA 1: check the header CRC-32 and the entry array CRC-32, then
    yield each entry whose type GUID is not zero. `type` is the GUID in upper case,
    as sfdisk and sgdisk print it."""
    if header[:8] != b"EFI PART":
        raise InvalidArchive("protective MBR but no GPT header at LBA 1")
    hsize, hcrc = struct.unpack_from("<II", header, 12)
    if not 92 <= hsize <= SECTOR:
        raise InvalidArchive(f"GPT header size {hsize} is out of range")
    if zlib.crc32(header[:16] + b"\0\0\0\0" + header[20:hsize]) != hcrc:
        raise CorruptData("GPT header CRC-32 mismatch")
    entries_lba, n, esize, ecrc = struct.unpack_from("<QIII", header, 72)
    if esize < 128 or n * esize > MAX_GPT_ENTRIES:
        raise InvalidArchive(f"GPT entry array of {n} entries of {esize} bytes is out of range")
    array = await _read(parent, entries_lba * SECTOR, n * esize)
    if zlib.crc32(array) != ecrc:
        raise CorruptData("GPT entry array CRC-32 mismatch")
    for k in range(n):
        raw = array[k * esize : k * esize + 128]
        if raw[:16] == bytes(16):
            continue
        first, last = struct.unpack_from("<QQ", raw, 32)
        if last < first:
            raise InvalidArchive(f"GPT entry {k + 1} ends at LBA {last}, before its start {first}")
        name = raw[56:128].decode("utf-16-le", errors="replace").split("\0", 1)[0]
        yield _record(k + 1, first, last - first + 1, raw, str(uuid.UUID(bytes_le=raw[:16])).upper(), name)


class PartitionContainer:
    """A mounted partition table (ADR 0007). Mounting reads nothing. Each Layer's
    table entry is checked once per container."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._checked: set[PartitionLayer] = set()

    def open(self, layer: PartitionLayer) -> PartitionSource:
        """A ByteSource over the partition's bytes. No I/O until the first read."""
        return PartitionSource(self, layer)

    def open_stored(self, layer: PartitionLayer) -> PartitionSource:
        """The same as `open`: a partition is stored as it is."""
        return self.open(layer)

    async def check(self, layer: PartitionLayer) -> None:
        """Walk the table again and compare the entry at `layer.index` with the
        Layer: its CRC-32, start and size. MemberMismatch if it differs or is gone."""
        if layer in self._checked:
            return
        async for rec in scan_partitions(self._parent):
            if rec.index == layer.index:
                if (rec.ecrc, rec.start, rec.size) != (layer.ecrc, layer.start, layer.size):
                    raise MemberMismatch(f"partition {layer.index} table entry differs from the Layer's")
                self._checked.add(layer)
                return
        raise MemberMismatch(f"the partition table has no partition {layer.index}")


class PartitionSource:
    """The bytes of one partition (storage.base.ByteSource): the parent's
    [start, start + size)."""

    def __init__(self, container: PartitionContainer, layer: PartitionLayer):
        self._c = container
        self._layer = layer
        self.size = layer.size
        self.seekable = container._parent.seekable

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). The hints pass to the parent."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        await self._c.check(self._layer)
        end = min(end, self.size)
        if start >= end:
            return
        base = self._layer.start
        stream = self._c._parent.read(base + start, base + end, seek=seek, discard_limit=discard_limit)
        got = 0
        try:
            async for chunk in stream:
                got += len(chunk)
                yield chunk
        finally:
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()
        if got < end - start:
            raise short_read(self._c._parent, base + start, base + end, got, f"partition {self._layer.index}")
