"""FAT12, FAT16, FAT32 and exFAT scanner and FatContainer (ADR 0012).

`scan_fat` reads the boot sector, then walks the directory tree from the root and
yields one FatRecord per in-use file and directory with its full path. Deleted
entries, volume labels, `.` and `..` are not yielded.
`FatContainer.open` returns a ByteSource over one file. Its first read reads the
file's 32-byte directory entry and compares its CRC-32 with the Layer's.

A file's clusters come from the FAT, read in 64 KiB pages and kept in a small
cache per mounted volume. A walk never goes past the clusters the file's size
needs, so a loop or a chain longer than the file costs at most that many
lookups. An exFAT file whose NoFatChain flag is set is contiguous and reads no FAT.
"""

from __future__ import annotations

import asyncio
import struct
import sys
import zlib
from array import array
from bisect import bisect_right
from collections import OrderedDict
from typing import AsyncIterator, NamedTuple

from ..errors import CorruptData, InvalidArchive, MemberMismatch, ShortRead
from ..models import FatLayer, FatRecord, Seek
from ..source import aclose, read_exact
from ..storage.base import ByteSource
from ..times import dos_date, dos_time, utc_offset

EXFAT_SIGNATURE = b"EXFAT   "  # at offset 3 of the boot sector
ENTRY = 32  # bytes per directory entry in every FAT family

_PAGE = 16384  # FAT32 and exFAT entries per cached FAT page (64 KiB)
_PAGES = 64  # pages kept per mounted volume (4 MiB)
_AHEAD = 16  # most pages one FAT read fetches (1 MiB)
_FAT_DIR_LIMIT = 2 << 20  # a FAT directory holds at most 65536 entries
_EXFAT_DIR_LIMIT = 256 << 20  # the exFAT specification's largest directory
_ZEROS = bytes(1 << 20)

# FAT directory entry attributes.
_VOLUME, _DIR, _LFN = 0x08, 0x10, 0x0F
_DOTS = (b".          ", b"..         ")
# exFAT directory entry types.
_X_FILE, _X_STREAM, _X_NAME = 0x85, 0xC0, 0xC1
_NO_FAT_CHAIN = 0x02


_close = aclose


def _read_all(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "FAT")


def _fat_bpb(boot: bytes) -> tuple[int, int, int, int, int, int, int] | None:
    """(bytes per sector, sectors per cluster, reserved sectors, FATs, root entries,
    total sectors, sectors per FAT) of a sane FAT BIOS parameter block, else None."""
    if len(boot) < 512 or boot[0] not in (0xEB, 0xE9):
        return None
    bps, spc, reserved, nfats, root_entries, total16, media, fat16 = struct.unpack_from("<HBHBHHBH", boot, 11)
    total32, fat32 = struct.unpack_from("<I", boot, 32)[0], struct.unpack_from("<I", boot, 36)[0]
    total = total16 or total32
    fatsz = fat16 or fat32
    if (bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1) or reserved == 0
            or nfats not in (1, 2) or not (media == 0xF0 or media >= 0xF8) or total == 0 or fatsz == 0):
        return None
    if fat16 == 0 and (root_entries != 0 or total16 != 0):
        return None  # a FAT32 BPB has no fixed root and no 16-bit sector count
    return bps, spc, reserved, nfats, root_entries, total, fatsz


def is_fat(boot: bytes) -> bool:
    """Whether a boot sector is a FAT12, FAT16, FAT32 or exFAT one: the exFAT
    signature, or a jump instruction and a sane FAT BIOS parameter block."""
    return boot[3:11] == EXFAT_SIGNATURE or (boot[3:11] != b"NTFS    " and _fat_bpb(boot) is not None)


class _Volume:
    """What mounting learns from the boot sector, plus a cache of FAT pages.

    `kind` is fat12, fat16, fat32 or exfat. Offsets are bytes from the start of the
    Filesystem. Cluster 2 starts at `heap`. `root` is the root directory's first
    cluster, or 0 for the fixed FAT12 and FAT16 root at `root_off`."""

    def __init__(self, parent: ByteSource, kind: str, cluster: int, count: int, fat_off: int, heap: int,
                 root: int, root_off: int = 0, root_len: int = 0):
        self.parent = parent
        self.kind = kind
        self.cluster = cluster
        self.count = count
        self.fat_off = fat_off
        self.heap = heap
        self.root = root
        self.root_off = root_off
        self.root_len = root_len
        self.mask, self.eoc = {"fat12": (0xFFF, 0xFF8), "fat16": (0xFFFF, 0xFFF8),
                               "fat32": (0x0FFFFFFF, 0x0FFFFFF8), "exfat": (0xFFFFFFFF, 0xFFFFFFF8)}[kind]
        self._table: array | None = None  # the whole FAT12 or FAT16
        self._pages: OrderedDict[int, array] = OrderedDict()

    def offset(self, cluster: int) -> int:
        return self.heap + (cluster - 2) * self.cluster

    def valid(self, cluster: int) -> bool:
        return 2 <= cluster < self.count + 2

    async def fat_page(self, cluster: int, ahead: int) -> tuple[array, int]:
        """(entries, the cluster number of the first) of a piece of the FAT holding
        `cluster`'s entry. FAT12 and FAT16 load the whole table once. FAT32 and exFAT
        read `ahead` pages from the one holding it, unless cached."""
        n = self.count + 2
        if self.kind in ("fat12", "fat16"):
            if self._table is None:
                nbytes = n * 2 if self.kind == "fat16" else (n * 3 + 1) // 2
                raw = await _read_all(self.parent, self.fat_off, self.fat_off + nbytes)
                if self.kind == "fat16":
                    table = array("H", raw)
                    if sys.byteorder == "big":
                        table.byteswap()
                else:
                    table = array("H", (int.from_bytes(raw[c + c // 2 : c + c // 2 + 2], "little") >> (4 * (c & 1))
                                        & 0xFFF for c in range(n)))
                self._table = table
            return self._table, 0
        page = cluster // _PAGE
        tab = self._pages.get(page)
        if tab is not None:
            self._pages.move_to_end(page)
            return tab, page * _PAGE
        last = min(page + ahead, (n - 1) // _PAGE + 1)
        start = page
        while start < last and start not in self._pages:
            start += 1
        last = start  # stop at the first page already cached
        lo, hi = page * _PAGE, min(last * _PAGE, n)
        raw = await _read_all(self.parent, self.fat_off + 4 * lo, self.fat_off + 4 * hi)
        for p in range(page, last):
            tab = array("I", raw[4 * (p * _PAGE - lo) : 4 * (min((p + 1) * _PAGE, n) - lo)])
            if sys.byteorder == "big":
                tab.byteswap()
            self._pages[p] = tab
            if len(self._pages) > _PAGES:
                self._pages.popitem(last=False)
        return self._pages[page], page * _PAGE


def _mount_fat(parent: ByteSource, boot: bytes) -> _Volume:
    bpb = _fat_bpb(boot)
    if bpb is None:
        raise InvalidArchive("not a FAT Filesystem: no jump instruction or no sane BIOS parameter block")
    bps, spc, reserved, nfats, root_entries, total, fatsz = bpb
    root_len = root_entries * ENTRY
    root_sectors = (root_len + bps - 1) // bps
    first_data = reserved + nfats * fatsz + root_sectors
    if first_data >= total:
        raise InvalidArchive(f"FAT data region starts at sector {first_data}, past the volume's {total} sectors")
    count = (total - first_data) // spc
    fat32 = struct.unpack_from("<H", boot, 22)[0] == 0
    kind = "fat32" if fat32 else "fat12" if count < 4085 else "fat16"
    if count == 0 or count > (0x0FFFFFF5 if fat32 else 65524):
        # FAT16 is loaded whole, so its 65,524-cluster limit also bounds that read.
        raise InvalidArchive(f"{'FAT32' if fat32 else 'FAT16'} volume of {count} clusters")
    active = 0
    root = 0
    if fat32:
        flags = struct.unpack_from("<H", boot, 40)[0]
        if flags & 0x80:  # mirroring off: only one FAT is in use
            active = flags & 0x0F
            if active >= nfats:
                raise InvalidArchive(f"FAT32 active FAT {active} of {nfats}")
        root = struct.unpack_from("<I", boot, 44)[0]
    width = {"fat12": 1.5, "fat16": 2, "fat32": 4}[kind]
    if fatsz * bps < (count + 2) * width:
        raise InvalidArchive(f"{kind.upper()} of {fatsz} sectors cannot hold {count} clusters")
    vol = _Volume(parent, kind, bps * spc, count, (reserved + active * fatsz) * bps, first_data * bps, root,
                  (reserved + nfats * fatsz) * bps, root_len)
    if fat32 and not vol.valid(root):
        raise InvalidArchive(f"FAT32 root directory cluster {root} is out of range")
    return vol


def _mount_exfat(parent: ByteSource, boot: bytes) -> _Volume:
    if any(boot[11:64]):
        raise InvalidArchive("exFAT boot sector: bytes 11 to 63 must be zero")
    _poff, length, fat_off, fat_len, heap, count, root = struct.unpack_from("<QQIIIII", boot, 64)
    flags = struct.unpack_from("<H", boot, 106)[0]
    bps_shift, spc_shift, nfats = boot[108], boot[109], boot[110]
    if not 9 <= bps_shift <= 12 or bps_shift + spc_shift > 25 or nfats not in (1, 2):
        raise InvalidArchive(f"exFAT boot sector has a bad geometry: shifts {bps_shift} and {spc_shift}, {nfats} FATs")
    bps = 1 << bps_shift
    if count == 0 or count > 0xFFFFFFF5 or fat_len * bps < (count + 2) * 4:
        raise InvalidArchive(f"exFAT FAT of {fat_len} sectors cannot hold {count} clusters")
    cluster = bps << spc_shift
    if heap * bps + count * cluster > length * bps:
        raise InvalidArchive("exFAT cluster heap runs past the end of the volume")
    active = flags & 1 if nfats == 2 else 0
    vol = _Volume(parent, "exfat", cluster, count, (fat_off + active * fat_len) * bps, heap * bps, root)
    if not vol.valid(root):
        raise InvalidArchive(f"exFAT root directory cluster {root} is out of range")
    return vol


async def mount_fat(parent: ByteSource) -> _Volume:
    """Read the boot sector and return the volume. One read of 512 bytes."""
    boot = await _read_all(parent, 0, 512)
    if boot[3:11] == EXFAT_SIGNATURE:
        return _mount_exfat(parent, boot)
    return _mount_fat(parent, boot)


class _Chain:
    """The clusters of one file or directory, as runs of adjacent clusters, found
    by following the FAT only as far as reads need.

    `limit` is the clusters the data needs. A walk never goes past it, so a loop
    or a chain longer than the data costs at most `limit` lookups. With `open_end`
    the length is unknown (a FAT directory): the walk goes to the end of the chain,
    and a chain longer than `limit` raises CorruptData."""

    def __init__(self, vol: _Volume, first: int, limit: int, *, contiguous: bool = False, open_end: bool = False,
                 what: str = "file"):
        self.vol = vol
        self.limit = limit
        self.open_end = open_end
        self.what = what
        self.starts = array("Q")
        self.ends = array("Q")  # the index in the data of each run's last cluster, plus 1
        self.ended = limit == 0
        self._ahead = 1
        self._lock = asyncio.Lock()
        if limit == 0:
            return
        if not vol.valid(first):
            raise CorruptData(f"FAT {what} starts at cluster {first}, outside the volume's {vol.count} clusters")
        if contiguous:
            if first + limit > vol.count + 2:
                raise CorruptData(f"exFAT {what} of {limit} contiguous clusters from {first} runs past the volume")
            self.starts.append(first)
            self.ends.append(limit)
            self.ended = True
        else:
            self.starts.append(first)
            self.ends.append(1)

    @property
    def known(self) -> int:
        return self.ends[-1] if self.ends else 0

    async def cover(self, n: int) -> None:
        """Find the first min(n, limit) clusters, or every cluster of an open chain."""
        async with self._lock:
            target = self.limit + 1 if self.open_end else min(n, self.limit)
            if self.ended or self.known >= target:
                return
            vol, mask, eoc, top = self.vol, self.vol.mask, self.vol.eoc, self.vol.count + 2
            starts, ends = self.starts, self.ends
            last = starts[-1] + (ends[-1] - (ends[-2] if len(ends) > 1 else 0)) - 1
            known = before = ends[-1]
            while known < target:
                tab, base = await vol.fat_page(last, self._ahead)
                self._ahead = min(self._ahead * 2, _AHEAD)
                hi = base + len(tab)
                while known < target and base <= last < hi:
                    nxt = tab[last - base] & mask
                    if nxt >= eoc:
                        if self.open_end:
                            self.ended = True
                            target = known
                            break
                        raise CorruptData(f"FAT {self.what} cluster chain ends after {known} clusters; "
                                          f"its size needs {self.limit}")
                    if not 2 <= nxt < top:
                        raise CorruptData(f"FAT {self.what} cluster chain holds {nxt:#x} after cluster {last}")
                    known += 1
                    if nxt == last + 1:
                        ends[-1] = known
                    else:
                        starts.append(nxt)
                        ends.append(known)
                    last = nxt
            if self.open_end and not self.ended:
                raise CorruptData(f"FAT {self.what} cluster chain is longer than {self.limit} clusters, or loops")
            if not self.open_end and known >= self.limit:
                self.ended = True
            if known > before and len(starts) > 1:
                self._check_overlap()

    def _check_overlap(self) -> None:
        """CorruptData when two runs share a cluster: the chain loops back on itself."""
        lengths = [e - s for s, e in zip((0, *self.ends[:-1]), self.ends)]
        prev_end = 0
        for i in sorted(range(len(self.starts)), key=self.starts.__getitem__):
            if self.starts[i] < prev_end:
                raise CorruptData(f"FAT {self.what} cluster chain visits cluster {self.starts[i]} twice")
            prev_end = self.starts[i] + lengths[i]

    def segments(self, start: int, end: int) -> list[tuple[int, int]]:
        """(volume offset, length) pieces of the data's [start, end), one per run.
        The clusters must be covered already."""
        cs = self.vol.cluster
        out = []
        i = bisect_right(self.ends, start // cs)
        while start < end:
            if i >= len(self.ends):
                raise CorruptData(f"FAT {self.what} cluster chain does not cover offset {start}")
            first = self.ends[i - 1] if i else 0
            run_hi = self.ends[i] * cs
            off = self.vol.offset(self.starts[i]) + start - first * cs
            n = min(end, run_hi) - start
            out.append((off, n))
            start += n
            i += 1
        return out


async def _read_segments(parent: ByteSource, pieces: list[tuple[int, int]]) -> AsyncIterator[bytes]:
    """Each piece as one parent read, checked for length."""
    for off, n in pieces:
        got = 0
        stream = parent.read(off, off + n)
        try:
            async for chunk in stream:
                got += len(chunk)
                yield chunk
        finally:
            await _close(stream)
        if got != n:
            raise ShortRead(f"FAT: wanted {n} bytes at offset {off}, got {got}")


async def _entries(vol: _Volume, pieces: list[tuple[int, int]], chunk_size: int) -> AsyncIterator[tuple[int, bytes]]:
    """(volume offset, 32 bytes) of every entry in a directory's pieces, read in
    `chunk_size` reads."""
    step = max(ENTRY, chunk_size - chunk_size % ENTRY)
    for off, n in pieces:
        for lo in range(off, off + n, step):
            raw = await _read_all(vol.parent, lo, min(lo + step, off + n))
            for p in range(0, len(raw) - ENTRY + 1, ENTRY):
                yield lo + p, raw[p : p + ENTRY]


def _fat_meta(e: bytes) -> dict:
    """The FileMeta fields of a FAT entry: attributes, creation time with its
    hundredths (0x0D to 0x11), access date (0x12) and write time (0x16), all local."""
    centis, ctime, cdate, adate = struct.unpack_from("<BHHH", e, 13)
    wtime, wdate = struct.unpack_from("<HH", e, 22)
    return {"attrib": e[11], "mtime": dos_time(wdate, wtime), "btime": dos_time(cdate, ctime, centis),
            "atime": dos_date(adate)}


def _exfat_meta(e: bytes) -> dict:
    """The FileMeta fields of an exFAT File entry: attributes, then the created,
    modified and accessed timestamps (0x08, 0x0C, 0x10), their hundredths (0x14,
    0x15) and UTC offsets (0x16 to 0x18)."""
    attrs, created, modified, accessed = struct.unpack_from("<HxxIII", e, 4)
    c10, m10, ctz, mtz, atz = e[20:25]
    return {"attrib": attrs,
            "btime": dos_time(created >> 16, created & 0xFFFF, c10, utc_offset(ctz)),
            "mtime": dos_time(modified >> 16, modified & 0xFFFF, m10, utc_offset(mtz)),
            "atime": dos_time(accessed >> 16, accessed & 0xFFFF, 0, utc_offset(atz))}


def _short_name(e: bytes) -> str:
    """The 8.3 name of a FAT entry, with the Windows NT lower-case flags applied."""
    raw = bytearray(e[:11])
    if raw[0] == 0x05:
        raw[0] = 0xE5
    base = raw[:8].decode("cp437").rstrip(" ")
    ext = raw[8:11].decode("cp437").rstrip(" ")
    if e[12] & 0x08:
        base = base.lower()
    if e[12] & 0x10:
        ext = ext.lower()
    return f"{base}.{ext}" if ext else base


def _lfn_checksum(name83: bytes) -> int:
    s = 0
    for b in name83:
        s = ((s & 1) << 7) + (s >> 1) + b & 0xFF
    return s


class _Found(NamedTuple):
    """One in-use directory entry: `entry` and `raw` are the 32-byte entry a
    FatLayer addresses."""

    kind: str
    name: str
    entry: int
    raw: bytes
    first: int
    size: int
    contiguous: bool
    meta: dict
    deleted: bool = False


async def _fat_dir(vol: _Volume, pieces, chunk_size: int, deleted: bool = False) -> AsyncIterator[_Found]:
    """The in-use entries of a FAT12, FAT16 or FAT32 directory. A long name is used
    when its entries are complete, in order, and their checksum matches the short
    entry; otherwise the short name is. With `deleted`, deleted entries too."""
    parts: list[bytes] = []
    gone: list[bytes] = []  # deleted long-name entries before a deleted short entry
    expect, checksum = 0, -1
    async for off, e in _entries(vol, pieces, chunk_size):
        b0, attr = e[0], e[11]
        if b0 == 0:
            return
        if b0 == 0xE5:
            parts, expect = [], 0
            if not deleted:
                continue
            if attr & 0x3F == _LFN:
                gone.append(e)
                continue
            found = _deleted_fat(vol, off, e, gone)
            gone = []
            if found is not None:
                yield found
            continue
        gone = []
        if attr & 0x3F == _LFN:
            seq = b0 & 0x1F
            if b0 & 0x40:
                parts, expect, checksum = [], seq, e[13]
            if seq == 0 or seq != expect or e[13] != checksum:
                parts, expect = [], 0
                continue
            parts.append(e[1:11] + e[14:26] + e[28:32])
            expect -= 1
            continue
        lfn = parts if expect == 0 and parts and _lfn_checksum(e[:11]) == checksum else None
        parts, expect = [], 0
        if attr & _VOLUME or e[:11] in _DOTS:
            continue
        if lfn is not None:
            units = b"".join(reversed(lfn))
            for k in range(0, len(units), 2):
                if units[k : k + 2] == b"\0\0":
                    units = units[:k]
                    break
            name = units.decode("utf-16-le", "replace")
        else:
            name = _short_name(e)
        first = struct.unpack_from("<H", e, 26)[0]
        if vol.kind == "fat32":
            first |= struct.unpack_from("<H", e, 20)[0] << 16
        size = struct.unpack_from("<I", e, 28)[0]
        yield _Found("dir" if attr & _DIR else "file", name, off, e, first, size, False, _fat_meta(e))


def _deleted_fat(vol: _Volume, off: int, e: bytes, lfn: list[bytes]) -> _Found | None:
    """A deleted FAT short entry, whose first name byte is now 0xE5. Its long name
    is used when the deleted long-name entries before it share a checksum that one
    first byte makes the short name match; that byte also restores the short name.
    Otherwise the short name starts with `_`, as The Sleuth Kit shows it."""
    attr = e[11]
    if attr & _VOLUME or attr & 0x3F == _LFN or e[1:11] in (b".         ", b"          "):
        return None
    name = None
    if lfn and len({x[13] for x in lfn}) == 1:
        for c in range(256):
            if _lfn_checksum(bytes([c]) + e[1:11]) == lfn[0][13]:
                units = b"".join(x[1:11] + x[14:26] + x[28:32] for x in reversed(lfn))
                for k in range(0, len(units), 2):
                    if units[k : k + 2] == b"\0\0":
                        units = units[:k]
                        break
                name = units.decode("utf-16-le", "replace")
                break
    if name is None:
        name = "_" + _short_name(b"A" + e[1:])[1:]
    first = struct.unpack_from("<H", e, 26)[0]
    if vol.kind == "fat32":
        first |= struct.unpack_from("<H", e, 20)[0] << 16
    size = struct.unpack_from("<I", e, 28)[0]
    return _Found("dir" if attr & _DIR else "file", name, off, e, first, size, True, _fat_meta(e), True)


def _exfat_checksum(entries: list[bytes]) -> int:
    s = 0
    for i, e in enumerate(entries):
        for k, b in enumerate(e):
            if i == 0 and k in (2, 3):
                continue
            s = ((s & 1) << 15) + (s >> 1) + b & 0xFFFF
    return s


async def _exfat_dir(vol: _Volume, pieces, chunk_size: int, deleted: bool = False) -> AsyncIterator[_Found]:
    """The in-use files and directories of an exFAT directory: each File entry
    with its Stream Extension and File Name entries, checked by the set checksum.
    With `deleted`, also each deleted entry set (its entries' in-use bit clear)
    whose checksum still holds; a broken deleted set is skipped, not an error.

    An end-of-directory entry (type 0) does not stop the walk. Real volumes hold
    in-use entry sets after one, which Linux and The Sleuth Kit read, and the set
    checksum keeps stale bytes from passing as files. A FAT directory has no such check, so
    `_fat_dir` stops at its first end entry."""
    entry_set: list[bytes] = []
    stream_at = 0
    want = 0
    gone = False  # the set being read is a deleted one
    async for off, e in _entries(vol, pieces, chunk_size):
        t = e[0]
        if t == _X_FILE or deleted and t == _X_FILE & 0x7F:
            want, entry_set, gone = e[1], [e], t != _X_FILE
            if not 2 <= want <= 18:
                if gone:
                    entry_set = []
                    continue
                raise CorruptData(f"exFAT File entry at offset {off} has {want} secondary entries")
            continue
        if not entry_set:
            continue  # a bitmap, up-case table, label or GUID entry, or a deleted one
        live = t | 0x80 if gone else t
        if (live & 0xC0 != 0xC0 or (len(entry_set) == 1 and live != _X_STREAM)
                or gone and t & 0x80):
            if gone:
                entry_set = []
                continue
            raise CorruptData(f"exFAT entry set at offset {off} is broken by entry type {t:#x}")
        if len(entry_set) == 1:
            stream_at = off
        entry_set.append(e)
        if len(entry_set) < want + 1:
            continue
        head, stream, rest = entry_set[0], entry_set[1], entry_set[2:]
        entry_set = []
        # Deleting a set clears each entry's in-use bit after the checksum was made.
        whole = [bytes([x[0] | 0x80]) + x[1:] for x in (head, stream, *rest)] if gone else [head, stream, *rest]
        name_len = stream[3]
        names = [x for x in rest if x[0] | 0x80 == _X_NAME]
        if (_exfat_checksum(whole) != struct.unpack_from("<H", head, 2)[0]
                or name_len == 0 or len(names) * 15 < name_len):
            if gone:
                continue
            if _exfat_checksum(whole) != struct.unpack_from("<H", head, 2)[0]:
                raise CorruptData(f"exFAT entry set ending at offset {off} fails its checksum")
            raise CorruptData(f"exFAT entry set ending at offset {off} has a {name_len}-character name "
                              f"in {len(names)} name entries")
        name = b"".join(x[2:32] for x in names)[: 2 * name_len].decode("utf-16-le", "replace")
        attrs = struct.unpack_from("<H", head, 4)[0]
        first = struct.unpack_from("<I", stream, 20)[0]
        size = struct.unpack_from("<Q", stream, 24)[0]
        yield _Found("dir" if attrs & _DIR else "file", name, stream_at, stream, first, size,
                     gone or bool(stream[1] & _NO_FAT_CHAIN), _exfat_meta(head), gone)


async def _dir_pieces(vol: _Volume, first: int, size: int | None, contiguous: bool) -> list[tuple[int, int]]:
    """The (offset, length) pieces of a directory: the fixed FAT12 or FAT16 root when
    `first` is 0, else its cluster chain. `size` None means a FAT directory, whose
    length is its chain's."""
    if first == 0 and vol.kind in ("fat12", "fat16"):
        return [(vol.root_off, vol.root_len)]
    cs = vol.cluster
    if size is None:
        chain = _Chain(vol, first, _FAT_DIR_LIMIT // cs or 1, open_end=True, what="directory")
    else:
        if size > _EXFAT_DIR_LIMIT:
            raise CorruptData(f"exFAT directory of {size} bytes, over the {_EXFAT_DIR_LIMIT}-byte limit")
        chain = _Chain(vol, first, (size + cs - 1) // cs, contiguous=contiguous, what="directory")
    await chain.cover(chain.limit)
    total = chain.known * cs if size is None else size
    return chain.segments(0, total) if total else []


async def scan_fat(parent: ByteSource, *, chunk_size: int = 8 << 20,
                   deleted: bool = False) -> AsyncIterator[FatRecord]:
    """Yield one FatRecord per in-use file or directory of the FAT or exFAT
    Filesystem in `parent`: each directory's entries in on-disk order, then its
    subdirectories' entries, depth first. Paths are `/`-joined from the root.
    With `deleted`, also the deleted entries of each live directory, marked
    `deleted` (ADR 0017); deleted directories are listed but not entered.

    A FAT directory's size is 0, as the Filesystem stores it; an exFAT directory's
    is its allocated length. A directory reached twice (a loop) raises CorruptData.
    The next _DIR_AHEAD directories on the stack are read ahead, concurrently."""
    vol = await mount_fat(parent)
    exfat = vol.kind == "exfat"
    stack: list[tuple[str, int, int | None, bool]] = [("", vol.root, None, False)]
    seen = {vol.root}

    async def entries(first: int, size: int | None, contiguous: bool) -> AsyncIterator[_Found]:
        if exfat and size is None:  # the exFAT root: a FAT chain of unknown length
            pieces = await _exfat_root(vol)
        else:
            pieces = await _dir_pieces(vol, first, size, contiguous)
        reader = _exfat_dir if exfat else _fat_dir
        async for found in reader(vol, pieces, chunk_size, deleted):
            yield found

    ahead: dict[int, asyncio.Future] = {}
    try:
        async for record in _walk(stack, seen, ahead, entries, vol, exfat):
            yield record
    finally:
        for task in ahead.values():
            task.cancel()
        await asyncio.gather(*ahead.values(), return_exceptions=True)


_DIR_AHEAD = 16


_AHEAD_SIZE = 1 << 20  # largest exFAT directory read ahead; FAT directories are at most 2 MiB


async def _walk(stack, seen, ahead, entries, vol, exfat) -> AsyncIterator[FatRecord]:
    async def listing(first, size, contiguous) -> list[_Found]:
        return [f async for f in entries(first, size, contiguous)]

    while stack:
        for _, first, size, contiguous in stack[-_DIR_AHEAD:]:
            if first not in ahead and (not exfat or size is not None and size <= _AHEAD_SIZE):
                ahead[first] = asyncio.ensure_future(listing(first, size, contiguous))
        path, first, size, contiguous = stack.pop()
        # A large directory, not read ahead, streams its entries.
        found = _each(await ahead.pop(first)) if first in ahead else entries(first, size, contiguous)
        subdirs = []
        async for f in found:
            full = f"{path}/{f.name}" if path else f.name
            if f.kind == "dir" and not f.deleted:
                if not vol.valid(f.first):
                    raise CorruptData(f"FAT directory {full!r} starts at cluster {f.first}, outside the volume")
                if f.first in seen:
                    raise CorruptData(f"FAT directory {full!r} at cluster {f.first} is reached twice (a loop)")
                seen.add(f.first)
                subdirs.append((full, f.first, f.size if exfat else None, f.contiguous))
            yield FatRecord(kind=f.kind, entry=f.entry, ecrc=zlib.crc32(f.raw), name=f.name, size=f.size,
                            path=full, deleted=f.deleted, **f.meta)
        stack.extend(reversed(subdirs))


async def _each(items):
    for item in items:
        yield item


async def _exfat_root(vol: _Volume) -> list[tuple[int, int]]:
    chain = _Chain(vol, vol.root, _EXFAT_DIR_LIMIT // vol.cluster, open_end=True, what="root directory")
    await chain.cover(chain.limit)
    return chain.segments(0, chain.known * vol.cluster)


class FatContainer:
    """A mounted FAT or exFAT Filesystem (ADR 0007). The first read through any file
    reads the boot sector once; files share the volume's FAT page cache."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._vol: _Volume | None = None
        self._lock = asyncio.Lock()

    @property
    def nbytes(self) -> int:
        """About the bytes the FAT page cache holds."""
        return 0 if self._vol is None else sum(p.itemsize * len(p) for p in self._vol._pages.values())

    async def volume(self) -> _Volume:
        async with self._lock:
            if self._vol is None:
                self._vol = await mount_fat(self._parent)
            return self._vol

    def open(self, layer: FatLayer) -> FatFile:
        """A ByteSource over the file's bytes. No I/O until the first read."""
        return FatFile(self, layer)

    def open_stored(self, layer: FatLayer) -> FatFile:
        """The same as `open`: FAT stores files as they are."""
        return self.open(layer)


class FatFile:
    """The bytes of one FAT or exFAT file (storage.base.ByteSource).

    The first read reads the file's 32-byte directory entry and compares its CRC-32
    with the Layer's `ecrc`, and its size with the Layer's. Each read then follows
    the cluster chain as far as the range needs and reads each run of adjacent
    clusters in one parent read. exFAT bytes past the valid data length read as zeros."""

    def __init__(self, container: FatContainer, layer: FatLayer):
        self._container = container
        self._layer = layer
        self._chain: _Chain | None = None
        self._valid = 0
        self.size = layer.size
        self.seekable = container._parent.seekable

    async def _load(self, vol: _Volume) -> _Chain:
        layer = self._layer
        e = await _read_all(vol.parent, layer.entry, layer.entry + ENTRY)
        if zlib.crc32(e) != layer.ecrc:
            raise MemberMismatch(f"FAT directory entry at offset {layer.entry} differs from the Layer's "
                                 f"({layer.name!r})")
        # A deleted file's entry must still be deleted, and its clusters are read as
        # one run from the first: deletion frees the chain that linked them.
        if vol.kind == "exfat":
            if e[0] != (_X_STREAM & 0x7F if layer.deleted else _X_STREAM):
                raise MemberMismatch(f"exFAT entry at offset {layer.entry} is not a "
                                     f"{'deleted ' if layer.deleted else ''}Stream Extension entry")
            first = struct.unpack_from("<I", e, 20)[0]
            valid, size = struct.unpack_from("<QQ", e, 8)[0], struct.unpack_from("<Q", e, 24)[0]
            contiguous = layer.deleted or bool(e[1] & _NO_FAT_CHAIN)
        else:
            if (e[0] == 0 or (e[0] == 0xE5) != layer.deleted or e[11] & 0x3F == _LFN
                    or e[11] & _VOLUME):
                raise MemberMismatch(f"FAT entry at offset {layer.entry} is not a "
                                     f"{'deleted' if layer.deleted else 'in-use'} file entry")
            first = struct.unpack_from("<H", e, 26)[0]
            if vol.kind == "fat32":
                first |= struct.unpack_from("<H", e, 20)[0] << 16
            size = valid = struct.unpack_from("<I", e, 28)[0]
            contiguous = layer.deleted
        if size != layer.size:
            raise MemberMismatch(f"FAT file {layer.name!r} holds {size} bytes, the Layer says {layer.size}")
        if valid > size:
            raise CorruptData(f"exFAT file {layer.name!r}: valid data length {valid} exceeds its size {size}")
        cs = vol.cluster
        if size > vol.count * cs:
            raise CorruptData(f"FAT file {layer.name!r} of {size} bytes is larger than its volume")
        self._valid = valid
        return _Chain(vol, first, (size + cs - 1) // cs, contiguous=contiguous, what=f"file {layer.name!r}")

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` and `discard_limit` are
        not used: a file's clusters are read directly."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        vol = await self._container.volume()
        if self._chain is None:
            self._chain = await self._load(vol)
        chain = self._chain
        end = min(end, self.size)
        if start >= end:
            return
        valid = min(end, self._valid)
        if start < valid:
            await chain.cover((valid + vol.cluster - 1) // vol.cluster)
            async for chunk in _read_segments(vol.parent, chain.segments(start, valid)):
                yield chunk
        n = end - max(start, valid)
        while n > 0:
            k = min(n, len(_ZEROS))
            yield _ZEROS[:k]
            n -= k
