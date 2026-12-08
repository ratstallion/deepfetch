"""ext2, ext3 and ext4 scanner and ExtContainer.

`scan_ext` reads the superblock, then reads every group's inode table in order
and keeps a few facts per in-use inode. It then walks the directories breadth
first from the root and yields one ExtRecord per file, directory and symbolic
link, with its full path ("Decide how an ext scan walks directories").

`ExtContainer.open` returns a ByteSource over one file's data. It reads extent
trees of any depth (uninitialized extents read as zeros), the direct and indirect
block maps of ext2 and ext3, holes, inline data and fast symbolic links.

When the superblock says the journal needs recovery, a scan replays it in
memory (jbd2.py) and reads every block through the replayed copies; its records
then say `journal`. A fetch replays only when its Layer says `journal`, so a
pointer made without replay keeps the view it was scanned from ("Decide how 1.5
reads disk chains, logs, journals and DMG").

With metadata_csum, mounting checks the superblock checksum, and each group
descriptor's checksum is checked when it is read; with gdt_csum only, the
descriptors' CRC-16. A fetch also checks its inode's checksum and the tails of
the extent tree blocks it reads. A scan does not check inodes, and nothing
checks directory blocks or bitmaps. fscrypt-encrypted data is not decrypted.
"""

from __future__ import annotations

import asyncio
import struct
from array import array
from bisect import bisect_left
from collections import OrderedDict, deque
from typing import AsyncIterator, Iterator, NamedTuple

from ..errors import CorruptData, EncryptedMember, InvalidArchive, MemberMismatch
from ..models import ExtLayer, ExtRecord, Seek
from ..source import aclose, read_exact, short_read
from ..storage.base import ByteSource
from ..times import unix_time
from . import jbd2
from .jbd2 import chksum

SB_OFFSET = 1024  # the superblock's first byte in the Filesystem
MAGIC = 0xEF53  # at offset 0x38 of the superblock
ROOT = 2  # the root directory's inode

_COMPAT_HAS_JOURNAL, _COMPAT_SPARSE_SUPER2 = 0x4, 0x200
_INCOMPAT_COMPRESSION, _INCOMPAT_FILETYPE, _INCOMPAT_RECOVER, _INCOMPAT_JOURNAL_DEV = 0x1, 0x2, 0x4, 0x8
_INCOMPAT_META_BG, _INCOMPAT_64BIT, _INCOMPAT_DIRDATA, _INCOMPAT_CSUM_SEED = 0x10, 0x80, 0x1000, 0x2000
_RO_SPARSE_SUPER, _RO_GDT_CSUM, _RO_METADATA_CSUM = 0x1, 0x10, 0x400
_BG_INODE_UNINIT = 0x1
_ENCRYPT_FL, _EXTENTS_FL, _INLINE_DATA_FL = 0x800, 0x80000, 0x10000000
_S_IFMT, _S_IFDIR, _S_IFREG, _S_IFLNK = 0xF000, 0x4000, 0x8000, 0xA000
_KINDS = {_S_IFREG: "file", _S_IFDIR: "dir", _S_IFLNK: "link"}
_EXTENT_MAGIC = 0xF30A
_MAX_DEPTH = 5  # the deepest extent tree the kernel builds
_INIT_MAX = 32768  # an extent longer than this is uninitialized
_MAX_FILE_BLOCKS = 1 << 32  # logical block numbers are 32 bits
_XATTR_MAGIC = 0xEA020000
_XATTR_SYSTEM = 7  # the attribute name index of "system.*"
_ZEROS = bytes(1 << 20)
_META_CACHE = 64  # extent and indirect blocks cached per open file
_DESC_CACHE = 256  # group descriptor blocks cached per volume
_PREFETCH_LIMIT = 1 << 20  # directories up to this size are read ahead during a scan
_LINK_LIMIT = 4096  # the longest symbolic link target a scan reads


_close = aclose


def _read_exact(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "ext")


def is_ext(sb: bytes) -> bool:
    """Whether `sb`, the 1024 bytes at offset 1024, is an ext2, ext3 or ext4
    superblock with a sane geometry."""
    if len(sb) < 1024 or struct.unpack_from("<H", sb, 0x38)[0] != MAGIC:
        return False
    log_bs, = struct.unpack_from("<I", sb, 0x18)
    if log_bs > 6:
        return False
    bs = 1024 << log_bs
    bpg, ipg = struct.unpack_from("<I", sb, 0x20)[0], struct.unpack_from("<I", sb, 0x28)[0]
    rev, = struct.unpack_from("<I", sb, 0x4C)
    isize = struct.unpack_from("<H", sb, 0x58)[0] if rev else 128
    return (8 <= bpg <= 8 * bs and 1 <= ipg <= 8 * bs and rev <= 1
            and 128 <= isize <= bs and isize & (isize - 1) == 0)


class _Inode(NamedTuple):
    number: int
    mode: int
    size: int
    links: int
    flags: int
    block: bytes  # i_block: extent root, block map or inline data, 60 bytes
    gen: int
    raw: bytes
    seed: int | None = None  # the inode's checksum seed when a fetch checks its extent blocks


def _crc16_table() -> list[int]:
    out = []
    for n in range(256):
        for _ in range(8):
            n = n >> 1 ^ 0xA001 if n & 1 else n >> 1
        out.append(n)
    return out


_CRC16 = _crc16_table()


def crc16(data: bytes, crc: int = 0xFFFF) -> int:
    """The kernel's crc16 (CRC-16/ARC polynomial, no final inversion), as gdt_csum uses it."""
    table = _CRC16
    for b in data:
        crc = crc >> 8 ^ table[(crc ^ b) & 0xFF]
    return crc


def inode_checksum(seed: int, number: int, raw: bytes) -> tuple[int, int, int]:
    """(stored, computed, inode seed) for an inode under metadata_csum, `seed` the
    Filesystem's checksum seed. The high 16 bits count only when i_extra_isize
    covers i_checksum_hi; otherwise both values are cut to 16 bits."""
    iseed = chksum(seed, struct.pack("<I", number) + raw[0x64:0x68])
    stored, = struct.unpack_from("<H", raw, 0x7C)
    hi = len(raw) > 128 and struct.unpack_from("<H", raw, 0x80)[0] >= 4
    body = raw[:0x7C] + b"\0\0" + raw[0x7E:0x82]
    body += b"\0\0" + raw[0x84:] if hi else raw[0x82:]
    computed = chksum(iseed, body)
    if hi:
        stored |= struct.unpack_from("<H", raw, 0x82)[0] << 16
    else:
        computed &= 0xFFFF
    return stored, computed, iseed


def parse_inode(raw: bytes, number: int) -> _Inode:
    """The fields of one on-disk inode of at least 128 bytes."""
    mode, size_lo = struct.unpack_from("<HxxI", raw, 0)
    links, = struct.unpack_from("<H", raw, 0x1A)
    flags, = struct.unpack_from("<I", raw, 0x20)
    gen, = struct.unpack_from("<I", raw, 0x64)
    size_hi, = struct.unpack_from("<I", raw, 0x6C)
    return _Inode(number, mode, size_lo | size_hi << 32, links, flags, raw[0x28:0x64], gen, raw)


def _kind(mode: int) -> str | None:
    return _KINDS.get(mode & _S_IFMT)


_META_SIZE = 52
_DIR_GAP = 256 << 10  # largest gap read through between two pieces of a directory
_DIR_STRETCH = 8 << 20  # largest read of directory pieces


def _meta_bytes(raw: bytes) -> bytes:
    """The bytes of an inode that hold its FileMeta: 0x02 to 0x1A (uid, times,
    gid), the high uid and gid halves at 0x78, and the extra fields at 0x80 to
    0x98 (nanoseconds, epoch bits, creation time), zero filled past the inode."""
    return (raw[0x02:0x1A] + raw[0x78:0x7C] + raw[0x80:0x98]).ljust(_META_SIZE, b"\0")


def _time(seconds: int, extra: int | None) -> str | None:
    """An ext time: signed seconds, plus, when the inode has the extra field, two
    epoch bits that extend the seconds and 30 bits of nanoseconds."""
    if extra is None:
        return unix_time(seconds)
    seconds += (extra & 3) << 32
    ns = extra >> 2
    return unix_time(seconds, ns) if ns < 1_000_000_000 else unix_time(seconds)  # past 10^9 ns is invalid


def _meta(packed: bytes, mode: int) -> dict:
    """The FileMeta fields from `_meta_bytes`. An extra field counts only when
    i_extra_isize covers it."""
    uid, _, atime, ctime, mtime, _, gid, uid_hi, gid_hi = struct.unpack_from("<HIiiiiHHH", packed, 0)
    isize, _, ctime_x, mtime_x, atime_x, crtime, crtime_x = struct.unpack_from("<HHIIIiI", packed, 28)

    def extra(value: int, end: int) -> int | None:
        return value if isize >= end else None

    meta = {"mtime": _time(mtime, extra(mtime_x, 12)), "atime": _time(atime, extra(atime_x, 16)),
            "ctime": _time(ctime, extra(ctime_x, 8)), "mode": mode,
            "uid": uid | uid_hi << 16, "gid": gid | gid_hi << 16}
    if isize >= 20:
        meta["btime"] = _time(crtime, extra(crtime_x, 24))
    return meta


def _ibody_xattr(raw: bytes, index: int, name: bytes) -> bytes | None:
    """The value of the extended attribute (`index`, `name`) stored in the inode
    body after i_extra_isize, or None. CorruptData when an entry overruns the inode."""
    if len(raw) <= 128:
        return None
    base = 128 + struct.unpack_from("<H", raw, 0x80)[0]
    if base + 4 > len(raw) or struct.unpack_from("<I", raw, base)[0] != _XATTR_MAGIC:
        return None
    first = p = base + 4
    while p + 16 <= len(raw) and raw[p : p + 4] != b"\0\0\0\0":
        nlen, nidx, voff, vinum, vsize = struct.unpack_from("<BBHII", raw, p)
        if p + 16 + nlen > len(raw):
            raise CorruptData("ext inode extended attribute overruns the inode")
        if nidx == index and raw[p + 16 : p + 16 + nlen] == name and not vinum:
            if first + voff + vsize > len(raw):
                raise CorruptData("ext inode extended attribute value overruns the inode")
            return raw[first + voff : first + voff + vsize]
        p += (16 + nlen + 3) & ~3
    return None


def _inline(ino: _Inode) -> bytes:
    """The inline data of an inode with the inline_data flag: i_block, then the
    value of its system.data attribute."""
    return ino.block + (_ibody_xattr(ino.raw, _XATTR_SYSTEM, b"data") or b"")


def _small_data(ino: _Inode) -> bytes | None:
    """The data of an inode stored in the inode itself (inline data or a fast
    symbolic link), or None when the data is in blocks."""
    if ino.flags & _INLINE_DATA_FL:
        return _inline(ino)
    if ino.mode & _S_IFMT == _S_IFLNK and 0 < ino.size < 60:
        return ino.block[: ino.size]
    return None


def dirents(buf: bytes, filetype: bool, bs: int) -> Iterator[tuple[int, bytes]]:
    """(inode, name) of each used entry of one directory block or inline region.
    Entries with inode 0 (free space, htree index nodes, checksum tails) are skipped."""
    p, n = 0, len(buf)
    while p + 8 <= n:
        ino, rec_len = struct.unpack_from("<IH", buf, p)
        name_len = buf[p + 6] if filetype else struct.unpack_from("<H", buf, p + 6)[0]
        if bs >= 65536:
            rec_len = bs if rec_len in (0, 65535) else (rec_len & 65532) | (rec_len & 3) << 16
        if rec_len < 8 or rec_len % 4 or p + rec_len > n or 8 + name_len > rec_len:
            raise CorruptData(f"ext directory entry at offset {p} has a bad length ({rec_len})")
        if ino and name_len:
            yield ino, buf[p + 8 : p + 8 + name_len]
        p += rec_len


def _name(raw: bytes) -> str:
    # backslashreplace keeps invalid UTF-8 visible and JSON-safe.
    return raw.decode("utf-8", "backslashreplace")


class _Volume:
    """What mounting learns from the superblock. Group descriptor blocks are read
    when first needed and cached."""

    def __init__(self, parent: ByteSource, sb: bytes):
        self.parent = parent
        inodes, blocks_lo = struct.unpack_from("<II", sb, 0)
        first_data, log_bs = struct.unpack_from("<II", sb, 0x14)
        self.bs = bs = 1024 << log_bs
        self.bpg, = struct.unpack_from("<I", sb, 0x20)
        self.ipg, = struct.unpack_from("<I", sb, 0x28)
        rev, = struct.unpack_from("<I", sb, 0x4C)
        self.isize = struct.unpack_from("<H", sb, 0x58)[0] if rev else 128
        compat, incompat, ro = struct.unpack_from("<III", sb, 0x5C)
        if incompat & (_INCOMPAT_COMPRESSION | _INCOMPAT_JOURNAL_DEV | _INCOMPAT_DIRDATA):
            raise InvalidArchive(f"ext incompatible features {incompat:#x} include compression, "
                                 "an external journal device or dirdata, which deepfetch does not read")
        wide = bool(incompat & _INCOMPAT_64BIT)
        self.desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if wide else 32
        if wide and (self.desc_size < 64 or self.desc_size > bs or self.desc_size & (self.desc_size - 1)):
            raise InvalidArchive(f"ext group descriptor size {self.desc_size} is not valid")
        self.blocks = blocks_lo | (struct.unpack_from("<I", sb, 0x150)[0] << 32 if wide else 0)
        if first_data >= self.blocks:
            raise InvalidArchive(f"ext first data block {first_data} is past its {self.blocks} blocks")
        self.first_data = first_data
        self.ngroups = -(-(self.blocks - first_data) // self.bpg)
        if inodes != self.ngroups * self.ipg:
            raise InvalidArchive(f"ext inode count {inodes} is not {self.ngroups} groups of {self.ipg}")
        self.inodes = inodes
        self.dpb = bs // self.desc_size
        self.meta_bg = bool(incompat & _INCOMPAT_META_BG)
        self.first_meta_bg, = struct.unpack_from("<I", sb, 0x104)
        self.sparse = bool(ro & _RO_SPARSE_SUPER)
        self.backups = struct.unpack_from("<II", sb, 0x24C) if compat & _COMPAT_SPARSE_SUPER2 else None
        # With group descriptor checksums, unused inode table tails and uninit groups are skippable.
        self.csum = bool(ro & (_RO_GDT_CSUM | _RO_METADATA_CSUM))
        self.metadata_csum = bool(ro & _RO_METADATA_CSUM)
        self.uuid = sb[0x68:0x78]
        if incompat & _INCOMPAT_CSUM_SEED:
            self.seed, = struct.unpack_from("<I", sb, 0x270)
        else:
            self.seed = chksum(0xFFFFFFFF, self.uuid)
        # The kernel checks inode checksums only on Filesystems Linux created.
        self.inode_csum = self.metadata_csum and struct.unpack_from("<I", sb, 0x48)[0] == 0
        self.filetype = bool(incompat & _INCOMPAT_FILETYPE)
        self.recover = bool(compat & _COMPAT_HAS_JOURNAL and incompat & _INCOMPAT_RECOVER)
        self.journal_inum, = struct.unpack_from("<I", sb, 0xE0)
        self.replayed = False  # set when mount_ext reads through a replayed journal
        self._descs: OrderedDict[int, bytes] = OrderedDict()

    def check_super(self, sb: bytes) -> None:
        """With metadata_csum, check the superblock's checksum type and checksum."""
        if not self.metadata_csum:
            return
        if sb[0x175] != 1:
            raise CorruptData(f"ext superblock checksum type {sb[0x175]} is not CRC-32C")
        if chksum(0xFFFFFFFF, sb[:0x3FC]) != struct.unpack_from("<I", sb, 0x3FC)[0]:
            raise CorruptData("ext superblock checksum does not match")

    def _check_desc(self, desc: bytes, g: int) -> None:
        """Check one group descriptor's 16-bit checksum: the low half of a CRC-32C
        with metadata_csum, a CRC-16 with gdt_csum. CRC-32C covers the checksum
        field as zeros; CRC-16 skips it."""
        if self.metadata_csum:
            got = chksum(self.seed, struct.pack("<I", g) + desc[:0x1E] + b"\0\0" + desc[0x20:]) & 0xFFFF
        else:
            got = crc16(self.uuid + struct.pack("<I", g) + desc[:0x1E] + desc[0x20:])
        if got != struct.unpack_from("<H", desc, 0x1E)[0]:
            raise CorruptData(f"ext group {g} descriptor checksum does not match")

    def check_inode(self, ino: _Inode) -> _Inode:
        """With metadata_csum, check an inode's checksum and return it with its seed
        for extent block checks. An all-zero inode passes: it was never written."""
        if not self.inode_csum:
            return ino
        stored, computed, iseed = inode_checksum(self.seed, ino.number, ino.raw)
        if stored != computed and any(ino.raw):
            raise CorruptData(f"ext inode {ino.number} checksum does not match")
        return ino._replace(seed=iseed)

    def _has_super(self, g: int) -> bool:
        if g == 0:
            return True
        if self.backups is not None:
            return g in self.backups
        if not self.sparse or g == 1:
            return True
        for base in (3, 5, 7):
            n = base
            while n < g:
                n *= base
            if n == g:
                return True
        return False

    def desc_block(self, b: int) -> int:
        """The block holding group descriptor block `b`. With meta_bg, descriptor
        block b past s_first_meta_bg sits at the start of its meta group."""
        if not self.meta_bg or b < self.first_meta_bg:
            return self.first_data + 1 + b
        g = b * self.dpb
        return self.first_data + g * self.bpg + (1 if self._has_super(g) else 0)

    def _parse_desc(self, buf: bytes, off: int, g: int) -> tuple[int, int, int]:
        """(inode table block, flags, unused inodes) of the descriptor at `off`,
        after checking its checksum when the Filesystem has one."""
        if self.csum:
            self._check_desc(buf[off : off + self.desc_size], g)
        table, = struct.unpack_from("<I", buf, off + 8)
        flags, = struct.unpack_from("<H", buf, off + 0x12)
        unused, = struct.unpack_from("<H", buf, off + 0x1C)
        if self.desc_size >= 64:
            table |= struct.unpack_from("<I", buf, off + 0x28)[0] << 32
            unused |= struct.unpack_from("<H", buf, off + 0x32)[0] << 16
        if table + -(-self.ipg * self.isize // self.bs) > self.blocks or table == 0:
            raise CorruptData(f"ext group {g} inode table at block {table} is outside the Filesystem")
        return table, flags, unused

    async def group(self, g: int) -> tuple[int, int, int]:
        """(inode table block, flags, unused inodes) of group `g`: one read of its
        descriptor block, cached."""
        b = g // self.dpb
        buf = self._descs.get(b)
        if buf is None:
            p = self.desc_block(b)
            buf = await _read_exact(self.parent, p * self.bs, (p + 1) * self.bs)
            self._descs[b] = buf
            if len(self._descs) > _DESC_CACHE:
                self._descs.popitem(last=False)
        return self._parse_desc(buf, g % self.dpb * self.desc_size, g)

    async def groups(self, chunk_size: int) -> AsyncIterator[tuple[int, int, int, int]]:
        """(group, inode table block, flags, unused inodes) of every group, reading
        adjacent descriptor blocks together in reads of at most `chunk_size`."""
        nblocks = -(-self.ngroups // self.dpb)
        b = 0
        while b < nblocks:
            p, k = self.desc_block(b), 1
            while b + k < nblocks and (k + 1) * self.bs <= chunk_size and self.desc_block(b + k) == p + k:
                k += 1
            buf = await _read_exact(self.parent, p * self.bs, (p + k) * self.bs)
            for i in range(min(k * self.dpb, self.ngroups - b * self.dpb)):
                yield (b * self.dpb + i, *self._parse_desc(buf, i * self.desc_size, b * self.dpb + i))
            b += k

    async def tables(self, chunk_size: int) -> AsyncIterator[tuple[int, bytes]]:
        """(first inode number, bytes of consecutive inodes) covering the used part of
        every group's inode table, in inode order. Tables that follow each other on
        disk, as flex_bg places them, are read together in reads of at most `chunk_size`."""
        isize, ipg = self.isize, self.ipg
        step = max(chunk_size - chunk_size % isize, isize)
        run_off = run_first = run_len = 0

        async def flush() -> AsyncIterator[tuple[int, bytes]]:
            for s in range(0, run_len, step):
                n = min(step, run_len - s)
                yield run_first + s // isize, await _read_exact(self.parent, run_off + s, run_off + s + n)

        async for g, table, flags, unused in self.groups(chunk_size):
            used = ipg
            if self.csum:
                if unused > ipg:
                    raise CorruptData(f"ext group {g} has {unused} unused inodes of {ipg}")
                used = 0 if flags & _BG_INODE_UNINIT else ipg - unused
            if not used:
                continue
            off, first = table * self.bs, g * ipg + 1
            if run_len and run_off + run_len == off and run_first + run_len // isize == first:
                run_len += used * isize
                continue
            async for item in flush():
                yield item
            run_off, run_first, run_len = off, first, used * isize
        async for item in flush():
            yield item

    async def inode(self, number: int) -> _Inode | None:
        """Inode `number`, or None when its group's inode table is uninitialized."""
        if not 1 <= number <= self.inodes:
            raise MemberMismatch(f"ext inode {number} is outside the Filesystem's {self.inodes} inodes")
        g, i = divmod(number - 1, self.ipg)
        table, flags, unused = await self.group(g)
        if self.csum and (flags & _BG_INODE_UNINIT or i >= self.ipg - unused):
            return None
        off = table * self.bs + i * self.isize
        return parse_inode(await _read_exact(self.parent, off, off + self.isize), number)

    async def block(self, n: int, cache: OrderedDict[int, bytes], seed: int | None = None) -> bytes:
        """Block `n` of the Filesystem, through a small per-file cache. With an
        inode's checksum `seed`, the block is an extent tree block whose tail
        checksum is checked when it is read."""
        buf = cache.get(n)
        if buf is not None:
            cache.move_to_end(n)
            return buf
        if not 0 < n < self.blocks:
            raise CorruptData(f"ext metadata block {n} is outside the Filesystem")
        buf = await _read_exact(self.parent, n * self.bs, (n + 1) * self.bs)
        if seed is not None:
            tail = 12 + 12 * struct.unpack_from("<H", buf, 4)[0]
            if tail + 4 > len(buf) or chksum(seed, buf[:tail]) != struct.unpack_from("<I", buf, tail)[0]:
                raise CorruptData(f"ext extent block {n} checksum does not match")
        cache[n] = buf
        if len(cache) > _META_CACHE:
            cache.popitem(last=False)
        return buf

    def _check(self, pblk: int, n: int) -> None:
        if pblk + n > self.blocks:
            raise CorruptData(f"ext blocks {pblk} to {pblk + n} are outside the Filesystem")

    async def _extents(self, node: bytes, depth: int | None, lo: int, hi: int, cache: OrderedDict[int, bytes],
                       seed: int | None = None) -> AsyncIterator[tuple[int, int, int | None]]:
        """(logical block, count, physical block or None when uninitialized) of each
        extent under `node` that overlaps logical blocks [lo, hi), clipped to them.
        Reads only the index and leaf blocks whose ranges overlap, checking their
        tails with the inode's checksum `seed` when given."""
        magic, entries, most, d = struct.unpack_from("<HHHH", node, 0)
        if (magic != _EXTENT_MAGIC or entries > most or 12 + 12 * most > len(node) or d > _MAX_DEPTH
                or depth is not None and d != depth):
            raise CorruptData("ext extent tree node has a bad header")
        if d == 0:
            for i in range(entries):
                eb, elen, shi, slo = struct.unpack_from("<IHHI", node, 12 + 12 * i)
                n = elen - _INIT_MAX if elen > _INIT_MAX else elen
                s, e = max(eb, lo), min(eb + n, hi)
                if s >= e:
                    if eb >= hi:
                        return
                    continue
                pblk = slo | shi << 32
                self._check(pblk, n)
                yield s, e - s, None if elen > _INIT_MAX else pblk + s - eb
            return
        index = [struct.unpack_from("<IIH", node, 12 + 12 * i) for i in range(entries)]
        for i, (eb, leaf_lo, leaf_hi) in enumerate(index):
            nxt = index[i + 1][0] if i + 1 < entries else 1 << 48
            if nxt <= eb:
                raise CorruptData("ext extent index entries are out of order")
            if nxt <= lo:
                continue
            if eb >= hi:
                return
            child = await self.block(leaf_lo | leaf_hi << 32, cache, seed)
            async for run in self._extents(child, d - 1, max(lo, eb), min(hi, nxt), cache, seed):
                yield run

    async def _indirect(self, ptr: int, level: int, base: int, lo: int, hi: int,
                        cache: OrderedDict[int, bytes]) -> AsyncIterator[tuple[int, int, int | None]]:
        """Runs of the block map under indirect block `ptr` of `level` (1 single, 2
        double, 3 triple), which maps logical blocks from `base`, within [lo, hi)."""
        per = self.bs // 4
        span = per ** level
        s, e = max(lo, base), min(hi, base + span)
        if ptr == 0:
            yield s, e - s, None
            return
        ptrs = struct.unpack(f"<{per}I", await self.block(ptr, cache))
        sub = span // per
        first, last = (s - base) // sub, (e - 1 - base) // sub
        if level > 1:
            for i in range(first, last + 1):
                async for run in self._indirect(ptrs[i], level - 1, base + i * sub, s, e, cache):
                    yield run
            return
        rs, rn, rp = s, 0, None
        for i in range(first, last + 1):
            p = ptrs[i] or None
            if rn and (p is None and rp is None or p is not None and rp is not None and rp + rn == p):
                rn += 1
                continue
            if rn:
                yield rs, rn, rp
            rs, rn, rp = base + i, 1, p
        if rn:
            yield rs, rn, rp

    async def _blockmap(self, block: bytes, lo: int, hi: int,
                        cache: OrderedDict[int, bytes]) -> AsyncIterator[tuple[int, int, int | None]]:
        ptrs = struct.unpack("<15I", block)
        for n in range(lo, min(hi, 12)):
            yield n, 1, ptrs[n] or None
        base, per = 12, self.bs // 4
        for level, ptr in ((1, ptrs[12]), (2, ptrs[13]), (3, ptrs[14])):
            span = per ** level
            if lo < base + span and hi > base:
                async for run in self._indirect(ptr, level, base, lo, hi, cache):
                    yield run
            base += span
        if hi > base:
            yield max(lo, base), hi - max(lo, base), None

    async def pieces(self, ino: _Inode, start: int, end: int,
                     cache: OrderedDict[int, bytes]) -> AsyncIterator[tuple[int | None, int]]:
        """(disk offset or None for zeros, length) covering bytes [start, end) of an
        inode whose data is in blocks, merging pieces adjacent on disk."""
        bs = self.bs
        lo, hi = start // bs, -(-end // bs)
        if ino.flags & _EXTENTS_FL:
            runs = self._extents(ino.block, None, lo, hi, cache, ino.seed)
        else:
            runs = self._blockmap(ino.block, lo, hi, cache)
        pend_off: int | None = None
        pend_len, at = 0, lo

        def piece(lb: int, n: int, pb: int | None) -> tuple[int | None, int]:
            s, e = max(lb * bs, start), min((lb + n) * bs, end)
            return (None if pb is None else pb * bs + s - lb * bs), e - s

        async def gen() -> AsyncIterator[tuple[int | None, int]]:
            nonlocal at
            async for lb, n, pb in runs:
                if lb < at:
                    raise CorruptData(f"ext inode {ino.number}: block mappings overlap at block {lb}")
                if pb is not None:
                    self._check(pb, n)
                if lb > at:
                    yield piece(at, lb - at, None)
                yield piece(lb, n, pb)
                at = lb + n
            if at < hi:
                yield piece(at, hi - at, None)

        stream = gen()
        try:
            async for off, n in stream:
                if n <= 0:
                    continue
                if pend_len and (off is None and pend_off is None
                                 or off is not None and pend_off is not None and pend_off + pend_len == off):
                    pend_len += n
                    continue
                if pend_len:
                    yield pend_off, pend_len
                pend_off, pend_len = off, n
        finally:
            await _close(stream)
        if pend_len:
            yield pend_off, pend_len

    async def data(self, ino: _Inode, start: int, end: int,
                   cache: OrderedDict[int, bytes]) -> AsyncIterator[bytes]:
        """Bytes [start, end) of an inode's data: one parent read per piece of
        adjacent blocks, zeros for holes, uninitialized extents and anything past
        inline data."""
        small = _small_data(ino)
        if small is not None:
            chunk = small[start:end]
            if chunk:
                yield chunk
            for z in _zeros(end - max(start, min(end, len(small)))):
                yield z
            return
        pieces = self.pieces(ino, start, end, cache)
        try:
            async for off, n in pieces:
                if off is None:
                    for z in _zeros(n):
                        yield z
                    continue
                got = 0
                stream = self.parent.read(off, off + n)
                try:
                    async for chunk in stream:
                        got += len(chunk)
                        yield chunk
                finally:
                    await _close(stream)
                if got != n:
                    raise short_read(self.parent, off, off + n, got, "ext")
        finally:
            await _close(pieces)

    async def entries(self, ino: _Inode, cache: OrderedDict[int, bytes],
                      stretch: int = _DIR_STRETCH) -> AsyncIterator[tuple[int, bytes]]:
        """(inode, name) of each entry of a directory, `.` and `..` excluded. Reads
        the blocks linearly, so htree index blocks are skipped as free space."""
        if ino.flags & _INLINE_DATA_FL:
            # Inline: the parent's inode number, then entries in i_block, then in system.data.
            for region in (ino.block[4:], _ibody_xattr(ino.raw, _XATTR_SYSTEM, b"data") or b""):
                for child, name in dirents(region, self.filetype, self.bs):
                    yield child, name
            return
        bs = self.bs
        pieces = self.pieces(ino, 0, -(-ino.size // bs) * bs, cache)
        # A directory that grew over time has its blocks spread among file data.
        # Pieces that follow on in storage, with gaps under _DIR_GAP, are read in one
        # stretch of at most `stretch` bytes, then parsed in logical order.
        group: list[tuple[int, int]] = []
        lo = hi = 0
        step = max(stretch - stretch % bs, bs)
        try:
            async for whole_off, whole_n in pieces:
                if whole_off is None:
                    continue  # a hole or an uninitialized extent holds no entries
                for k in range(0, whole_n, step):  # a long piece is read `step` bytes at a time
                    off, n = whole_off + k, min(step, whole_n - k)
                    if group and lo <= off and off - hi < _DIR_GAP and off + n - lo <= stretch:
                        group.append((off, n))
                        hi = max(hi, off + n)
                        continue
                    if group:
                        for entry in self._group_entries(await _read_exact(self.parent, lo, hi), lo, group):
                            yield entry
                    group, lo, hi = [(off, n)], off, off + n
            if group:
                for entry in self._group_entries(await _read_exact(self.parent, lo, hi), lo, group):
                    yield entry
        finally:
            await _close(pieces)

    def _group_entries(self, buf: bytes, base: int, group: list[tuple[int, int]]) -> Iterator[tuple[int, bytes]]:
        """The entries of a group's directory blocks, `.` and `..` excluded, from
        `buf`, the stretch of storage that starts at `base`."""
        bs = self.bs
        for off, n in group:
            at = off - base
            for b in range(at, at + n - n % bs, bs):
                for child, name in dirents(buf[b : b + bs], self.filetype, bs):
                    if name not in (b".", b".."):
                        yield child, name


def _zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(n, len(_ZEROS))
        yield _ZEROS[:k]
        n -= k


async def mount_ext(parent: ByteSource, journal: bool | None = False) -> _Volume:
    """Read and check the superblock at byte 1024. `journal` None replays the
    journal when it needs recovery (a scan), True replays it and raises CorruptData
    when there is nothing to replay (a fetch whose Layer says `journal`), False
    reads the Filesystem as written back. `replayed` on the result says which."""
    sb = await _read_exact(parent, SB_OFFSET, SB_OFFSET + 1024)
    if not is_ext(sb):
        raise InvalidArchive("not an ext Filesystem: no valid superblock at offset 1024")
    vol = _Volume(parent, sb)
    vol.check_super(sb)
    if journal is False:
        return vol
    overlay = await _replay(vol)
    if overlay is None:
        if journal:
            raise CorruptData("the ext Layer says its journal was replayed, but the journal needs no recovery")
        return vol
    # Replay can rewrite the superblock and group descriptors: read them again.
    sb = await _read_exact(overlay, SB_OFFSET, SB_OFFSET + 1024)
    if not is_ext(sb):
        raise CorruptData("ext superblock is not valid after journal replay")
    vol = _Volume(overlay, sb)
    vol.check_super(sb)
    vol.replayed = True
    return vol


async def _replay(vol: _Volume) -> jbd2.Overlay | None:
    """The replayed view of `vol`, or None when its journal needs no recovery or
    its log holds no committed block. Reads the journal inode and the journal
    superblock, then, when `s_start` is set, the log (jbd2.replay_map)."""
    if not vol.recover:
        return None
    if not vol.journal_inum:
        raise CorruptData("ext superblock says the journal needs recovery but names no journal inode")
    jino = await vol.inode(vol.journal_inum)
    if jino is None or not jino.mode or jino.flags & _INLINE_DATA_FL:
        raise CorruptData(f"ext journal inode {vol.journal_inum} is not in use")
    bs, cache = vol.bs, OrderedDict()
    head = b"".join([c async for c in vol.data(jino, 0, 1024, cache)])
    js = jbd2.parse_super(head, bs)
    if not js.start:
        return None
    if js.maxlen * bs > jino.size:
        raise CorruptData(f"ext journal of {jino.size} bytes is shorter than its {js.maxlen} blocks")
    starts, offs = array("Q"), array("Q")  # journal byte offset and Filesystem byte offset of each run
    at = 0
    async for off, n in vol.pieces(jino, 0, js.maxlen * bs, cache):
        if off is None:
            raise CorruptData(f"ext journal inode {vol.journal_inum} has a hole")
        starts.append(at)
        offs.append(off)
        at += n

    def where(jb: int) -> tuple[int, int]:
        """(Filesystem byte offset of journal block `jb`, bytes left in its run)."""
        i = bisect_left(starts, jb * bs + 1) - 1
        end = starts[i + 1] if i + 1 < len(starts) else at
        return offs[i] + jb * bs - starts[i], end - jb * bs

    async def read(lo: int, hi: int) -> bytes:
        out = []
        while lo < hi:
            off, left = where(lo)
            n = min(left, (hi - lo) * bs)
            out.append(await _read_exact(vol.parent, off, off + n))
            lo += n // bs
        return b"".join(out)

    blocks = await jbd2.replay_map(js, read, vol.blocks)
    if not blocks:
        return None
    targets = array("Q", sorted(blocks))
    sources = array("Q", (where(blocks[t] >> 1)[0] | blocks[t] & 1 for t in targets))
    return jbd2.Overlay(vol.parent, bs, targets, sources)


class _Facts:
    """Compact facts of every in-use inode, in inode order: about 70 bytes each."""

    def __init__(self):
        self.numbers = array("I")
        self.sizes = array("Q")
        self.gens = array("I")
        self.meta = bytearray()  # _META_SIZE bytes per inode
        self.modes = array("H")

    def add(self, ino: _Inode) -> None:
        self.numbers.append(ino.number)
        self.sizes.append(ino.size)
        self.gens.append(ino.gen)
        self.meta += _meta_bytes(ino.raw)
        self.modes.append(ino.mode)

    def find(self, number: int) -> int | None:
        i = bisect_left(self.numbers, number)
        return i if i < len(self.numbers) and self.numbers[i] == number else None


async def scan_ext(parent: ByteSource, *, chunk_size: int = 8 << 20,
                   concurrency: int = 4) -> AsyncIterator[ExtRecord]:
    """Yield one ExtRecord per file, directory and symbolic link of the ext2, ext3
    or ext4 Filesystem in `parent` that a directory names, breadth first from the root.

    Step one reads the used part of every inode table in `chunk_size` reads and
    keeps about 70 bytes per in-use inode, plus the inode of each directory and
    symbolic link. Step two reads each directory, 4 × `concurrency` small ones ahead:
    directory reads are small, so latency, not bandwidth, bounds them.
    A file with several hard links is yielded once per name. Device nodes, pipes
    and sockets are not yielded, nor is the content of an encrypted directory,
    whose names are encrypted. When the journal needs recovery, the scan reads
    the replayed Filesystem and every record says `journal`."""
    vol = await mount_ext(parent, journal=None)
    stretch = min(chunk_size, _DIR_STRETCH)
    facts = _Facts()
    keep: dict[int, _Inode] = {}
    isize = vol.isize
    async for first, buf in vol.tables(chunk_size):
        for k in range(len(buf) // isize):
            off = k * isize
            mode, = struct.unpack_from("<H", buf, off)
            if not mode or not struct.unpack_from("<H", buf, off + 0x1A)[0] or _kind(mode) is None:
                continue
            ino = parse_inode(buf[off : off + isize], first + k)
            facts.add(ino)
            if mode & _S_IFMT != _S_IFREG:
                # Directories and links are read again in step two. Their inode is
                # kept whole only when the data is inline.
                keep[ino.number] = ino if ino.flags & _INLINE_DATA_FL else ino._replace(raw=b"")

    root = keep.get(ROOT)
    if root is None or root.mode & _S_IFMT != _S_IFDIR:
        raise CorruptData("ext root inode 2 is not an in-use directory")
    # A directory's blocks are read once: the sum of directory sizes cannot pass the volume's.
    budget = min(vol.blocks * vol.bs, parent.size or 1 << 62)

    async def listing(ino: _Inode) -> list[tuple[int, bytes]]:
        return [e async for e in vol.entries(ino, OrderedDict(), stretch)]

    pending: deque[tuple[_Inode, str]] = deque([(root, "")])
    ahead: deque[tuple[_Inode, str, asyncio.Future | None]] = deque()
    seen = {ROOT}
    try:
        while pending or ahead:
            while pending and len(ahead) < 4 * concurrency:
                ino, path = pending.popleft()
                budget -= ino.size
                if budget < 0:
                    raise CorruptData("ext directories are larger than the Filesystem")
                small = ino.size <= _PREFETCH_LIMIT and not ino.flags & _ENCRYPT_FL
                ahead.append((ino, path, asyncio.ensure_future(listing(ino)) if small else None))
            ino, path, task = ahead.popleft()
            if ino.flags & _ENCRYPT_FL:
                continue
            rows = await task if task is not None else vol.entries(ino, OrderedDict(), stretch)
            async for child, raw_name in _each(rows):
                i = facts.find(child)
                if i is None:
                    continue
                name = _name(raw_name)
                full = f"{path}/{name}" if path else name
                mode = facts.modes[i]
                kind = _kind(mode)
                link = None
                if kind == "dir":
                    sub = keep[child]
                    if child not in seen:
                        seen.add(child)
                        pending.append((sub, full))
                elif kind == "link":
                    link = await _link_target(vol, keep[child])
                yield ExtRecord(kind=kind, inode=child, gen=facts.gens[i], name=name,
                                size=0 if kind == "dir" else facts.sizes[i], path=full,
                                link=link, journal=vol.replayed,
                                **_meta(facts.meta[i * _META_SIZE : (i + 1) * _META_SIZE], mode))
    finally:
        tasks = [t for _, _, t in ahead if t is not None]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def _each(rows):
    """Iterate a list or an async iterator alike."""
    if isinstance(rows, list):
        for row in rows:
            yield row
        return
    try:
        async for row in rows:
            yield row
    finally:
        await _close(rows)


async def _link_target(vol: _Volume, ino: _Inode) -> str | None:
    """A symbolic link's target: from the inode, or one read of its block. None
    when the target is longer than a path can be."""
    if ino.size > _LINK_LIMIT:
        return None
    data = b"".join([c async for c in vol.data(ino, 0, ino.size, OrderedDict())])
    return _name(data)


class ExtContainer:
    """A mounted ext2, ext3 or ext4 Filesystem (ADR 0007). The first read through
    any file reads the superblock once; group descriptor blocks are cached as
    files need them. Files whose Layer says `journal` read a second, replayed
    view, mounted on their first read: the two views never share a cache."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._vols: dict[bool, _Volume] = {}
        self._lock = asyncio.Lock()

    async def volume(self, journal: bool = False) -> _Volume:
        async with self._lock:
            vol = self._vols.get(journal)
            if vol is None:
                vol = self._vols[journal] = await mount_ext(self._parent, journal=journal)
            return vol

    def open(self, layer: ExtLayer) -> ExtFile:
        """A ByteSource over the file's data. An encrypted file raises
        EncryptedMember on the first read, before any data is read."""
        return ExtFile(self, layer, stored=False)

    def open_stored(self, layer: ExtLayer) -> ExtFile:
        """The file's blocks as stored, encrypted ones included."""
        return ExtFile(self, layer, stored=True)


class ExtFile:
    """The bytes of one ext file or symbolic link (storage.base.ByteSource).

    The first read loads the inode (one parent read, plus one for its group
    descriptor block when not cached) and checks its checksum, that it is in use
    and that its generation and size match the Layer. Each read then reads only the blocks
    covering the range, plus the extent or indirect blocks that map them."""

    def __init__(self, container: ExtContainer, layer: ExtLayer, stored: bool):
        self._container = container
        self._layer = layer
        self._stored = stored
        self._inode: _Inode | None = None
        self._cache: OrderedDict[int, bytes] = OrderedDict()
        self.size = layer.size
        self.seekable = container._parent.seekable

    async def _load(self, vol: _Volume) -> _Inode:
        layer = self._layer
        ino = await vol.inode(layer.inode)
        if ino is not None:
            ino = vol.check_inode(ino)
        if ino is None or not ino.mode or not ino.links or _kind(ino.mode) is None:
            raise MemberMismatch(f"ext inode {layer.inode} is not an in-use file ({layer.name!r})")
        if ino.gen != layer.gen:
            raise MemberMismatch(f"ext inode {layer.inode} has generation {ino.gen}, not {layer.gen} "
                                 f"({layer.name!r})")
        size = 0 if _kind(ino.mode) == "dir" else ino.size
        if size != layer.size:
            raise MemberMismatch(f"ext file {layer.name!r} holds {size} bytes, the Layer says {layer.size}")
        if size > _MAX_FILE_BLOCKS * vol.bs:
            # Holes read as zeros, so a hostile size would stream zeros without end.
            raise CorruptData(f"ext file {layer.name!r} claims {size} bytes, past the largest ext file")
        if ino.flags & _ENCRYPT_FL and not self._stored:
            raise EncryptedMember(f"ext file {layer.name!r} is encrypted (fscrypt)", password_helps=False)
        return ino

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` and `discard_limit`
        are not used: a file's blocks are read directly."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        vol = await self._container.volume(self._layer.journal)
        if self._inode is None:
            self._inode = await self._load(vol)
        end = min(end, self.size)
        if start >= end:
            return
        stream = vol.data(self._inode, start, end, self._cache)
        try:
            async for chunk in stream:
                yield chunk
        finally:
            await _close(stream)
