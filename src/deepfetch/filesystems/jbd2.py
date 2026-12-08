"""jbd2 journal replay in memory, for the ext Filesystem reader.

`parse_super` reads a journal superblock. `replay_map` walks the log from
`s_start` as jbd2 recovery does and returns which journal block holds the
newest committed copy of each Filesystem block. `Overlay` is a ByteSource that
reads the Filesystem with those copies in place of the blocks they replace
("Decide how 1.5 reads disk chains, logs, journals and DMG").

The walk is one pass. It keeps the blocks of each transaction and its revoke
records until the commit block, then applies them: a revoke drops every copy
of the block from the same or an earlier transaction, and a later copy wins.
With journal checksums (csum v2 or v3), a descriptor, revoke or commit block
or a logged block that fails its checksum ends the log before its transaction.
The v1 checksum (compat `checksum`) and fast commits are not read.
"""

from __future__ import annotations

import struct
from array import array
from bisect import bisect_left
from typing import AsyncIterator, Awaitable, Callable, NamedTuple

from ..codecs.crc32c import crc32c
from ..errors import CorruptData, InvalidArchive
from ..source import aclose, read_exact, short_read

MAGIC = 0xC03B3998
_MAGIC_BYTES = struct.pack(">I", MAGIC)
_DESCRIPTOR, _COMMIT, _SUPER_V1, _SUPER_V2, _REVOKE = 1, 2, 3, 4, 5
_FLAG_ESCAPE, _FLAG_SAME_UUID, _FLAG_LAST_TAG = 0x1, 0x2, 0x8
_INCOMPAT_64BIT, _CSUM_V2, _CSUM_V3, _FAST_COMMIT = 0x2, 0x8, 0x10, 0x20
_INCOMPAT_KNOWN = 0x1F  # revoke, 64bit, async_commit, csum v2, csum v3
_CRC32C = 4  # s_checksum_type for csum v2 and v3
MAX_LOG = 1 << 20  # the most log blocks a walk reads: a 1 GiB journal of 4 KiB blocks, 4 times over
_WINDOW = 1 << 20  # bytes of the log read at a time


def chksum(seed: int, data: bytes) -> int:
    """CRC-32C continued from `seed` without the final inversion, as the kernel's
    jbd2_chksum and ext4_chksum compute it."""
    return crc32c(data, seed ^ 0xFFFFFFFF) ^ 0xFFFFFFFF


class JournalSuper(NamedTuple):
    """The fields of a journal superblock that replay needs. `seed` is the
    checksum seed, or None when the journal has no csum v2 or v3."""

    bs: int
    maxlen: int
    first: int
    sequence: int
    start: int
    incompat: int
    seed: int | None


def parse_super(buf: bytes, fs_bs: int) -> JournalSuper:
    """The journal superblock in the first 1024 bytes of `buf`. CorruptData when
    it is not one or does not fit the Filesystem; InvalidArchive for features
    deepfetch does not replay."""
    magic, kind = struct.unpack_from(">II", buf, 0)
    if magic != MAGIC or kind not in (_SUPER_V1, _SUPER_V2):
        raise CorruptData("ext journal superblock has a bad magic number")
    bs, maxlen, first, sequence, start = struct.unpack_from(">5I", buf, 12)
    incompat = struct.unpack_from(">I", buf, 0x28)[0] if kind == _SUPER_V2 else 0
    if bs != fs_bs:
        raise CorruptData(f"ext journal block size {bs} is not the Filesystem's {fs_bs}")
    if not 1 <= first < maxlen or start and not first <= start < maxlen:
        raise CorruptData(f"ext journal log bounds are not valid (first {first}, start {start}, length {maxlen})")
    if incompat & _FAST_COMMIT:
        raise InvalidArchive("ext journal uses fast commits, which deepfetch does not replay")
    if incompat & ~_INCOMPAT_KNOWN:
        raise InvalidArchive(f"ext journal incompatible features {incompat:#x} are not known to deepfetch")
    seed = None
    if incompat & (_CSUM_V2 | _CSUM_V3):
        if buf[0x50] != _CRC32C:
            raise CorruptData(f"ext journal checksum type {buf[0x50]} is not CRC-32C")
        want, = struct.unpack_from(">I", buf, 0xFC)
        if chksum(0xFFFFFFFF, buf[:0xFC] + bytes(4) + buf[0x100:1024]) != want:
            raise CorruptData("ext journal superblock checksum does not match")
        seed = chksum(0xFFFFFFFF, buf[0x30:0x40])
    return JournalSuper(bs, maxlen, first, sequence, start, incompat, seed)


def _tail_ok(buf: bytes, seed: int) -> bool:
    """Whether a descriptor or revoke block's tail checksum matches."""
    return chksum(seed, buf[:-4] + bytes(4)) == struct.unpack_from(">I", buf, len(buf) - 4)[0]


def _commit_ok(buf: bytes, seed: int) -> bool:
    return chksum(seed, buf[:16] + bytes(4) + buf[20:]) == struct.unpack_from(">I", buf, 16)[0]


def _tags(buf: bytes, js: JournalSuper) -> list[tuple[int, int, int]]:
    """(Filesystem block, flags, checksum) of each tag of a descriptor block. Tags
    are 16 bytes with csum v3; otherwise 8, plus 4 with 64bit and 2 with csum v2."""
    wide = js.incompat & _INCOMPAT_64BIT
    v3 = js.incompat & _CSUM_V3
    size = 16 if v3 else 8 + (4 if wide else 0) + (2 if js.incompat & _CSUM_V2 else 0)
    limit = js.bs - (4 if js.seed is not None else 0)
    out = []
    p = 12
    while p + size <= limit:
        if v3:
            block, flags, hi, csum = struct.unpack_from(">IIII", buf, p)
        else:
            block, csum, flags = struct.unpack_from(">IHH", buf, p)
            hi = struct.unpack_from(">I", buf, p + 8)[0] if wide else 0
        if wide:
            block |= hi << 32
        out.append((block, flags, csum))
        p += size if flags & _FLAG_SAME_UUID else size + 16
        if flags & _FLAG_LAST_TAG:
            break
    return out


async def replay_map(js: JournalSuper, read: Callable[[int, int], Awaitable[bytes]],
                     fs_blocks: int) -> dict[int, int]:
    """Filesystem block to (journal block << 1 | escaped) for the newest committed,
    unrevoked copy of each block in the log. `read(lo, hi)` returns journal blocks
    [lo, hi), never past the end of the log. The walk ends at the first block that
    is not the next one of the log, at a failed checksum, or after one lap of the
    journal. InvalidArchive past MAX_LOG blocks; CorruptData for a tag naming a
    block outside the Filesystem or a revoke block that overruns itself."""
    bs, first, last, seed = js.bs, js.first, js.maxlen, js.seed
    lap = last - first
    v3 = js.incompat & _CSUM_V3
    rec = 8 if js.incompat & _INCOMPAT_64BIT else 4
    lo = hi = 0
    window = b""

    async def block(b: int) -> bytes:
        nonlocal lo, hi, window
        if not lo <= b < hi:
            lo, hi = b, min(last, b + max(1, _WINDOW // bs))
            window = await read(lo, hi)
        return window[(b - lo) * bs : (b - lo + 1) * bs]

    overlay: dict[int, int] = {}
    pending: dict[int, int] = {}
    revoked: set[int] = set()
    at, tid, seen = js.start, js.sequence, 0

    def step() -> int:
        nonlocal at, seen
        b = at
        at = at + 1 if at + 1 < last else first
        seen += 1
        if seen > MAX_LOG:
            raise InvalidArchive(f"ext journal log is longer than {MAX_LOG} blocks, which deepfetch does not replay")
        return b

    while seen < lap:
        buf = await block(step())
        magic, kind, seq = struct.unpack_from(">III", buf, 0)
        if magic != MAGIC or seq != tid:
            break
        if kind == _DESCRIPTOR:
            if seed is not None and not _tail_ok(buf, seed):
                break
            ok = True
            for target, flags, csum in _tags(buf, js):
                if seen >= lap:
                    ok = False
                    break
                b = step()
                if seed is not None:
                    got = chksum(chksum(seed, struct.pack(">I", seq)), await block(b))
                    if (got if v3 else got & 0xFFFF) != csum:
                        ok = False
                        break
                if target >= fs_blocks:
                    raise CorruptData(f"ext journal logs block {target}, outside the Filesystem's {fs_blocks}")
                pending[target] = b << 1 | (flags & _FLAG_ESCAPE)
            if not ok:
                break
        elif kind == _REVOKE:
            if seed is not None and not _tail_ok(buf, seed):
                break
            count, = struct.unpack_from(">I", buf, 12)
            if count > bs - (4 if seed is not None else 0):
                raise CorruptData(f"ext journal revoke block holds {count} bytes, more than fit")
            fmt = ">Q" if rec == 8 else ">I"
            for p in range(16, count - rec + 1, rec):
                revoked.add(struct.unpack_from(fmt, buf, p)[0])
        elif kind == _COMMIT:
            if seed is not None and not _commit_ok(buf, seed):
                break
            for target in revoked:
                overlay.pop(target, None)
                pending.pop(target, None)
            overlay.update(pending)
            pending, revoked = {}, set()
            tid = (tid + 1) & 0xFFFFFFFF
        else:
            break
    return overlay


class Overlay:
    """A ByteSource over the Filesystem in `parent` with replayed blocks in place:
    block `targets[i]` reads from parent byte `sources[i] & ~1`, and bit 0 set
    means the copy was escaped, so its first 4 bytes are the jbd2 magic number.
    `targets` is sorted. Other bytes read through to `parent`."""

    def __init__(self, parent, bs: int, targets: array, sources: array):
        self.parent = parent
        self.bs = bs
        self.targets = targets
        self.sources = sources
        self.size = parent.size
        self.seekable = parent.seekable

    @property
    def known_size(self):
        return getattr(self.parent, "known_size", self.parent.size)

    async def _through(self, start: int, end: int) -> AsyncIterator[bytes]:
        got = 0
        stream = self.parent.read(start, end)
        try:
            async for chunk in stream:
                got += len(chunk)
                yield chunk
        finally:
            await aclose(stream)
        if got != end - start:
            raise short_read(self.parent, start, end, got, "ext")

    async def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). Adjacent replayed blocks
        whose copies are adjacent in the journal are read together."""
        if self.size is not None:
            end = min(end, self.size)
        bs, targets, sources = self.bs, self.targets, self.sources
        i = bisect_left(targets, start // bs)
        pos = start
        while pos < end:
            if i >= len(targets) or targets[i] * bs >= end:
                async for chunk in self._through(pos, end):
                    yield chunk
                return
            t0 = targets[i]
            if pos < t0 * bs:
                async for chunk in self._through(pos, t0 * bs):
                    yield chunk
                pos = t0 * bs
            j = i + 1
            while (j < len(targets) and targets[j] == t0 + j - i and targets[j] * bs < end
                   and sources[j] & ~1 == (sources[i] & ~1) + (j - i) * bs):
                j += 1
            off = sources[i] & ~1
            buf = bytearray(await read_exact(self.parent, off, off + (j - i) * bs, "ext journal"))
            for k in range(i, j):
                if sources[k] & 1:
                    buf[(k - i) * bs : (k - i) * bs + 4] = _MAGIC_BYTES
            stop = min(end, (t0 + j - i) * bs)
            yield bytes(buf[pos - t0 * bs : stop - t0 * bs])
            pos, i = stop, j
