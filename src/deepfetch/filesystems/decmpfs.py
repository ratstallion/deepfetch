"""decmpfs: the file compression of APFS and HFS+.

A compressed file has the BSD flag UF_COMPRESSED and an extended attribute
`com.apple.decmpfs`: a 16-byte little-endian header (magic `cmpf`, type,
decoded size), then for the attribute types the compressed bytes. The resource
fork types keep the bytes in the file's resource fork instead, in chunks that
each decode to 64 KiB, behind a table of chunk offsets. Apple documents only
type 1. The rest follow libfshfs's format document and apfs-fuse's
Decmpfs.cpp, which agree.

| Type | Codec | Bytes in |
| --- | --- | --- |
| 1, 9 | none | the attribute |
| 3, 4 | zlib | the attribute, the resource fork |
| 5 | none, all zeros | nowhere |
| 7, 8 | LZVN | the attribute, the resource fork |
| 10 | none | the resource fork |
| 11, 12 | LZFSE | the attribute, the resource fork |
| 13, 14 | LZBITMAP | the attribute, the resource fork |

A chunk or attribute payload whose first byte is the type's marker holds the
bytes stored after that byte. `decmpfs_read` reads only the table entries and
chunks a range covers, as `wof.wof_read` does.
"""

from __future__ import annotations

import contextlib
import struct
import zlib
from typing import AsyncIterator, Awaitable, Callable, NamedTuple

from .. import readahead
from ..codecs import applelz, native
from ..errors import CorruptData, InvalidArchive, UnsupportedCompressionMethod

XATTR = "com.apple.decmpfs"
RESOURCE_FORK = "com.apple.ResourceFork"
UF_COMPRESSED = 0x20  # the BSD flag of a compressed file
_MAGIC = 0x636D7066  # "cmpf", little-endian
_CHUNK = 1 << 16
_BATCH = 1 << 20  # zero bytes per piece of an all-zeros file
_TABLE_SPAN = 1 << 16  # most chunks whose table entries one read takes: 512 KiB of entries at most
_DATALESS = (0x80000001, 0x80000002)
_ZLIB_BASE = 0x100  # where Apple puts a zlib resource fork's data
_AHEAD = 1 << 16  # the most a zlib fork's first read takes to cover its table entries  # the bytes live off the disk, in iCloud or a file provider

_IN_FORK = {4: "zlib", 8: "LZVN", 10: "none", 12: "LZFSE", 14: "LZBITMAP"}
_IN_ATTR = {1: "none", 3: "zlib", 5: "zeros", 7: "LZVN", 9: "none", 11: "LZFSE", 13: "LZBITMAP"}


class Decmpfs(NamedTuple):
    """A parsed `com.apple.decmpfs` attribute: its `type`, the decoded `size`, and
    `inline`, the bytes after the 16-byte header."""

    type: int
    size: int
    inline: bytes

    @property
    def in_fork(self) -> bool:
        """True when the compressed bytes are in the resource fork."""
        return self.type in _IN_FORK


def parse(value: bytes) -> Decmpfs:
    """The decmpfs attribute `value`. InvalidArchive for a short value or a bad magic,
    UnsupportedCompressionMethod for a dataless file or an unknown type, so a scan
    can still list the file and its fetch raises."""
    if len(value) < 16:
        raise InvalidArchive(f"decmpfs attribute of {len(value)} bytes is shorter than its 16-byte header")
    magic, kind, size = struct.unpack_from("<IIQ", value)
    if magic != _MAGIC:
        raise InvalidArchive(f"decmpfs attribute has magic {magic:#x}, not 'cmpf'")
    return Decmpfs(kind, size, bytes(value[16:]))


def check(info: Decmpfs) -> None:
    """UnsupportedCompressionMethod when deepfetch cannot decode `info`'s type: a
    dataless file, whose bytes are not on the disk, or an unknown type."""
    if info.type in _DATALESS:
        raise UnsupportedCompressionMethod(info.type, "decmpfs dataless file: its bytes are not on the disk")
    if info.type not in _IN_FORK and info.type not in _IN_ATTR:
        raise UnsupportedCompressionMethod(info.type, "decmpfs")


def _decode(kind: str, src: bytes, size: int) -> bytes:
    """`src` decoded with `kind` to exactly `size` bytes, or CorruptData. A stored
    chunk is already handled by the caller."""
    if kind == "zlib":
        d = zlib.decompressobj()
        try:
            out = d.decompress(src, size + 1)
        except zlib.error as e:
            raise CorruptData(f"decmpfs zlib: {e}") from None
    elif kind == "LZVN":
        out = applelz.lzvn_decompress(src, size)
    elif kind == "LZFSE":
        out = applelz.lzfse_decompress(src, size)
    else:
        out = applelz.lzbitmap_decompress(src, size)
    if len(out) != size:
        raise CorruptData(f"decmpfs {kind} decoded {len(out)} bytes where {size} were expected")
    return out


def _stored(kind: str, src: bytes) -> bool:
    """True when `src`, a chunk or an attribute payload, holds its bytes stored
    after a marker byte rather than encoded with `kind`."""
    if not src:
        return False
    if kind == "zlib":
        return src[0] & 0x0F == 0x0F  # a zlib stream's first byte has 8 in its low 4 bits
    if kind == "LZVN":
        return src[0] == 0x06  # LZVN's end-of-stream opcode
    return src[0] == 0xFF  # LZFSE and LZBITMAP


def _chunk(kind: str, src: bytes, size: int, what: str) -> bytes:
    """`src`, a chunk or attribute payload, decoded to exactly `size` bytes. Type 9
    and 10 payloads are always a 0xCC byte, then the bytes."""
    if kind == "none" or _stored(kind, src):
        if len(src) != size + 1:
            raise CorruptData(f"decmpfs {what}: {max(len(src) - 1, 0)} stored bytes where {size} were expected")
        return src[1:]
    return _decode(kind, src, size)


def read_inline(info: Decmpfs) -> bytes:
    """The decoded bytes of an attribute type: the whole file, at most a few KiB."""
    check(info)
    kind = _IN_ATTR[info.type]
    if kind == "zeros":
        return bytes(info.size)
    if info.type == 1:
        if len(info.inline) < info.size:
            raise CorruptData(f"decmpfs type 1 holds {len(info.inline)} bytes, the header says {info.size}")
        return info.inline[: info.size]
    if info.size == 0:
        return b""
    return _chunk(kind, info.inline, info.size, f"type {info.type} attribute")


async def _gather(read: Callable[[int, int], AsyncIterator[bytes]], start: int, end: int) -> bytes:
    buf = bytearray()
    async for chunk in read(start, end):
        buf += chunk
    if len(buf) != end - start:
        raise InvalidArchive(f"decmpfs: the resource fork ends at {start + len(buf)}, before the {end} its size names")
    return bytes(buf)


async def decmpfs_read(info: Decmpfs, fork: Callable[[int, int], AsyncIterator[bytes]] | None, fork_size: int,
                       start: int, end: int) -> AsyncIterator[bytes]:
    """Yield [start, end) of a decmpfs file, 0 <= start < end <= info.size. For a
    resource fork type, `fork(s, e)` yields bytes [s, e) of the resource fork,
    which holds `fork_size` bytes. The table entries of up to _TABLE_SPAN chunks
    come in one read, then their chunks in batches of up to readahead.BATCH decoded
    bytes, readahead.DEPTH batches in flight. A zlib fork's header and chunk count
    come in the first table read when the data sits where Apple puts it."""
    check(info)
    if info.type == 5:  # all zeros, perhaps far more than fit in memory at once
        for s in range(start, end, _BATCH):
            yield bytes(min(_BATCH, end - s))
        return
    if not info.in_fork:
        yield read_inline(info)[start:end]
        return
    if fork is None:
        raise InvalidArchive(f"decmpfs type {info.type} file has no resource fork")
    kind = _IN_FORK[info.type]
    count = -(-info.size // _CHUNK)
    accelerated = kind == "zlib" or (kind in ("LZFSE", "LZVN") and native.has_lzfse())
    per = max(1, readahead.BATCH // _CHUNK)
    i, last = start // _CHUNK, (end - 1) // _CHUNK
    ahead = b""  # bytes [0, len(ahead)) of the fork, read once for a zlib fork

    async def table(a: int, b: int) -> bytes:
        return ahead[a:b] if b <= len(ahead) else await _gather(fork, a, b)

    if info.type == 4:
        # A resource fork header (big-endian data offset), then at that offset a
        # 4-byte length, a chunk count, and (offset, size) pairs counted from after
        # the length. Apple puts the data at 0x100, so one read from 0 usually
        # holds the header, the count and this call's first table entries.
        if fork_size < 16:
            raise CorruptData(f"decmpfs zlib resource fork of {fork_size} bytes is shorter than its header")
        want = _ZLIB_BASE + 8 + 8 * min(last + 1, i + _TABLE_SPAN)
        ahead = await _gather(fork, 0, min(fork_size, want if want <= _AHEAD else 16))
        base = struct.unpack_from(">I", ahead)[0] + 4
        if base + 4 > fork_size:
            raise CorruptData(f"decmpfs zlib resource fork data at {base} is past its {fork_size} bytes")
        stored = struct.unpack("<I", await table(base, base + 4))[0]
        if stored != count:
            raise CorruptData(f"decmpfs zlib resource fork lists {stored} chunks for {info.size} bytes")

    def plain(spans: list[tuple[int, int]], i: int, data: bytes, lo: int):
        for k, (s, e) in enumerate(spans):
            n = i + k
            yield _chunk(kind, data[s - lo : e - lo], min(_CHUNK, info.size - n * _CHUNK),
                         f"type {info.type} chunk {n}")

    while i <= last:
        t = min(last + 1, i + _TABLE_SPAN)  # this table read covers chunks [i, t)
        # The table entries this read needs must lie inside the fork.
        table_end = base + 4 + 8 * t if info.type == 4 else 4 * (t + 1)
        if table_end > fork_size:
            raise CorruptData(f"decmpfs chunk table ends at {table_end}, past its {fork_size}-byte resource fork")
        if info.type == 4:
            raw = await table(base + 4 + 8 * i, base + 4 + 8 * t)
            pairs = struct.unpack(f"<{2 * (t - i)}I", raw)
            spans = [(base + pairs[2 * k], base + pairs[2 * k] + pairs[2 * k + 1]) for k in range(t - i)]
        else:
            raw = await _gather(fork, 4 * i, 4 * (t + 1))
            offs = struct.unpack(f"<{t - i + 1}I", raw)
            spans = [(offs[k], offs[k + 1]) for k in range(t - i)]
        for k, (s, e) in enumerate(spans):
            if not 0 <= s <= e <= fork_size or e - s > _CHUNK + 1:
                raise CorruptData(f"decmpfs chunk {i + k} spans [{s}, {e}) of a {fork_size}-byte resource fork")
        batches = [(b, min(t, b + per)) for b in range(i, t, per)]

        def load(batch: tuple[int, int], spans=spans, i=i) -> Awaitable[tuple[bytes, int]]:
            return _batch(fork, spans[batch[0] - i : batch[1] - i], batch[0])

        async with contextlib.aclosing(readahead.ahead(batches, load)) as loaded:
            async for (b, e), (data, lo) in loaded:
                sub = spans[b - i : e - i]
                chunks = await readahead.decoded(plain(sub, b, data, lo), (e - b) * _CHUNK, accelerated)
                for n, out in enumerate(chunks, b):
                    base_out = n * _CHUNK
                    yield out[max(start, base_out) - base_out : min(end, base_out + len(out)) - base_out]
        i = t


async def _batch(fork: Callable[[int, int], AsyncIterator[bytes]], spans: list[tuple[int, int]],
                 i: int) -> tuple[bytes, int]:
    """The stored bytes of chunks i to i + len(spans) - 1 in one read of the fork, and
    the fork offset they start at. CorruptData when the chunks spread over more of
    the fork than they could fill, which would make one read far too large."""
    lo, hi = min(s for s, _ in spans), max(e for _, e in spans)
    if hi - lo > len(spans) * (_CHUNK + 1):
        raise CorruptData(f"decmpfs chunks {i} to {i + len(spans) - 1} spread over {hi - lo} bytes of the resource fork")
    return await _gather(fork, lo, hi), lo
