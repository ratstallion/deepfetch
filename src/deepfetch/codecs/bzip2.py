"""bzip2 restart points: decode a bzip2 file from any block, not only from its start.

A bzip2 block decodes with no state from the blocks before it, but blocks are not
byte-aligned and nothing records where they start. A block starts with the 48-bit
magic 0x314159265359 at any bit offset, and a stream ends with the 48-bit magic
0x177245385090. Both can also turn up by chance in compressed bits, so a magic found
in the bits is only a candidate until the block it ends decodes.

A block in bits [a, b) decodes on its own as a one-block stream: a stream header,
the block's bits, the end-of-stream magic and the block's CRC, which is a one-block
stream's combined CRC. bz2 checks the block CRC as it decodes that.

`Indexing` is the scan side: the decoded bytes of a tar.bz2 for scan_tar, decoded
several blocks at a time in worker threads, with the Restart of each block for
`restart_at`. `RestartDecoder` is the fetch side: a decoder that starts at a
Restart. Both walk the stored bits with `_Walk`.
"""

from __future__ import annotations

import asyncio
import bisect
import bz2
import collections
import os
from typing import AsyncIterator

from ..errors import CorruptData
from ..models import Restart

BLOCK_MAGIC = 0x314159265359
EOS_MAGIC = 0x177245385090
_MASK48 = (1 << 48) - 1

# Each magic at each of the 8 bit shifts: (shift, needle, where the needle starts in
# the 7-byte window that holds the magic). The needle is the bytes the magic fills
# whole: 6 at shift 0, else the 5 after the first.
_NEEDLES = [
    (s, (m << (8 - s)).to_bytes(7, "big")[(1 if s else 0):6], 1 if s else 0)
    for m in (BLOCK_MAGIC, EOS_MAGIC) for s in range(8)
]
_MAGICS = (BLOCK_MAGIC, EOS_MAGIC)

# The most stored bits a block of level L takes: L * 100,000 bytes go into the
# block, and its Huffman codes average under 10 bits per byte. Twice the input, plus
# 64 KiB for its tables, is far past any real block, so a block that needs more has
# no true end: the bits are corrupt.
def _max_block_bits(level: int) -> int:
    return level * 100_000 * 16 + (64 << 13)


# Most decoded bytes a worker thread returns from one block before the scan yields
# them, and the most later decode calls return each.
_CAP = 4 << 20
_PIECE = 1 << 20

# Blocks the scan decodes at once, each in a worker thread: one per core, up to 16.
AHEAD = max(2, min(16, os.cpu_count() or 2))


class _Block:
    """A proposed block: bits [start, end) of the stored bytes, `end` being the next
    magic found. `raw` holds the bytes that cover those bits: the block's first bit is
    bit start % 8 of raw[0]. `stream` may be called once: it masks `raw` in place."""

    __slots__ = ("start", "end", "level", "crc", "raw")

    def __init__(self, start: int, end: int, level: int, crc: int, raw: bytearray):
        self.start, self.end, self.level, self.crc, self.raw = start, end, level, crc, raw

    def stream(self) -> bytes:
        """The block as a one-block bzip2 stream: header, block bits, end-of-stream
        magic and the block CRC, padded to a byte. Shifts the bits in one pass."""
        raw = self.raw
        r = self.start % 8
        n = self.end - self.start
        extra = len(raw) * 8 - r - n  # bits after the block in the last byte
        raw[0] &= 0xFF >> r  # drop the bits before and after the block
        raw[-1] &= 0xFF << extra & 0xFF
        pad = -(n + 80) % 8
        x = int.from_bytes(raw, "big") << (80 + pad - extra)
        x |= ((EOS_MAGIC << 32) | self.crc) << pad
        return b"BZh%d" % self.level + x.to_bytes((n + 80 + pad) // 8, "big")


# Tokens _Walk.propose returns besides a _Block.
_DONE = ("done",)


class _Walk:
    """Walks the stored bits of bzip2 streams from a known point and proposes their
    parts in order: ("stream", level) at a stream header, a _Block, ("end", crc) at an
    end-of-stream marker, _DONE at the end of the bytes after a stream, or
    ("error", message). Feed stored bytes with `feed` and `end`.

    A block ends at the next candidate magic, which may be false. A proposal past an
    unconfirmed block is a guess, so an error is a token, not an exception: it counts
    only once every block before it decodes. `reject` drops a false end and walks again
    from that block; `trim` drops the bytes before a confirmed point."""

    def __init__(self, bit: int, *, header: bool):
        self._buf = bytearray()
        self._base = 0  # the stored byte that _buf[0] holds, counted from the first byte fed
        self._searched = 0  # windows that start before this byte are searched
        self._cands: list[int] = []  # bit positions of candidate magics, ascending
        self._rejected: set[int] = set()
        self.pos = bit  # where the next proposal starts
        self._header = header  # a stream header is due at pos
        self._level = 9
        self._ended = False

    def feed(self, data: bytes) -> None:
        self._buf += data
        self._search()

    def end(self) -> None:
        """No more stored bytes."""
        self._ended = True

    def _search(self) -> None:
        """Find candidate magics in the windows not yet searched: each fully inside _buf."""
        buf, base = self._buf, self._base
        frm = max(self._searched - base, 0)
        last = len(buf) - 7  # the last window start with all 7 bytes present
        if last < frm:
            return
        found = []
        for s, needle, at in _NEEDLES:
            i = buf.find(needle, frm + at)
            while i != -1:
                start = i - at
                if start > last:
                    break
                word = int.from_bytes(buf[start:start + 7], "big") >> (8 - s) & _MASK48
                if word in _MAGICS:
                    found.append((base + start) * 8 + s)
                i = buf.find(needle, i + 1)
        found.sort()
        self._cands += found
        self._searched = base + last + 1

    def trim(self, bit: int) -> None:
        """Drop the stored bytes and candidates before `bit`, which is confirmed."""
        drop = bit // 8 - self._base
        if drop > 0:
            del self._buf[:drop]
            self._base += drop
        i = bisect.bisect_left(self._cands, bit)
        if i:
            del self._cands[:i]

    def reject(self, block: _Block) -> None:
        """`block` does not decode: its end is a false magic. Walk again from its start."""
        self._rejected.add(block.end)
        self.pos, self._header, self._level = block.start, False, block.level

    def _have(self, bit: int) -> bool:
        return (bit + 7) // 8 <= self._base + len(self._buf)

    def _bits(self, bit: int, n: int) -> int:
        i = bit // 8 - self._base
        j = (bit + n + 7) // 8 - self._base
        return int.from_bytes(self._buf[i:j], "big") >> ((j - i) * 8 - bit % 8 - n) & ((1 << n) - 1)

    def propose(self):
        """The next part, or None when it needs more stored bytes."""
        p = self.pos
        if self._header:
            i = p // 8 - self._base
            head = self._buf[i:i + 4]
            if len(head) < 4:
                if not self._ended:
                    return None
                if head:
                    return ("error", f"bzip2 data ends inside a stream header at stored byte {p // 8}")
                return _DONE
            if head[:3] != b"BZh" or not 0x31 <= head[3] <= 0x39:
                return ("error", f"bytes at stored byte {p // 8}, after a bzip2 stream, are not a bzip2 stream")
            self._level = head[3] - 0x30
            self.pos, self._header = p + 32, False
            return ("stream", self._level)
        if not self._have(p + 80):
            return ("error", f"bzip2 data ends inside a stream at stored bit {p}") if self._ended else None
        magic, crc = self._bits(p, 48), self._bits(p + 48, 32)
        if magic == EOS_MAGIC:
            self.pos, self._header = -(-(p + 80) // 8) * 8, True
            return ("end", crc)
        if magic != BLOCK_MAGIC:
            return ("error", f"no bzip2 block or stream end at stored bit {p}")
        limit = p + _max_block_bits(self._level)
        i = bisect.bisect_right(self._cands, p + 80)
        while i < len(self._cands) and self._cands[i] in self._rejected:
            i += 1
        end = self._cands[i] if i < len(self._cands) else None
        if end is None or end > limit:
            if end is None and not self._ended and (self._base + len(self._buf)) * 8 <= limit + 64:
                return None
            return ("error", f"the bzip2 block at stored bit {p} does not decode")
        raw = self._buf[p // 8 - self._base:(end + 7) // 8 - self._base]
        self.pos = end
        return _Block(p, end, self._level, crc, raw)


def _start(block: _Block) -> tuple[bz2.BZ2Decompressor | None, bytes]:
    """Decode up to _CAP bytes of `block` in a worker thread. (None, b"") when it does
    not decode as a whole block, so its end is a false magic."""
    d = bz2.BZ2Decompressor()
    try:
        out = d.decompress(block.stream(), _CAP)
    except (OSError, ValueError, EOFError):
        return None, b""
    if not d.eof and (d.needs_input or not out):
        return None, b""  # the bits ran out inside the block
    return d, out


def _more(d: bz2.BZ2Decompressor, block: _Block) -> bytes:
    """More output of a block whose first _CAP bytes are out. Output is already out,
    so a failure here is corrupt data, not a false end."""
    try:
        out = d.decompress(b"", _PIECE)
    except (OSError, ValueError, EOFError) as e:
        raise CorruptData(f"the bzip2 block at stored bit {block.start} does not decode: {e}") from e
    if not out and not d.eof:
        raise CorruptData(f"the bzip2 block at stored bit {block.start} ends early")
    return out


def _combine(combined: int, crc: int) -> int:
    """A stream's combined CRC after one more block."""
    return (((combined << 1) | (combined >> 31)) & 0xFFFFFFFF) ^ crc


class Indexing:
    """The decoded bytes of a bzip2 DecodedSource for scan_tar, with the Restart of
    each block. Decodes up to AHEAD blocks at once in worker threads and yields their
    bytes in order. Checks each block's CRC (its one-block decode) and each stream's
    combined CRC, so it checks what decoding the stream whole checks.

    Memory: the stored bytes of the blocks in flight, and up to _CAP decoded bytes of
    each; a block that decodes to more yields the rest _PIECE bytes at a time.

    Usage: `scan_tar(indexing, restart_at=indexing.restart_at)`. A block's Restart is
    known before any of its bytes are yielded."""

    seekable = False
    size = None

    def __init__(self, decoded):
        self._stored = decoded.stored
        self._uouts: list[int] = []
        self._restarts: list[Restart] = []

    def restart_at(self, offset: int) -> Restart | None:
        """The Restart of the block that holds decoded `offset`, or None in the first block."""
        i = bisect.bisect_right(self._uouts, offset) - 1
        return self._restarts[i] if i > 0 else None

    async def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        if start != 0:
            raise ValueError("an indexing scan reads from the start")
        size = self._stored.size
        chunks = self._stored.read(0, size if size is not None else 1 << 62)
        walk = _Walk(0, header=True)
        pending: collections.deque = collections.deque()  # (part, future of _start or None)
        uout, combined = 0, 0
        try:
            while True:
                await self._fill(walk, pending, chunks)
                part, job = pending.popleft()
                if isinstance(part, _Block):
                    d, out = await job
                    if d is None:
                        # A false end: drop the guesses after it and walk again.
                        await _drain(pending)
                        walk.reject(part)
                        continue
                    walk.trim(part.end)
                    combined = _combine(combined, part.crc)
                    self._uouts.append(uout)
                    self._restarts.append(Restart(cin=part.start // 8, uout=uout, bit=part.start % 8))
                    while True:
                        if uout + len(out) >= end:
                            if out[:end - uout]:
                                yield out[:end - uout]
                            return
                        uout += len(out)
                        yield out
                        if d.eof:
                            break
                        out = await asyncio.to_thread(_more, d, part)
                elif part[0] == "stream":
                    combined = 0
                elif part[0] == "end":
                    if part[1] != combined:
                        raise CorruptData(f"bzip2 stream CRC is {part[1]:08x}, its blocks give {combined:08x}")
                elif part[0] == "error":
                    raise CorruptData(part[1])
                else:  # _DONE
                    return
        finally:
            await _drain(pending)
            close = getattr(chunks, "aclose", None)
            if close is not None:
                await close()

    @staticmethod
    async def _fill(walk: _Walk, pending: collections.deque, chunks) -> None:
        """Propose parts until AHEAD blocks are in flight or the walk stops at an error
        or the end, reading stored bytes as the walk needs them."""
        blocks = sum(isinstance(p, _Block) for p, _ in pending)
        while blocks < AHEAD:
            if pending and isinstance(pending[-1][0], tuple) and pending[-1][0][0] in ("error", "done"):
                return  # nothing to propose past these
            part = walk.propose()
            if part is None:
                if pending and (pending[0][1] is None or pending[0][1].done()):
                    return  # the head is ready: read more after it
                chunk = await anext(chunks, None)
                if chunk is None:
                    walk.end()
                else:
                    walk.feed(chunk)
                continue
            job = None
            if isinstance(part, _Block):
                job = asyncio.ensure_future(asyncio.to_thread(_start, part))
                blocks += 1
            pending.append((part, job))


async def _drain(pending: collections.deque) -> None:
    """Drop proposed parts, waiting for their decodes so no thread outlives the scan."""
    jobs = [job for _, job in pending if job is not None]
    pending.clear()
    await asyncio.gather(*jobs, return_exceptions=True)


class RestartDecoder:
    """A bzip2 decoder (codecs.decode.Decoder) that starts at a Restart: the stored
    bytes fed start at byte `restart.cin`, and the first block starts `restart.bit`
    bits in. It decodes one block at a time as a one-block stream, so the
    end-of-stream marker, whose CRC covers blocks before the restart, is never fed to
    bz2. Each block's CRC is checked, and the combined CRC of each later stream.
    `eof` is never true: the caller's limit decides the end.

    Memory: the stored bytes from the current block on, and one bz2 decoder; each
    call returns at most `max_length` bytes."""

    eof = False

    def __init__(self, restart: Restart):
        self._walk = _Walk(restart.bit, header=False)
        self._block: _Block | None = None
        self._d: bz2.BZ2Decompressor | None = None
        self._input = b""  # the one-block stream, until the decoder takes it
        self._out = 0  # bytes the current block has returned
        self._combined: int | None = None  # None until a stream starts here
        self._hungry = False

    @property
    def needs_input(self) -> bool:
        return self._hungry

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if data:
            self._walk.feed(data)
            self._hungry = False
        while True:
            if self._d is not None:
                out = self._decode(max_length)
                if out:
                    return out
                continue
            part = self._walk.propose()
            if part is None:
                self._hungry = True
                return b""
            if isinstance(part, _Block):
                self._block, self._d, self._input, self._out = part, bz2.BZ2Decompressor(), part.stream(), 0
            elif part[0] == "stream":
                self._combined = 0
            elif part[0] == "end":
                if self._combined is not None and part[1] != self._combined:
                    raise CorruptData(f"bzip2 stream CRC is {part[1]:08x}, its blocks give {self._combined:08x}")
                self._combined = None
            elif part[0] == "error":
                raise CorruptData(part[1])

    def _decode(self, max_length: int) -> bytes:
        """Output of the current block. A block that fails before any output has a
        false end: the walk drops it and tries the next magic."""
        d, block = self._d, self._block
        if self._out and d.eof:
            # A verified block spans calls. Replay only if the caller needs more.
            self._d = d = bz2.BZ2Decompressor()
            d.decompress(block.stream(), self._out)
        data, self._input = self._input, b""
        try:
            out = d.decompress(data, max_length)
            failed = not d.eof and (d.needs_input or not out)
        except (OSError, ValueError, EOFError) as e:
            if self._out:
                raise CorruptData(f"the bzip2 block at restart bit {block.start} does not decode: {e}") from e
            failed, out = True, b""
        if failed:
            if self._out:
                raise CorruptData(f"the bzip2 block at restart bit {block.start} ends early")
            self._d = None
            self._walk.reject(block)
            return b""
        if not self._out and not d.eof:
            # Even a short range must check the block CRC before returning bytes.
            # Drain in bounded pieces. A typical block fits in the first call.
            while not d.eof:
                _more(d, block)
            self._out = len(out)
            return out
        self._out += len(out)
        if d.eof:
            self._d = None
            self._walk.trim(block.end)
            if self._combined is not None:
                self._combined = _combine(self._combined, block.crc)
        return out
