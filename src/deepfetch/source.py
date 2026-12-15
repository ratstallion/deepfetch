"""DecodedSource: the decoded bytes of a stored ByteSource ("Decide the Container
interface in code").

A Container's `open` returns one of these for a compressed Member or a gzip
stream, so the Layer below reads decoded bytes without knowing how they were
stored. Checks run here: a read of the whole Member checks its size and CRC-32,
a shorter read checks the size of what it read.
"""

from __future__ import annotations

import asyncio
import collections
from typing import AsyncIterator, Awaitable, Callable

from .codecs.decode import CheckedDecoder, Decoder, DecoderFactory
from .errors import DeepfetchError, DiscardLimitExceeded, InvalidArchive, ObjectChanged, ShortRead
from .models import Restart, Seek
from .storage.base import ByteSource

# A read that stops before the end starts with this many stored bytes past the
# decoded bytes it wants, then doubles the total read until it has them
# ("Decide how a caller reads only the first bytes of a Member").
PREFIX_SLACK = 64 << 10

# A read `end` that means "to the end", for bytes whose size is unknown.
UNBOUNDED = 1 << 62

# Stored bytes are gathered to FEED_SIZE and decoded in a worker thread, at most
# HOP_SIZE of output per hop, in pieces of at most 1 MiB. The C decoders release the GIL, so the reads of
# many callers decode in parallel instead of in turn on the event loop thread.
FEED_SIZE = 1 << 20
HOP_SIZE = 4 << 20  # most decoded bytes one hop to a worker thread returns

# Restore a decoder at a checkpoint: GET the index entry, check it, build the decoder.
Restore = Callable[[Seek], Awaitable[Decoder]]

# A decoder that starts at a restart point: stored bytes fed from Restart.cin on.
Restarter = Callable[[Restart], Decoder]

# The decoder factory and CRC-32 of bytes whose method the stored source learns on
# its first read, as an AES Member does from its local header.
Resolve = Callable[[], tuple[DecoderFactory | None, int | None]]


async def aclose(it) -> None:
    """Close an async iterator when it has `aclose`; anything else needs nothing."""
    close = getattr(it, "aclose", None)
    if close is not None:
        await close()


def short_read(src: ByteSource, start: int, end: int, got: int, what: str) -> DeepfetchError:
    """The error for a read of [start, end) from `src` that returned only `got`
    bytes. When `src` has a known size and the range runs past it, the structure
    that named the range is wrong: InvalidArchive. Otherwise storage returned
    fewer bytes than the object holds: ShortRead, a storage fault. A Parts knows
    its size once its objects are HEADed (`known_size`)."""
    size = getattr(src, "known_size", src.size)
    if size is not None and end > size:
        return InvalidArchive(f"{what}: bytes {start} to {end} run past the end of the {size} bytes that hold them")
    return ShortRead(f"{what}: wanted {end - start} bytes at offset {start}, got {got}")


async def read_exact(src: ByteSource, start: int, end: int, what: str = "read") -> bytes:
    """Exactly the bytes in [start, end) of `src`, or the error short_read gives."""
    data = await read_all(src, start, end)
    if len(data) != end - start:
        raise short_read(src, start, end, len(data), what)
    return data


async def read_all(src: ByteSource, start: int, end: int, **kw) -> bytes:
    """Every byte `src.read` yields for [start, end), joined."""
    parts = [c async for c in src.read(start, end, **kw)]
    return parts[0] if len(parts) == 1 else b"".join(parts)


class DecodedSource:
    """Decoded bytes of `stored`. factory None means Stored, which stays seekable
    when `stored` is. `usize` None means the size is unknown until decoded.

    `kind` names the stream for checkpoints: "deflate" for a raw Deflate Member,
    "gzip" for a gzip stream, None when checkpoints do not apply. `restore` turns
    a Seek into a decoder that starts at the checkpoint. `restart` turns a Restart
    passed as `seek` into a decoder that starts at that block (bzip2).

    `resolve`, when given, replaces `factory` and `crc32`: it returns both once
    `stored` has read its first bytes. A read from the start resolves on the first
    stored chunk. A read from further in first awaits `stored.prepare()`. Until then
    the source is not seekable."""

    def __init__(self, stored: ByteSource, factory: DecoderFactory | None, usize: int | None,
                 crc32: int | None, *, kind: str | None = None, restore: Restore | None = None,
                 resolve: Resolve | None = None, restart: Restarter | None = None):
        self.stored = stored
        self.factory = factory
        self.size = usize
        self.crc32 = crc32
        self.kind = kind
        self.seekable = factory is None and stored.seekable and resolve is None
        self._restore = restore
        self._resolve = resolve
        self.restart = restart

    def _settle(self) -> None:
        """Take the factory and CRC-32 from `resolve`, once."""
        if self._resolve is not None:
            self.factory, self.crc32 = self._resolve()
            self._resolve = None
            self.seekable = self.factory is None and self.stored.seekable

    async def read(self, start: int, end: int, *, seek: Seek | Restart | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        if self.size is not None:
            end = min(end, self.size)
        end = max(end, start)
        if self._resolve is not None and start > 0:
            await self.stored.prepare()
            self._settle()
        if self.factory is None and self._resolve is None and start > 0:
            # Stored and seekable: the decoded bytes are the stored bytes.
            async for chunk in self.stored.read(start, end, discard_limit=discard_limit):
                yield chunk
            return

        base, cin, factory = 0, 0, self.factory
        if start > 0 and seek is not None and seek.uout <= start:
            # Start at the checkpoint or restart point, decoding only from there to start.
            if isinstance(seek, Restart):
                if self.restart is not None:
                    decoder = self.restart(seek)
                    base, cin, factory = seek.uout, seek.cin, lambda: decoder
            elif self._restore is not None:
                decoder = await self._restore(seek)
                base, cin, factory = seek.uout, seek.cin, lambda: decoder
        skip = start - base
        if discard_limit is not None and skip > discard_limit:
            raise DiscardLimitExceeded(skip, discard_limit)

        whole = start == 0 and (end >= UNBOUNDED if self.size is None else end >= self.size)
        usize = None if self.size is None or base else self.size

        def make() -> CheckedDecoder:
            f = self.factory if not base else factory
            if usize is not None and not whole:
                return CheckedDecoder(f, usize, self.crc32, limit=end)
            if whole:
                return CheckedDecoder(f, self.size, self.crc32)
            return CheckedDecoder(f, None, None, limit=end - base)

        checked = make() if self._resolve is None else _Unresolved(self, make)

        async for piece in self._decode(checked, cin, end - base, to_end=whole, discard_limit=discard_limit):
            if skip:
                if len(piece) <= skip:
                    skip -= len(piece)
                    continue
                piece, skip = piece[skip:], 0
            yield piece
        checked.finish()

    async def _decode(self, checked: CheckedDecoder, cin: int, want: int, *, to_end: bool,
                      discard_limit: int | None) -> AsyncIterator[bytes]:
        """Feed stored bytes from `cin` until `want` decoded bytes are out. A read to
        the end reads the stored bytes once. A shorter read uses windows of
        want + PREFIX_SLACK stored bytes that double, each read to its end, so a
        response body is never abandoned."""
        stored_end = self.stored.size
        stored = self.factory is None and self._resolve is None
        if to_end or want == 0 or stored:
            stop = stored_end if stored_end is not None else 1 << 62
            if want == 0 or stored and not to_end:
                stop = cin + want  # Stored reads exactly what it wants; want 0 still reads once
            if stored:
                async for chunk in self.stored.read(cin, stop, discard_limit=discard_limit):
                    for piece in checked.feed(chunk):
                        yield piece
                return
            async for piece in _decoded(checked, self.stored.read(cin, stop, discard_limit=discard_limit)):
                yield piece
            return
        pos, end = cin, cin + want + PREFIX_SLACK
        while True:
            if stored_end is not None:
                end = min(end, stored_end)
            counted = _Counted(self.stored.read(pos, end, discard_limit=discard_limit))
            async for piece in _decoded(checked, counted):
                yield piece
            if checked.done or counted.n < end - pos or end == stored_end:
                return
            pos, end = end, end + (end - cin)


class _Counted:
    """An async iterator of chunks that counts their bytes in `n`."""

    def __init__(self, chunks: AsyncIterator[bytes]):
        self._chunks, self.n = chunks, 0

    def __aiter__(self):
        return self

    async def __anext__(self) -> bytes:
        chunk = await self._chunks.__anext__()
        self.n += len(chunk)
        return chunk

    async def aclose(self) -> None:
        await self._chunks.aclose()


async def _decoded(checked, chunks: AsyncIterator[bytes]) -> AsyncIterator[bytes]:
    """Decode stored chunks through `checked`, gathered to FEED_SIZE and decoded in a
    worker thread one output piece at a time. Smaller remainders decode in place."""
    held: list[bytes] = []
    size = 0
    try:
        async for chunk in chunks:
            held.append(chunk)
            size += len(chunk)
            if size >= FEED_SIZE:
                data = held[0] if len(held) == 1 else b"".join(held)
                held, size = [], 0
                feed = checked.feed(data)
                while pieces := await asyncio.to_thread(_pull, feed):
                    for piece in pieces:
                        yield piece
    finally:
        await aclose(chunks)
    if held:
        for piece in checked.feed(b"".join(held)):
            yield piece


def _pull(feed) -> list[bytes]:
    """The next decoded pieces of `feed`, up to HOP_SIZE bytes: one thread hop's work."""
    out, n = [], 0
    for piece in feed:
        out.append(piece)
        n += len(piece)
        if n >= HOP_SIZE:
            break
    return out


class _Unresolved:
    """A CheckedDecoder built on the first stored chunk, when the stored source has
    learned its method (DecodedSource `resolve`)."""

    def __init__(self, source: DecodedSource, make: Callable[[], CheckedDecoder]):
        self._source, self._make = source, make
        self._checked: CheckedDecoder | None = None

    def _get(self) -> CheckedDecoder:
        if self._checked is None:
            self._source._settle()
            self._checked = self._make()
        return self._checked

    def feed(self, data: bytes):
        return self._get().feed(data)

    @property
    def done(self) -> bool:
        return self._checked is not None and self._checked.done

    def finish(self) -> None:
        self._get().finish()


class HeldPool:
    """The decoded bytes a client's HeldSources keep together: at most `limit`,
    counting each load in flight at its size. When a new load does not fit, the
    least recently used loaded sources drop their bytes; when it still does not
    fit, the load is refused and the source reads through as before."""

    def __init__(self, limit: int):
        self.limit = limit
        self._kept: collections.OrderedDict[HeldSource, None] = collections.OrderedDict()  # loading or loaded

    def take(self, held: HeldSource) -> bool:
        used = sum(h.inner.size for h in self._kept)
        for old in [h for h in self._kept if h.loaded]:
            if used + held.inner.size <= self.limit:
                break
            self.release(old)
            used -= old.inner.size
        if used + held.inner.size > self.limit:
            return False
        self._kept[held] = None
        return True

    def __contains__(self, held: HeldSource) -> bool:
        return held in self._kept

    def touch(self, held: HeldSource) -> None:
        if held in self._kept:
            self._kept.move_to_end(held)

    def release(self, held: HeldSource) -> None:
        if self._kept.pop(held, False) is None:
            held.drop()

    def clear(self) -> None:
        """Drop every kept source and cancel the loads in flight: the client closes."""
        for held in list(self._kept):
            if held._loading is not None:
                held._loading.cancel()
            self.release(held)


class HeldSource:
    """A compressed Member's decoded bytes for a Container mounted on it, decoded
    whole on the first read in a walk and kept while `pool` has room. A Container
    reads its parent at many offsets: over a compressed Member, each read would
    decode the Member from its start again. Every other attribute is the wrapped
    DecodedSource's, `seekable` too, so a scan takes the same paths and gives the
    same records. Outside a walk, or when the pool refuses the load, reads go to the
    wrapped source as before; so do they when the whole decode fails, and a damaged
    Member lists as far as it did."""

    def __init__(self, inner: DecodedSource, pool: HeldPool):
        self.inner = inner
        self.pool = pool
        self._data: bytes | None = None
        self._loading: asyncio.Future | None = None
        self._failed = False

    def __getattr__(self, name: str):
        return getattr(self.inner, name)

    @property
    def loaded(self) -> bool:
        return self._data is not None

    def drop(self) -> None:
        """Free the bytes. Only the pool calls it; a later read in a walk loads again."""
        self._data = None

    async def _bytes(self) -> bytes | None:
        from .parts import WINDOWED  # parts imports this module

        if self._data is not None:
            self.pool.touch(self)
            return self._data
        if self._failed or (self._loading is None and (WINDOWED.get() is None or not self.pool.take(self))):
            return None
        if self._loading is None:
            self._loading = asyncio.ensure_future(read_all(self.inner, 0, self.inner.size))
            self._loading.add_done_callback(self._loaded)
        try:
            return await asyncio.shield(self._loading)
        except (ObjectChanged, ShortRead):
            raise
        except DeepfetchError:
            return None

    def _loaded(self, loading: asyncio.Future) -> None:
        """Keep a finished load, whether or not a read still waits for it."""
        self._loading = None
        if not loading.cancelled() and loading.exception() is None:
            if self in self.pool:  # not cleared by the client's close while loading
                self._data = loading.result()
            return
        self.pool.release(self)
        if not loading.cancelled() and isinstance(loading.exception(), DeepfetchError)                 and not isinstance(loading.exception(), (ObjectChanged, ShortRead)):
            self._failed = True

    async def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        data = await self._bytes()
        if data is None:
            async for chunk in self.inner.read(start, end, seek=seek, discard_limit=discard_limit):
                yield chunk
            return
        end = min(end, len(data))
        for pos in range(start, end, FEED_SIZE):
            yield data[pos : min(pos + FEED_SIZE, end)]
