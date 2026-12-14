"""Parts: the storage objects of one source read as one byte range.

A split zip's Parts, an EWF Image's segments and a split raw Image's numbered
objects are all read through one Parts. A pointer's offsets are offsets in that
range ("Decide how Part offsets map into a pointer").
"""

from __future__ import annotations

import asyncio
import bisect
import collections
import contextvars
from typing import AsyncIterator

from .errors import InvalidArchive, ObjectChanged, ShortRead
from .models import SourceObject, SourceSeries, series_digest, series_keys
from .source import aclose as _close
from .source import short_read
from .storage.base import ObjectReader

# Ranges longer than PARALLEL_MIN are read as PIECE-byte ranges, PARALLEL at a time.
PARALLEL_MIN, PIECE, PARALLEL = 32 << 20, 8 << 20, 4

# While WINDOWED is set in a task's context, a read of at most BLOCK bytes near an
# earlier one is served from whole BLOCK-aligned blocks that the Parts keeps, up to
# BLOCKS of them. A walk sets it for its probes and Container scans: the many small
# reads close together in one Archive then share a few large GETs. The first read in
# a region reads only its own bytes, so reads far apart, as in a disk Image, stay small.
WINDOWED = contextvars.ContextVar("deepfetch_windowed", default=False)
BLOCK, BLOCKS, SEEN, AHEAD = 1 << 20, 64, 4096, 4  # AHEAD: blocks started past a missed one


class Parts:
    """The storage objects of one Archive read as one byte range, Part after Part.

    One object reads straight through and needs no size. Several objects need every
    size: a missing one costs one HEAD the first time a read needs the layout."""

    def __init__(self, reader: ObjectReader, source: tuple[SourceObject, ...], series: SourceSeries | None = None):
        if not source and series is None:
            raise InvalidArchive("a Layer needs at least one source object")
        self.reader = reader
        self.source = tuple(source)
        self.series = series  # resolved into `source` by HEADs on first use (ADR 0010)
        sizes = [obj.size for obj in self.source]
        self.size = None if None in sizes or series is not None else sum(sizes)
        self.seekable = True
        self._starts: list[int] | None = None  # start of each Part, then the total size
        self._layout: asyncio.Future | None = None  # the HEADs in flight, shared by concurrent reads
        self._blocks: collections.OrderedDict[int, asyncio.Future] = collections.OrderedDict()
        self._seen: collections.OrderedDict[int, None] = collections.OrderedDict()  # blocks read near lately

    async def starts(self) -> list[int]:
        """The offset where each Part starts, followed by the total size. Missing
        sizes are HEADed once, in parallel, however many reads wait for them."""
        if self._starts is None:
            if self._layout is None:
                self._layout = asyncio.ensure_future(self._head_sizes())
            try:
                self._starts = await asyncio.shield(self._layout)
            except BaseException:
                if self._layout.done():
                    self._layout = None  # a failed layout is retried by the next read
                raise
        return self._starts

    def prime(self, source: tuple[SourceObject, ...]) -> None:
        """Take every object, with its ETag and size, from a stored layout (an EWF
        Image's, images/ewf.py), so no read HEADs one. Before any read."""
        self.source = tuple(source)
        starts = [0]
        for obj in self.source:
            starts.append(starts[-1] + obj.size)
        self._starts = starts

    async def _resolve_series(self) -> None:
        """HEAD every object of the series, 16 at a time, and check its digest."""
        series = self.series
        limit = asyncio.Semaphore(16)

        async def head(key: str) -> SourceObject:
            async with limit:
                info = await self.reader.head(series.bucket, key)
            return SourceObject(bucket=series.bucket, key=key, etag=info.etag, size=info.size)

        objs = await asyncio.gather(*(head(k) for k in series_keys(series.first, series.count, series.naming)))
        if series_digest([(o.key, o.etag) for o in objs]) != series.digest:
            raise ObjectChanged(series.bucket, series.first, series.digest, "a different series digest")
        self.source = tuple(objs)

    async def _head_sizes(self) -> list[int]:
        if self.series is not None and not self.source:
            await self._resolve_series()
        async def size(obj: SourceObject) -> int:
            if obj.size is not None:
                return obj.size
            info = await self.reader.head(obj.bucket, obj.key, obj.version_id)
            if info.etag != obj.etag:
                raise ObjectChanged(obj.bucket, obj.key, obj.etag, info.etag)
            return info.size

        starts = [0]
        for n in await asyncio.gather(*(size(obj) for obj in self.source)):
            starts.append(starts[-1] + n)
        return starts

    @property
    def known_size(self) -> int | None:
        """The total size: from the objects' sizes, or once `starts` has HEADed them."""
        return self.size if self.size is not None or self._starts is None else self._starts[-1]

    async def part_end(self, pos: int) -> int:
        """The end of the Part that holds byte `pos`, or the total size for one object."""
        if len(self.source) == 1 and self.series is None:
            return self.source[0].size if self.source[0].size is not None else 1 << 62
        starts = await self.starts()
        return starts[min(bisect.bisect_right(starts, pos), len(starts) - 1)]

    def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        """ByteSource.read: the storage objects are seekable, so the hints do nothing."""
        return self.read_range(start, end)

    def read_range(self, start: int, end: int) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, total)), pinned per Part. A range
        longer than PARALLEL_MIN, in objects of known size, is read as PIECE-byte
        ranges with up to PARALLEL of them in flight, yielded in order, because one
        S3 stream is far slower than several. Shorter ranges are one GET per Part."""
        # A pointer's objects carry no size, but a fetch's range has a real end.
        stop = min(end, self.size) if self.size is not None else end if end < 1 << 60 else None
        if stop is not None and stop - start > PARALLEL_MIN:
            return self._read_pieces(start, stop)
        if WINDOWED.get() and self.size is not None and 0 < stop - start <= BLOCK and self._dense(start, stop):
            return self._windowed(start, stop)
        return self._sequential(start, end)

    def _dense(self, start: int, stop: int) -> bool:
        """Whether a read in or just after a block read lately: then it takes whole blocks."""
        first, last = start // BLOCK, (stop - 1) // BLOCK
        near = any(n in self._blocks or n in self._seen for n in range(first - 1, last + 1))
        for n in range(first, last + 1):
            self._seen[n] = None
            self._seen.move_to_end(n)
        while len(self._seen) > SEEN:
            self._seen.popitem(last=False)
        return near

    async def _windowed(self, start: int, stop: int) -> AsyncIterator[bytes]:
        for n in range(start // BLOCK, (stop - 1) // BLOCK + 1):
            data = await self._block(n)
            lo, hi = max(start - n * BLOCK, 0), min(stop - n * BLOCK, len(data))
            if lo < hi:
                yield data if lo == 0 and hi == len(data) else data[lo:hi]

    async def _block(self, n: int) -> bytes:
        """Block n, read once however many reads want it at the same time. A miss
        also starts the next AHEAD blocks: a walk through dense bytes goes on."""
        future = self._blocks.get(n)
        if future is None:
            for m in range(n, min(n + 1 + AHEAD, -(-self.size // BLOCK))):
                if m not in self._blocks:
                    ahead = self._blocks[m] = asyncio.ensure_future(self._read_block(m))
                    ahead.add_done_callback(lambda f: f.cancelled() or f.exception())  # retrieved: no warning
            future = self._blocks[n]
            while len(self._blocks) > BLOCKS:
                self._blocks.popitem(last=False)
        else:
            self._blocks.move_to_end(n)
        try:
            return await asyncio.shield(future)
        except Exception:
            if self._blocks.get(n) is future:
                del self._blocks[n]  # the next read tries again
            raise

    async def _read_block(self, n: int) -> bytes:
        start, end = n * BLOCK, min((n + 1) * BLOCK, self.size)
        chunks = [c async for c in self._sequential(start, end)]
        data = chunks[0] if len(chunks) == 1 else b"".join(chunks)
        if len(data) < end - start:
            last = self.source[-1]
            raise short_read(self, start, end, len(data), f"s3://{last.bucket}/{last.key}")
        return data

    def _sequential(self, start: int, end: int) -> AsyncIterator[bytes]:
        if len(self.source) == 1 and self.series is None:
            return self.reader.read_range(self.source[0], start, end)
        return self._read_parts(start, end)

    async def _read_pieces(self, start: int, end: int) -> AsyncIterator[bytes]:
        async def piece(s: int, e: int) -> list[bytes]:
            chunks = [c async for c in self._sequential(s, e)]
            got = sum(map(len, chunks))
            if got != e - s:
                last = self.source[-1]
                raise ShortRead(f"s3://{last.bucket}/{last.key}: wanted {e - s} bytes at {s}, got {got}")
            # Keep large chunks intact. Many tiny yields cost more than one join.
            if got < len(chunks) * (512 << 10):
                return [b"".join(chunks)]
            return chunks

        pending: collections.deque[asyncio.Task] = collections.deque()
        pos = start
        try:
            while pending or pos < end:
                while len(pending) < PARALLEL and pos < end:
                    pending.append(asyncio.create_task(piece(pos, min(pos + PIECE, end))))
                    pos += PIECE
                for chunk in await pending.popleft():
                    yield chunk
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def _read_parts(self, start: int, end: int) -> AsyncIterator[bytes]:
        starts = await self.starts()
        end = min(end, starts[-1])
        i = bisect.bisect_right(starts, start) - 1
        while start < end:
            obj = self.source[i]
            s, e = start - starts[i], min(end, starts[i + 1]) - starts[i]
            got = 0
            stream = self.reader.read_range(obj, s, e)
            try:
                async for chunk in stream:
                    got += len(chunk)
                    yield chunk
            finally:
                await _close(stream)
            if got < e - s:
                raise ShortRead(f"s3://{obj.bucket}/{obj.key}: wanted {e - s} bytes at {s}, got {got}")
            start = starts[i + 1]
            i += 1

    async def get(self, start: int, end: int) -> bytes:
        """All bytes in [start, end), or the error short_read gives."""
        parts = [c async for c in self.read_range(start, end)]
        data = parts[0] if len(parts) == 1 else b"".join(parts)
        if len(data) < end - start:
            last = self.source[-1]
            raise short_read(self, start, end, len(data), f"s3://{last.bucket}/{last.key}")
        return data[: end - start]
