"""Fetch many Members, decoding each solid block once (`Client.fetch_many`).

A solid block is the Members one decode serves: the tar Members of one group of a
compressed stream, or the Members of one 7z folder (`MemberPointer.block`). Its
decoded parent is read once, from the latest restart point or seek checkpoint at
or before its first Member to the end of its last, and each Member's bytes are
cut from that read as it passes them. Nearby direct zip Members of one archive
share a stored range, whatever order the caller gives them in. `write_many` runs
the same plan and writes each file as its read finishes.
"""

from __future__ import annotations

import asyncio
import collections
import contextlib
import os
import zlib
from typing import TYPE_CHECKING, AsyncIterator, Iterable, NamedTuple

from .archives.tar import BLOCK as TAR_HEADER
from .archives.tar import check_header
from .archives.zip import ZipContainer, ZipRange, predicted_end
from .errors import (
    CorruptData, CRCMismatch, DeepfetchError, InvalidArchive, InvalidPointer, MemberMismatch, ObjectChanged,
    ShortRead, SizeMismatch, WrongPassword,
)
from .destination import opened, write_chunks
from .models import File, MemberPointer, SevenZipLayer, TarLayer, ZipLayer
from .source import read_all
from .storage.base import UNPINNED

if TYPE_CHECKING:
    from .client import Client

ALONE = 8  # independent requests in flight
STREAM_AT = 16 << 20  # write_many streams files this large instead of holding them
HOLD = 256 << 20  # bytes of such files write_many may read ahead while its one writer is busy
ZIP_SPAN = 2 << 20
ZIP_OUTPUT = 4 << 20
ZIP_GAP = 512


class Batch(NamedTuple):
    blocks: dict[str, dict[MemberPointer, _Want]]
    alone: list[tuple[MemberPointer | str, MemberPointer]]


def plan(pointers: Iterable[File | MemberPointer | str]):
    """Decode each pointer and compute its block once. Yield (given, InvalidPointer)
    for each pointer that does not decode, then one Batch of the rest."""
    from .client import as_pointer

    blocks = {}
    alone = []
    for given in pointers:
        try:
            pointer = as_pointer(given)
        except InvalidPointer as e:
            yield given, e
            continue
        block = pointer.block
        if block is not None:
            wants = blocks.setdefault(block, {})
            want = wants.get(pointer)
            if want is None:
                want = wants[pointer] = _Want(pointer)
            want.given.append(given)
            continue
        alone.append((given, pointer))
    if blocks or alone:
        yield Batch(blocks, alone)


async def fetch_many(client: Client, batch: Batch, *, discard_limit: int | None,
                     password: bytes | None, keys: tuple, stream_at: int | None = None,
                     ) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError | AsyncIterator[bytes]]]:
    """Read each solid block once, then independent members as they finish."""
    for wants in batch.blocks.values():
        ordered = sorted(wants.values(), key=lambda w: (w.lo, w.hi))
        if stream_at is not None:
            # A replay or overlapping interval needs retained bytes. Other members
            # can hand their chunks directly to the caller in logical order.
            end = -1
            for i, w in enumerate(ordered):
                separate = w.lo >= end and (i + 1 == len(ordered) or w.hi <= ordered[i + 1].lo)
                w.streaming = separate and len(w.given) == 1 and w.layer.size >= stream_at
                end = max(end, w.hi)
        async with contextlib.aclosing(_block(client, ordered, discard_limit, password, keys)) as items:
            previous = None
            async for given, result in items:
                if given is previous:
                    # The consumer skipped the rest of this unique member.
                    continue
                if isinstance(result, _Partial):
                    previous = given
                    failures = []
                    async with contextlib.aclosing(_member_chunks(result, items, failures)) as chunks:
                        yield given, chunks
                    if failures:
                        # A caller can catch the chunk error, but the shared decode has ended.
                        raise failures[0]
                else:
                    yield given, result

    async with contextlib.aclosing(_alone(client, batch.alone, discard_limit=discard_limit, password=password,
                                          keys=keys)) as items:
        async for item in items:
            yield item


class _Partial(NamedTuple):
    data: bytes


async def _member_chunks(first, items, failures):
    """A partial result is followed by more pieces and one checked final result."""
    for chunk in buffered_chunks(first.data):
        yield chunk
    while True:
        try:
            _, result = await anext(items)
        except StopAsyncIteration:
            error = RuntimeError("missing final member result")
            failures.append(error)
            raise error from None
        except (Exception, asyncio.CancelledError) as exc:
            failures.append(exc)
            raise
        if not isinstance(result, _Partial):
            for chunk in buffered_chunks(result):
                yield chunk
            return
        for chunk in buffered_chunks(result.data):
            yield chunk


class _Want:
    """One Member of a block: [lo, hi) of the decoded parent, whose first `head`
    bytes are its tar header block. `given` holds each occurrence of its pointer.
    Bytes gather in `parts` until the decode passes `hi`."""

    __slots__ = ("pointer", "layer", "head", "lo", "hi", "given", "header", "crc", "streaming", "parts", "got", "done")

    def __init__(self, pointer: MemberPointer):
        layer = pointer.layers[-1]
        self.pointer, self.layer = pointer, layer
        self.head = TAR_HEADER if isinstance(layer, TarLayer) else 0
        self.lo = layer.offset - self.head
        self.hi = layer.offset + layer.size
        self.given: list[MemberPointer | str] = []
        self.header = bytearray()
        self.crc = 0
        self.streaming = False
        self.parts: list[bytes] = []
        self.got = 0
        self.done = False

    def take(self, chunk: bytes, pos: int) -> None:
        """Keep the part of `chunk`, which starts at decoded offset `pos`, inside [lo, hi)."""
        a, b = max(self.lo - pos, 0), min(self.hi - pos, len(chunk))
        if a >= b:
            return
        self.got += b - a
        n = min(self.layer.offset - (pos + a), b - a)
        if n > 0:
            self.header += chunk[a : a + n]
            a += n
        if a < b:
            self.parts.append(chunk if a == 0 and b == len(chunk) else chunk[a:b])

    def header_ok(self) -> bool:
        try:
            check_header(bytes(self.header), self.layer)
        except MemberMismatch:
            return False
        return True

    def result(self) -> bytes | DeepfetchError:
        """The Member's bytes once its own checks pass, else the error `fetch` raises."""
        data = b"".join(self.parts)
        self.parts = []
        layer = self.layer
        if isinstance(layer, TarLayer):
            try:
                check_header(bytes(self.header), layer)
            except MemberMismatch as e:
                return e
        elif layer.crc32 is not None and zlib.crc32(data, self.crc) != layer.crc32:
            if layer.encrypted:
                return WrongPassword(f"7z Member {layer.name!r} does not decrypt: wrong password, or corrupt")
            return CRCMismatch(f"7z Member {layer.name!r} CRC-32 is {zlib.crc32(data, self.crc):08x}, "
                               f"pointer declares {layer.crc32:08x}")
        return data


def _fatal(e: BaseException) -> bool:
    """Whether `e` is a storage error, which fetch_many raises, rather than one it
    yields for the Members it touches."""
    return not isinstance(e, DeepfetchError) or isinstance(e, (ObjectChanged, ShortRead))


def _stream_error(want: _Want, e: DeepfetchError) -> DeepfetchError:
    """The error a Member gets when its block's decode fails: as `fetch` raises it."""
    layer = want.layer
    if isinstance(layer, SevenZipLayer) and layer.encrypted and isinstance(e, (CorruptData, CRCMismatch,
                                                                              SizeMismatch)):
        return WrongPassword(f"7z Member {layer.name!r} does not decrypt: wrong password, or corrupt")
    return e


async def _block(client: Client, wants: list[_Want], discard_limit: int | None, password: bytes | None,
                 keys: tuple) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError | _Partial]]:
    """Read one block's decoded parent once and yield each Member as the read passes
    its end. A Member that ends where the read ends waits for the read's own checks.
    When the decode fails, every Member not yet yielded gets its error."""
    from .client import _root

    first = wants[0].pointer
    stream = None
    try:
        if isinstance(first.layers[-1], SevenZipLayer):
            # Every Member of the folder shares its decoded output: open it through one of them.
            src = client._opened(_root(first), first.layers, password=password, keys=keys)._folder
            for w in wants:
                if w.hi > src.size:
                    w.done = True
                    error = InvalidArchive(f"7z Member {w.layer.name!r} ends past its folder")
                    for given in w.given:
                        yield given, error
            wants = [w for w in wants if not w.done]
            if not wants:
                return
            start, end = wants[0].lo, max(w.hi for w in wants)
            stream = src.read(start, end, discard_limit=discard_limit)
        else:
            src = client._opened(_root(first), first.layers[:-1], password=password, keys=keys)
            start, end = wants[0].lo, max(w.hi for w in wants)
            points = [p for w in wants if (p := w.layer.restart or w.layer.seek) is not None and p.uout <= start]
            point = max(points, key=lambda p: p.uout, default=None)
            stream = src.read(start, end, seek=point, discard_limit=discard_limit)

        i, active, pos = 0, [], start
        async for chunk in stream:
            stop = pos + len(chunk)
            while i < len(wants) and wants[i].lo < stop:
                active.append(wants[i])
                i += 1
            for w in active:
                w.take(chunk, pos)
            pos = stop
            if active and active[0].hi <= stop:
                left = []
                for w in active:
                    if w.hi <= stop and w.hi < end:
                        w.done = True
                        result = w.result()
                        for given in w.given:
                            yield given, result
                        del result
                    else:
                        left.append(w)
                active = left
            if active and active[0].streaming:
                w = active[0]
                if stop < w.hi and w.parts:
                    piece = w.parts.pop()
                    if isinstance(w.layer, SevenZipLayer):
                        w.crc = zlib.crc32(piece, w.crc)
                    elif not w.header_ok():
                        # Do not expose payload under a mismatched tar header.
                        continue
                    yield w.given[0], _Partial(piece)
                    del piece
        for w in wants:
            if w.done:
                continue
            w.done = True
            if w.got == w.hi - w.lo:
                result = w.result()
            else:
                # The decode ended cleanly before this Member's end: storage faults raise
                # inside the read, so the pointer names bytes the parent does not hold.
                result = InvalidArchive(f"Member {w.layer.name!r}: bytes {w.lo} to {w.hi} run past the end of "
                                        f"the {pos} bytes its block decodes to")
            for given in w.given:
                yield given, result
    except Exception as e:
        # Saved exceptions retain this frame. Drop partial Members before yielding any error.
        for w in wants:
            w.parts.clear()
        if _fatal(e):
            raise
        for w in wants:
            if not w.done:
                w.done = True
                error = _stream_error(w, e)
                for given in w.given:
                    yield given, error
    finally:
        if stream is not None:
            await stream.aclose()


def _zip_range(pointer: MemberPointer):
    if len(pointer.layers) != 1 or len(pointer.source) != 1 or pointer.series is not None:
        return None
    layer, obj = pointer.layers[0], pointer.source[0]
    if (not isinstance(layer, ZipLayer) or layer.encrypted or layer.strong or layer.method not in (0, 8)
            or obj.etag == UNPINNED or obj.size is None):
        return None
    end = predicted_end(layer, layer.csize)
    if (min(layer.lho, layer.hint, layer.csize, layer.usize) < 0 or end > obj.size
            or end - layer.lho > ZIP_SPAN or layer.usize > ZIP_OUTPUT):
        return None
    return obj, layer.lho, end, layer.usize


def _jobs(items, custom_decoders):
    """The read jobs for independent Members: each one alone, or a group of direct
    zip Members of one archive whose ranges lie close together. Groups are sorted by
    offset per archive across the whole selection, so the caller's order does not
    matter, and bound their stored span and decoded output separately."""
    if custom_decoders or len(items) == 1:
        for item in items:
            yield [item], None
        return
    sources = {}
    for item in items:
        span = _zip_range(item[1])
        if span is None:
            yield [item], None
        else:
            obj, start, end, size = span
            sources.setdefault(obj, []).append((start, end, size, item))
    for spans in sources.values():
        group = []
        for start, end, size, item in sorted(spans, key=lambda s: s[0]):
            if group and (start > hi + ZIP_GAP or end - lo > ZIP_SPAN or total + size > ZIP_OUTPUT):
                yield group, (lo, hi)
                group = []
            if not group:
                lo = hi = start
                total = 0
            hi = max(hi, end)
            total += size
            group.append(item)
        yield group, (lo, hi)


async def _alone(client: Client, items: list[tuple[MemberPointer | str, MemberPointer]], deliver=None, **kw,
                 ) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]:
    """Keep at most ALONE independent reads or bounded ZIP ranges in flight. With
    `deliver`, each job hands its results to it, streaming files of STREAM_AT bytes
    or more, and nothing is yielded."""

    async def one(group, span):
        archive = None
        if len(group) > 1:
            parts = client._parts(group[0][1].source)
            lo, hi = span
            archive = ZipContainer(ZipRange(parts, lo, await parts.get(lo, hi)))
        for given, pointer in group:
            if deliver is not None and archive is None and _large(pointer):
                await deliver(given, client.stream(pointer, **kw), _size(pointer))
                continue
            try:
                if archive is None:
                    data = await client.fetch(pointer, **kw)
                else:
                    layer = pointer.layers[0]
                    data = await read_all(archive.open(layer), 0, layer.usize)
            except Exception as e:
                if _fatal(e):
                    raise
                data = e.with_traceback(None)
            if deliver is None:
                ready.put_nowait((given, data))
            else:
                await deliver(given, data)

    # Each task's completion follows all its results in the same queue. Refill a slot
    # only after those results have been consumed, even when the caller is slow.
    ready = asyncio.Queue()
    todo = _jobs(items, client._decoders)
    running = set()
    try:
        while True:
            while len(running) < ALONE:
                job = next(todo, None)
                if job is None:
                    break
                task = asyncio.create_task(one(*job))
                running.add(task)
                task.add_done_callback(ready.put_nowait)
            if not running:
                return
            result = await ready.get()
            if not isinstance(result, tuple):
                running.remove(result)
                result.result()
            else:
                yield result
    finally:
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)


def _size(pointer: MemberPointer) -> int | None:
    layer = pointer.layers[-1] if pointer.layers else None
    return layer.usize if isinstance(layer, ZipLayer) else getattr(layer, "size", None)


def _large(pointer: MemberPointer) -> bool:
    size = _size(pointer)
    return size is None or size >= STREAM_AT


async def write_many(client: Client, pointers, open_file, failed: list, *, discard_limit: int | None,
                     password: bytes | None, keys: tuple) -> int:
    """Client.write_many: run fetch_many's plan and write each file as it is read.
    Solid blocks decode one at a time, streaming their large Members. Independent
    files then read up to ALONE at a time. Path destinations are written as their
    reads run. Writers from a context manager are opened one at a time, so a single
    archive writer can take every file. A read slot hands a file in memory to a
    write task and reads again, with up to HOLD bytes read and not yet written.
    Once a context manager has been written, large files up to HOLD are read into
    memory too, so large reads overlap while the one writer works. Each file's
    failure goes to `failed`."""
    options = dict(discard_limit=discard_limit, password=password, keys=keys)
    written = 0
    held = 0  # bytes read and not yet written
    room = asyncio.Condition()
    writes: set[asyncio.Task] = set()
    broken: list[BaseException] = []  # a write task's error that must end the call
    one_writer = asyncio.Lock()
    serial = False  # open_file has returned a context manager: writes go one at a time

    async def write(given, result) -> None:
        nonlocal written, serial
        chunks = async_chunks(result) if isinstance(result, bytes) else result
        meta = given.meta if isinstance(given, File) else None
        try:
            async with one_writer:
                target = open_file(given)
                if not isinstance(target, (str, os.PathLike)):
                    serial = True
                    with opened(target, meta) as output:
                        await write_chunks(output, chunks)
            if isinstance(target, (str, os.PathLike)):
                # Separate files: write alongside the other reads.
                with opened(target, meta) as output:
                    await write_chunks(output, chunks)
        except DeepfetchError as e:
            if _fatal(e):
                raise
            failed.append((given, e.with_traceback(None)))
            return
        written += 1

    async def write_now(given, result) -> None:
        if isinstance(result, DeepfetchError):
            failed.append((given, result))
            return
        try:
            await write(given, result)
        finally:
            if not isinstance(result, bytes):
                await result.aclose()

    async def write_held(given, data: bytes) -> None:
        nonlocal held
        try:
            await write(given, data)
        finally:
            async with room:
                held -= len(data)
                room.notify_all()

    def done(task: asyncio.Task) -> None:
        writes.discard(task)
        if not task.cancelled() and task.exception() is not None:
            broken.append(task.exception())

    async def deliver(given, result, size: int | None = None) -> None:
        """Called from a read slot. A file in memory is handed to a write task so
        the slot can read again; files waiting to be written hold up to HOLD bytes.
        A large file streams in the slot to a path, or when it is larger than HOLD."""
        nonlocal held
        if broken:
            raise broken[0]
        if isinstance(result, DeepfetchError):
            failed.append((given, result))
            return
        if not isinstance(result, bytes):
            # Only a context-manager writer holds the lock across awaits.
            if size is None or size > HOLD or not (serial or one_writer.locked()):
                await write_now(given, result)
                return
            async with room:
                await room.wait_for(lambda: held + size <= HOLD)
                held += size
            try:
                data = b"".join([chunk async for chunk in result])
            except DeepfetchError as e:
                async with room:
                    held -= size
                    room.notify_all()
                if _fatal(e):
                    raise
                failed.append((given, e.with_traceback(None)))
                return
            finally:
                await result.aclose()
            held += len(data) - size
        else:
            data = result
            async with room:
                # One file larger than HOLD still goes once nothing else is held.
                await room.wait_for(lambda: held == 0 or held + len(data) <= HOLD)
                held += len(data)
        task = asyncio.create_task(write_held(given, data))
        writes.add(task)
        task.add_done_callback(done)

    batch = None
    for job in plan(pointers):
        if isinstance(job, Batch):
            batch = job
        else:
            failed.append(job)
    if batch is None:
        return written
    try:
        for block, wants in batch.blocks.items():
            givens = [given for w in wants.values() for given in w.given]
            left = collections.Counter(map(id, givens))  # occurrences not yet delivered
            try:
                async with contextlib.aclosing(fetch_many(client, Batch({block: wants}, []), stream_at=STREAM_AT,
                                                          **options)) as results:
                    async for given, result in results:
                        left[id(given)] -= 1
                        # One decode in order: nothing to free, so write each file before the next.
                        await write_now(given, result)
            except DeepfetchError as e:
                # A shared decode that fails mid-Member ends the block: its other files fail too.
                if _fatal(e):
                    raise
                error = e.with_traceback(None)
                for given in givens:
                    if left[id(given)] > 0:
                        left[id(given)] -= 1
                        failed.append((given, error))
        async with contextlib.aclosing(_alone(client, batch.alone, deliver, **options)) as items:
            async for _ in items:
                pass
        while writes:
            await asyncio.wait(set(writes))
        if broken:
            raise broken[0]
    finally:
        for task in writes:
            task.cancel()
        await asyncio.gather(*writes, return_exceptions=True)
    return written


def buffered_chunks(result):
    if isinstance(result, DeepfetchError):
        raise result
    for start in range(0, len(result), 1 << 20):
        yield result[start:start + (1 << 20)]


async def async_chunks(result):
    for chunk in buffered_chunks(result):
        yield chunk
