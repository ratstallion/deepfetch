"""Fetch many Members, decoding each solid block once (`Client.fetch_many`).

A solid block is the Members one decode serves: the tar Members of one group of a
compressed stream, or the Members of one 7z folder (`MemberPointer.block`). Its
decoded parent is read once, from the latest restart point or seek checkpoint at
or before its first Member to the end of its last, and each Member's bytes are
cut from that read as it passes them. Pointers with no block are fetched one by
one, as `fetch` does.
"""

from __future__ import annotations

import asyncio
import contextlib
import zlib
from typing import TYPE_CHECKING, AsyncIterator, Iterable

from .archives.tar import BLOCK as TAR_HEADER
from .errors import (
    CorruptData, CRCMismatch, DeepfetchError, InvalidArchive, InvalidPointer, MemberMismatch, ObjectChanged,
    ShortRead, SizeMismatch, WrongPassword,
)
from .models import MemberPointer, SevenZipLayer, TarLayer
from .source import short_read

if TYPE_CHECKING:
    from .client import Client

ALONE = 8  # pointers with no block fetched at once


async def fetch_many(client: Client, pointers: Iterable[MemberPointer | str], *, discard_limit: int | None,
                     password: bytes | None, keys: tuple,
                     ) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]:
    """Yield (pointer as given, bytes or error) once per pointer given: each block's
    Members in decoded order, then the pointers with no block as they finish. A
    storage error raises."""
    from .client import as_pointer

    blocks: dict[str, dict[MemberPointer, _Want]] = {}
    alone: list[tuple[MemberPointer | str, MemberPointer]] = []
    for given in pointers:
        try:
            pointer = as_pointer(given)
        except InvalidPointer as e:
            yield given, e
            continue
        block = pointer.block
        if block is None:
            alone.append((given, pointer))
            continue
        wants = blocks.setdefault(block, {})
        if pointer not in wants:
            wants[pointer] = _Want(pointer)
        wants[pointer].given.append(given)

    for wants in blocks.values():
        ordered = sorted(wants.values(), key=lambda w: (w.lo, w.hi))
        async with contextlib.aclosing(_block(client, ordered, discard_limit, password, keys)) as items:
            async for item in items:
                yield item

    async with contextlib.aclosing(_alone(client, alone, discard_limit=discard_limit, password=password,
                                          keys=keys)) as items:
        async for item in items:
            yield item


class _Want:
    """One Member of a block: [lo, hi) of the decoded parent, whose first `head`
    bytes are its tar header block. `given` holds each occurrence of its pointer.
    Bytes gather in `parts` until the decode passes `hi`."""

    def __init__(self, pointer: MemberPointer):
        layer = pointer.layers[-1]
        self.pointer, self.layer = pointer, layer
        self.head = TAR_HEADER if isinstance(layer, TarLayer) else 0
        self.lo = layer.offset - self.head
        self.hi = layer.offset + layer.size
        self.given: list[MemberPointer | str] = []
        self.hcrc = 0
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
            self.hcrc = zlib.crc32(chunk[a : a + n], self.hcrc)
            a += n
        if a < b:
            self.parts.append(chunk if a == 0 and b == len(chunk) else chunk[a:b])

    def result(self) -> bytes | DeepfetchError:
        """The Member's bytes once its own checks pass, else the error `fetch` raises."""
        data = b"".join(self.parts)
        self.parts = []
        layer = self.layer
        if isinstance(layer, TarLayer):
            if self.hcrc != layer.hcrc:
                return MemberMismatch(f"tar header at offset {layer.offset - TAR_HEADER} belongs to a different "
                                      f"Member than {layer.name!r}")
        elif layer.crc32 is not None and zlib.crc32(data) != layer.crc32:
            if layer.encrypted:
                return WrongPassword(f"7z Member {layer.name!r} does not decrypt: wrong password, or corrupt")
            return CRCMismatch(f"7z Member {layer.name!r} CRC-32 is {zlib.crc32(data):08x}, "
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
                 keys: tuple) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]:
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
        for w in wants:
            if w.done:
                continue
            w.done = True
            if w.got == w.hi - w.lo:
                result = w.result()
            else:
                result = short_read(src, w.lo, w.hi, w.got, f"Member {w.layer.name!r}")
                if _fatal(result):
                    raise result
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


async def _alone(client: Client, items: list[tuple[MemberPointer | str, MemberPointer]], **kw,
                 ) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]:
    """Fetch pointers with no block, ALONE at a time, yielding each as it finishes."""

    async def one(given, pointer):
        try:
            return given, await client.fetch(pointer, **kw)
        except Exception as e:
            if _fatal(e):
                raise
            return given, e

    todo = iter(items)
    running: set[asyncio.Future] = set()
    try:
        while True:
            for given, pointer in todo:
                running.add(asyncio.ensure_future(one(given, pointer)))
                if len(running) >= ALONE:
                    break
            if not running:
                return
            done, _ = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
            while done:
                task = done.pop()
                # Keep the other completed tasks for cleanup if this one raises or the caller stops.
                running.remove(task)
                yield task.result()
                del task
    finally:
        for task in running:
            task.cancel()
        await asyncio.gather(*running, return_exceptions=True)
