"""Read ahead: run a file's batch reads a few at a time and use them in order.

A compressed file in a Filesystem (NTFS LZNT1, WOF, decmpfs) is read in batches of
chunks. Awaiting each batch before starting the next makes a large file cost one
request latency per batch, one after another; running DEPTH of them at once
makes it cost about one latency per DEPTH batches, as Parts does for long ranges.
"""

from __future__ import annotations

import asyncio
import collections
from typing import AsyncIterator, Awaitable, Callable, Iterable, TypeVar

K = TypeVar("K")
T = TypeVar("T")

DEPTH = 4  # batch reads in flight per read
BATCH = 4 << 20  # decoded bytes per batch: DEPTH batches bound one read's memory


async def ahead(items: Iterable[K], load: Callable[[K], Awaitable[T]],
                depth: int = DEPTH) -> AsyncIterator[tuple[K, T]]:
    """Yield (item, load(item)'s result) for each item in order, with up to `depth`
    loads running. `items` is consumed lazily, one item past each result taken.
    Close the iterator (contextlib.aclosing) to cancel the loads still running
    when a caller stops early; an error cancels them too."""
    it = iter(items)
    pending: collections.deque[tuple[K, asyncio.Future]] = collections.deque()

    def start() -> None:
        for item in it:
            pending.append((item, asyncio.ensure_future(load(item))))
            return

    try:
        for _ in range(depth):
            start()
        while pending:
            item, task = pending[0]
            result = await task
            pending.popleft()
            start()
            yield item, result
    finally:
        for _, task in pending:
            task.cancel()
        await asyncio.gather(*(task for _, task in pending), return_exceptions=True)


async def decoded(decode: Callable[[], T], size: int) -> T:
    """`decode()`, in a worker thread when it makes at least 1 MiB, so the event loop
    keeps the next batches' reads moving while a large batch decodes."""
    return await asyncio.to_thread(decode) if size >= 1 << 20 else decode()
