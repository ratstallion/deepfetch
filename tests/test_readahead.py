import asyncio
import contextlib

import pytest

from deepfetch import readahead


async def test_results_come_in_order_with_at_most_depth_running():
    running, most = 0, 0

    async def load(n: int) -> int:
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.001 * (5 - n % 5))  # later items finish first
        running -= 1
        return n * n

    got = [pair async for pair in readahead.ahead(range(12), load, depth=3)]
    assert got == [(n, n * n) for n in range(12)]
    assert most == 3


async def test_closing_early_cancels_the_loads_in_flight():
    started, cancelled = [], []

    async def load(n: int) -> int:
        started.append(n)
        try:
            await asyncio.sleep(10 if n else 0)
        except asyncio.CancelledError:
            cancelled.append(n)
            raise
        return n

    async with contextlib.aclosing(readahead.ahead(range(100), load, depth=4)) as loaded:
        async for item, _ in loaded:
            break
    assert item == 0 and started[:4] == [0, 1, 2, 3] and len(started) <= 5
    assert cancelled == started[1:]  # every load still running was cancelled


async def test_pure_decode_can_be_cancelled_between_chunks():
    consumed = []

    def chunks():
        for i in range(16):
            consumed.append(i)
            yield bytes(65536)

    task = asyncio.create_task(readahead.decoded(chunks(), 1 << 20, accelerated=False))
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert 0 < len(consumed) < 16


async def test_an_error_cancels_the_rest():
    cancelled = []

    async def load(n: int) -> int:
        if n == 0:
            raise ValueError("bad batch")
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            cancelled.append(n)
            raise

    with pytest.raises(ValueError):
        async for _ in readahead.ahead(range(5), load, depth=3):
            pass
    assert cancelled == [1, 2]
