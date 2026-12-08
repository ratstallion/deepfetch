"""A simulated object store for the fan-out benchmark: local files served with the
latency and bandwidth of a remote store.

Every HEAD and GET waits `latency` before its first byte. A GET then delivers
its bytes in pieces of at most PIECE bytes, no faster than `stream_bps` per GET,
and no faster than `total_bps` across every GET of every process that shares
one `clock`. The ETag is the size and mtime, so no process hashes a source.

asyncio waits in whole milliseconds, so a wait under 1 ms takes about 1.1 ms. That
inflates the transfer time of small files by up to 1 ms. The shared clock does
not depend on it, so runs bound by the shared cap are not affected.
"""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import time
from pathlib import Path
from typing import AsyncIterator

from deepfetch.errors import ObjectChanged
from deepfetch.models import SourceObject
from deepfetch.storage.base import UNPINNED, ObjectInfo
from deepfetch.storage.local import LocalReader

PIECE = 1 << 20


def shared_clock():
    """The aggregate bandwidth clock: the time the shared link is next free. Make it
    before forking the workers and pass it to each SimReader."""
    return multiprocessing.get_context("fork").Value("d", 0.0)


class SimReader:
    """An ObjectReader over `root/bucket/key` (as LocalReader), slowed to a remote
    store's speed. Counts HEADs, GETs and bytes. With `trace` a list, each GET
    appends its waits as (kind, start, end) intervals in time.monotonic(), kind
    "latency" or "transfer", for the per-fetch breakdown."""

    def __init__(self, root: str | os.PathLike, *, latency: float = 0.020, stream_bps: float = 100e6,
                 total_bps: float = 1.5e9, clock=None, trace: list | None = None) -> None:
        self.root = Path(root)
        self.latency, self.stream_bps, self.total_bps = latency, stream_bps, total_bps
        self.clock = clock
        self.trace = trace
        self.heads = self.gets = self.bytes = 0
        self.cpu = 0.0  # seconds this reader spent reading files and pacing, outside its waits
        self._fds: dict[str, tuple[int, int, str]] = {}  # path: (fd, size, etag)
        self._local = LocalReader(root)  # for uploads: the checkpoint index a scan writes

    def _open(self, bucket: str, key: str) -> tuple[int, int, str]:
        path = str(self.root / bucket / key)
        hit = self._fds.get(path)
        if hit is None:
            fd = os.open(path, os.O_RDONLY)
            st = os.fstat(fd)
            hit = self._fds[path] = (fd, st.st_size, f"{st.st_size:x}-{st.st_mtime_ns:x}")
        return hit

    async def _wait(self, kind: str, until: float) -> None:
        now = time.monotonic()
        if until > now:
            await asyncio.sleep(until - now)
            if self.trace is not None:
                self.trace.append((kind, now, time.monotonic()))

    def _reserve(self, n: int) -> float:
        """Book n bytes on the shared link; the time they finish crossing it."""
        if self.clock is None or not self.total_bps:
            return 0.0
        with self.clock.get_lock():
            start = max(time.monotonic(), self.clock.value)
            self.clock.value = end = start + n / self.total_bps
        return end

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        self.heads += 1
        await self._wait("latency", time.monotonic() + self.latency)
        try:
            _, size, etag = self._open(bucket, key)
        except FileNotFoundError:
            raise FileNotFoundError(f"{bucket}/{key}") from None
        return ObjectInfo(size=size, etag=etag)

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        if start >= end:
            return
        self.gets += 1
        await self._wait("latency", time.monotonic() + self.latency)
        t = time.process_time()
        fd, size, etag = self._open(obj.bucket, obj.key)
        if obj.etag != UNPINNED and obj.etag != etag:
            raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
        end = min(end, size)
        due = time.monotonic()  # when this GET's stream has delivered what it has sent
        while start < end:
            data = os.pread(fd, min(PIECE, end - start), start)
            if not data:
                break
            start += len(data)
            self.bytes += len(data)
            due = max(due + len(data) / self.stream_bps, self._reserve(len(data)))
            self.cpu += time.process_time() - t
            await self._wait("transfer", due)
            yield data
            t = time.process_time()
        self.cpu += time.process_time() - t

    async def open_upload(self, bucket: str, key: str):
        return await self._local.open_upload(bucket, key)

    def close(self) -> None:
        for fd, _, _ in self._fds.values():
            os.close(fd)
        self._fds.clear()


def union(intervals: list[tuple[float, float]]) -> list[tuple[float, float]]:
    """Merge overlapping (start, end) intervals."""
    out: list[list[float]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            out[-1][1] = max(out[-1][1], e)
        else:
            out.append([s, e])
    return [(s, e) for s, e in out]


def measure(intervals: list[tuple[float, float]]) -> float:
    return sum(e - s for s, e in intervals)


def minus(a: list[tuple[float, float]], b: list[tuple[float, float]]) -> float:
    """Length of union(a) not covered by union(b)."""
    a, b = union(a), union(b)
    total, j = 0.0, 0
    for s, e in a:
        cur = s
        while j < len(b) and b[j][1] <= cur:
            j += 1
        k = j
        while k < len(b) and b[k][0] < e:
            if b[k][0] > cur:
                total += b[k][0] - cur
            cur = max(cur, b[k][1])
            k += 1
        if cur < e:
            total += e - cur
    return total
