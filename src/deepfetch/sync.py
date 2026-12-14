"""A thin sync wrapper over Client for sync callers such as dramatiq workers.

One event loop runs on a private daemon thread, so the wrapper works from any
thread, including one that already runs its own loop elsewhere. Calls from
several threads share that loop and run concurrently on it.
"""

from __future__ import annotations

import asyncio
import os
import threading
from contextlib import closing
from typing import overload, AsyncIterator, BinaryIO, Coroutine, Iterable, Iterator, Sequence, TypeVar

from .client import DEFAULT, Client, Scan
from .errors import DeepfetchError
from .destination import Destination, OpenFile, destination, write_all
from .images.bde import VolumeKey
from .models import File, MemberPointer, Record

T = TypeVar("T")
RECORD_BATCH = 1000  # records pulled per hop to the loop thread
PIECE_BATCH = 1 << 20  # stream bytes pulled per hop to the loop thread


class SyncScan:
    """A Scan for sync callers: `header` now, records as you iterate. Iterate once.
    Close it, or use `with`, when you stop iterating before the end."""

    def __init__(self, owner: SyncClient, scan: Scan) -> None:
        self._owner, self._scan = owner, scan
        self.header = scan.header

    def __iter__(self) -> Iterator[Record]:
        return self._owner._iterate(aiter(self._scan), RECORD_BATCH)

    def __enter__(self) -> SyncScan:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        self._owner._run(self._scan.aclose())

    def pointer(self, record: Record) -> MemberPointer:
        return self._scan.pointer(record)


class SyncClient:
    """The same calls as Client, blocking. Takes the same arguments."""

    def __init__(self, reader=None, **kwargs) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="deepfetch-loop", daemon=True)
        self._thread.start()
        try:
            self._client = self._run(_build(reader, kwargs))
        except BaseException:
            self._stop_loop()
            raise

    def __enter__(self) -> SyncClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._loop.is_closed():
            return
        try:
            # Calls still running on other threads get CancelledError instead of
            # waiting forever on a stopped loop.
            self._run(_cancel_others())
            self._run(self._client.close())
        finally:
            self._stop_loop()

    def _stop_loop(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join()
        self._loop.close()

    @property
    def client(self) -> Client:
        return self._client

    def scan(self, bucket: str, key: str | Sequence[str], *, version_id: str | None = None,
             chunk_size: int = 8 << 20, concurrency: int = 4, checkpoints: str | None = None,
             password: str | bytes | None = None, keys: Sequence[VolumeKey] = (), deleted: bool = False,
             snapshots: bool = False) -> SyncScan:
        """See Client.scan."""
        return SyncScan(self, self._run(self._client.scan(
            bucket, key, version_id=version_id, chunk_size=chunk_size, concurrency=concurrency,
            checkpoints=checkpoints, password=password, keys=keys, deleted=deleted, snapshots=snapshots)))

    def scan_member(self, pointer: File | MemberPointer | str, *, chunk_size: int = 8 << 20, concurrency: int = 4,
                    checkpoints: str | None = None, password: str | bytes | None = None,
                    keys: Sequence[VolumeKey] = (), deleted: bool = False, snapshots: bool = False) -> SyncScan:
        """See Client.scan_member."""
        return SyncScan(self, self._run(self._client.scan_member(
            pointer, chunk_size=chunk_size, concurrency=concurrency, checkpoints=checkpoints, password=password,
            keys=keys, deleted=deleted, snapshots=snapshots)))

    def files(self, bucket: str | File | MemberPointer, key: str | Sequence[str] | None = None, *,
              nested: bool | str | tuple[str, ...] = False, concurrency: int = 16, version_id: str | None = None,
              password: str | bytes | None = None, keys: Sequence[VolumeKey] = (), deleted: bool = False,
              snapshots: bool = False, skipped: list[tuple[str, DeepfetchError]] | None = None) -> Iterator[File]:
        """See Client.files."""
        return self._iterate(self._client.files(
            bucket, key, nested=nested, concurrency=concurrency, version_id=version_id, password=password,
            keys=keys, deleted=deleted, snapshots=snapshots, skipped=skipped), RECORD_BATCH)

    def walk(self, bucket: str, key: str | Sequence[str], *, nested: bool | str | tuple[str, ...] = True,
             concurrency: int = 16, version_id: str | None = None, password: str | bytes | None = None,
             keys: Sequence[VolumeKey] = (), deleted: bool = False, snapshots: bool = False,
             skipped: list[tuple[str, DeepfetchError]] | None = None,
             ) -> Iterator[tuple[str, Record, MemberPointer]]:
        """See Client.walk."""
        return self._iterate(self._client.walk(
            bucket, key, nested=nested, concurrency=concurrency, version_id=version_id, password=password,
            keys=keys, deleted=deleted, snapshots=snapshots, skipped=skipped), RECORD_BATCH)

    def write_manifest(self, scan: SyncScan, out: str | BinaryIO, *, gzip: bool = False) -> int:
        return self._run(self._client.write_manifest(scan._scan, out, gzip=gzip))

    def read_manifest(self, source: str | os.PathLike | BinaryIO) -> SyncScan:
        return SyncScan(self, self._run(self._client.read_manifest(source)))

    @overload
    def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
              discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
              keys: Sequence[VolumeKey] = (), into: None = None) -> bytes: ...

    @overload
    def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
              discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
              keys: Sequence[VolumeKey] = (), into: Destination) -> None: ...

    def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
              discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
              keys: Sequence[VolumeKey] = (), into: Destination | None = None) -> bytes | None:
        """See Client.fetch. With `into`, the file is written on the calling thread."""
        if into is not None:
            if first is not None:
                raise ValueError("into requires a complete read")
            chunks = self.stream(pointer, raw=raw, discard_limit=discard_limit, password=password, keys=keys)
            meta = pointer.meta if isinstance(pointer, File) else None
            with destination(into, meta) as output, closing(chunks):
                for chunk in chunks:
                    write_all(output, chunk)
            return None
        return self._run(self._client.fetch(pointer, first=first, raw=raw, discard_limit=discard_limit,
                                            password=password, keys=keys))

    def write_many(self, pointers: Iterable[File | MemberPointer | str], open_file: OpenFile, *,
                   discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
                   keys: Sequence[VolumeKey] = (),
                   failed: list[tuple[File | MemberPointer | str, DeepfetchError]] | None = None) -> int:
        """See Client.write_many. `open_file` runs on the client's event loop thread."""
        return self._run(self._client.write_many(pointers, open_file, discard_limit=discard_limit,
                                                 password=password, keys=keys, failed=failed))

    def stream(self, pointer: File | MemberPointer | str, *, raw: bool = False, discard_limit: int | None = DEFAULT,
               password: str | bytes | None = None, keys: Sequence[VolumeKey] = ()) -> Iterator[bytes]:
        """See Client.stream."""
        stream = self._client.stream(pointer, raw=raw, discard_limit=discard_limit, password=password, keys=keys)
        return self._iterate(stream, 1 << 30, PIECE_BATCH)

    def fetch_many(self, pointers: Iterable[File | MemberPointer | str], *, discard_limit: int | None = DEFAULT,
                   password: str | bytes | None = None, keys: Sequence[VolumeKey] = (),
                   ) -> Iterator[tuple[File | MemberPointer | str, bytes | DeepfetchError]]:
        """See Client.fetch_many."""
        return self._iterate(self._client.fetch_many(pointers, discard_limit=discard_limit, password=password,
                                                     keys=keys), 1)

    def layout(self, pointer: File | MemberPointer | str) -> bytes | None:
        return self._run(self._client.layout(pointer))

    def add_layout(self, layout: bytes) -> None:
        self._client.add_layout(layout)

    def _run(self, coro: Coroutine[object, object, T]) -> T:
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result()

    def _iterate(self, agen: AsyncIterator[T], count: int, size: int | None = None) -> Iterator[T]:
        """Iterate an async iterator from this thread. Each hop to the loop thread pulls
        up to `count` items, or items up to `size` bytes, so a long iteration pays the
        thread switch once per batch, not once per item. An error is raised after the
        items before it are yielded."""
        try:
            while True:
                items, error, done = self._run(_take(agen, count, size))
                yield from items
                if error is not None:
                    raise error
                if done:
                    return
        finally:
            aclose = getattr(agen, "aclose", None)
            if aclose is not None and not self._loop.is_closed():
                self._run(aclose())


async def _take(agen: AsyncIterator[T], count: int, size: int | None) -> tuple[list[T], BaseException | None, bool]:
    """Up to `count` items of `agen` (or items up to `size` bytes), the error that
    stopped it, and whether it ended."""
    items: list[T] = []
    total = 0
    try:
        while len(items) < count:
            item = await agen.__anext__()
            items.append(item)
            if size is not None:
                total += len(item)
                if total >= size:
                    break
    except StopAsyncIteration:
        return items, None, True
    except Exception as e:
        return items, e, True
    return items, None, False


async def _cancel_others() -> None:
    me = asyncio.current_task()
    others = [t for t in asyncio.all_tasks() if t is not me]
    for task in others:
        task.cancel()
    await asyncio.gather(*others, return_exceptions=True)


async def _build(reader, kwargs) -> Client:
    # Built on the loop thread, so anything the reader binds to a loop binds to this one.
    return Client(reader, **kwargs)
