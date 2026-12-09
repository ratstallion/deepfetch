"""Storage protocols (ADR 0004) and the ByteSource that formats read through (ADR 0007)."""

from __future__ import annotations

from typing import AsyncIterator, Protocol, runtime_checkable

import msgspec

from ..models import Restart, Seek, SourceObject

# How many times an adapter resumes one interrupted response body.
RESUME_ATTEMPTS = 3

# A SourceObject whose etag is UNPINNED reads with no If-Match and no ETag check.
# Only seek checkpoint index entries use it; their CRC checks them instead (ADR 0009).
UNPINNED = "*"


class ObjectInfo(msgspec.Struct, frozen=True):
    size: int
    etag: str  # without quotes
    version_id: str | None = None


@runtime_checkable
class ObjectReader(Protocol):
    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        """Size, ETag and version of one object. Not found errors are the adapter's own."""
        ...

    def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)), pinned to obj.etag and obj.version_id,
        unless obj.etag is UNPINNED.

        A 412 or a response ETag that differs from obj.etag raises ObjectChanged.
        An interrupted body resumes from the first missing byte with the same pin,
        up to RESUME_ATTEMPTS times. Callers check the byte count they need.
        """
        ...


@runtime_checkable
class UploadSink(Protocol):
    async def write(self, data: bytes) -> None: ...

    async def close(self) -> None:
        """Complete the upload. The object becomes visible only now."""
        ...

    async def abort(self) -> None:
        """Abandon the upload. Nothing becomes visible."""
        ...


@runtime_checkable
class ObjectWriter(Protocol):
    async def open_upload(self, bucket: str, key: str) -> UploadSink: ...


def can_upload(obj) -> bool:
    """Whether `obj` can write objects: it has an `open_upload` method. Unlike
    isinstance(obj, ObjectWriter), this sees methods a wrapper forwards through
    __getattr__, which Python 3.12 and later leave out of Protocol checks."""
    return callable(getattr(obj, "open_upload", None))


class ByteSource(Protocol):
    """Bytes one step produces: the storage objects, a Member's stored or decoded
    bytes, a tar Member, a gzip stream (ADR 0007, "Decide the Container interface
    in code").

    `size` is None when it is unknown until the bytes are read, as for a gzip
    stream. `seekable` False means a read that starts past 0 decodes from the
    start, or from the seek checkpoint or restart point `seek` names, and
    discards what comes before.
    """

    size: int | None
    seekable: bool

    def read(self, start: int, end: int, *, seek: Seek | Restart | None = None,
             discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). A source passes `seek` and
        `discard_limit` on to its parent. A non-seekable source raises
        DiscardLimitExceeded when reaching `start` would decode and discard more
        than `discard_limit` bytes. None means no limit."""
        ...
