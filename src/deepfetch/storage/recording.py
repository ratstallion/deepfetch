"""RecordingReader: wraps a reader and records every call, for request-count tests."""

from __future__ import annotations

from contextlib import aclosing
from typing import AsyncIterator

from ..models import SourceObject
from .base import ObjectInfo


class RecordingReader:
    """Records `("head", bucket, key)` and `("read", bucket, key, start, end)` in
    `calls`. Any other attribute, such as `open_upload` or `delete`, comes from the
    inner reader, so `isinstance(rec, ObjectWriter)` holds exactly when it holds
    for the inner reader."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.calls: list[tuple] = []

    def __getattr__(self, name: str):
        if name == "inner":
            raise AttributeError(name)
        return getattr(self.inner, name)

    @property
    def heads(self) -> int:
        return sum(1 for c in self.calls if c[0] == "head")

    @property
    def reads(self) -> int:
        return sum(1 for c in self.calls if c[0] == "read")

    def reset(self) -> None:
        self.calls.clear()

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        self.calls.append(("head", bucket, key))
        return await self.inner.head(bucket, key, version_id)

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        self.calls.append(("read", obj.bucket, obj.key, start, end))
        async with aclosing(self.inner.read_range(obj, start, end)) as chunks:
            async for chunk in chunks:
                yield chunk
