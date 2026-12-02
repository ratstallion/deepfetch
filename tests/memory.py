"""An in-memory ObjectReader for tests. It records every call so tests can count requests."""

from __future__ import annotations

import asyncio
import hashlib
from typing import AsyncIterator

from deepfetch.errors import ObjectChanged
from deepfetch.models import SourceObject
from deepfetch.storage.base import ObjectInfo


class MemoryReader:
    """Objects live in a dict keyed by (bucket, key). The ETag is the hex MD5.
    `calls` holds ("head", key) and ("get", key, start, end) tuples. `chunk` is
    the size of the pieces read_range yields, so tests can split bodies finely."""

    def __init__(self, chunk: int = 1 << 16) -> None:
        self.objects: dict[tuple[str, str], bytes] = {}
        self.etags: dict[tuple[str, str], str] = {}  # computed once per put: objects change only by put
        self.calls: list[tuple] = []
        self.chunk = chunk

    def put(self, data: bytes, bucket: str = "b", key: str = "a.zip") -> SourceObject:
        self.objects[bucket, key] = data
        self.etags[bucket, key] = hashlib.md5(data).hexdigest()
        return SourceObject(bucket=bucket, key=key, etag=self.etags[bucket, key], size=len(data))

    def _get(self, bucket: str, key: str) -> tuple[bytes, str]:
        """The object and its ETag; FileNotFoundError when missing, as real readers raise."""
        if (bucket, key) not in self.objects:
            raise FileNotFoundError(f"s3://{bucket}/{key}")
        return self.objects[bucket, key], self.etags[bucket, key]

    def gets(self) -> list[tuple]:
        return [c for c in self.calls if c[0] == "get"]

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        self.calls.append(("head", key))
        data, etag = self._get(bucket, key)
        return ObjectInfo(size=len(data), etag=etag)

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        self.calls.append(("get", obj.key, start, end))
        data, etag = self._get(obj.bucket, obj.key)
        if etag != obj.etag:
            raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
        end = min(end, len(data))
        for i in range(start, end, self.chunk):
            await asyncio.sleep(0)
            yield data[i : min(i + self.chunk, end)]
