"""LocalReader: an ObjectReader and ObjectWriter over a directory, for tests and local use."""

from __future__ import annotations

import asyncio
import hashlib
import os
import tempfile
from pathlib import Path
from typing import AsyncIterator

from ..errors import ObjectChanged
from ..models import SourceObject
from .base import UNPINNED, ObjectInfo

CHUNK = 1024 * 1024


class LocalReader:
    """Objects are files at `root/bucket/key`. The ETag is the hex MD5 of the file,
    cached by (path, size, mtime_ns). Local files have no versions: `version_id`
    is ignored and ObjectInfo.version_id is always None."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self._etags: dict[tuple[str, int, int], str] = {}

    def path(self, bucket: str, key: str) -> Path:
        return self.root / bucket / key

    async def _etag(self, path: Path) -> tuple[int, str]:
        st = path.stat()
        cache_key = (str(path), st.st_size, st.st_mtime_ns)
        etag = self._etags.get(cache_key)
        if etag is None:
            etag = await asyncio.to_thread(_md5, path)
            self._etags[cache_key] = etag
        return st.st_size, etag

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        size, etag = await self._etag(self.path(bucket, key))
        return ObjectInfo(size=size, etag=etag)

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        if start >= end:
            return
        path = self.path(obj.bucket, obj.key)
        size, etag = await self._etag(path)
        if obj.etag != UNPINNED and etag != obj.etag:
            raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
        end = min(end, size)
        with open(path, "rb") as f:
            f.seek(start)
            pos = start
            while pos < end:
                chunk = f.read(min(CHUNK, end - pos))
                if not chunk:
                    return
                pos += len(chunk)
                yield chunk

    async def open_upload(self, bucket: str, key: str) -> LocalUpload:
        target = self.path(bucket, key)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.", suffix=".part")
        return LocalUpload(os.fdopen(fd, "wb"), Path(tmp), target)

    async def delete(self, bucket: str, key: str) -> None:
        self.path(bucket, key).unlink(missing_ok=True)


class LocalUpload:
    """Writes to a temp file next to the target. `close` renames it into place."""

    def __init__(self, file, tmp: Path, target: Path) -> None:
        self._file, self._tmp, self._target = file, tmp, target

    async def write(self, data: bytes) -> None:
        self._file.write(data)

    async def close(self) -> None:
        self._file.close()
        os.replace(self._tmp, self._target)

    async def abort(self) -> None:
        self._file.close()
        self._tmp.unlink(missing_ok=True)


def _md5(path: Path) -> str:
    h = hashlib.md5()
    with open(path, "rb") as f:
        while block := f.read(CHUNK):
            h.update(block)
    return h.hexdigest()
