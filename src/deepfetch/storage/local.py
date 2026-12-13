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
    cached by path, file identity, size and timestamps. Local files have no versions: `version_id`
    is ignored and ObjectInfo.version_id is always None."""

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = Path(root)
        self._etags: dict[Path, tuple[tuple, str]] = {}
        self._pending: dict[tuple, asyncio.Task] = {}

    def path(self, bucket: str, key: str) -> Path:
        return self.root / bucket / key

    async def _etag(self, path: Path, st: os.stat_result) -> str | None:
        identity = _identity(st)
        cached = self._etags.get(path)
        if cached is not None and cached[0] == identity:
            return cached[1]

        key = (asyncio.get_running_loop(), path, identity)
        task = self._pending.get(key)
        if task is None:
            task = asyncio.create_task(asyncio.to_thread(_md5, path, identity))
            self._pending[key] = task

            def done(finished):
                self._pending.pop(key, None)
                if not finished.cancelled() and finished.exception() is None:
                    if (digest := finished.result()) is not None:
                        self._etags[path] = (identity, digest)

            task.add_done_callback(done)
        return await asyncio.shield(task)

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        path = self.path(bucket, key)
        for _ in range(2):
            with open(path, "rb") as f:
                st = os.fstat(f.fileno())
            digest = await self._etag(path, st)
            if digest is not None:
                return ObjectInfo(size=st.st_size, etag=digest)
        raise OSError(f"file changed while hashing: {path}")

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        if start >= end:
            return
        path = self.path(obj.bucket, obj.key)
        with open(path, "rb") as f:
            st = os.fstat(f.fileno())
            if obj.etag != UNPINNED:
                etag = await self._etag(path, st)
                if etag != obj.etag:
                    raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
            end = min(end, st.st_size)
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


def _identity(st: os.stat_result) -> tuple:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _md5(path: Path, identity: tuple) -> str | None:
    """Return no digest if the file changes between opening and finishing the hash."""
    h = hashlib.md5()
    with open(path, "rb") as f:
        if _identity(os.fstat(f.fileno())) != identity:
            return None
        while block := f.read(CHUNK):
            h.update(block)
        if _identity(os.fstat(f.fileno())) != identity:
            return None
    return h.hexdigest()
