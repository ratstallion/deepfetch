"""ObstoreReader: the default ObjectReader and ObjectWriter, over obstore's S3Store (ADR 0004)."""

from __future__ import annotations

from typing import AsyncIterator, Callable

import obstore as obs
from obstore.exceptions import PreconditionError
from obstore.store import S3Store

from ..errors import ObjectChanged
from ..models import SourceObject
from .base import RESUME_ATTEMPTS, UNPINNED, ObjectInfo

# Minimum chunk size obstore accumulates before it yields from a body stream.
CHUNK = 1024 * 1024


class ObstoreReader:
    """Keeps one S3Store per bucket. `store_factory(bucket)` builds it when given,
    else `S3Store(bucket, **store_kwargs)`, which also reads the AWS_* environment
    variables (explicit kwargs win). Errors other than a failed pin are obstore's
    own: NotFoundError (a FileNotFoundError), PermissionDeniedError, GenericError."""

    def __init__(self, *, store_factory: Callable[[str], S3Store] | None = None, **store_kwargs) -> None:
        self._factory = store_factory or (lambda bucket: S3Store(bucket, **store_kwargs))
        self._stores: dict[str, S3Store] = {}

    def store(self, bucket: str) -> S3Store:
        store = self._stores.get(bucket)
        if store is None:
            store = self._stores[bucket] = self._factory(bucket)
        return store

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        store = self.store(bucket)
        if version_id is None:
            meta = await obs.head_async(store, key)
        else:
            # head_async takes no version, so a versioned HEAD goes through get with head=True.
            meta = (await obs.get_async(store, key, options={"head": True, "version": version_id})).meta
        return ObjectInfo(size=meta["size"], etag=_unquote(meta["e_tag"]), version_id=meta["version"])

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        if obj.size is not None:
            end = min(end, obj.size)
        if start >= end:
            return
        store = self.store(obj.bucket)
        options: dict = {} if obj.etag == UNPINNED else {"if_match": f'"{obj.etag}"'}
        if obj.version_id is not None:
            options["version"] = obj.version_id
        pos, resumes = start, 0
        while pos < end:
            options["range"] = (pos, end)
            try:
                result = await obs.get_async(store, obj.key, options=options)
            except PreconditionError:
                raise ObjectChanged(obj.bucket, obj.key, obj.etag) from None
            except Exception:
                # S3 answers 416 to a range that starts at or past the end. obstore reports
                # that only as GenericError text, so a HEAD tells the cases apart instead.
                if pos == start and obj.size is None:
                    info = await self.head(obj.bucket, obj.key, obj.version_id)
                    if start >= info.size:
                        return
                raise
            etag = _unquote(result.meta["e_tag"])
            if obj.etag != UNPINNED and etag != obj.etag:
                raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
            end = min(end, result.range[1])
            chunks = result.stream(min_chunk_size=CHUNK).__aiter__()
            while True:
                try:
                    chunk = await chunks.__anext__()
                except StopAsyncIteration:
                    return
                except Exception:
                    # The body dropped after the headers arrived. Resume from pos with the same pin.
                    resumes += 1
                    if resumes > RESUME_ATTEMPTS:
                        raise
                    break
                pos += len(chunk)
                yield chunk

    async def open_upload(self, bucket: str, key: str) -> ObstoreUpload:
        return ObstoreUpload(obs.open_writer_async(self.store(bucket), key))

    async def delete(self, bucket: str, key: str) -> None:
        await obs.delete_async(self.store(bucket), key)


class ObstoreUpload:
    """Wraps obstore's AsyncWritableFile. It buffers 10 MiB and switches to a
    multipart upload past that. AsyncWritableFile has no abort method, but its
    `__aexit__` with an exception aborts the multipart upload (or skips the
    single PUT), so `abort` calls that."""

    def __init__(self, file) -> None:
        self._file = file

    async def write(self, data: bytes) -> None:
        try:
            await self._file.write(data)
        except BaseException as e:
            await self._abandon(e)
            raise

    async def close(self) -> None:
        await self._file.close()

    async def abort(self) -> None:
        await self._abandon(RuntimeError("upload aborted"))

    async def _abandon(self, exc: BaseException) -> None:
        try:
            await self._file.__aexit__(type(exc), exc, exc.__traceback__)
        except Exception:
            pass


def _unquote(etag: str | None) -> str:
    return (etag or "").strip('"')
