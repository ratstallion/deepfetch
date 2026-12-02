"""Boto3Reader: an ObjectReader and ObjectWriter over a caller's sync boto3 S3 client (ADR 0004).

This module never imports boto3 or botocore, so deepfetch does not depend on them.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from typing import AsyncIterator

from ..errors import ObjectChanged
from ..models import SourceObject
from .base import RESUME_ATTEMPTS, UNPINNED, ObjectInfo

CHUNK = 1024 * 1024
PART_SIZE = 16 * 1024 * 1024
PARTS_IN_FLIGHT = 4


class Boto3Reader:
    """Runs the client's calls in a thread pool sized from the client's
    `max_pool_connections`, or `max_workers` when given. Errors other than a
    failed pin are botocore's own, unwrapped."""

    def __init__(self, client, *, max_workers: int | None = None) -> None:
        self.client = client
        if max_workers is None:
            max_workers = getattr(getattr(client.meta, "config", None), "max_pool_connections", None) or 10
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="deepfetch-boto3")

    async def _run(self, fn, /, **kwargs):
        return await asyncio.get_running_loop().run_in_executor(self._pool, partial(fn, **kwargs))

    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo:
        kwargs = {"Bucket": bucket, "Key": key}
        if version_id is not None:
            kwargs["VersionId"] = version_id
        resp = await self._run(self.client.head_object, **kwargs)
        return ObjectInfo(size=resp["ContentLength"], etag=_unquote(resp["ETag"]), version_id=resp.get("VersionId"))

    async def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]:
        if obj.size is not None:
            end = min(end, obj.size)
        if start >= end:
            return
        kwargs = {"Bucket": obj.bucket, "Key": obj.key}
        if obj.etag != UNPINNED:
            kwargs["IfMatch"] = f'"{obj.etag}"'
        if obj.version_id is not None:
            kwargs["VersionId"] = obj.version_id
        pos, resumes = start, 0
        while pos < end:
            try:
                resp = await self._run(self.client.get_object, Range=f"bytes={pos}-{end - 1}", **kwargs)
            except Exception as e:
                status, code = _error_status(e)
                if status == 412 or code == "PreconditionFailed":
                    raise ObjectChanged(obj.bucket, obj.key, obj.etag) from None
                if (status == 416 or code == "InvalidRange") and pos == start:
                    return  # the range starts at or past the end of the object
                raise
            body = resp["Body"]
            try:
                etag = _unquote(resp.get("ETag"))
                if obj.etag != UNPINNED and etag != obj.etag:
                    raise ObjectChanged(obj.bucket, obj.key, obj.etag, etag)
                end = min(end, pos + resp["ContentLength"])
                while pos < end:
                    try:
                        chunk = await self._run(body.read, amt=min(CHUNK, end - pos))
                    except Exception:
                        # The body dropped (urllib3 or botocore read error). Resume from pos.
                        resumes += 1
                        if resumes > RESUME_ATTEMPTS:
                            raise
                        break
                    if not chunk:
                        return
                    pos += len(chunk)
                    yield chunk
            finally:
                body.close()

    async def open_upload(self, bucket: str, key: str) -> Boto3Upload:
        return Boto3Upload(self, bucket, key)

    async def delete(self, bucket: str, key: str) -> None:
        await self._run(self.client.delete_object, Bucket=bucket, Key=key)


class Boto3Upload:
    """Buffers writes into 16 MiB parts and uploads up to 4 at once. Output smaller
    than one part goes up as one PutObject on `close`. Any failure, or `abort`,
    sends AbortMultipartUpload."""

    def __init__(self, reader: Boto3Reader, bucket: str, key: str) -> None:
        self._reader, self._bucket, self._key = reader, bucket, key
        self._buf = bytearray()
        self._upload_id: str | None = None
        self._parts: list[asyncio.Task] = []
        self._in_flight: set[asyncio.Task] = set()

    async def write(self, data: bytes) -> None:
        self._buf += data
        try:
            while len(self._buf) >= PART_SIZE:
                part = bytes(self._buf[:PART_SIZE])
                del self._buf[:PART_SIZE]
                await self._send(part)
        except BaseException:
            await self.abort()
            raise

    async def close(self) -> None:
        client = self._reader.client
        try:
            if self._upload_id is None:
                await self._reader._run(client.put_object, Bucket=self._bucket, Key=self._key, Body=bytes(self._buf))
                return
            if self._buf:
                await self._send(bytes(self._buf))
                self._buf.clear()
            parts = await asyncio.gather(*self._parts)
            await self._reader._run(
                client.complete_multipart_upload, Bucket=self._bucket, Key=self._key,
                UploadId=self._upload_id, MultipartUpload={"Parts": list(parts)},
            )
        except BaseException:
            await self.abort()
            raise

    async def abort(self) -> None:
        self._buf.clear()
        for task in self._parts:
            task.cancel()
        await asyncio.gather(*self._parts, return_exceptions=True)
        self._parts.clear()
        self._in_flight.clear()
        if self._upload_id is not None:
            upload_id, self._upload_id = self._upload_id, None
            await self._reader._run(
                self._reader.client.abort_multipart_upload, Bucket=self._bucket, Key=self._key, UploadId=upload_id,
            )

    async def _send(self, part: bytes) -> None:
        client = self._reader.client
        if self._upload_id is None:
            resp = await self._reader._run(client.create_multipart_upload, Bucket=self._bucket, Key=self._key)
            self._upload_id = resp["UploadId"]
        while len(self._in_flight) >= PARTS_IN_FLIGHT:
            done, self._in_flight = await asyncio.wait(self._in_flight, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()  # raise a failed part now
        number = len(self._parts) + 1
        task = asyncio.ensure_future(self._upload_part(number, part))
        self._parts.append(task)
        self._in_flight.add(task)

    async def _upload_part(self, number: int, part: bytes) -> dict:
        resp = await self._reader._run(
            self._reader.client.upload_part, Bucket=self._bucket, Key=self._key,
            UploadId=self._upload_id, PartNumber=number, Body=part,
        )
        return {"ETag": resp["ETag"], "PartNumber": number}


def _error_status(e: Exception) -> tuple[int | None, str | None]:
    """HTTP status and error code of a botocore ClientError, read by duck typing."""
    resp = getattr(e, "response", None)
    if not isinstance(resp, dict):
        return None, None
    return resp.get("ResponseMetadata", {}).get("HTTPStatusCode"), resp.get("Error", {}).get("Code")


def _unquote(etag: str | None) -> str:
    return (etag or "").strip('"')
