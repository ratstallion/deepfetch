"""check_store: run the storage calls deepfetch depends on against one endpoint."""

from __future__ import annotations

import os
import uuid

import msgspec

from ..errors import ObjectChanged
from ..models import SourceObject
from .base import ObjectReader, ObjectWriter
from .boto3 import _error_status

# Larger than one part in both bundled writers (obstore buffers 10 MiB, Boto3Reader
# uses 16 MiB parts), so the upload and the abort go through the multipart path.
DEFAULT_SIZE = 17 * 1024 * 1024


class CheckResult(msgspec.Struct, frozen=True):
    name: str
    ok: bool
    detail: str = ""


async def _read(reader: ObjectReader, obj: SourceObject, start: int, end: int) -> bytes:
    return b"".join([chunk async for chunk in reader.read_range(obj, start, end)])


async def _upload(writer: ObjectWriter, bucket: str, key: str, data: bytes) -> None:
    sink = await writer.open_upload(bucket, key)
    try:
        for i in range(0, len(data), 1024 * 1024):
            await sink.write(data[i:i + 1024 * 1024])
    except BaseException:
        await sink.abort()
        raise
    await sink.close()


async def check_store(
    reader: ObjectReader, writer: ObjectWriter, bucket: str, prefix: str, *, size: int = DEFAULT_SIZE,
) -> list[CheckResult]:
    """Upload a test object of `size` bytes under `prefix`, run each call against it
    and return one result per check. Later checks fail as skipped when the upload
    or HEAD fails. Cleanup uses the writer's `delete` when it has one."""
    results: list[CheckResult] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        results.append(CheckResult(name, ok, detail))

    run = uuid.uuid4().hex[:12]
    # The prefix names a folder: "check" and "check/" both put the test object at check/….
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    key = f"{prefix}deepfetch-check-{run}"
    aborted_key = f"{prefix}deepfetch-check-{run}-aborted"
    data = os.urandom(size)

    try:
        await _upload(writer, bucket, key, data)
        record("upload", True, f"{size} bytes to s3://{bucket}/{key}")
    except Exception as e:
        record("upload", False, repr(e))
        return results

    obj = None
    try:
        info = await reader.head(bucket, key)
        if info.size != size:
            record("head", False, f"HEAD size {info.size}, uploaded {size}")
        elif not info.etag or info.etag.startswith('"'):
            record("head", False, f"bad ETag {info.etag!r}")
        else:
            record("head", True, f"ETag {info.etag}")
            obj = SourceObject(bucket=bucket, key=key, etag=info.etag, version_id=info.version_id, size=info.size)
    except Exception as e:
        record("head", False, repr(e))

    if obj is None:
        for name in ("ranged_get", "ranged_get_etag", "pinned_get", "wrong_etag"):
            record(name, False, "skipped: HEAD failed")
    else:
        await _ranged_checks(reader, obj, data, record)

    await _abort_check(reader, writer, bucket, aborted_key, size, record)

    delete = getattr(writer, "delete", None)
    if delete is None:
        record("cleanup", True, f"writer has no delete; remove s3://{bucket}/{key} by hand")
    else:
        try:
            await delete(bucket, key)
            record("cleanup", True)
        except Exception as e:
            record("cleanup", False, repr(e))
    return results


async def _ranged_checks(reader: ObjectReader, obj: SourceObject, data: bytes, record) -> None:
    # A ranged GET from an unaligned offset. The reader compares the response ETag with
    # the HEAD ETag, so a mismatch shows as ObjectChanged with `actual` set.
    start, end = 12_345, min(len(data), 12_345 + 100_000)
    try:
        got = await _read(reader, obj, start, end)
        record("ranged_get", got == data[start:end], f"{len(got)} bytes, expected {end - start}")
        record("ranged_get_etag", True, "ranged GET ETag equals HEAD ETag")
    except ObjectChanged as e:
        record("ranged_get", False, str(e))
        record("ranged_get_etag", False, f"ranged GET returned ETag {e.actual!r}, HEAD returned {obj.etag!r}")
    except Exception as e:
        record("ranged_get", False, repr(e))
        record("ranged_get_etag", False, "skipped: ranged GET failed")

    # A pinned GET of the last bytes, with an end past the object, which the reader clamps.
    tail = min(len(data), 4096)
    unsized = SourceObject(bucket=obj.bucket, key=obj.key, etag=obj.etag, version_id=obj.version_id)
    try:
        got = await _read(reader, unsized, len(data) - tail, len(data) + 4096)
        record("pinned_get", got == data[-tail:], f"{len(got)} bytes, expected {tail}")
    except Exception as e:
        record("pinned_get", False, repr(e))

    wrong = SourceObject(bucket=obj.bucket, key=obj.key, etag="0" * 32, version_id=obj.version_id)
    try:
        await _read(reader, wrong, 0, 16)
        record("wrong_etag", False, "GET with a wrong ETag pin succeeded")
    except ObjectChanged as e:
        how = "storage answered 412" if e.actual is None else f"response ETag compare caught it ({e.actual})"
        record("wrong_etag", True, how)
    except Exception as e:
        record("wrong_etag", False, repr(e))


async def _abort_check(reader: ObjectReader, writer: ObjectWriter, bucket: str, key: str, size: int, record) -> None:
    try:
        sink = await writer.open_upload(bucket, key)
        chunk = b"\0" * (1024 * 1024)
        for _ in range(0, size, len(chunk)):
            await sink.write(chunk)
        await sink.abort()
    except Exception as e:
        record("aborted_upload", False, repr(e))
        return
    try:
        info = await reader.head(bucket, key)
        record("aborted_upload", False, f"aborted upload left an object of {info.size} bytes")
    except Exception as e:
        if _is_not_found(e):
            record("aborted_upload", True, "no object after abort")
        else:
            record("aborted_upload", False, f"HEAD after abort failed: {e!r}")


def _is_not_found(e: Exception) -> bool:
    """obstore's NotFoundError and LocalReader's error are FileNotFoundError; botocore has a 404 status."""
    if isinstance(e, FileNotFoundError):
        return True
    status, _ = _error_status(e)
    return status == 404
