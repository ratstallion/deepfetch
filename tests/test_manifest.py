import asyncio
import io

import pytest

from deepfetch.errors import InvalidManifest
from deepfetch.manifest import read_manifest, read_manifest_sync, write_manifest, write_manifest_sync
from deepfetch.models import ManifestHeader, SourceObject, ZipRecord, canonical

HEADER = ManifestHeader(
    format_version=1, container_type="zip", source=(SourceObject(bucket="b", key="a.zip", etag="e"),),
    generator="deepfetch 0.1.0", member_count=3,
)


def record(i: int) -> ZipRecord:
    return ZipRecord(kind="file", name=f"dir/f{i}.txt", lho=i * 100, csize=10, usize=20, method=8,
                     crc32=i, hint=12, name_crc=i, mtime="2024-01-02T03:04:05")


RECORDS = [record(i) for i in range(3)]


class FakeSink:
    def __init__(self):
        self.data = bytearray()
        self.closed = self.aborted = False

    async def write(self, data: bytes) -> None:
        self.data += data

    async def close(self) -> None:
        self.closed = True

    async def abort(self) -> None:
        self.aborted = True


@pytest.mark.parametrize("gzip", [False, True])
def test_sync_round_trip(gzip):
    buf = io.BytesIO()
    assert write_manifest_sync(HEADER, RECORDS, buf, gzip=gzip) == 3
    raw = buf.getvalue()
    assert raw.startswith(b"\x1f\x8b") == gzip
    if not gzip:
        assert raw == b"".join(canonical(x) + b"\n" for x in [HEADER, *RECORDS])
    header, records = read_manifest_sync(io.BytesIO(raw))
    assert header == HEADER and list(records) == RECORDS


@pytest.mark.parametrize("gzip", [False, True])
async def test_async_round_trip_through_sink_in_tiny_chunks(gzip):
    async def gen():
        for r in RECORDS:
            yield r

    sink = FakeSink()
    assert await write_manifest(HEADER, gen(), sink, gzip=gzip) == 3
    assert sink.closed and not sink.aborted

    async def source():
        for i in range(0, len(sink.data), 3):
            yield bytes(sink.data[i:i + 3])

    header, records = await read_manifest(source())
    assert header == HEADER and [r async for r in records] == RECORDS


async def test_binary_io_is_not_closed():
    buf = io.BytesIO()
    assert await write_manifest(HEADER, RECORDS, buf) == 3
    assert not buf.closed
    header, records = await read_manifest(io.BytesIO(buf.getvalue()))
    assert [r async for r in records] == RECORDS


@pytest.mark.parametrize("exc", [RuntimeError, asyncio.CancelledError])
async def test_sink_aborted_on_error_mid_iteration(exc):
    def gen():
        yield RECORDS[0]
        raise exc("boom")

    sink = FakeSink()
    with pytest.raises(exc):
        await write_manifest(HEADER, gen(), sink)
    assert sink.aborted and not sink.closed


def test_unknown_version_and_empty_rejected():
    bad = canonical(ManifestHeader(**{**{f: getattr(HEADER, f) for f in HEADER.__struct_fields__}, "format_version": 4}))
    with pytest.raises(InvalidManifest, match="version"):
        read_manifest_sync(io.BytesIO(bad + b"\n"))
    with pytest.raises(InvalidManifest):
        read_manifest_sync(io.BytesIO(b""))
    with pytest.raises(InvalidManifest):
        read_manifest_sync(io.BytesIO(b"\n\n"))


def test_no_trailing_newline_and_blank_trailing_line():
    raw = canonical(HEADER) + b"\n" + canonical(RECORDS[0])
    assert list(read_manifest_sync(io.BytesIO(raw))[1]) == RECORDS[:1]
    assert list(read_manifest_sync(io.BytesIO(raw + b"\n\n"))[1]) == RECORDS[:1]


@pytest.mark.parametrize("gzip", [False, True])
def test_many_records_stream_lazily(gzip):
    n = 200_000
    pulled = 0

    def gen():
        nonlocal pulled
        for i in range(n):
            pulled += 1
            yield record(i)

    pulled_at_first_write = []

    class Out(io.BytesIO):
        def write(self, data):
            pulled_at_first_write.append(pulled)
            return super().write(data)

    buf = Out()
    assert write_manifest_sync(HEADER, gen(), buf, gzip=gzip) == n
    assert pulled_at_first_write[0] < n  # the writer flushed before draining the generator

    src = io.BytesIO(buf.getvalue())
    header, records = read_manifest_sync(src)
    assert next(records) == record(0)
    assert src.tell() < len(buf.getvalue())  # the reader has not read the whole input
    assert sum(1 for _ in records) == n - 1


async def test_writer_flushes_in_pieces():
    writes = []

    class Sink(FakeSink):
        async def write(self, data):
            writes.append(len(data))

    await write_manifest(HEADER, (record(i) for i in range(50_000)), Sink())
    assert len(writes) > 2 and max(writes) < 2 << 20
