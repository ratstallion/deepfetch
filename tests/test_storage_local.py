import hashlib

import pytest

from deepfetch.errors import ObjectChanged
from deepfetch.models import SourceObject
from deepfetch.storage import LocalReader, ObjectReader, RecordingReader, check_store
from deepfetch.storage.base import can_upload

DATA = bytes(range(256)) * 10_000  # 2.56 MB, more than two 1 MiB chunks


@pytest.fixture
def reader(tmp_path):
    (tmp_path / "bkt" / "dir").mkdir(parents=True)
    (tmp_path / "bkt" / "dir" / "a.bin").write_bytes(DATA)
    return LocalReader(tmp_path)


def source(etag=hashlib.md5(DATA).hexdigest(), **kw):
    return SourceObject(bucket="bkt", key="dir/a.bin", etag=etag, **kw)


async def read(reader, obj, start, end):
    return [chunk async for chunk in reader.read_range(obj, start, end)]


async def test_head_is_size_and_md5(reader):
    info = await reader.head("bkt", "dir/a.bin")
    assert (info.size, info.etag, info.version_id) == (len(DATA), hashlib.md5(DATA).hexdigest(), None)


async def test_read_range_is_exact_and_chunked(reader):
    chunks = await read(reader, source(), 10, 2_500_000)
    assert b"".join(chunks) == DATA[10:2_500_000]
    assert max(map(len, chunks)) == 1024 * 1024


async def test_read_range_clamps_and_empty_ranges(reader):
    assert b"".join(await read(reader, source(), len(DATA) - 5, len(DATA) + 100)) == DATA[-5:]
    assert await read(reader, source(), 7, 7) == []
    assert await read(reader, source(), len(DATA) + 1, len(DATA) + 9) == []
    # start >= end touches nothing, so a missing object does not raise.
    assert await read(reader, SourceObject(bucket="no", key="x", etag="e"), 5, 1) == []


async def test_changed_file_raises_object_changed(reader, tmp_path):
    with pytest.raises(ObjectChanged) as e:
        await read(reader, source(etag="0" * 32), 0, 10)
    assert e.value.actual == hashlib.md5(DATA).hexdigest()
    (tmp_path / "bkt" / "dir" / "a.bin").write_bytes(b"new")
    with pytest.raises(ObjectChanged):
        await read(reader, source(), 0, 10)


async def test_upload_visible_only_after_close(reader, tmp_path):
    sink = await reader.open_upload("bkt", "out/m.jsonl")
    await sink.write(b"ab")
    await sink.write(b"cd")
    assert not (tmp_path / "bkt" / "out" / "m.jsonl").exists()
    await sink.close()
    assert (tmp_path / "bkt" / "out" / "m.jsonl").read_bytes() == b"abcd"

    sink = await reader.open_upload("bkt", "out/gone")
    await sink.write(b"x")
    await sink.abort()
    assert list((tmp_path / "bkt" / "out").iterdir()) == [tmp_path / "bkt" / "out" / "m.jsonl"]


async def test_recording_reader_counts_and_delegates(reader):
    rec = RecordingReader(reader)
    assert isinstance(rec, ObjectReader) and can_upload(rec)
    await rec.head("bkt", "dir/a.bin")
    await read(rec, source(), 0, 3)
    assert rec.calls == [("head", "bkt", "dir/a.bin"), ("read", "bkt", "dir/a.bin", 0, 3)]
    assert (rec.heads, rec.reads) == (1, 1)
    rec.reset()
    assert rec.calls == [] and rec.reads == 0


def test_recording_reader_is_writer_only_when_inner_is():
    class ReadOnly:
        async def head(self, bucket, key, version_id=None): ...
        def read_range(self, obj, start, end): ...

    rec = RecordingReader(ReadOnly())
    assert isinstance(rec, ObjectReader) and not can_upload(rec)


async def test_check_store_passes_on_local(reader):
    results = await check_store(reader, reader, "bkt", "checks/", size=200_000)
    assert [r for r in results if not r.ok] == []
    assert [r.name for r in results] == [
        "upload", "head", "ranged_get", "ranged_get_etag", "pinned_get", "wrong_etag", "aborted_upload", "cleanup",
    ]
