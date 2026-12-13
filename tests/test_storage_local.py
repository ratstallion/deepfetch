import asyncio
import hashlib
import os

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


async def test_shared_first_reads_hash_once(reader, monkeypatch):
    from deepfetch.storage import local

    digest = local._md5
    calls = []

    def count(*args):
        calls.append(1)
        return digest(*args)

    monkeypatch.setattr(local, "_md5", count)
    obj = source()
    results = await asyncio.gather(*(read(reader, obj, i, i + 10) for i in range(8)))
    assert results == [[DATA[i:i + 10]] for i in range(8)]
    assert len(calls) == 1


async def test_cancelled_waiter_does_not_cancel_the_shared_digest(reader, monkeypatch):
    import threading
    from deepfetch.storage import local

    digest = local._md5
    started, release = threading.Event(), threading.Event()
    calls = []

    def slow(*args):
        calls.append(1)
        started.set()
        assert release.wait(5)
        return digest(*args)

    monkeypatch.setattr(local, "_md5", slow)
    first = asyncio.create_task(reader.head("bkt", "dir/a.bin"))
    try:
        assert await asyncio.to_thread(started.wait, 5)
        second = asyncio.create_task(read(reader, source(), 1, 3))
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
    finally:
        release.set()
    assert await second == [DATA[1:3]]
    assert len(calls) == 1


async def test_replaced_file_with_same_size_and_timestamp_does_not_reuse_etag(reader, tmp_path):
    path = reader.path("bkt", "dir/a.bin")
    obj = source()
    assert await read(reader, obj, 0, 1) == [DATA[:1]]
    st = path.stat()
    other = tmp_path / "replacement"
    other.write_bytes(DATA[::-1])
    os.utime(other, ns=(st.st_atime_ns, st.st_mtime_ns))
    other.replace(path)
    with pytest.raises(ObjectChanged):
        await read(reader, obj, 0, 1)


@pytest.mark.parametrize("pinned", [True, False])
async def test_change_between_stat_and_hash(reader, monkeypatch, pinned):
    from deepfetch.storage import local

    digest = local._md5

    def replace_before_hash(path, identity):
        monkeypatch.setattr(local, "_md5", digest)
        path.write_bytes(b"updated")
        return digest(path, identity)

    monkeypatch.setattr(local, "_md5", replace_before_hash)
    if pinned:
        with pytest.raises(ObjectChanged):
            await read(reader, source(), 0, 1)
    info = await reader.head("bkt", "dir/a.bin")
    assert (info.size, info.etag) == (7, hashlib.md5(b"updated").hexdigest())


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
