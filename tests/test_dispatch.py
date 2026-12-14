"""A queue carries the encoded pointer between independent clients."""

import io
import json
import zipfile

import pytest

import zipfix
from deepfetch import Client, CRCMismatch, InvalidArchive, MemberPointer, ObjectChanged, SyncClient, batch
from memory import MemoryReader


def test_dispatch_duplicate_paths_and_write_a_bundle():
    reader = MemoryReader()
    nested = zipfix.make([("file", b"inside")])
    with pytest.warns(UserWarning, match="Duplicate name"):
        reader.put(zipfix.make([("dir/", b""), ("dir/a", b"one"), ("dir/a", b"two"), ("inner.zip", nested)]))
    with SyncClient(reader) as client:
        entries = list(client.files("b", "a.zip"))
    assert [(e.path, e.name, e.size) for e in entries] == [
        ("dir/a", "a", 3), ("dir/a", "a", 3), ("inner.zip", "inner.zip", len(nested))]
    queue = json.loads(json.dumps([e.pointer for e in entries]))
    assert len(set(queue)) == 3
    data = io.BytesIO()
    with SyncClient(reader) as worker, zipfile.ZipFile(data, "w") as bundle:
        assert worker.fetch(queue[2]) == nested
        for i, pointer in enumerate(queue):
            with bundle.open(str(i), "w") as out:
                assert worker.fetch(pointer, into=out) is None
    with zipfile.ZipFile(data) as bundle:
        assert [bundle.read(n) for n in bundle.namelist()] == [b"one", b"two", nested]


async def test_incomplete_manifest_requires_acknowledgement():
    reader = MemoryReader()
    boot = (b"\xebR\x90NTFS    " + bytes(501)).ljust(8192, b"\0")
    reader.put(zipfix.make([("boot.bin", boot)]))
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive):
            [f async for f in client.files("b", "a.zip", nested=True)]
        skipped = []
        files = [f async for f in client.files("b", "a.zip", nested=True, skipped=skipped)]
        assert files[0].name == skipped[0][0] == "boot.bin"


async def test_path_replaced_only_after_checks(tmp_path):
    reader = MemoryReader()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("bad", b"original")
        z.writestr("good", b"verified")
    reader.put(data.getvalue().replace(b"original", b"modified"))
    async with Client(reader) as client:
        bad, good = [f.pointer async for f in client.files("b", "a.zip")]
        path = tmp_path / "result"
        path.write_bytes(b"previous")
        with pytest.raises(CRCMismatch):
            await client.fetch(bad, into=path)
        assert path.read_bytes() == b"previous"
        with pytest.raises(ValueError):
            await client.fetch(good, first=1, into=path)
        await client.fetch(good, into=path)
        assert path.read_bytes() == b"verified"
        assert list(tmp_path.iterdir()) == [path]


async def test_open_destination_handles_short_writes():
    class Writer(io.BytesIO):
        def write(self, data):
            return super().write(data[:2])

    reader = MemoryReader()
    reader.put(zipfix.make([("a", b"12345")]))
    async with Client(reader) as client:
        entry, = [f async for f in client.files("b", "a.zip")]
        out = Writer()
        await client.fetch(entry.pointer, into=out)
        assert out.getvalue() == b"12345"


@pytest.mark.parametrize("compression", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_nested_files_keep_their_own_addresses_across_workers(compression):
    def archive(contents):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w", compression) as z:
            for name, body in contents:
                z.writestr(name, body)
        return data.getvalue()

    reader = MemoryReader()
    left = archive([("same.txt", b"left"), ("empty", b"")])
    right = archive([("same.txt", b"right")])
    inner = archive([("a.zip", left), ("b.zip", right)])
    reader.put(archive([("outer.bin", inner), ("plain.zip", b"plain")]))
    with SyncClient(reader) as client:
        parent, plain = client.files("b", "a.zip")
        entries = list(client.files("b", "a.zip", nested=True))
    assert [e.path for e in entries if e.is_container] == [
        "outer.bin", "outer.bin/a.zip", "outer.bin/b.zip"]
    leaves = [e for e in entries if not e.is_container]
    assert len({e.pointer for e in entries}) == len(entries)
    with SyncClient(reader) as typer:
        sub = list(typer.files(parent.pointer, nested=True))
        assert [e.pointer for e in sub] == [e.pointer for e in entries[1:-1]]
        assert sub[1].path == "a.zip/same.txt"
    with SyncClient(reader) as worker:
        assert [worker.fetch(e.pointer) for e in leaves] == [b"left", b"", b"right", b"plain"]
        assert worker.fetch(parent.pointer) == inner
        assert plain.pointer == leaves[-1].pointer


def test_grouped_nested_bundle_uses_each_child_pointer():
    reader = MemoryReader()
    inner = zipfix.make([("one", b"1"), ("two", b"2")])
    reader.put(zipfix.make([("inner.zip", inner), ("outside", b"3")]))
    with SyncClient(reader) as ingest:
        files = {e.pointer: e.path for e in ingest.files("b", "a.zip", nested=True) if not e.is_container}
    out = io.BytesIO()
    with SyncClient(reader) as worker, zipfile.ZipFile(out, "w") as z:
        assert worker.write_many(files, lambda p: z.open(files[p], "w")) == 3
    with zipfile.ZipFile(out) as z:
        assert {n: z.read(n) for n in z.namelist()} == {
            "inner.zip/one": b"1", "inner.zip/two": b"2", "outside": b"3"}


async def test_write_many_skips_a_corrupt_file_writes_the_rest_and_reports_it(monkeypatch):
    reader = MemoryReader()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("bad", b"original")
        z.writestr("next", b"intact")
    reader.put(data.getvalue().replace(b"original", b"modified"))
    async with Client(reader) as client:
        files = [e.pointer async for e in client.files("b", "a.zip")]
        written = {}

        def target(pointer):
            written[pointer] = io.BytesIO()
            written[pointer].close = lambda: None
            return written[pointer]

        failed = []
        assert await client.write_many(files, target, failed=failed) == 1
        assert [(p, type(e)) for p, e in failed] == [(files[0], CRCMismatch)]
        assert {p: w.getvalue() for p, w in written.items()} == {files[1]: b"intact"}
        with pytest.raises(CRCMismatch) as raised:
            await client.write_many(files, lambda _: io.BytesIO())
        assert "1 files not written" in str(raised.value.__notes__)

        # Streamed, the CRC fails mid-write: a writer that swallows it still fails the file.
        monkeypatch.setattr(batch, "STREAM_AT", 1)

        class SuppressingWriter(io.BytesIO):
            def __exit__(self, *args):
                self.close()
                return True

        failed = []
        assert await client.write_many(files, lambda _: SuppressingWriter(), failed=failed) == 1
        assert [type(e) for _, e in failed] == [CRCMismatch]


async def test_queued_nested_pointers_keep_the_source_pin_and_duplicate_offsets():
    reader = MemoryReader()
    with pytest.warns(UserWarning, match="Duplicate name"):
        inner = zipfix.make([("same", b"A"), ("same", b"B")])
    reader.put(zipfix.make([("inner.zip", inner)]))
    async with Client(reader) as ingest:
        parent, = [e async for e in ingest.files("b", "a.zip")]
    async with Client(reader) as typer:
        children = [e async for e in typer.files(parent.pointer)]
        assert [e.path for e in children] == ["same", "same"]
        assert [await typer.fetch(e.pointer) for e in children] == [b"A", b"B"]
    reader.put(zipfix.make([("inner.zip", zipfix.make([("same", b"C")]))]))
    async with Client(reader) as worker:
        with pytest.raises(ObjectChanged):
            await worker.fetch(children[0].pointer)
        with pytest.raises(ObjectChanged):
            [e async for e in worker.files(parent.pointer)]
        with pytest.raises(ValueError, match="version"):
            [e async for e in worker.files(parent.pointer, version_id="other")]


async def test_pointer_suffix_selection_uses_the_compressed_member_name():
    import gzip

    from test_batch import tar_of

    reader = MemoryReader()
    archive = gzip.compress(tar_of({"x": b"1"}))
    reader.put(zipfix.make([("logs.tgz.gz", gzip.compress(archive))]), key="outer.bin")
    async with Client(reader) as client:
        parent, = [e async for e in client.files("b", "outer.bin")]
    async with Client(reader) as worker:
        entries = [e async for e in worker.files(parent.pointer, nested=".tgz")]
        assert entries[-1].name == "x"
        assert await worker.fetch(entries[-1].pointer) == b"1"


async def test_repeated_cancellation_waits_for_the_writer():
    import asyncio
    import threading

    started, release = threading.Event(), threading.Event()

    class Writer:
        def write(self, data):
            started.set()
            assert release.wait(5)
            return len(data)

    reader = MemoryReader()
    reader.put(zipfix.make([("one", b"x")]))
    async with Client(reader) as client:
        entry, = [e async for e in client.files("b", "a.zip")]
        task = asyncio.create_task(client.fetch(entry.pointer, into=Writer()))
        try:
            assert await asyncio.to_thread(started.wait, 5)
            for _ in range(2):
                task.cancel()
                await asyncio.sleep(0)
            await asyncio.sleep(0)
            assert not task.done()
        finally:
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await task


async def test_a_file_carries_its_metadata_key_and_fetches_directly():
    reader = MemoryReader()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr(zipfile.ZipInfo("a.txt", date_time=(2020, 5, 17, 10, 30, 0)), b"alpha")
    reader.put(data.getvalue())
    async with Client(reader) as client:
        file, = [f async for f in client.files("b", "a.zip")]
        assert file.meta["mtime"] == "2020-05-17T10:30:00"
        assert file.key == MemberPointer.decode(file.pointer).key()
        assert await client.fetch(file) == b"alpha"
        with pytest.raises(TypeError, match="a bucket and a key"):
            [f async for f in client.files("b")]


async def test_written_paths_take_the_record_times(tmp_path):
    reader = MemoryReader()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr(zipfile.ZipInfo("a", date_time=(2020, 5, 17, 10, 30, 0)), b"alpha")
        z.writestr(zipfile.ZipInfo("b", date_time=(2001, 1, 2, 3, 4, 6)), b"beta")
    reader.put(data.getvalue())
    want = {"a": 1589711400, "b": 978404646}  # the zip's local times, read as UTC
    async with Client(reader) as client:
        a, b = [f async for f in client.files("b", "a.zip")]
        await client.fetch(a, into=tmp_path / "one")
        assert (tmp_path / "one").stat().st_mtime == want["a"]
        assert await client.write_many([a, b], lambda f: tmp_path / f.name) == 2
        assert {n: int((tmp_path / n).stat().st_mtime) for n in want} == want
        # A bare pointer carries no times: the file keeps the time it was written.
        await client.fetch(a.pointer, into=tmp_path / "two")
        assert (tmp_path / "two").stat().st_mtime > want["a"]


async def test_a_path_destination_names_the_requested_path_in_its_errors(tmp_path):
    reader = MemoryReader()
    reader.put(zipfix.make([("a", b"alpha")]))
    async with Client(reader) as client:
        file, = [f async for f in client.files("b", "a.zip")]
        with pytest.raises(IsADirectoryError):
            await client.fetch(file, into=f"{tmp_path}/newdir/")
        with pytest.raises(FileNotFoundError, match="missing"):
            await client.fetch(file, into=tmp_path / "missing" / "a")
    assert list(tmp_path.iterdir()) == []
