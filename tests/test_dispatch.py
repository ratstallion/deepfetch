"""A queue carries the encoded pointer between independent clients."""

import io
import json
import zipfile

import pytest

import zipfix
from deepfetch import Client, CRCMismatch, InvalidArchive, SyncClient
from memory import MemoryReader


def test_dispatch_duplicate_paths_and_write_a_bundle():
    reader = MemoryReader()
    nested = zipfix.make([("file", b"inside")])
    with pytest.warns(UserWarning, match="Duplicate name"):
        reader.put(zipfix.make([("dir/", b""), ("dir/a", b"one"), ("dir/a", b"two"), ("inner.zip", nested)]))
    with SyncClient(reader) as client:
        entries = list(client.manifest("b", "a.zip"))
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
            [f async for f in client.manifest("b", "a.zip", nested=True)]
        skipped = []
        files = [f async for f in client.manifest("b", "a.zip", nested=True, skipped=skipped)]
        assert files[0].name == skipped[0][0] == "boot.bin"


async def test_path_replaced_only_after_checks(tmp_path):
    reader = MemoryReader()
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as z:
        z.writestr("bad", b"original")
        z.writestr("good", b"verified")
    reader.put(data.getvalue().replace(b"original", b"modified"))
    async with Client(reader) as client:
        bad, good = [f.pointer async for f in client.manifest("b", "a.zip")]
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
        entry, = [f async for f in client.manifest("b", "a.zip")]
        out = Writer()
        await client.fetch(entry.pointer, into=out)
        assert out.getvalue() == b"12345"
