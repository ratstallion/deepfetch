"""Client.fetch_many and MemberPointer.block: each solid block decoded once. The
oracle is the bytes put into the Archive, and `fetch` of the same pointer."""

import asyncio
import bz2
import gc
import collections
import gzip
import io
import random
import tarfile
import zipfile
from pathlib import Path

import msgspec
import pytest

from deepfetch import (
    Client, CorruptData, CRCMismatch, DeepfetchError, DiscardLimitExceeded, LocalReader, MemberMismatch, ObjectChanged,
    SyncClient,
)
from deepfetch import models

import zipfix
from memory import MemoryReader

SEVENZIP = Path(__file__).parent / "fixtures" / "sevenzip"


def mixed(n: int, seed: int) -> bytes:
    """Text with random stretches, so the stream compresses unevenly."""
    rnd = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        out += b"line of text %d\n" % rnd.randrange(1000) * rnd.randrange(50, 500)
        out += rnd.randbytes(rnd.randrange(2_000, 20_000))
    return bytes(out[:n])


FILES = {f"m{i:02}": mixed(random.Random(i).randrange(0, 60_000), i) for i in range(30)}


def tar_of(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_700_000_000
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


async def pointers(client, key, **kw) -> dict:
    scan = await client.scan("b", key, **kw)
    return {r.name: scan.pointer(r) async for r in scan if r.kind == "file"}


async def many(client, ptrs, **kw) -> list:
    return [item async for item in client.fetch_many(ptrs, **kw)]


def stored_read(reader, key) -> int:
    return sum(end - start for _, k, start, end in reader.gets() if k == key)


def with_layer(pointer, **changes):
    """`pointer` with its last Layer's fields changed."""
    return msgspec.structs.replace(pointer, layers=(*pointer.layers[:-1],
                                                    msgspec.structs.replace(pointer.layers[-1], **changes)))


async def test_tar_gz_reads_the_stream_once():
    reader = MemoryReader()
    gz = gzip.compress(tar_of(FILES), mtime=0)
    reader.put(gz, key="t.tgz")
    async with Client(reader) as client:
        ptrs = await pointers(client, "t.tgz")
        assert len({p.block for p in ptrs.values()}) == 1
        reader.calls.clear()
        got = await many(client, [str(p) for p in ptrs.values()])
        assert stored_read(reader, "t.tgz") <= len(gz)
        by = {models.MemberPointer.decode(p).layers[-1].name: data for p, data in got}
        assert by == FILES
        # Decoded order, and each one as `fetch` gives it.
        assert [models.MemberPointer.decode(p).layers[-1].offset for p, _ in got] == sorted(
            p.layers[-1].offset for p in ptrs.values())
        assert by == {n: await client.fetch(p) for n, p in ptrs.items()}


async def test_tar_gz_checkpoints_split_into_groups(tmp_path, monkeypatch):
    from deepfetch import checkpoint

    if checkpoint.libz() is None:
        pytest.skip("no loadable zlib: set DEEPFETCH_ZLIB")
    monkeypatch.setattr(checkpoint, "SPACING", 64 << 10)
    monkeypatch.setattr(models, "BLOCK_GROUP", 256 << 10)
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "t.tgz").write_bytes(gzip.compress(tar_of(FILES), mtime=0))
    async with Client(LocalReader(tmp_path)) as client:
        ptrs = await pointers(client, "t.tgz", checkpoints="s3://b/t.dfi")
    groups = collections.defaultdict(list)
    for p in ptrs.values():
        point = p.layers[-1].seek
        groups[p.block].append(0 if point is None else point.uout // (256 << 10))
    assert len(groups) > 2 and all(len(set(g)) == 1 for g in groups.values())
    async with Client(LocalReader(tmp_path)) as client:
        for block in groups:
            group = [p for p in ptrs.values() if p.block == block]
            got = await many(client, group)
            assert [p for p, _ in got] == group
            assert all(data == FILES[p.layers[-1].name] for p, data in got)


@pytest.mark.parametrize("name,password", [("lzma2-solid.7z", None), ("aes.7z", "secret"), ("bcj2.7z", None)])
async def test_sevenzip_folder(name, password):
    reader = MemoryReader()
    reader.put((SEVENZIP / name).read_bytes(), key=name)
    async with Client(reader) as client:
        ptrs = await pointers(client, name, password=password)
        blocked = [p for p in ptrs.values() if p.block is not None]
        assert blocked
        got = await many(client, list(ptrs.values()), password=password)
        assert sorted(p.key() for p, _ in got) == sorted(p.key() for p in ptrs.values())
        for p, data in got:
            assert data == await client.fetch(p, password=password), p.layers[-1].name


async def test_sevenzip_solid_folder_is_one_block():
    reader = MemoryReader()
    reader.put((SEVENZIP / "lzma2-solid.7z").read_bytes(), key="s.7z")
    async with Client(reader) as client:
        ptrs = [p for p in (await pointers(client, "s.7z")).values() if p.layers[-1].size]
        assert len({p.block for p in ptrs}) == 1
        reader.calls.clear()
        got = await many(client, ptrs)
        assert len(reader.gets()) == 1
        assert [p.layers[-1].offset for p, _ in got] == sorted(p.layers[-1].offset for p in ptrs)
        assert dict(got) == {p: await client.fetch(p) for p in ptrs}


async def test_tar_bz2_restart_groups(monkeypatch):
    monkeypatch.setattr(models, "BLOCK_GROUP", 300_000)
    files = {**FILES, "big": random.Random(9).randbytes(350_000)}
    reader = MemoryReader()
    reader.put(bz2.compress(tar_of(files), 1), key="t.tbz")
    async with Client(reader) as client:
        ptrs = await pointers(client, "t.tbz")
        assert sum(p.layers[-1].restart is not None for p in ptrs.values()) > 5
        assert len({p.block for p in ptrs.values()}) > 1
        got = await many(client, list(ptrs.values()))
        assert {p.layers[-1].name: data for p, data in got} == files


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
async def test_nearby_zip_reads_share_storage_and_check_each_member(method):
    reader = MemoryReader(chunk=17)
    files = {"one": b"first", "two": b"second" * 512, "empty": b""}
    reader.put(zipfix.make(files.items(), compression=method, stream=True, force_zip64=True))
    async with Client(reader) as client:
        p = await pointers(client, "a.zip")
        bad = with_layer(p["two"], crc32=p["two"].layers[0].crc32 ^ 1)
        reader.calls.clear()
        items = await many(client, [p["empty"], str(p["one"]), bad, p["one"]])
        assert len(reader.gets()) == 1
        assert len(items) == 4
        got = dict(items)
        assert isinstance(got[bad], CRCMismatch)
        assert got[str(p["one"])] == got[p["one"]] == files["one"]
        assert got[p["empty"]] == b""


async def test_zip_batch_reads_long_local_extra_and_checks_names():
    reader = MemoryReader()
    data = zipfix.make([("first", b"abc"), ("second", b"z" * 512)])
    reader.put(zipfix.grow_local_extra(data, b"second", 256))
    async with Client(reader) as client:
        p = await pointers(client, "a.zip")
        wrong = with_layer(p["first"], name_crc=p["first"].layers[0].name_crc ^ 1)
        reader.calls.clear()
        results = dict(await many(client, [wrong, p["second"]]))
        assert isinstance(results[wrong], MemberMismatch)
        assert results[p["second"]] == b"z" * 512
        assert len(reader.gets()) == 2  # combined request and one tail GET


@pytest.mark.parametrize("streaming", [False, True])
async def test_close_after_one_zip_result_cancels_other_ranges(streaming):
    class WaitingReader(MemoryReader):
        wait = False
        active = 0

        async def read_range(self, obj, start, end):
            if self.wait and start:
                self.active += 1
                try:
                    await asyncio.Event().wait()
                finally:
                    self.active -= 1
            async for chunk in super().read_range(obj, start, end):
                yield chunk

    reader = WaitingReader()
    members = [(str(i), b"x") for i in range(16)]
    members.insert(8, ("gap", bytes(4096)))
    reader.put(zipfix.make(members))
    async with Client(reader) as client:
        archive = await pointers(client, "a.zip")
        archive.pop("gap")
        reader.wait = True
        if streaming:
            stream = client.stream_many(archive.values())
            given, chunks = await anext(stream)
            assert given == archive["0"] and await anext(chunks) == b"x"
        else:
            stream = client.fetch_many(archive.values())
            assert await anext(stream) == (archive["0"], b"x")
        assert reader.active == 1
        await stream.aclose()
        assert reader.active == 0


async def test_shuffled_zip_fetch_many_finds_neighbours_across_windows():
    reader = MemoryReader()
    files = {str(i): bytes([i]) * 1024 for i in range(192)}
    reader.put(zipfix.make(files.items()))
    async with Client(reader) as client:
        archive = await pointers(client, "a.zip")
        jobs = list(archive.values())
        random.Random(1).shuffle(jobs)
        original = jobs.copy()
        reader.calls.clear()
        got = await many(client, jobs)
        assert jobs == original
        assert len(got) == len(files)
        assert {p.layers[0].name: data for p, data in got} == files
        assert len(reader.gets()) == 3


async def test_zip_selection_keeps_every_occurrence_in_one_shared_read():
    reader = MemoryReader()
    files = {str(i): bytes([i]) * 100 for i in range(48)}
    reader.put(zipfix.make(files.items()))
    async with Client(reader) as client:
        pointers_by_name = await pointers(client, "a.zip")
        jobs = list(pointers_by_name.values())
        jobs.extend(jobs[:16])
        random.Random(8).shuffle(jobs)
        reader.calls.clear()
        got = await many(client, jobs)
        assert collections.Counter(got) == collections.Counter((p, files[p.layers[0].name]) for p in jobs)
        assert len(reader.gets()) == 1


@pytest.mark.parametrize("method,size", [(zipfile.ZIP_STORED, 40000), (zipfile.ZIP_DEFLATED, 80000)])
async def test_zip_selection_splits_at_stored_or_decoded_byte_limit(method, size):
    reader = MemoryReader()
    files = {str(i): bytes([i]) * size for i in range(64)}
    reader.put(zipfix.make(files.items(), compression=method))
    async with Client(reader) as client:
        jobs = await pointers(client, "a.zip")
        reader.calls.clear()
        got = await many(client, list(jobs.values()))
        assert len(reader.gets()) == 2
        assert {p.layers[0].name: data for p, data in got} == files


async def test_zip_batch_split_source_and_repeated_names():
    reader = MemoryReader()
    with pytest.warns(UserWarning, match="Duplicate name"):
        data = zipfix.make([("same", b"left"), ("same", b"right")], force_zip64=True)
    reader.put(data, key="whole.zip")
    reader.put(data[:34], key="first")
    reader.put(data[34:], key="second")
    async with Client(reader) as client:
        for source in ("whole.zip", ["first", "second"]):
            scan = await client.scan("b", source)
            ptrs = [scan.pointer(record) async for record in scan]
            assert ptrs[0].key() != ptrs[1].key()
            assert dict(await many(client, ptrs)) == dict(zip(ptrs, [b"left", b"right"]))


async def test_zip_batch_delivers_completed_member_before_a_failed_tail_read():
    class TailReader(MemoryReader):
        fail = False

        async def read_range(self, obj, start, end):
            if self.fail and start:
                raise OSError("tail")
            async for chunk in super().read_range(obj, start, end):
                yield chunk

    reader = TailReader()
    data = zipfix.make([("first", b"a"), ("second", b"b" * 512)])
    reader.put(zipfix.grow_local_extra(data, b"second", 256))
    async with Client(reader) as client:
        p = await pointers(client, "a.zip")
        reader.fail = True
        results = client.fetch_many(p.values())
        assert await anext(results) == (p["first"], b"a")
        with pytest.raises(OSError, match="tail"):
            await anext(results)


async def test_zip_range_respects_versions_and_gaps():
    class Versions(MemoryReader):
        async def read_range(self, obj, start, end):
            if obj.version_id == "expired":
                raise FileNotFoundError("expired")
            async for chunk in super().read_range(obj, start, end):
                yield chunk

    reader = Versions()
    reader.put(zipfix.make([("a", b"a"), ("b", b"b"), ("skip", bytes(10000)), ("c", b"c")]))
    async with Client(reader) as client:
        p = await pointers(client, "a.zip")
        other = msgspec.structs.replace(p["b"].source[0], version_id="expired")
        with pytest.raises(FileNotFoundError, match="expired"):
            await many(client, [p["a"], msgspec.structs.replace(p["b"], source=(other,))])
        reader.calls.clear()
        assert dict(await many(client, [p["a"], p["c"]])) == {p["a"]: b"a", p["c"]: b"c"}
        assert stored_read(reader, "a.zip") < 1024


async def test_mixed_pointers_duplicates_and_bad_strings():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    reader.put(zipfix.make([("z1", b"zip one"), ("z2", b"zip two" * 100)], compression=zipfile.ZIP_DEFLATED),
               key="a.zip")
    reader.put(tar_of({"p1": b"plain one", "p2": b"plain two"}), key="p.tar")
    async with Client(reader) as client:
        tgz = await pointers(client, "t.tgz")
        loose = {**await pointers(client, "a.zip"), **await pointers(client, "p.tar")}
        given = [str(tgz["m03"]), loose["z1"], tgz["m01"], str(tgz["m03"]), loose["z2"], str(loose["p1"]),
                 loose["p1"], "dfp1.not-a-pointer", tgz["m20"]]
        got = await many(client, given)
        assert sorted(map(str, (p for p, _ in got))) == sorted(map(str, given))
        expect = {**FILES, "z1": b"zip one", "z2": b"zip two" * 100, "p1": b"plain one"}
        for p, data in got:
            if p == "dfp1.not-a-pointer":
                assert isinstance(data, DeepfetchError)
            else:
                assert data == expect[models.MemberPointer.decode(str(p)).layers[-1].name]


async def test_equal_etags_do_not_merge_distinct_object_versions():
    class VersionedReader(MemoryReader):
        async def read_range(self, obj, start, end):
            if obj.version_id == "expired":
                raise FileNotFoundError(obj.version_id)
            async for chunk in super().read_range(obj, start, end):
                yield chunk

    reader = VersionedReader()
    reader.put(gzip.compress(tar_of({"a": b"a"})), key="t.tgz")
    async with Client(reader) as client:
        p = (await pointers(client, "t.tgz"))["a"]

        def version(name):
            return msgspec.structs.replace(p, source=(msgspec.structs.replace(p.source[0], version_id=name),))

        current, expired = version("current"), version("expired")
        assert current.key() == expired.key()
        assert current.block != expired.block
        with pytest.raises(FileNotFoundError, match="expired"):
            await many(client, [current, expired])


async def test_concurrent_storage_failures_raise_without_unhandled_tasks():
    reader = MemoryReader()
    reader.put(tar_of({"p": b"plain"}), key="p.tar")
    async with Client(reader) as client:
        pointer = (await pointers(client, "p.tar"))["p"]
        reader.put(b"changed", key="p.tar")
        loop = asyncio.get_running_loop()
        previous = loop.get_exception_handler()
        errors = []
        loop.set_exception_handler(lambda _, context: errors.append(context["message"]))
        try:
            with pytest.raises(ObjectChanged):
                await many(client, [pointer] * 8)
            gc.collect()
            assert not errors
        finally:
            loop.set_exception_handler(previous)


async def test_a_bad_member_fails_alone():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    reader.put((SEVENZIP / "lzma2-solid.7z").read_bytes(), key="s.7z")
    async with Client(reader) as client:
        ptrs = await pointers(client, "t.tgz")
        names = sorted(ptrs)
        bad = names[5]
        given = [with_layer(ptrs[n], hcrc=ptrs[n].layers[-1].hcrc ^ 1) if n == bad else ptrs[n] for n in names]
        got = dict(await many(client, given))
        assert isinstance(got.pop(given[5]), MemberMismatch)
        assert {p.layers[-1].name: data for p, data in got.items()} == {n: FILES[n] for n in names if n != bad}

        sz = [p for p in (await pointers(client, "s.7z")).values() if p.layers[-1].size]
        given = [with_layer(p, crc32=p.layers[-1].crc32 ^ 1) if i == 1 else p for i, p in enumerate(sz)]
        got = dict(await many(client, given))
        assert isinstance(got.pop(given[1]), CRCMismatch)
        assert got == {p: await client.fetch(p) for p in got}


async def test_saved_errors_release_partial_members():
    import tracemalloc
    import zlib

    raw = tar_of({"large": bytes(8 << 20)})
    encoder = zlib.compressobj(wbits=31)
    start = encoder.compress(raw[:6 << 20]) + encoder.flush(zlib.Z_FULL_FLUSH)
    end = encoder.compress(raw[6 << 20:]) + encoder.flush()
    reader = MemoryReader(chunk=4096)
    reader.put(start + end, key="good.tgz")
    # Invalid Deflate block after six MiB of successful output.
    bad = reader.put(start + b"\x07" + end[1:], key="bad.tgz")
    async with Client(reader) as client:
        good = (await pointers(client, "good.tgz"))["large"]
        pointer = msgspec.structs.replace(good, source=(bad,))
        tracing = tracemalloc.is_tracing()
        if not tracing:
            tracemalloc.start()
        try:
            before = tracemalloc.get_traced_memory()[0]
            [(given, error)] = await many(client, [pointer])
            assert given == pointer and isinstance(error, CorruptData)
            assert tracemalloc.get_traced_memory()[0] - before < 4 << 20
        finally:
            if not tracing:
                tracemalloc.stop()


async def test_a_corrupt_stream_fails_the_rest_of_its_block():
    gz = bytearray(gzip.compress(tar_of(FILES), mtime=0))
    gz[len(gz) // 2 : len(gz) // 2 + 64] = bytes(64)
    reader = MemoryReader()
    reader.put(bytes(gz), key="bad.tgz")
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    async with Client(reader) as client:
        good = await pointers(client, "t.tgz")
        # Pointers scanned from the good copy, aimed at the corrupt one.
        bad = {n: msgspec.structs.replace(p, source=(reader.put(bytes(gz), key="bad.tgz"),))
               for n, p in good.items()}
        got = await many(client, [*bad.values(), good["m00"]])
        assert len(got) == len(bad) + 1
        errors = [p for p, data in got if isinstance(data, DeepfetchError)]
        assert errors and all(p.source[0].key == "bad.tgz" for p in errors)
        assert dict(got)[good["m00"]] == FILES["m00"]


async def test_block_is_none_for_zip_and_plain_tar_and_differs_across_archives():
    reader = MemoryReader()
    reader.put(zipfix.make([("z", b"zip")], compression=zipfile.ZIP_DEFLATED), key="a.zip")
    reader.put(tar_of({"p": b"plain"}), key="p.tar")
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="one.tgz")
    reader.put(gzip.compress(tar_of(FILES), mtime=1), key="two.tgz")
    reader.put((SEVENZIP / "lzma2-nonsolid.7z").read_bytes(), key="n.7z")
    async with Client(reader) as client:
        assert (await pointers(client, "a.zip"))["z"].block is None
        assert (await pointers(client, "p.tar"))["p"].block is None
        one, two = await pointers(client, "one.tgz"), await pointers(client, "two.tgz")
        assert len({p.block for p in one.values()}) == 1
        assert one["m00"].block.startswith("dfb1.") and one["m00"].block != two["m00"].block
        nonsolid = [p for p in (await pointers(client, "n.7z")).values() if p.layers[-1].size]
        assert len({p.block for p in nonsolid}) == len(nonsolid)  # a folder per Member


async def test_discard_limit_counts_only_before_the_first_member():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    async with Client(reader) as client:
        ptrs = await pointers(client, "t.tgz")
        first, last = ptrs["m05"], ptrs["m29"]
        before = first.layers[-1].offset - 512
        assert last.layers[-1].offset - first.layers[-1].offset > 2 * before
        got = dict(await many(client, [first, last], discard_limit=before))
        assert got == {first: FILES["m05"], last: FILES["m29"]}
        got = dict(await many(client, [first, last], discard_limit=before - 1))
        assert all(isinstance(e, DiscardLimitExceeded) for e in got.values()) and len(got) == 2


def test_sync_client():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    with SyncClient(reader) as client:
        scan = client.scan("b", "t.tgz")
        ptrs = [str(scan.pointer(r)) for r in scan]
        got = list(client.fetch_many(ptrs))
    assert [p for p, _ in got] == ptrs
    assert [data for _, data in got] == list(FILES.values())


def test_cli_fetch_many(tmp_path, capsys):
    from deepfetch.cli import main

    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "t.tgz").write_bytes(gzip.compress(tar_of(FILES), mtime=0))
    with SyncClient(LocalReader(tmp_path)) as client:
        scan = client.scan("b", "t.tgz")
        ptrs = {r.name: scan.pointer(r) for r in scan}
    (tmp_path / "ptrs").write_text("\n".join([str(ptrs["m01"]), str(ptrs["m07"]), "dfp1.bad", ""]))
    out = tmp_path / "out"
    assert main(["--local", str(tmp_path), "fetch-many", str(tmp_path / "ptrs"), "-o", str(out)]) == 1
    assert {f.name: f.read_bytes() for f in out.iterdir()} == {ptrs["m01"].key(): FILES["m01"],
                                                               ptrs["m07"].key(): FILES["m07"]}
    assert "dfp1.bad" in capsys.readouterr().err


async def test_stream_many_mixes_independent_and_solid_members():
    reader = MemoryReader()
    files = {"a": b"a", "b": b"bbb", "empty": b"", "large": b"z" * (2 << 20)}
    reader.put(zipfix.make(files.items(), compression=zipfile.ZIP_STORED))
    gz = gzip.compress(tar_of(FILES), mtime=0)
    reader.put(gz, key="t.tgz")
    async with Client(reader) as client:
        z = await pointers(client, "a.zip")
        solid = await pointers(client, "t.tgz")
        reader.calls.clear()
        batch = [z["a"], *solid.values(), str(z["b"]), z["empty"], z["large"], str(z["b"])]
        got = []
        async for given, chunks in client.stream_many(iter(batch), stream_at=1 << 20):
            pieces = [chunk async for chunk in chunks]
            assert all(0 < len(piece) <= 1 << 20 for piece in pieces)
            got.append((given, b"".join(pieces)))
        expected = {**dict(zip(z.values(), files.values())), str(z["b"]): b"bbb",
                    **{p: FILES[name] for name, p in solid.items()}}
        assert collections.Counter(got) == collections.Counter((p, expected[p]) for p in batch)
        assert stored_read(reader, "t.tgz") <= len(gz)
        assert len([k for _, k, _, _ in reader.gets() if k == "a.zip"]) == 3


@pytest.mark.parametrize("threshold", [1, 4096])
async def test_stream_many_member_error_and_expired_iterator(threshold):
    reader = MemoryReader()
    reader.put(zipfix.make([("a", b"first"), ("b", b"second")], compression=zipfile.ZIP_STORED))
    async with Client(reader) as client:
        p = await pointers(client, "a.zip")
        bad = with_layer(p["a"], crc32=p["a"].layers[0].crc32 ^ 1)
        results = client.stream_many([p["a"], bad, p["b"]], stream_at=threshold)
        _, skipped = await anext(results)
        _, failed = await anext(results)
        assert [chunk async for chunk in skipped] == []
        with pytest.raises(CRCMismatch):
            [chunk async for chunk in failed]
        _, valid = await anext(results)
        assert b"".join([chunk async for chunk in valid]) == b"second"
        await results.aclose()


def test_sync_stream_many_closes_the_previous_stream():
    reader = MemoryReader()
    reader.put(zipfix.make([("a", b"a" * (2 << 20)), ("b", b"b")], compression=zipfile.ZIP_STORED))
    with SyncClient(reader) as client:
        with client.scan("b", "a.zip") as scan:
            a, b = [str(scan.pointer(r)) for r in scan]
        results = client.stream_many([a, b], stream_at=4096)
        given, first = next(results)
        assert given == a and next(first).startswith(b"a")
        given, second = next(results)
        assert given == b and list(first) == [] and b"".join(second) == b"b"
        results.close()
        with pytest.raises(ValueError):
            list(client.stream_many([], stream_at=0))


async def test_stream_many_unknown_size_starts_only_when_read():
    reader = MemoryReader()
    payload = b"hello" * 1000
    reader.put(gzip.compress(payload), key="a.gz")
    async with Client(reader) as client:
        pointer, = (await pointers(client, "a.gz")).values()
        reader.calls.clear()
        files = client.stream_many([pointer])
        _, chunks = await anext(files)
        assert not reader.gets()
        assert b"".join([chunk async for chunk in chunks]) == payload
        await files.aclose()

async def test_stream_many_solid_skips_remainder_without_restarting():
    reader = MemoryReader(chunk=16384)
    files = {"first": random.Random(2).randbytes(3 << 20), "last": b"tail"}
    gz = gzip.compress(tar_of(files), mtime=0)
    reader.put(gz, key="t.tgz")
    async with Client(reader) as client:
        p = await pointers(client, "t.tgz")
        reader.calls.clear()
        results = client.stream_many([p["last"], p["first"]], stream_at=1024)
        given, first = await anext(results)
        assert given == p["first"]
        piece = await anext(first)
        assert piece and files["first"].startswith(piece)
        given, last = await anext(results)
        assert given == p["last"]
        assert [chunk async for chunk in first] == []
        assert b"".join([chunk async for chunk in last]) == b"tail"
        await results.aclose()
        assert stored_read(reader, "t.tgz") <= len(gz)


async def test_solid_stream_reports_late_corruption_after_delivering_a_prefix():
    import zlib

    raw = tar_of({"large": bytes(4 << 20), "last": b"tail"})
    encoder = zlib.compressobj(wbits=31)
    start = encoder.compress(raw[:2 << 20]) + encoder.flush(zlib.Z_FULL_FLUSH)
    end = encoder.compress(raw[2 << 20:]) + encoder.flush()
    reader = MemoryReader(chunk=256)
    reader.put(start + end, key="good.tgz")
    bad = reader.put(start + b"\x07" + end[1:], key="bad.tgz")
    async with Client(reader) as client:
        good = await pointers(client, "good.tgz")
        files = client.stream_many([msgspec.structs.replace(p, source=(bad,)) for p in good.values()],
                                   stream_at=1)
        _, chunks = await anext(files)
        assert await anext(chunks)
        with pytest.raises(CorruptData):
            [chunk async for chunk in chunks]
        _, tail = await anext(files)
        with pytest.raises(CorruptData):
            [chunk async for chunk in tail]
        await files.aclose()


async def test_solid_stream_keeps_duplicate_and_overlapping_requests_distinct():
    reader = MemoryReader()
    files = {"one": b"a" * (2 << 20), "two": b"b" * (2 << 20)}
    gz = gzip.compress(tar_of(files), mtime=0)
    reader.put(gz, key="a.tgz")
    async with Client(reader) as client:
        p = await pointers(client, "a.tgz")
        bad = with_layer(p["one"], hcrc=p["one"].layers[-1].hcrc ^ 1)
        reader.calls.clear()
        seen = []
        async for given, chunks in client.stream_many([p["one"], str(p["one"]), bad, p["two"]], stream_at=1):
            seen.append(given)
            if given == bad:
                with pytest.raises(MemberMismatch):
                    await anext(chunks)
            else:
                assert b"".join([part async for part in chunks]) == files["two" if given == p["two"] else "one"]
        assert seen == [p["one"], str(p["one"]), bad, p["two"]]
        assert stored_read(reader, "a.tgz") <= len(gz)


def test_sync_stream_many_solid_partial_close_and_final_checks():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of({"one": bytes(3 << 20), "two": b"tail"})), key="a.tgz")
    from contextlib import closing

    with SyncClient(reader) as client:
        with client.scan("b", "a.tgz") as scan:
            one, two = [scan.pointer(r) for r in scan if r.kind == "file"]
        bad = with_layer(one, hcrc=one.layers[-1].hcrc ^ 1)
        with closing(client.stream_many([bad], stream_at=1)) as invalid:
            _, chunks = next(invalid)
            with pytest.raises(MemberMismatch):
                next(chunks)
        items = client.stream_many([one, two], stream_at=1)
        _, chunks = next(items)
        assert next(chunks)
        _, tail = next(items)
        assert not list(chunks)
        assert b"".join(tail) == b"tail"
        items.close()


def test_cli_file_output_follows_links_and_preserves_permissions(tmp_path):
    import os
    from deepfetch.cli import _fetch_output

    if os.name != "posix":
        pytest.skip("POSIX modes and symlinks")
    path = tmp_path / "target"
    link = tmp_path / "link"
    link.symlink_to(path)
    path.write_bytes(b"original")
    path.chmod(0o640)
    with _fetch_output(str(link)) as out:
        out.write(b"new")
    assert link.is_symlink() and path.read_bytes() == b"new"
    assert path.stat().st_mode & 0o777 == 0o640


def test_cli_fetch_and_fetch_many_keep_prior_output_on_late_crc_failure(tmp_path, capsys):
    from deepfetch.cli import main

    (tmp_path / "b").mkdir()
    path = tmp_path / "b" / "a.zip"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("large", b"a" * (17 << 20))
        z.writestr("other", b"ok")
    with SyncClient(LocalReader(tmp_path)) as client:
        with client.scan("b", "a.zip") as scan:
            large, other = [scan.pointer(r) for r in scan]
    bad = with_layer(large, crc32=large.layers[0].crc32 ^ 1)
    out = tmp_path / "results"
    out.mkdir()
    (out / bad.key()).write_bytes(b"previous")
    target = out / bad.key()
    assert main(["--local", str(tmp_path), "fetch", str(bad), "-o", str(target)]) == 1
    assert "CRCMismatch" in capsys.readouterr().err
    assert target.read_bytes() == b"previous"
    queue = tmp_path / "queue"
    queue.write_text(f"{bad}\n{other}\n")
    assert main(["--local", str(tmp_path), "fetch-many", str(queue), "-o", str(out)]) == 1
    assert "CRCMismatch" in capsys.readouterr().err
    assert {f.name: f.read_bytes() for f in out.iterdir()} == {bad.key(): b"previous", other.key(): b"ok"}


async def test_caught_storage_failure_cannot_end_a_solid_batch_silently(monkeypatch):
    import gzip
    from deepfetch import batch

    async def interrupted(client, wants, *args):
        yield wants[0].given[0], batch._Partial(b"x")
        raise OSError("storage interrupted")

    reader = MemoryReader()
    reader.put(gzip.compress(tar_of({"one": b"first", "two": b"second"})), key="t.tgz")
    async with Client(reader) as client:
        p = await pointers(client, "t.tgz")
        monkeypatch.setattr(batch, "_block", interrupted)
        files = client.stream_many(p.values(), stream_at=1)
        _, chunks = await anext(files)
        with pytest.raises(OSError, match="storage interrupted"):
            [piece async for piece in chunks]
        with pytest.raises(OSError, match="storage interrupted"):
            await anext(files)


@pytest.mark.parametrize("size", [0, 100, 7001])
async def test_a_tar_pointer_with_a_wrong_size_is_refused_alone_and_in_a_batch(size):
    files = {"a": b"x" * 7000, "b": b"y" * 300}
    reader = MemoryReader()
    reader.put(tar_of(files), key="t.tar")
    reader.put(gzip.compress(tar_of(files), mtime=0), key="t.tgz")
    async with Client(reader) as client:
        for key in ("t.tar", "t.tgz"):
            ptrs = await pointers(client, key)
            edited = with_layer(ptrs["a"], size=size)
            with pytest.raises(MemberMismatch, match="declares"):
                await client.fetch(edited)
            got = dict(await many(client, [edited, ptrs["b"]]))
            assert isinstance(got[edited], MemberMismatch) and got[ptrs["b"]] == files["b"]


async def test_a_pointer_past_the_end_of_its_block_fails_alone():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(FILES), mtime=0), key="t.tgz")
    async with Client(reader) as client:
        ptrs = await pointers(client, "t.tgz")
        last = max(ptrs.values(), key=lambda p: p.layers[-1].offset)
        edited = with_layer(last, offset=last.layers[-1].offset + (1 << 20))
        got = dict(await many(client, [*ptrs.values(), edited], discard_limit=None))
    assert isinstance(got.pop(edited), DeepfetchError)
    assert {p.layers[-1].name: data for p, data in got.items()} == FILES
