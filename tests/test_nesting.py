"""Nested Archives end to end: zip in zip, tar, tar.gz, gzip, tar in zip, zip in tar."""

import gzip
import io
import pathlib
import random
import tarfile
import zipfile

import pytest

from deepfetch import Client, DiscardLimitExceeded, read_manifest

import zipfix
from memory import MemoryReader

INNER = {
    "a.txt": b"alpha " * 3000,
    "b.bin": random.Random(7).randbytes(20_000),
    "empty": b"",
}


def tar_of(members: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_700_000_000
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


async def scan_all(client, scan):
    return {r.name: scan.pointer(r) async for r in scan}


async def fetch_all(client, ptrs):
    return {n: await client.fetch(p) for n, p in ptrs.items()}


@pytest.mark.parametrize("outer", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED], ids=["stored", "deflate"])
async def test_zip_in_zip(outer):
    inner = zipfix.make(INNER.items(), compression=zipfile.ZIP_DEFLATED)
    reader = MemoryReader()
    reader.put(zipfix.make([("inner.zip", inner), ("x.txt", b"x")], compression=outer))
    async with Client(reader) as client:
        top = await scan_all(client, await client.scan("b", "a.zip"))
        scan = await client.scan_member(top["inner.zip"])
        assert scan.header.container_type == "zip" and len(scan.header.prefix) == 1
        ptrs = await scan_all(client, scan)
        assert await fetch_all(client, ptrs) == INNER
        assert await client.fetch(ptrs["a.txt"], first=10) == INNER["a.txt"][:10]
        if outer == zipfile.ZIP_STORED:
            # A Stored Member inside a Stored Member: one GET once the outer header is cached.
            reader.calls.clear()
            await client.fetch(ptrs["b.bin"])
            assert len(reader.gets()) == 1


@pytest.mark.parametrize("offset, requests", [(4096, 1), (1 << 20, 2)])
async def test_cold_stored_zip_reads_nearby_header_and_member_together(offset, requests):
    inner = zipfix.make([("pad", bytes(offset - 33)), ("target", b"wanted")])
    reader = MemoryReader(chunk=13)
    reader.put(zipfix.make([("inner.zip", inner)]))
    async with Client(reader) as ingest:
        target, = [e async for e in ingest.files("b", "a.zip", nested=True) if e.name == "target"]
    reader.calls.clear()
    async with Client(reader) as worker:
        assert await worker.fetch(target.pointer) == b"wanted"
    assert len(reader.gets()) == requests
    assert sum(b - a for _, _, a, b in reader.gets()) < 4608


async def test_plain_tar_and_its_manifest():
    reader = MemoryReader()
    reader.put(tar_of(INNER), key="a.tar")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.tar")
        assert scan.header.container_type == "tar" and scan.header.member_count is None
        out = io.BytesIO()
        await client.write_manifest(scan, out)
        header, records = await read_manifest(io.BytesIO(out.getvalue()))
        ptrs = {r.name: (await client.scan("b", "a.tar")).pointer(r) async for r in records}
        assert await fetch_all(client, ptrs) == INNER


async def test_tar_gz_scans_through_the_gzip_layer():
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(INNER)), key="a.tar.gz")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.tar.gz")
        assert scan.header.container_type == "tar"
        assert [type(layer).__name__ for layer in scan.header.prefix] == ["GzipLayer"]
        ptrs = await scan_all(client, scan)
        assert await fetch_all(client, ptrs) == INNER


async def test_gzip_without_tar_is_one_record():
    reader = MemoryReader()
    data = b"log line\n" * 10_000
    buf = io.BytesIO()
    with gzip.GzipFile("app.log", "wb", fileobj=buf, mtime=1_700_000_000) as f:
        f.write(data)
    reader.put(buf.getvalue() + gzip.compress(b"more\n"), key="app.log.gz")
    async with Client(reader) as client:
        scan = await client.scan("b", "app.log.gz")
        records = [r async for r in scan]
        assert scan.header.container_type == "gzip"
        assert [(r.name, r.mtime) for r in records] == [("app.log", "2023-11-14T22:13:20Z")]
        p = scan.pointer(records[0])
        assert await client.fetch(p) == data + b"more\n"
        assert await client.fetch(p, first=5) == b"log l"


@pytest.mark.parametrize("outer", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED], ids=["stored", "deflate"])
async def test_tar_in_zip_and_zip_in_tar(outer):
    reader = MemoryReader()
    reader.put(zipfix.make([("t.tar", tar_of(INNER))], compression=outer))
    inner_zip = zipfix.make(INNER.items(), compression=zipfile.ZIP_DEFLATED)
    reader.put(tar_of({"z.zip": inner_zip}), key="z.tar")
    async with Client(reader) as client:
        top = await scan_all(client, await client.scan("b", "a.zip"))
        ptrs = await scan_all(client, await client.scan_member(top["t.tar"]))
        assert await fetch_all(client, ptrs) == INNER
        top = await scan_all(client, await client.scan("b", "z.tar"))
        ptrs = await scan_all(client, await client.scan_member(top["z.zip"]))
        assert await fetch_all(client, ptrs) == INNER


async def test_discard_limit_guards_reads_deep_in_compressed_bytes():
    big = {"first": random.Random(1).randbytes(300_000), "last": b"the end"}
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(big)), key="a.tar.gz")
    async with Client(reader) as client:
        ptrs = await scan_all(client, await client.scan("b", "a.tar.gz"))
        with pytest.raises(DiscardLimitExceeded) as e:
            await client.fetch(ptrs["last"], discard_limit=100_000)
        assert e.value.discard > 300_000
        assert await client.fetch(ptrs["last"], discard_limit=None) == b"the end"
        assert await client.fetch(ptrs["last"]) == b"the end"  # under the 64 MiB default
    async with Client(reader, discard_limit=100_000) as client:
        with pytest.raises(DiscardLimitExceeded):
            await client.fetch(ptrs["last"])  # the Client's limit is every call's default
        assert await client.fetch(ptrs["last"], discard_limit=None) == b"the end"


async def test_undetectable_bytes_raise_not_an_archive():
    from deepfetch import InvalidArchive, NotAnArchive

    reader = MemoryReader()
    reader.put(b"neither zip nor tar nor gzip" * 40, key="x.bin")
    async with Client(reader) as client:
        with pytest.raises(NotAnArchive, match="no format deepfetch reads"):
            await client.scan("b", "x.bin")
    assert issubclass(NotAnArchive, InvalidArchive)


async def test_a_compressed_file_that_is_no_archive_is_decoded_once():
    """Only the first 2 KiB are decoded: no zip probe decodes the whole Member
    for its tail, unless the head starts like a zip or an executable."""
    from deepfetch import NotAnArchive

    reader = MemoryReader()
    text = b"".join(b"line %d of a log file\n" % i for i in range(200_000))
    reader.put(zipfix.make([("app.log", text)], compression=zipfile.ZIP_DEFLATED))
    async with Client(reader) as client:
        top = await scan_all(client, await client.scan("b", "a.zip"))
        before = len(reader.gets())
        with pytest.raises(NotAnArchive):
            await client.scan_member(top["app.log"])
        assert len(reader.gets()) - before == 1


def test_cli_manifest_of_a_member(tmp_path, capsysbinary):
    from deepfetch.cli import main

    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "a.zip").write_bytes(zipfix.make([("t.tar", tar_of(INNER))]))
    out = tmp_path / "m.jsonl"
    assert main(["--local", str(tmp_path), "manifest", "s3://b/a.zip", "-o", str(out)]) == 0
    capsysbinary.readouterr()
    main(["manifest", "pointers", str(out)])
    (tar_pointer,) = capsysbinary.readouterr().out.decode().split()
    assert main(["--local", str(tmp_path), "manifest", tar_pointer, "-o", str(out)]) == 0
    capsysbinary.readouterr()
    main(["manifest", "pointers", str(out)])
    pointers = capsysbinary.readouterr().out.decode().split()
    assert main(["--local", str(tmp_path), "fetch", pointers[0]]) == 0
    assert capsysbinary.readouterr().out == INNER["a.txt"]


def _mixed(n: int, seed: int) -> bytes:
    """Text with random stretches, so zlib emits byte-aligned stored blocks often."""
    rnd = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        out += b"line of text %d\n" % rnd.randrange(1000) * rnd.randrange(50, 500)
        out += rnd.randbytes(rnd.randrange(20_000, 40_000))
    return bytes(out[:n])


@pytest.mark.parametrize("wrap", ["tar.gz", "tar in deflate zip"])
async def test_checkpoints_let_deep_reads_skip_the_start(tmp_path, monkeypatch, wrap):
    from deepfetch import CorruptData, LocalReader, RecordingReader, checkpoint

    if checkpoint.libz() is None:
        pytest.skip("no loadable zlib: set DEEPFETCH_ZLIB")
    monkeypatch.setattr(checkpoint, "SPACING", 64 << 10)
    decoders = []

    class Recorded(checkpoint.CheckpointDecoder):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            decoders.append(self)

    monkeypatch.setattr(checkpoint, "CheckpointDecoder", Recorded)
    members = {f"m{i}.bin": _mixed(150_000, i) for i in range(12)}
    tar = tar_of(members)
    (tmp_path / "b").mkdir()
    if wrap == "tar.gz":
        (tmp_path / "b" / "a").write_bytes(gzip.compress(tar))
    else:
        (tmp_path / "b" / "a").write_bytes(zipfix.make([("t.tar", tar)], compression=zipfile.ZIP_DEFLATED))
    reader = RecordingReader(LocalReader(tmp_path))
    async with Client(reader) as client:
        scan = await client.scan("b", "a", checkpoints="s3://b/a.dfi")
        if wrap != "tar.gz":
            top = await scan_all(client, scan)
            scan = await client.scan_member(top["t.tar"], checkpoints="s3://b/a.dfi")
        records = [r async for r in scan]
        ptrs = {r.name: scan.pointer(r) for r in records}
        assert sum(r.seek is not None for r in records) >= 6
        # Each 32 KiB window leaves memory once the index holds it.
        assert decoders and all(len(d.found) <= 1 for d in decoders)
    async with Client(reader) as client:
        # 1.6 MB into the stream, yet a 200 KB discard limit is enough from a checkpoint.
        assert await client.fetch(ptrs["m11.bin"], discard_limit=200_000) == members["m11.bin"]
        assert {n: await client.fetch(p) for n, p in ptrs.items()} == members
    index = tmp_path / "b" / "a.dfi"
    index.write_bytes(bytes(b ^ 0xFF for b in index.read_bytes()))
    async with Client(reader) as client:
        with pytest.raises(CorruptData, match="index"):
            await client.fetch(ptrs["m11.bin"])


# Regressions from the review of the nesting build.


def _pax_tar(records: dict[str, str], data: bytes = b"x") -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a")
        info.size, info.pax_headers = len(data), records
        tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


async def test_hostile_pax_size_raises():
    from deepfetch import InvalidArchive

    reader = MemoryReader()
    reader.put(_pax_tar({"size": "-1536"}), key="a.tar")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive):
            [r async for r in await client.scan("b", "a.tar")]


async def test_a_pax_time_that_is_not_a_number_falls_back_to_the_header():
    reader = MemoryReader()
    reader.put(_pax_tar({"mtime": "inf", "atime": "x"}), key="a.tar")
    async with Client(reader) as client:
        [r] = [r async for r in await client.scan("b", "a.tar")]
    assert r.mtime == "1970-01-01T00:00:00Z" and r.atime is None


async def test_stray_end_record_in_a_tar_falls_back_to_tar():
    reader = MemoryReader()
    reader.put(tar_of({"a.txt": b"a", "fw.bin": b"\0" * 100 + b"PK\x05\x06" + b"\xff" * 18}), key="a.tar")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.tar")
        assert scan.header.container_type == "tar"
        assert [r.name async for r in scan] == ["a.txt", "fw.bin"]


async def test_gzip_member_of_unknown_size_is_detected():
    reader = MemoryReader()
    reader.put(gzip.compress(gzip.compress(tar_of(INNER))), key="a.gz")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.gz")
        (record,) = [r async for r in scan]
        inner = await client.scan_member(scan.pointer(record))
        assert inner.header.container_type == "tar"
        ptrs = await scan_all(client, inner)
        assert await fetch_all(client, ptrs) == INNER


async def test_zip_behind_a_stub_reads_its_head_from_the_tail():
    reader = MemoryReader()
    reader.put(b"#!stub\n" + zipfix.make(INNER.items()), key="s.zip")
    async with Client(reader) as client:
        scan = await client.scan("b", "s.zip")
        assert scan.header.container_type == "zip"
    assert len(reader.gets()) == 1


async def test_bad_checkpoints_argument_raises_at_scan():
    reader = MemoryReader()
    reader.put(tar_of(INNER), key="a.tar")
    async with Client(reader) as client:
        with pytest.raises((ValueError, TypeError)):
            await client.scan("b", "a.tar", checkpoints="not-a-url")


async def test_truncated_tar_gz_with_checkpoints_raises(tmp_path):
    from deepfetch import CorruptData, LocalReader, checkpoint

    if checkpoint.libz() is None:
        pytest.skip("no loadable zlib: set DEEPFETCH_ZLIB")
    (tmp_path / "b").mkdir()
    data = gzip.compress(tar_of({f"m{i}": _mixed(50_000, i) for i in range(10)}))
    (tmp_path / "b" / "a.tgz").write_bytes(data[: len(data) // 2])
    async with Client(LocalReader(tmp_path)) as client:
        with pytest.raises(CorruptData):
            [r async for r in await client.scan("b", "a.tgz", checkpoints="s3://b/a.dfi")]


async def test_walk_matches_the_decoded_name_of_a_nameless_stream():
    reader = MemoryReader()
    inner = gzip.compress(gzip.compress(tar_of({"x": b"abc"})))
    reader.put(zipfix.make([("nested.tgz.gz", inner)]))
    async with Client(reader) as client:
        got = [path async for path, _, _ in client.walk("b", "a.zip", nested=(".gz", ".tgz"))]
        assert "nested.tgz.gz/nested.tgz/x" in got


async def test_walk_only_probes_selected_suffixes():
    reader = MemoryReader()
    inner = zipfix.make([("leaf.txt", b"inside")])
    reader.put(zipfix.make([("one.ZIP", inner), ("two.dat", inner), ("plain.txt", b"x")]))
    async with Client(reader) as client:
        async def paths(nested):
            reader.calls.clear()
            return [path async for path, _, _ in client.walk("b", "a.zip", nested=nested)]

        flat = await paths(False)
        count = len(reader.gets())
        assert await paths((".tgz", ".7Z")) == flat
        assert len(reader.gets()) == count
        assert await paths(".zip") == ["one.ZIP", "one.ZIP/leaf.txt", "two.dat", "plain.txt"]
        assert await paths((".ZIP", ".DAT")) == await paths(True)


async def test_walk_enters_every_archive_by_its_bytes_not_its_name():
    from deepfetch import SyncClient

    inner = zipfix.make(INNER.items(), compression=zipfile.ZIP_DEFLATED)
    tgz = gzip.compress(tar_of({"report.dat": inner, "notes.txt": b"PK but not a zip " * 100}))
    reader = MemoryReader()
    reader.put(zipfix.make([("bundle.tgz", tgz), ("x.txt", b"x")], compression=zipfile.ZIP_DEFLATED))
    want = ["bundle.tgz", "bundle.tgz/report.dat", "bundle.tgz/report.dat/a.txt", "bundle.tgz/report.dat/b.bin",
            "bundle.tgz/report.dat/empty", "bundle.tgz/notes.txt", "x.txt"]
    async with Client(reader) as client:
        walked = [(path, pointer) async for path, _, pointer in client.walk("b", "a.zip")]
        assert [p for p, _ in walked] == want
        assert await client.fetch(dict(walked)["bundle.tgz/report.dat/a.txt"]) == INNER["a.txt"]
        flat = [path async for path, _, _ in client.walk("b", "a.zip", nested=False)]
        assert flat == ["bundle.tgz", "x.txt"]
    with SyncClient(reader) as client:
        assert [path for path, _, _ in client.walk("b", "a.zip")] == want


async def test_walk_lists_a_file_that_only_starts_like_a_volume():
    # A copy of an NTFS boot sector ($Boot in an L01) names a volume it does not hold.
    boot = (b"\xebR\x90NTFS    " + bytes(501)).ljust(8192, b"\0")
    reader = MemoryReader()
    reader.put(zipfix.make([("boot.bin", boot), ("x.txt", b"x")]))
    async with Client(reader) as client:
        assert [p async for p, _, _ in client.walk("b", "a.zip")] == ["boot.bin", "x.txt"]


async def test_walk_stops_at_its_depth_and_closes_its_tasks(monkeypatch):
    import asyncio

    import deepfetch.client

    monkeypatch.setattr(deepfetch.client, "WALK_DEPTH", 2)
    c = zipfix.make([("f.txt", b"f")])
    b = zipfix.make([("c.zip", c)])
    reader = MemoryReader()
    reader.put(zipfix.make([("b.zip", b)] + [(f"x{i}.txt", b"x") for i in range(40)]))
    async with Client(reader) as client:
        paths = [p async for p, _, _ in client.walk("b", "a.zip")]
        assert paths[:2] == ["b.zip", "b.zip/c.zip"] and "b.zip/c.zip/f.txt" not in paths
        walk = client.walk("b", "a.zip")
        async for _ in walk:
            break
        await walk.aclose()
        left = [t for t in asyncio.all_tasks() if "inside" in repr(t.get_coro()) and not t.done()]
        assert left == []


def _compress(method: str, data: bytes) -> bytes:
    import bz2
    import lzma

    if method == "xz":
        return lzma.compress(data)
    if method == "bzip2":
        half = len(data) // 2  # two streams back to back, as pbzip2 writes
        return bz2.compress(data[:half]) + bz2.compress(data[half:])
    from deepfetch.codecs.decode import _zstd_module

    zstd = _zstd_module()
    return zstd.compress(data[:1000]) + zstd.compress(data[1000:])  # two frames


@pytest.mark.parametrize("method", ["xz", "bzip2", "zstd"])
async def test_bare_compressed_streams_scan_as_one_file_or_as_their_tar(method):
    from deepfetch import StreamRecord, detect_format

    text = b"".join(b"line %d\n" % i for i in range(50_000))
    reader = MemoryReader()
    reader.put(_compress(method, text), key="log")
    reader.put(_compress(method, tar_of(INNER)), key="t")
    reader.put(zipfix.make([("inner.dat", _compress(method, text))]), key="z.zip")
    async with Client(reader) as client:
        scan = await client.scan("b", "log")
        [record] = [r async for r in scan]
        assert isinstance(record, StreamRecord) and record.method == method
        assert await client.fetch(scan.pointer(record)) == text
        assert detect_format(_compress(method, text)[:2048]) == method
        scan = await client.scan("b", "t")
        assert scan.header.container_type == "tar"
        assert await fetch_all(client, await scan_all(client, scan)) == INNER
        walked = {p: ptr async for p, _, ptr in client.walk("b", "z.zip")}
        assert list(walked) == ["inner.dat", "inner.dat/inner.dat"]  # the stream stores no name
        assert await client.fetch(walked["inner.dat/inner.dat"]) == text


def test_a_nameless_stream_is_walked_under_its_file_name_without_the_suffix():
    from deepfetch.client import _decoded_name

    assert _decoded_name("logs/a.txt.gz") == "a.txt"
    assert _decoded_name("dump.XZ") == "dump"
    assert _decoded_name("trace.lz4") == "trace"
    assert _decoded_name(".fseventsd/0001") == "0001"
    assert _decoded_name("x/.gz") == ".gz"
    assert _decoded_name("c.tgz") == "c.tar"


async def test_walk_reports_what_it_lists_and_does_not_enter():
    from deepfetch import InvalidArchive

    boot = (b"\xebR\x90NTFS    " + bytes(501)).ljust(8192, b"\0")
    locked = (pathlib.Path(__file__).parent / "fixtures" / "crypto" / "nested-zc.zip").read_bytes()  # holds an encrypted inner.zip
    reader = MemoryReader()
    reader.put(zipfix.make([("boot.bin", boot), ("n.zip", locked), ("ok.zip", zipfix.make([("a.txt", b"a")]))]))
    skipped = []
    async with Client(reader) as client:
        paths = [p async for p, _, _ in client.walk("b", "a.zip", skipped=skipped)]
    assert paths == ["boot.bin", "n.zip", "n.zip/inner.zip", "ok.zip", "ok.zip/a.txt"]
    # boot.bin starts like an NTFS volume and does not mount: a reader may want to know.
    # inner.zip cannot be read without its password, so it is a file; its record says encrypted.
    assert [(p, type(e)) for p, e in skipped] == [("boot.bin", InvalidArchive)]


@pytest.mark.parametrize("name, signature", [
    ("disk.E01", b"EVF\x09\x0d\x0a\xff\x00"), ("disk.Ex01", b"EVF2\r\n\x81\x00"),
    ("files.L01", b"LVF\x09\x0d\x0a\xff\x00"), ("files.Lx01", b"LEF2\r\n\x81\x00"),
])
async def test_an_invalid_nested_ewf_header_is_reported(name, signature):
    from deepfetch import InvalidArchive

    reader = MemoryReader()
    reader.put(zipfix.make([(name, signature + bytes(4096))]))
    skipped = []
    async with Client(reader) as client:
        paths = [p async for p, _, _ in client.walk("b", "a.zip", skipped=skipped)]
    assert paths == [name]
    assert [(p, type(e)) for p, e in skipped] == [(name, InvalidArchive)]


async def test_walk_probes_nearby_files_and_nested_archives_through_shared_blocks():
    rnd = random.Random(5)
    plain = [(f"f{i}.bin", rnd.randbytes(3000)) for i in range(200)]
    apks = [(f"a{i}.apk", zipfix.make([(f"res/{j}.xml", b"<x/>" * 300) for j in range(20)],
                                      compression=zipfile.ZIP_DEFLATED)) for i in range(5)]
    reader = MemoryReader()
    reader.put(zipfix.make(plain + apks))
    async with Client(reader) as client:
        files = [f async for f in client.files("b", "a.zip", nested=True)]
        assert len(files) == 200 + 5 + 5 * 20
        assert sum(f.is_container for f in files) == 5
        # 305 probes and 5 Container scans in under 1 MiB: a few block reads, not one GET each.
        assert len(reader.gets()) < 20
        # Fetches outside a walk read only their own bytes.
        reader.calls.clear()
        assert await client.fetch(files[0]) == plain[0][1]
        assert reader.gets() and all(end - start < 1 << 16 for _, _, start, end in reader.gets())


async def test_walk_probes_of_files_far_apart_read_only_their_own_bytes():
    rnd = random.Random(6)
    reader = MemoryReader()
    reader.put(zipfix.make([(f"big{i}.bin", rnd.randbytes(3 << 20)) for i in range(6)]))
    async with Client(reader) as client:
        reader.calls.clear()
        assert len([f async for f in client.files("b", "a.zip", nested=True)]) == 6
        probes = [end - start for _, _, start, end in reader.gets() if end - start < 1 << 20]
        assert len(probes) >= 6 and sum(end - start for _, _, start, end in reader.gets()) < 1 << 20


async def test_walk_probes_a_solid_block_with_one_decode(monkeypatch):
    rnd = random.Random(8)
    members = {f"m{i:03}.bin": rnd.randbytes(4000) for i in range(300)}
    members["inner.zip"] = zipfix.make([("leaf.txt", b"leaf")])
    reader = MemoryReader()
    reader.put(gzip.compress(tar_of(members), mtime=0), key="a.tgz")
    async with Client(reader) as client:
        groups = []
        heads = client._heads

        async def counted(pointers, *args):
            groups.append(len(pointers))
            return await heads(pointers, *args)

        monkeypatch.setattr(client, "_heads", counted)
        paths = [f.path async for f in client.files("b", "a.tgz", nested=True)]
        assert len(paths) == 302 and "inner.zip/leaf.txt" in paths
        # Each Member probed alone would decode the stream from its start: 301 decodes.
        assert groups == [301]


async def test_walk_decodes_at_most_concurrency_solid_blocks_at_once(monkeypatch):
    from test_sevenzip import load

    async with Client(load("lzma2-nonsolid.7z")) as client:
        running, peak = 0, 0
        heads = client._heads

        async def counted(pointers, *args):
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            try:
                return await heads(pointers, *args)
            finally:
                running -= 1

        monkeypatch.setattr(client, "_heads", counted)
        files = [f async for f in client.files("b", "lzma2-nonsolid.7z", nested=True, concurrency=2)]
        assert len(files) == 7
        # One block per file: every block at once would be 7 decoders.
        assert 1 <= peak <= 2


async def test_a_container_in_a_compressed_member_decodes_it_once(monkeypatch):
    from deepfetch import source

    inner = zipfix.make([(f"f{i}.txt", b"text %d " % i * 200) for i in range(200)])
    reader = MemoryReader()
    reader.put(zipfix.make([("inner.zip", inner)], compression=zipfile.ZIP_DEFLATED))
    decodes = []
    read = source.DecodedSource.read

    def counted(self, start, end, **kw):
        if self.size == len(inner):
            decodes.append(start)
        return read(self, start, end, **kw)

    monkeypatch.setattr(source.DecodedSource, "read", counted)
    async with Client(reader) as client:
        files = [f async for f in client.files("b", "a.zip", nested=True)]
        assert len(files) == 201
        # Each read of the inner zip, for its directory and each probe, would decode inner.zip again.
        assert len(decodes) <= 3
        assert await client.fetch(files[5]) == b"text 4 " * 200


async def test_held_decodes_stay_within_the_client_budget(monkeypatch):
    from deepfetch import source

    inners = [(f"in{k}.zip", zipfix.make([(f"f{i}.txt", b"%d-%d " % (k, i) * 2000) for i in range(20)]))
              for k in range(3)]
    reader = MemoryReader()
    reader.put(zipfix.make(inners, compression=zipfile.ZIP_DEFLATED), key="a.zip")
    peak = 0
    take = source.HeldPool.take

    def counted(self, held):
        nonlocal peak
        ok = take(self, held)
        peak = max(peak, sum(h.inner.size for h in self._kept))
        return ok

    monkeypatch.setattr(source.HeldPool, "take", counted)
    async with Client(reader) as client:
        client._held_pool.limit = max(len(d) for _, d in inners) + 1  # room for one inner zip
        files = [f async for f in client.files("b", "a.zip", nested=True)]
        assert len(files) == 63
        assert 0 < peak <= client._held_pool.limit
        for f in files:
            if f.path.endswith("f7.txt"):
                k = int(f.path[2])
                assert await client.fetch(f) == b"%d-7 " % k * 2000


async def test_a_walk_frees_its_blocks_when_it_ends(monkeypatch):
    from deepfetch import parts

    windows = []
    window = parts.Window

    def kept(*args):
        windows.append(window(*args))
        return windows[-1]

    monkeypatch.setattr("deepfetch.client.Window", kept)
    rnd = random.Random(9)
    reader = MemoryReader()
    reader.put(zipfix.make([(f"f{i}.bin", rnd.randbytes(3000)) for i in range(400)]), key="a.zip")
    async with Client(reader) as client:
        for _ in range(2):
            assert len([f async for f in client.files("b", "a.zip", nested=True)]) == 400
        assert len(windows) == 2 and all(w.closed and not w.blocks for w in windows)


async def test_a_held_decode_that_fails_lists_what_the_member_read_lists(monkeypatch):
    import struct

    from deepfetch import client as client_module

    inner = zipfix.make([(f"f{i}.txt", b"line %d " % i * 300) for i in range(30)])
    outer = bytearray(zipfix.make([("inner.zip", inner)], compression=zipfile.ZIP_DEFLATED))
    # A wrong CRC for inner.zip: its whole decode fails the check at its end.
    local = outer.index(b"PK\x03\x04")
    central = outer.index(b"PK\x01\x02")
    crc = struct.unpack_from("<I", outer, local + 14)[0] ^ 1
    struct.pack_into("<I", outer, local + 14, crc)
    struct.pack_into("<I", outer, central + 16, crc)

    async def listing():
        reader = MemoryReader()
        reader.put(bytes(outer), key="a.zip")
        skipped = []
        async with Client(reader) as client:
            paths = sorted([f.path async for f in client.files("b", "a.zip", nested=True, skipped=skipped)])
        return paths, [(path, type(e).__name__) for path, e in skipped]

    from deepfetch import source

    failed = []
    loaded = source.HeldSource._loaded

    def counted(self, loading):
        loaded(self, loading)
        failed.append(self._failed)

    monkeypatch.setattr(source.HeldSource, "_loaded", counted)
    held = await listing()
    assert failed == [True]
    monkeypatch.setattr(client_module, "HELD_MAX", 0)  # no held decodes: the Member read as before
    assert held == await listing()


@pytest.mark.parametrize("block", [64 << 10, 1 << 20])
async def test_a_walk_reads_blocks_of_the_clients_walk_block(block):
    rnd = random.Random(10)
    reader = MemoryReader()
    reader.put(zipfix.make([(f"f{i}.bin", rnd.randbytes(3000)) for i in range(800)]), key="a.zip")
    ranges = []
    read_range = reader.read_range

    def recorded(obj, start, end):
        ranges.append(end - start)
        return read_range(obj, start, end)

    reader.read_range = recorded
    async with Client(reader, walk_block=block) as client:
        assert len([f async for f in client.files("b", "a.zip", nested=True)]) == 800
    # Probes close together read whole blocks of the given size, not of the other one.
    assert block in ranges
    assert ((64 << 10) + (1 << 20) - block) not in ranges


@pytest.mark.parametrize("bad", [-1, 0, 1000, 32 << 20, 1.5, True, None])
def test_walk_block_must_be_a_size_from_4_kib_to_16_mib(bad):
    from deepfetch import SyncClient

    with pytest.raises(ValueError, match="walk_block"):
        Client(MemoryReader(), walk_block=bad)
    with pytest.raises(ValueError, match="walk_block"):
        SyncClient(MemoryReader(), walk_block=bad)
