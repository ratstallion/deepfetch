"""End-to-end: scan a zip on disk, fetch Members through the Client, count requests."""

import io
import os
import random
import subprocess
import sys
import zipfile
import zlib

import pytest

from deepfetch import (
    Client,
    CRCMismatch,
    EncryptedMember,
    LocalReader,
    MemberPointer,
    ObjectChanged,
    RecordingReader,
    SyncClient,
    UnsupportedCompressionMethod,
    read_manifest_sync,
)
from deepfetch.codecs.decode import OUTPUT_WINDOW

import zipfix

TEXT = b"".join(b"line %d of a log file\n" % i for i in range(200_000))  # about 4.5 MB, compresses well
NOISE = random.Random(1).randbytes(300_000)  # does not compress
MEMBERS = [
    ("logs/app.log", TEXT),
    ("bin/blob", NOISE),
    ("empty.txt", b""),
    ("dir/", b""),
    ("small.txt", b"hello"),
]


@pytest.fixture
def store(tmp_path):
    (tmp_path / "b").mkdir()

    def put(data: bytes, key: str = "a.zip"):
        (tmp_path / "b" / key).write_bytes(data)

    put(zipfix.make(MEMBERS, compression=zipfile.ZIP_DEFLATED))
    put(zipfix.make(MEMBERS, compression=zipfile.ZIP_STORED), "stored.zip")
    reader = RecordingReader(LocalReader(tmp_path))
    reader.put = put
    reader.root = tmp_path
    return reader


async def pointers(client, key="a.zip"):
    scan = await client.scan("b", key)
    return scan, {r.name: scan.pointer(r) async for r in scan}


@pytest.mark.parametrize("key", ["a.zip", "stored.zip"])
async def test_every_member_round_trips_in_one_get(store, key):
    async with Client(store) as client:
        _, ptrs = await pointers(client, key)
        for name, data in MEMBERS:
            store.reset()
            assert await client.fetch(ptrs[name]) == data
            assert await client.fetch(str(ptrs[name])) == data
            assert store.reads == 2 and store.heads == 0


async def test_scan_header_and_request_count(store):
    async with Client(store) as client:
        scan = await client.scan("b", "a.zip")
        records = [r async for r in scan]
    assert scan.header.member_count == len(MEMBERS)
    assert scan.header.source[0].size == (store.root / "b" / "a.zip").stat().st_size
    assert [r.kind for r in records] == ["file", "file", "file", "dir", "file"]
    assert store.heads == 1 and store.reads <= 4


@pytest.mark.parametrize("name", ["logs/app.log", "bin/blob"])
@pytest.mark.parametrize("key", ["a.zip", "stored.zip"])
async def test_first_n(store, key, name):
    data = dict(MEMBERS)[name]
    async with Client(store) as client:
        _, ptrs = await pointers(client, key)
        for n in (0, 1, 4096, 100_000, len(data), len(data) + 10):
            store.reset()
            assert await client.fetch(ptrs[name], first=n) == data[:n]
        store.reset()
        await client.fetch(ptrs[name], first=4096)
        assert store.reads == 1


async def test_raw_returns_stored_bytes(store):
    async with Client(store) as client:
        _, ptrs = await pointers(client)
        raw = await client.fetch(ptrs["logs/app.log"], raw=True)
        assert zlib.decompress(raw, -15) == TEXT
        assert await client.fetch(ptrs["logs/app.log"], raw=True, first=10) == raw[:10]


@pytest.mark.parametrize("key, raw", [("a.zip", False), ("stored.zip", True)])
async def test_stream_chunks_are_bounded(store, key, raw):
    async with Client(store) as client:
        _, ptrs = await pointers(client, key)
        chunks = [c async for c in client.stream(ptrs["logs/app.log"], raw=raw)]
    assert b"".join(chunks) == TEXT and max(map(len, chunks)) <= OUTPUT_WINDOW


async def test_replaced_archive_raises_object_changed(store):
    async with Client(store) as client:
        _, ptrs = await pointers(client)
        store.put(zipfix.make([("other", b"x")]))
        with pytest.raises(ObjectChanged):
            await client.fetch(ptrs["small.txt"])


def _with_layer(pointer: MemberPointer, **changes) -> MemberPointer:
    layer = pointer.layers[0]
    fields = {f: getattr(layer, f) for f in layer.__struct_fields__}
    return MemberPointer.of(pointer.source, (type(layer)(**{**fields, **changes}),))


@pytest.mark.parametrize(
    "changes, error", [({"encrypted": True}, EncryptedMember), ({"method": 98}, UnsupportedCompressionMethod)]
)
async def test_undecodable_members_fail_before_any_get(store, changes, error):
    async with Client(store) as client:
        _, ptrs = await pointers(client)
        bad = _with_layer(ptrs["small.txt"], **changes)
        store.reset()
        with pytest.raises(error):
            await client.fetch(bad)
        assert store.reads == 0
        assert await client.fetch(bad, raw=True)  # raw still works


async def test_wrong_crc_raises(store):
    async with Client(store) as client:
        _, ptrs = await pointers(client)
        with pytest.raises(CRCMismatch):
            await client.fetch(_with_layer(ptrs["logs/app.log"], crc32=1))


async def test_manifest_round_trip_through_file_and_upload(store):
    async with Client(store) as client:
        scan, ptrs = await pointers(client)
        await client.write_manifest(await client.scan("b", "a.zip"), "s3://b/a.manifest.jsonl.gz", gzip=True)
        stored = await client.read_manifest("s3://b/a.manifest.jsonl.gz")
        assert stored.header == scan.header
        assert [stored.pointer(r) async for r in stored] == list(ptrs.values())
        with pytest.raises(RuntimeError, match="iterates once"):
            [r async for r in stored]


def test_sync_client(store, tmp_path):
    with SyncClient(store) as client:
        scan = client.scan("b", "a.zip")
        ptrs = {r.name: scan.pointer(r) for r in scan}
        assert client.fetch(ptrs["small.txt"]) == b"hello"
        assert b"".join(client.stream(ptrs["logs/app.log"])) == TEXT
        out = io.BytesIO()
        client.write_manifest(client.scan("b", "a.zip"), out)
        client.write_manifest(client.scan("b", "a.zip"), tmp_path / "m.jsonl")
        with client.read_manifest(str(tmp_path / "m.jsonl")) as stored:
            assert [stored.pointer(r) for r in stored] == list(ptrs.values())
    header, records = read_manifest_sync(io.BytesIO(out.getvalue()))
    assert len(list(records)) == header.member_count


def test_sync_stream_yields_the_pieces_before_an_error(store):
    """Pieces come over in batches; an error still arrives after the bytes before it."""
    body = bytearray(zipfix.make([("x", TEXT)]))
    body[len(body) // 2] ^= 0xFF  # inside the stored data: the CRC check fails at the end
    store.put(bytes(body), "bad.zip")
    with SyncClient(store) as client:
        [pointer] = [s.pointer(r) for s in [client.scan("b", "bad.zip")] for r in s]
        got = bytearray()
        with pytest.raises(CRCMismatch):
            for piece in client.stream(pointer):
                got += piece
    assert len(got) == len(TEXT)


def test_cli(store, tmp_path):
    def run(*args, input=None):
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
        return subprocess.run(
            [sys.executable, "-m", "deepfetch.cli", "--local", str(store.root), *args],
            capture_output=True, input=input, check=True, env=env,
        ).stdout

    manifest = tmp_path / "m.jsonl"
    run("manifest", "s3://b/a.zip", "-o", str(manifest))
    lines = run("manifest", "pointers", str(manifest)).decode().split()
    assert len(lines) == len(MEMBERS)
    pointer = lines[-1]
    assert run("fetch", pointer) == b"hello"
    assert run("fetch", pointer, "--first", "2") == b"he"
    assert run("pointer", "key", pointer).decode().strip() == MemberPointer.decode(pointer).key()
    assert b'"name": "small.txt"' in run("pointer", "decode", pointer)
    listing = [line.split("\t") for line in run("ls", "s3://b/a.zip").decode().splitlines()]
    assert [row[:3] for row in listing] == [[n, "dir" if n.endswith("/") else "file", str(len(d))]
                                            for n, d in MEMBERS]
    assert listing[-1][3] == pointer
    store.put(zipfix.make([("日本語.txt", b"unicode")]), "u.zip")
    assert run("ls", "s3://b/u.zip").decode("utf-8").startswith("日本語.txt	file	7	")
    missing = subprocess.run([sys.executable, "-m", "deepfetch.cli", "--local", str(store.root), "ls", "s3://b/nope"],
                             capture_output=True, env={**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)})
    assert missing.returncode == 1 and missing.stderr.startswith(b"deepfetch: FileNotFoundError")


# Regressions from the review of the merged build.


def _zip64_with_extensible_sector() -> bytes:
    """A Zip64 end record carrying 16 bytes of extensible data (APPNOTE 4.3.14)."""
    import struct

    body, entries, _ = zipfix.split(zipfix.make([("a.txt", b"hello")]))
    cd = b"".join(
        zipfix.CDH.pack(0x02014B50, *[
            len(e["name"]) if f == "nlen" else len(e["extra"]) if f == "xlen"
            else len(e["comment"]) if f == "clen" else e[f] for f in zipfix.FIELDS
        ]) + e["name"] + e["extra"] + e["comment"]
        for e in entries
    )
    ext = struct.pack("<HI", 0x0099, 0) + b"\0" * 10
    rec_off = len(body) + len(cd)
    return (
        body + cd
        + struct.pack("<IQHHIIQQQQ", 0x06064B50, 44 + len(ext), 45, 45, 0, 0, 1, 1, len(cd), len(body)) + ext
        + struct.pack("<IIQI", 0x07064B50, 0, rec_off, 1)
        + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    )


async def test_zip64_end_record_with_extensible_sector(store):
    store.put(_zip64_with_extensible_sector(), "ext.zip")
    async with Client(store) as client:
        scan, ptrs = await pointers(client, "ext.zip")
        assert scan.header.zip64 and await client.fetch(ptrs["a.txt"]) == b"hello"


async def test_wrapped_16_bit_count_is_unknown(store):
    # A classic zip with 70,000 central entries (all pointing at one Member) and no
    # Zip64 records: the 16-bit count wraps to 4,464, as some writers leave it.
    body, entries, comment = zipfix.split(zipfix.make([("a", b"x")]))
    many = [dict(entries[0], name=f"n{i}".encode()) for i in range(70_000)]
    store.put(zipfix.join(body, many, comment), "wrapped.zip")
    async with Client(store) as client:
        scan = await client.scan("b", "wrapped.zip")
        assert scan.header.member_count is None and not scan.header.zip64
        assert sum([1 async for _ in scan]) == 70_000


async def test_abandoned_scan_cancels_range_reads(store):
    import asyncio

    store.put(zipfix.make([(f"f{i:06d}", b"") for i in range(20_000)]), "big.zip")
    async with Client(store) as client:
        async with await client.scan("b", "big.zip", chunk_size=16 << 10, concurrency=4) as scan:
            async for _ in scan:
                break
        others = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
        assert others == []


async def test_scan_rejects_bad_tuning(store):
    async with Client(store) as client:
        for kw in ({"chunk_size": 0}, {"concurrency": 0}):
            with pytest.raises(ValueError):
                await client.scan("b", "a.zip", **kw)


def test_sync_close_releases_other_threads(store):
    import asyncio
    import concurrent.futures
    import threading

    class Slow:
        def __init__(self, inner):
            self.inner = inner

        async def head(self, *a):
            return await self.inner.head(*a)

        async def read_range(self, obj, start, end):
            await asyncio.sleep(30)
            yield b""

    with SyncClient(store) as client:
        scan = client.scan("b", "a.zip")
        pointer = scan.pointer(next(iter(scan)))
    client = SyncClient(Slow(store))
    errors = []
    worker = threading.Thread(target=lambda: _capture(errors, client.fetch, pointer))
    worker.start()
    import time

    time.sleep(0.2)
    client.close()
    worker.join(5)
    assert not worker.is_alive()
    assert errors and isinstance(errors[0], concurrent.futures.CancelledError)


def _capture(errors, fn, *args):
    try:
        fn(*args)
    except BaseException as e:  # noqa: BLE001 - the test inspects it
        errors.append(e)


def test_mount_cache_drops_containers_past_its_byte_budget(store, monkeypatch):
    import deepfetch.client

    monkeypatch.setattr(deepfetch.client, "MOUNT_CACHE_BYTES", 100)

    class Big:
        nbytes = 60

    client = Client(store)
    client._keep("a", Big())
    client._keep("b", Big())  # 120 bytes: "a" goes
    assert list(client._mounted) == ["b"]
    client._keep("c", object())  # no nbytes: counts as 0
    assert list(client._mounted) == ["b", "c"]
