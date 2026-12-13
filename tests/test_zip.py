import io
import os
import stat
import struct
import zipfile
import zlib

import msgspec
import pytest

from deepfetch.errors import InvalidArchive, MemberMismatch, ShortRead
from deepfetch.archives.zip import Parts, ZipContainer, scan_zip
from memory import MemoryReader
from zipfix import grow_local_extra, join, make, split, zip64_extra

DATA = {f"dir/m{i}.txt": os.urandom(50) + b"hello zip " * (i * 40) for i in range(5)}


async def scan(data: bytes, *, chunk=1 << 16, **kw):
    reader = MemoryReader(chunk)
    obj = reader.put(data)
    facts, it = await scan_zip(reader, (obj,), **kw)
    return reader, obj, facts, [r async for r in it]


async def fetch(reader, obj, record, start=0, end=None) -> bytes:
    src = ZipContainer(Parts(reader, (obj,))).open_stored(record.layer())
    return b"".join([c async for c in src.read(start, record.csize if end is None else end)])


def inflate(stored: bytes, method: int) -> bytes:
    return stored if method == 0 else zlib.decompressobj(-15).decompress(stored)


@pytest.mark.parametrize("method", [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
@pytest.mark.parametrize("stream", [False, True], ids=["seekable", "data-descriptor"])
async def test_scan_matches_zipfile_and_fetch_is_one_get(method, stream):
    data = make(DATA.items(), compression=method, stream=stream, comment=b"the comment")
    reader, obj, facts, records = await scan(data)
    infos = zipfile.ZipFile(io.BytesIO(data)).infolist()

    assert facts.member_count == 5 and not facts.zip64 and facts.comment == "the comment"
    # Small Archive: the tail GET holds the central directory and both checked local headers.
    assert len(reader.gets()) == 1
    assert [(r.name, r.lho, r.csize, r.usize, r.method, r.crc32) for r in records] == [
        (i.filename, i.header_offset, i.compress_size, i.file_size, i.compress_type, i.CRC) for i in infos]
    for r, i in zip(records, infos):
        raw = i.orig_filename.encode()
        assert r.hint == len(raw) + len(i.extra) and r.name_crc == zlib.crc32(raw)
        assert r.kind == "file" and r.mtime == "2024-05-17T13:45:30" and not r.encrypted

    for r in records:
        reader.calls.clear()
        assert inflate(await fetch(reader, obj, r), r.method) == DATA[r.name]
        assert len(reader.gets()) == 1


async def test_nonseekable_directory_reuses_tail_across_a_split_record(monkeypatch):
    from bytesource import BytesSource
    from deepfetch.archives import zip as archive

    monkeypatch.setattr(archive, "NESTED_TAIL", 127)
    data = make(DATA.items())
    parent = BytesSource(data, seekable=False, chunk=7)
    _, records = await scan_zip(None, (), parent=parent)
    assert [r.name async for r in records] == list(DATA)
    tail, directory, first_header = parent.reads
    assert directory[1] == tail[0]
    assert first_header == (0, 4)


async def test_large_central_directory_read_in_chunks_and_order():
    members = [(f"some/long/directory/name/member-{i:05d}.bin", b"x" * (i % 7)) for i in range(2000)]
    data = make(members)
    reader, _, facts, records = await scan(data)
    # Central directory (~180 KB) lies before the tail: tail + one CD GET + two local signature GETs.
    assert len(reader.gets()) == 4
    tail, directory, *_ = reader.gets()
    assert directory[3] == tail[2]
    assert [r.name for r in records] == [m[0] for m in members]

    reader, _, _, small = await scan(data, chunk_size=100, concurrency=3)
    assert small == records
    cd_gets = [c for c in reader.gets() if c[3] - c[2] == 100]
    assert len(cd_gets) > 1000


async def test_count_field_is_ignored_for_iteration():
    body, entries, comment = split(make(DATA.items()))
    _, _, facts, records = await scan(join(body, entries, comment, count=2), chunk_size=64)
    assert facts.member_count == 2
    assert len(records) == 5


@pytest.mark.parametrize("prefix", [b"", b"#!/bin/sh\nexit 0\n" * 50])
async def test_zip64_end_records_and_prefix_correction(prefix):
    body, entries, comment = split(make(DATA.items(), compression=zipfile.ZIP_DEFLATED))
    big = entries[3]
    big["extra"] = zip64_extra(usize=big["usize"], lho=big["lho"]) + big["extra"]
    big["usize"] = big["lho"] = 0xFFFFFFFF
    data = prefix + join(body, entries, b"z64", zip64_end=True)

    reader, obj, facts, records = await scan(data)
    assert facts.zip64 and facts.member_count == 5 and facts.comment == "z64"
    assert [r.lho for r in records] == [e["lho"] + len(prefix) for e in split(make(DATA.items(), compression=8))[1]]
    assert records[3].usize == len(DATA[records[3].name])
    for r in records:
        assert inflate(await fetch(reader, obj, r), r.method) == DATA[r.name]


async def test_zip64_end_record_missing_signature():
    body, entries, comment = split(make(DATA.items()))
    data = bytearray(join(body, entries, comment, zip64_end=True))
    rec = data.rfind(b"PK\x06\x06")
    data[rec : rec + 4] = b"XXXX"
    with pytest.raises(InvalidArchive, match="Zip64 end record"):
        await scan(bytes(data))


async def test_force_zip64_local_extra_longer_than_central():
    data = make(DATA.items(), force_zip64=True)
    reader, obj, _, records = await scan(data)
    for r in records:
        reader.calls.clear()
        assert await fetch(reader, obj, r) == DATA[r.name]
        assert len(reader.gets()) == 1  # 20 extra bytes fit in SLACK


async def test_prefix_read_is_one_get():
    data = make(DATA.items())
    reader, obj, _, records = await scan(data)
    r = records[4]
    reader.calls.clear()
    assert await fetch(reader, obj, r, 0, 10) == DATA[r.name][:10]
    assert len(reader.gets()) == 1


@pytest.mark.parametrize("chunk", [1, 7, 1 << 16])
@pytest.mark.parametrize("end", [0, 5, None])
async def test_long_local_header_makes_one_tail_get(chunk, end):
    data = grow_local_extra(make(DATA.items()), b"dir/m2.txt", 300)
    reader, obj, _, records = await scan(data, chunk=chunk)
    r = records[2]
    reader.calls.clear()
    want = DATA[r.name][: r.csize if end is None else end]
    assert await fetch(reader, obj, r, 0, end) == want
    # With no data wanted, the fixed header alone gives the data offset, so no tail GET.
    assert len(reader.gets()) == (1 if end == 0 else 2)


async def test_offset_read_then_cached_data_offset():
    data = make(DATA.items(), compression=zipfile.ZIP_DEFLATED)
    reader, obj, _, records = await scan(data, chunk=3)
    r = records[4]
    src = ZipContainer(Parts(reader, (obj,))).open_stored(r.layer())
    assert src.size == r.csize and src.seekable
    stored = data[r.lho + 30 + r.hint : r.lho + 30 + r.hint + r.csize]
    reader.calls.clear()
    assert b"".join([c async for c in src.read(10, 40)]) == stored[10:40]
    assert len(reader.gets()) == 2  # header GET, then data GET
    assert b"".join([c async for c in src.read(0, r.csize)]) == stored
    assert len(reader.gets()) == 3
    assert reader.gets()[-1][2:] == (r.lho + 30 + r.hint, r.lho + 30 + r.hint + r.csize)


async def test_first_concurrent_offset_reads_share_the_header():
    import asyncio

    data = make([("member", bytes(range(256)) * 100)])
    reader, obj, _, records = await scan(data, chunk=11)
    src = ZipContainer(Parts(reader, (obj,))).open_stored(records[0].layer())
    reader.calls.clear()

    async def piece(i):
        return b"".join([b async for b in src.read(8192 + i, 8193 + i)])

    assert await asyncio.gather(*(piece(i) for i in range(8))) == [bytes([i]) for i in range(8)]
    assert len(reader.gets()) == 9


@pytest.mark.parametrize("start", [1, 4096, 4097])
async def test_split_local_header_and_data_at_offset(start):
    payload = bytes(range(256)) * 20
    data = make([("member", payload)])
    _, _, _, records = await scan(data)
    reader = MemoryReader(chunk=7)
    cuts = [0, 5, 31, 36 + start + 1, len(data)]
    parts = tuple(reader.put(data[a:b], key=str(a)) for a, b in zip(cuts, cuts[1:]))
    src = ZipContainer(Parts(reader, parts)).open_stored(records[0].layer())
    assert b"".join([c async for c in src.read(start, start + 15)]) == payload[start:start + 15]


async def test_wrong_name_crc_and_bad_signature():
    data = make(DATA.items())
    reader, obj, _, records = await scan(data)
    r = records[1]
    with pytest.raises(MemberMismatch):
        await fetch(reader, obj, msgspec.structs.replace(r, name_crc=r.name_crc ^ 1))
    with pytest.raises(InvalidArchive, match=r"dir/m1.txt.*offset"):
        await fetch(reader, obj, msgspec.structs.replace(r, lho=r.lho + 1))


@pytest.mark.parametrize("size, error", [
    ("cut", InvalidArchive),  # the object's size is known: the Member runs past its end
    ("whole", ShortRead),     # storage returned fewer bytes than the object holds
    (None, ShortRead),        # a pointer's object, whose size is unknown
])
@pytest.mark.parametrize("cut", ["header", "data"])
async def test_a_member_cut_short_is_invalid_only_past_a_known_end(size, error, cut):
    data = make(DATA.items())
    reader, obj, _, records = await scan(data)
    r = records[4]
    obj = reader.put(data[: r.lho + {"header": 20, "data": 30 + r.hint + 5}[cut]])
    obj = msgspec.structs.replace(obj, size={"cut": obj.size, "whole": len(data), None: None}[size])
    with pytest.raises(error):
        await fetch(reader, obj, r)


@pytest.mark.parametrize("which", [0, 4])
async def test_scan_checks_first_and_highest_local_signature(which):
    body, entries, comment = split(make(DATA.items()))
    body = bytearray(body)
    body[entries[which]["lho"]] = 0
    reader = MemoryReader()
    _, it = await scan_zip(reader, (reader.put(join(bytes(body), entries, comment)),))
    seen = []
    with pytest.raises(InvalidArchive, match="local header signature"):
        async for r in it:
            seen.append(r)
    assert len(seen) == (0 if which == 0 else 5)


def _info(name, **attrs):
    info = zipfile.ZipInfo(name, date_time=(2020, 2, 29, 23, 59, 58))
    info.create_system = 0  # the same on every platform unless a test sets it
    for k, v in attrs.items():
        setattr(info, k, v)
    return info


@pytest.mark.filterwarnings("ignore:Duplicate name")
async def test_names_kinds_and_modes():
    upath = "ünïcode.txt".encode()
    up_extra = struct.pack("<HHBI", 0x7075, 5 + len(upath), 1, zlib.crc32(b"legacy.txt")) + upath
    bad_extra = struct.pack("<HHBI", 0x7075, 5 + len(upath), 1, 0) + upath
    members = [
        ("cafe.txt", b"1"),                                    # patched to CP437 below
        ("naïve.txt", b"2"),                                   # UTF-8, flag bit 11
        ("bad-é.txt", b"3"),                                   # patched to invalid UTF-8
        (_info("legacy.txt", extra=up_extra), b"4"),
        (_info("other.txt", extra=bad_extra), b"5"),
        ("nul.txt", b"6"),                                     # patched to cut at NUL
        ("same", b"a"), ("same", b"b"),
        ("d/", b""),
        (_info("dosdir", external_attr=0x10), b""),
        (_info("link", create_system=3, external_attr=(stat.S_IFLNK | 0o777) << 16), b"target"),
        (_info("exe", create_system=3, external_attr=(stat.S_IFREG | 0o755) << 16), b"#!"),
    ]
    data = make(members)
    data = data.replace(b"cafe.txt", b"caf\x82.txt").replace("bad-é".encode(), b"bad-\xff\xfe")
    data = data.replace(b"nul.txt", b"n\0l.txt")
    reader, obj, _, records = await scan(data)
    got = [(r.name, r.kind, r.mode) for r in records]
    assert got == [
        ("café.txt", "file", None), ("naïve.txt", "file", None), ("bad-��.txt", "file", None),
        ("ünïcode.txt", "file", None), ("other.txt", "file", None), ("n", "file", None),
        ("same", "file", None), ("same", "file", None), ("d/", "dir", None), ("dosdir", "dir", None),
        ("link", "link", stat.S_IFLNK | 0o777), ("exe", "file", stat.S_IFREG | 0o755),
    ]
    assert records[6].lho != records[7].lho
    assert records[3].mtime == "2020-02-29T23:59:58"
    # The name check compares raw bytes, so decoded names that differ from the raw ones still fetch.
    for r, (_, body) in zip(records, members):
        assert await fetch(reader, obj, r) == body


async def test_encrypted_flag_and_method_99():
    body, entries, comment = split(make(DATA.items()))
    entries[0]["flags"] |= 1
    entries[1]["method"] = 99
    _, _, _, records = await scan(join(body, entries, comment))
    assert [r.encrypted for r in records] == [True, True, False, False, False]


@pytest.mark.parametrize("where", ["eocd", "entry"])
async def test_disk_numbers_need_every_part(where):
    body, entries, comment = split(make(DATA.items()))
    if where == "entry":
        entries[2]["disk"] = 1
    reader = MemoryReader()
    obj = reader.put(join(body, entries, comment, disk=1 if where == "eocd" else 0))
    with pytest.raises(InvalidArchive, match="pass every Part|on disk 1"):
        _, it = await scan_zip(reader, (obj,))
        [r async for r in it]


async def test_eocd_search_skips_fake_signature_and_falls_back():
    fake = b"PK\x05\x06" + b"\0" * 30
    _, _, facts, records = await scan(make(DATA.items(), comment=fake))
    assert len(records) == 5 and facts.comment.startswith("PK")
    # Trailing bytes after the end record: no exact match, so the last fitting one wins.
    _, _, _, records = await scan(make(DATA.items()) + b"trailing junk")
    assert len(records) == 5


async def test_invalid_archives():
    data = make(DATA.items())
    with pytest.raises(InvalidArchive, match="no end of central directory"):
        await scan(b"not a zip at all" * 10)
    body, entries, comment = split(data)
    over = bytearray(join(body, entries, comment))
    struct.pack_into("<I", over, len(over) - 22 + 12, len(over) * 2)  # cd_size past the start
    with pytest.raises(InvalidArchive, match="overruns"):
        await scan(bytes(over))
    trunc = bytearray(data)
    last = trunc.rfind(b"PK")
    struct.pack_into("<H", trunc, last + 32, 3)  # last entry's comment runs past the central directory
    with pytest.raises(InvalidArchive, match="ends inside an entry"):
        await scan(bytes(trunc))




async def test_zip64_end_record_before_the_tail_is_one_more_get():
    body, entries, _ = split(make(DATA.items()))
    data = join(body, entries, b"c" * 65535, zip64_end=True)
    reader = MemoryReader()
    facts, it = await scan_zip(reader, (reader.put(data),))
    assert facts.zip64 and facts.member_count == 5
    assert len(reader.gets()) == 2  # tail, then locator and Zip64 end record in one GET
    assert len([r async for r in it]) == 5


async def test_a_large_range_reads_in_parallel_pieces_and_a_small_one_in_one_get():
    import asyncio

    from deepfetch import Client
    from deepfetch.parts import PARALLEL_MIN, PIECE

    big = os.urandom(PARALLEL_MIN + 3 * PIECE + 5)
    reader = MemoryReader(chunk=1 << 20)
    reader.put(make([("big", big), ("small", b"x" * 1000)]))
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        ptrs = {r.name: scan.pointer(r) async for r in scan}
        reader.calls.clear()
        assert await client.fetch(ptrs["big"]) == big
        assert len(reader.gets()) == -(-len(big) // PIECE)  # one GET per piece; the local header is cached
        reader.calls.clear()
        assert await client.fetch(ptrs["small"]) == b"x" * 1000 and len(reader.gets()) == 1
        stream = client.stream(ptrs["big"])
        await stream.__anext__()
        await stream.aclose()
        pieces = [t for t in asyncio.all_tasks() if t.get_coro().__qualname__.endswith("_read_pieces.<locals>.piece")]
        assert not [t for t in pieces if not t.done()]


async def test_a_stored_member_whose_sizes_differ_is_invalid():
    """Found by fuzzing: a method byte changed to Stored left usize larger than csize."""
    from deepfetch import Client

    body, entries, cd = split(make([("a.txt", b"x" * 5000)], compression=zipfile.ZIP_DEFLATED))
    entries[0]["method"] = 0
    reader = MemoryReader()
    reader.put(join(body, entries, cd))
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        [p] = [scan.pointer(r) async for r in scan]
        with pytest.raises(InvalidArchive, match="stores"):
            await client.fetch(p, first=2048)
