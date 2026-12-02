"""Split Archives: spanned (.z01 … .zip, disk numbers) and byte-split (.zip.001 …).

`zipfix.span` builds spanned Parts. 7-Zip 24.08 `7z t` accepts its output, with
and without Zip64 end records, as a 5-volume archive.
"""

import random
import zipfile

import pytest

from deepfetch import Client, InvalidArchive, MemberPointer, SourceObject

import zipfix
from memory import MemoryReader

MEMBERS = {
    "a.txt": b"hello " * 5000,
    "b.bin": random.Random(1).randbytes(30_000),
    "c.txt": b"x" * 10,
    "empty": b"",
}
DATA = zipfix.make(MEMBERS.items(), compression=zipfile.ZIP_DEFLATED)


def put_spanned(reader: MemoryReader, *, part_size: int = 7000, zip64_end: bool = False, stem: str = "a") -> int:
    parts = zipfix.span(DATA, part_size, zip64_end=zip64_end)
    for i, p in enumerate(parts[:-1], 1):
        reader.put(p, key=f"{stem}.z{i:02d}")
    reader.put(parts[-1], key=f"{stem}.zip")
    return len(parts)


async def scan_all(client: Client, key):
    scan = await client.scan("b", key)
    return scan, {r.name: scan.pointer(r) async for r in scan}


@pytest.mark.parametrize("zip64_end", [False, True])
async def test_spanned_archive_is_found_from_its_last_part(zip64_end):
    reader = MemoryReader(chunk=1000)
    n = put_spanned(reader, zip64_end=zip64_end)
    async with Client(reader) as client:
        scan, ptrs = await scan_all(client, "a.zip")
        assert [s.key for s in scan.header.source] == [f"a.z{i:02d}" for i in range(1, n)] + ["a.zip"]
        assert all(s.size for s in scan.header.source)
        assert {name: await client.fetch(p) for name, p in ptrs.items()} == MEMBERS
        # b.bin's 30,000 stored bytes cross at least three 7,000-byte Parts.
        assert await client.fetch(ptrs["b.bin"], first=20_000) == MEMBERS["b.bin"][:20_000]


async def test_byte_split_parts_in_order():
    reader = MemoryReader()
    keys = []
    for i in range(0, len(DATA), 6000):
        keys.append(f"a.zip.{i // 6000 + 1:03d}")
        reader.put(DATA[i:i + 6000], key=keys[-1])
    async with Client(reader) as client:
        scan, ptrs = await scan_all(client, keys)
        assert [s.key for s in scan.header.source] == keys
        assert {name: await client.fetch(p) for name, p in ptrs.items()} == MEMBERS


async def test_spanned_parts_passed_explicitly():
    reader = MemoryReader()
    n = put_spanned(reader, stem="other")
    keys = [f"other.z{i:02d}" for i in range(1, n)] + ["other.zip"]
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, keys)
        assert await client.fetch(ptrs["a.txt"]) == MEMBERS["a.txt"]
        with pytest.raises(InvalidArchive, match="5 Parts were given|disk 4"):
            await scan_all(client, keys[1:])


async def test_member_inside_one_part_is_one_get():
    reader = MemoryReader()
    put_spanned(reader, part_size=60_000)  # every Member in Part 1, the directory in Part 2
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, "a.zip")
        reader.calls.clear()
        assert await client.fetch(ptrs["c.txt"]) == MEMBERS["c.txt"]
        assert [c[0] for c in reader.calls] == ["get"]


async def test_missing_sizes_cost_one_head_per_part_once():
    reader = MemoryReader()
    n = put_spanned(reader)
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, "a.zip")
    p = ptrs["b.bin"]
    bare = MemberPointer.of(tuple(SourceObject(bucket=s.bucket, key=s.key, etag=s.etag) for s in p.source), p.layers)
    async with Client(reader) as client:
        reader.calls.clear()
        assert await client.fetch(bare) == MEMBERS["b.bin"]
        assert await client.fetch(bare) == MEMBERS["b.bin"]
        assert sum(c[0] == "head" for c in reader.calls) == n


async def test_spanned_last_part_must_end_in_zip():
    reader = MemoryReader()
    parts = zipfix.span(DATA, 7000)
    reader.put(parts[-1], key="a.bin")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="pass every Part"):
            await client.scan("b", "a.bin")
        with pytest.raises(ValueError, match="version_id"):
            await client.scan("b", ["a.bin"], version_id="v1")


def test_cli_manifest_of_byte_split_parts(tmp_path, capsysbinary):
    from deepfetch.cli import main

    (tmp_path / "b").mkdir()
    urls = []
    for i in range(0, len(DATA), 6000):
        name = f"a.zip.{i // 6000 + 1:03d}"
        (tmp_path / "b" / name).write_bytes(DATA[i:i + 6000])
        urls.append(f"s3://b/{name}")
    out = tmp_path / "m.jsonl"
    assert main(["--local", str(tmp_path), "manifest", *urls, "-o", str(out)]) == 0
    capsysbinary.readouterr()
    assert main(["manifest", "pointers", str(out)]) == 0
    pointers = capsysbinary.readouterr().out.decode().split()
    assert main(["--local", str(tmp_path), "fetch", pointers[0]]) == 0
    assert capsysbinary.readouterr().out == MEMBERS["a.txt"]


# Regressions from the review of the split build.


def put_byte_split(reader: MemoryReader, cuts: list[int]) -> list[str]:
    keys, edges = [], [0, *cuts, len(DATA)]
    for n, (a, b) in enumerate(zip(edges, edges[1:]), 1):
        keys.append(f"a.zip.{n:03d}")
        reader.put(DATA[a:b], key=keys[-1])
    return keys


async def test_end_record_cut_across_parts():
    reader = MemoryReader()
    keys = put_byte_split(reader, [len(DATA) - 10])  # the last Part holds 10 bytes of the end record
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, keys)
        assert await client.fetch(ptrs["c.txt"]) == MEMBERS["c.txt"]


async def test_saturated_disk_number_reads_the_zip64_locator():
    import struct

    body, entries, comment = zipfix.split(DATA)
    data = bytearray(zipfix.join(body, entries, comment, zip64_end=True))
    struct.pack_into("<HH", data, len(data) - 22 + 4, 0xFFFF, 0xFFFF)  # classic disk fields
    reader = MemoryReader()
    reader.put(bytes(data))
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, "a.zip")
        assert await client.fetch(ptrs["a.txt"]) == MEMBERS["a.txt"]
    assert sum(c[0] == "head" for c in reader.calls) == 1


class SlowHeads(MemoryReader):
    async def head(self, bucket, key, version_id=None):
        import asyncio

        await asyncio.sleep(0)
        return await super().head(bucket, key, version_id)


async def test_concurrent_fetches_share_one_head_per_part():
    import asyncio

    reader = SlowHeads()
    n = put_spanned(reader)
    async with Client(reader) as client:
        _, ptrs = await scan_all(client, "a.zip")
    bare = {k: MemberPointer.of(tuple(SourceObject(bucket=s.bucket, key=s.key, etag=s.etag) for s in p.source),
                                p.layers) for k, p in ptrs.items()}
    reader.calls.clear()
    async with Client(reader) as client:
        got = await asyncio.gather(*(client.fetch(p) for p in bare.values()))
    assert dict(zip(bare, got)) == MEMBERS
    assert sum(c[0] == "head" for c in reader.calls) == n


async def test_parts_out_of_order_fail_at_scan():
    # The check needs a local header in a moved Part. A Part that holds only the
    # middle of one Member's data goes unnoticed until that Member's CRC check.
    data = zipfix.make(MEMBERS.items())  # Stored: headers near 0, 30,000 and 60,000
    reader = MemoryReader()
    q = len(data) // 4
    keys = [f"s.zip.{i + 1:03d}" for i in range(4)]
    for i, k in enumerate(keys):
        reader.put(data[i * q:(i + 1) * q if i < 3 else len(data)], key=k)
    keys[1], keys[2] = keys[2], keys[1]
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="local header"):
            await scan_all(client, keys)


async def test_over_read_never_opens_a_part_it_does_not_need():
    reader = MemoryReader()
    keys = put_byte_split(reader, [9000, 18000, 27000])
    async with Client(reader) as client:
        scan, ptrs = await scan_all(client, keys)
        sizes = [s.size for s in scan.header.source]
        starts = [sum(sizes[:i]) for i in range(len(sizes) + 1)]
        records = {r.name: r for r in [r async for r in await client.scan("b", keys)]}
        for name, p in ptrs.items():
            r = records[name]
            nlen, xlen = __import__("struct").unpack_from("<HH", DATA, r.lho + 26)
            last_byte = max(r.lho + 30 + nlen + xlen + r.csize - 1, r.lho + 29)
            want = {keys[i] for i in range(len(keys)) if starts[i] <= last_byte and starts[i + 1] > r.lho}
            reader.calls.clear()
            await client.fetch(p)
            assert {c[1] for c in reader.calls if c[0] == "get"} == want, name


async def test_a_one_key_list_is_the_only_part():
    reader = MemoryReader()
    put_spanned(reader)
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="disk 4"):
            await scan_all(client, ["a.zip"])


async def test_many_parts_are_written_as_one_series():
    from deepfetch import ObjectChanged

    reader = MemoryReader()
    keys = put_byte_split(reader, list(range(3000, len(DATA), 3000)))
    assert len(keys) > 8
    async with Client(reader) as client:
        scan, ptrs = await scan_all(client, keys)
        assert scan.header.format_version == 3 and scan.header.source == ()
        assert scan.header.series.count == len(keys) and scan.header.series.naming == "num"
        p = ptrs["b.bin"]
        assert p.v == 2 and len(str(p)) < 600
        assert MemberPointer.decode(str(p)) == p
    async with Client(reader) as client:
        assert {n: await client.fetch(q) for n, q in ptrs.items()} == MEMBERS
        assert sum(c[0] == "head" for c in reader.calls if c[1].startswith("a.zip.")) >= len(keys)
    reader.put(b"x" + reader.objects["b", keys[3]][1:], key=keys[3])
    async with Client(reader) as client:
        with pytest.raises(ObjectChanged):
            await client.fetch(ptrs["a.txt"])
