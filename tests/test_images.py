"""Images end to end through Client: E01 segments found from .E01, partitions, NTFS."""

import gzip
import hashlib
import json
import lzma
import pathlib
import struct

import pytest

from deepfetch import Client, InvalidArchive, MemberPointer, NotAnArchive

from memory import MemoryReader

IMAGES = pathlib.Path(__file__).parent / "fixtures" / "images"
NTFS = pathlib.Path(__file__).parent / "fixtures" / "ntfs"


def xz(name: str) -> bytes:
    return lzma.decompress((IMAGES / f"{name}.xz").read_bytes())


async def test_e01_found_from_its_first_segment_down_to_partition_bytes():
    reader = MemoryReader(chunk=1 << 16)
    for n in (1, 2, 3):
        reader.put(xz(f"mbr.E0{n}"), key=f"disk.E0{n}")
    raw = xz("mbr.raw")
    async with Client(reader) as client:
        scan = await client.scan("b", "disk.E01")
        assert scan.header.container_type == "part"
        assert [s.key for s in scan.header.source] == ["disk.E01", "disk.E02", "disk.E03"]
        assert [type(layer).__name__ for layer in scan.header.prefix] == ["EwfLayer"]
        parts = {r.index: (r, scan.pointer(r)) async for r in scan}
    async with Client(reader) as client:  # a fresh worker: the pointer alone is enough
        for index, (record, pointer) in parts.items():
            pointer = MemberPointer.decode(str(pointer))
            assert await client.fetch(pointer) == raw[record.start:record.start + record.size]
    assert set(parts) == {1, 5, 6}  # the extended partition holds the logicals, not data


def disk_with_ntfs(volume: bytes) -> bytes:
    """A raw disk: an MBR with one NTFS partition (type 07) at sector 2048."""
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, len(volume) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2047 * 512) + volume


async def test_raw_disk_to_partition_to_ntfs_file():
    volume = gzip.decompress((NTFS / "ntfs.img.gz").read_bytes())
    entries = {e["path"]: e for e in json.loads((NTFS / "ntfs.json").read_text())["entries"]}
    reader = MemoryReader(chunk=1 << 20)
    reader.put(disk_with_ntfs(volume), key="disk.dd")
    async with Client(reader) as client:
        scan = await client.scan("b", "disk.dd")
        assert scan.header.container_type == "part"
        (partition,) = [r async for r in scan]
        inner = await client.scan_member(scan.pointer(partition))
        assert inner.header.container_type == "ntfs" and len(inner.header.prefix) == 1
        files = {r.path: inner.pointer(r) async for r in inner}
    async with Client(reader) as client:
        for path in ("frag.bin", "small.txt", "a/b/c/d/deep.txt"):
            data = await client.fetch(files[path])
            assert hashlib.sha256(data).hexdigest() == entries[path]["sha256"]


async def test_e01_segments_found_when_bytes_follow_done():
    """Some writers append text after the last segment's `done` section, so its tail
    is no section descriptor. Discovery then walks that segment's section chain."""
    reader = MemoryReader(chunk=1 << 16)
    for n in (1, 2, 3):
        data = xz(f"mbr.E0{n}")
        reader.put(data + b"appended acquisition notes\n" * 3 if n == 3 else data, key=f"disk.E0{n}")
    raw = xz("mbr.raw")
    async with Client(reader) as client:
        scan = await client.scan("b", "disk.E01")
        assert [s.key for s in scan.header.source] == ["disk.E01", "disk.E02", "disk.E03"]
        parts = [(r, scan.pointer(r)) async for r in scan]
        for record, pointer in parts:
            assert await client.fetch(pointer) == raw[record.start:record.start + record.size]


async def test_e01_with_a_missing_segment_raises():
    reader = MemoryReader()
    reader.put(xz("mbr.E01"), key="disk.E01")
    reader.put(xz("mbr.E02"), key="disk.E02")
    async with Client(reader) as client:
        with pytest.raises((FileNotFoundError, InvalidArchive)):
            await client.scan("b", "disk.E01")


# Regressions from the review of the Images build.


async def scan_list(reader, key):
    async with Client(reader) as client:
        scan = await client.scan("b", key)
        return scan, [r async for r in scan]


async def test_sparse_or_oversized_mft_is_rejected():
    from ntfsfix import CL, MFT_LCN, nonres, record, runs, volume

    mft = record([nonres(0x80, runs([(1, MFT_LCN), (1 << 40, None)]), ((1 << 40) + 1) * CL)])
    reader = MemoryReader()
    reader.put(bytes(volume([mft])), key="vol.img")
    with pytest.raises(InvalidArchive, match="MFT"):
        await scan_list(reader, "vol.img")


async def test_huge_attribute_list_is_refused():
    from deepfetch import CorruptData
    from ntfsfix import CL, MFT_LCN, RS, filename, nonres, record, runs, volume

    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    hostile = record([filename(5, 5, "f.txt"), nonres(0x20, runs([(65536, None)]), 65536 * CL)])
    reader = MemoryReader()
    reader.put(bytes(volume([mft] + [bytes(RS)] * 23 + [hostile])), key="vol.img")
    with pytest.raises(CorruptData, match="attribute list"):
        await scan_list(reader, "vol.img")


async def test_huge_record_size_is_rejected():
    from ntfsfix import volume

    reader = MemoryReader()
    reader.put(bytes(volume([], cpr=-40)), key="vol.img")
    with pytest.raises(InvalidArchive, match="record size"):
        await scan_list(reader, "vol.img")


def test_ewf_chunk_inflation_is_bounded():
    import zlib

    from deepfetch import CorruptData
    from deepfetch.images.ewf import decode_chunk

    with pytest.raises(CorruptData, match="32768"):
        decode_chunk(zlib.compress(bytes(64 << 20)), True, 32768, 0)


@pytest.mark.parametrize("per_chunk, sectors", [(0, 64), (64, 192)])
async def test_bad_ewf_geometry_is_rejected(per_chunk, sectors):
    from ewffix import build, raw_chunk

    reader = MemoryReader()
    reader.put(build([(raw_chunk(bytes(32768)), False)], per_chunk=per_chunk, sectors=sectors), key="x.E01")
    with pytest.raises(InvalidArchive, match="does not fit"):
        await scan_list(reader, "x.E01")


async def test_partition_past_the_end_of_the_disk_raises_short_read():
    from deepfetch import ShortRead

    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x83, b"\0\0\0", 2, 1000)
    mbr[510:512] = b"\x55\xaa"
    reader = MemoryReader()
    reader.put(bytes(mbr) + bytes(512) + b"\xab" * 5120, key="disk.dd")
    scan, (record,) = await scan_list(reader, "disk.dd")
    async with Client(reader) as client:
        with pytest.raises(ShortRead):
            await client.fetch(scan.pointer(record))


async def test_e01_segments_and_split_dd_as_key_lists():
    reader = MemoryReader()
    for n in (1, 2, 3):
        reader.put(xz(f"mbr.E0{n}"), key=f"l.E0{n}")
    scan, records = await scan_list(reader, ["l.E01", "l.E02", "l.E03"])
    assert scan.header.container_type == "part" and len(records) == 3
    raw = xz("mbr.raw")
    third = len(raw) // 3
    keys = []
    for i in range(3):
        keys.append(f"d.{i + 1:03d}")
        reader.put(raw[i * third:(i + 1) * third if i < 2 else len(raw)], key=keys[-1])
    scan, records = await scan_list(reader, keys)
    assert scan.header.container_type == "part"
    async with Client(reader) as client:
        r = records[0]
        assert await client.fetch(scan.pointer(r)) == raw[r.start:r.start + r.size]


async def test_tiny_e01_is_rejected_without_a_negative_range():
    from ewffix import SIG

    reader = MemoryReader()
    reader.put(SIG + bytes(32), key="x.E01")
    with pytest.raises(InvalidArchive, match="too small"):
        await scan_list(reader, "x.E01")
    assert all(c[2] >= 0 for c in reader.gets())


async def test_e01_section_walk_for_discovery_is_capped():
    """Review 08: a segment whose tail is no descriptor and whose chain runs on for
    100,000 sections cost 100,000 GETs before failing. The walk now stops at 1,000."""
    from ewffix import SIG, desc

    from deepfetch.storage import RecordingReader

    count = 3_000
    seg = bytearray(SIG + b"\x01\x01\x00\x00\x00")  # 13-byte file header, segment 1
    for i in range(count):
        seg += desc(b"header", 13 + 76 * (i + 1), 76)
    seg += b"trailing text that is not a section descriptor\n" * 2
    memory = MemoryReader()
    memory.put(bytes(seg), key="disk.E01")
    reader = RecordingReader(memory)
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="points to"):
            await client.scan("b", "disk.E01")
    assert len(reader.calls) < 1_100


async def test_split_sets_are_found_from_their_first_object():
    import zipfix

    reader = MemoryReader()
    raw = xz("mbr.raw")
    third = len(raw) // 3
    for i in range(3):
        reader.put(raw[i * third:(i + 1) * third if i < 2 else len(raw)], key=f"disk.dd.{i + 1:03d}")
    zipped = zipfix.make([("a.txt", b"hello")])
    for i, cut in enumerate((0, 50, len(zipped))[:-1]):
        reader.put(zipped[cut:(50, len(zipped))[i]], key=f"dump.zip.{i:03d}")
    reader.put(b"plain", key="alone.001")
    async with Client(reader) as client:
        scan = await client.scan("b", "disk.dd.001")
        assert len(scan.header.source) == 3 and scan.header.container_type == "part"
        r = [r async for r in scan][0]
        assert await client.fetch(scan.pointer(r)) == raw[r.start:r.start + r.size]
        scan = await client.scan("b", "dump.zip.000")
        assert await client.fetch(scan.pointer([r async for r in scan][0])) == b"hello"
        with pytest.raises(NotAnArchive):
            await client.scan("b", "alone.001")


async def test_split_set_discovery_raises_on_storage_errors_other_than_not_found():
    class Denied(MemoryReader):
        async def head(self, bucket, key, version_id=None):
            if key.endswith(".003"):
                raise PermissionError("access denied")
            return await super().head(bucket, key, version_id)

    reader = Denied()
    for i in (1, 2, 3):
        reader.put(b"x" * 1000, key=f"d.{i:03d}")
    async with Client(reader) as client:
        with pytest.raises(PermissionError):
            await client.scan("b", "d.001")


async def test_walk_reports_partitions_it_cannot_enter():
    reader = MemoryReader()
    for n in range(1, 6):
        if (IMAGES / f"mbr.E0{n}.xz").exists():
            reader.put(xz(f"mbr.E0{n}"), key=f"disk.E0{n}")
    skipped = []
    async with Client(reader) as client:
        records = [r async for _, r, _ in client.walk("b", "disk.E01", skipped=skipped)]
    assert records and all(r.kind == "container" for r in records)  # its partitions hold filler bytes
    assert len(skipped) == len(records) and all(isinstance(e, NotAnArchive) for _, e in skipped)
