"""Ex01 (EWF2) Images: libewf-written fixtures (tests/fixtures/ex01/make_ex01.sh)
end to end down to NTFS files, and hostile segments from tests/ewf2fix.py."""

import bz2
import functools
import gzip
import hashlib
import json
import lzma
import pathlib
import struct
import zlib

import pytest

from deepfetch import Client, CorruptData, EncryptedMember, InvalidArchive, MemberPointer
from deepfetch.images.ewf import EwfContainer, decode_chunk, load_table, scan_ewf
from deepfetch.models import EwfLayer, SourceObject, make_series, series_keys
from deepfetch.source import read_all
from deepfetch.archives.zip import Parts
from ewf2fix import KEYS, MD5, build, pattern, raw_chunk
from memory import MemoryReader

EX01 = pathlib.Path(__file__).parent / "fixtures" / "ex01"
NTFS = pathlib.Path(__file__).parent / "fixtures" / "ntfs"
META = json.loads((EX01 / "ex01.json").read_text())
CHUNK = 32 << 10
VARIANTS = {"deflate": 2, "bzip2": 2, "none": 3}  # segments of each Image


@functools.cache
def disk() -> bytes:
    """The acquired disk: an MBR with one NTFS partition at sector 2048."""
    volume = gzip.decompress((NTFS / "ntfs.img.gz").read_bytes())
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, len(volume) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2047 * 512) + volume


@functools.cache
def segment(name: str) -> bytes:
    """One segment as ewfacquire wrote it: the stored media chunks the make script
    zeroed are copied back from the disk."""
    seg = bytearray(lzma.decompress((EX01 / f"{name}.xz").read_bytes()))
    for pos, k in META["holes"][name]:
        seg[pos:pos + CHUNK] = disk()[k * CHUNK:(k + 1) * CHUNK]
    return bytes(seg)


def put(reader: MemoryReader, variant: str, stem: str = "disk") -> list[SourceObject]:
    return [reader.put(segment(f"{variant}.Ex{n:02d}"), key=f"{stem}.Ex{n:02d}")
            for n in range(1, VARIANTS[variant] + 1)]


def test_fixture_rebuilds_the_disk_libewf_hashed():
    assert hashlib.md5(disk()).hexdigest() == META["md5"]
    assert f"MD5:\t{META['md5']}" in META["ewfverify"]["deflate"]


@pytest.mark.parametrize("variant", list(VARIANTS))
async def test_media_matches_disk_and_stored_hashes(variant):
    reader = MemoryReader()
    parts = Parts(reader, tuple(put(reader, variant)))
    facts = await scan_ewf(parts)
    assert (facts.version, facts.size, facts.chunk) == (2, len(disk()), CHUNK)
    assert facts.method == (2 if variant == "bzip2" else 1)
    assert (facts.md5, facts.sha1) == (META["md5"], META["sha1"])
    # Two requests per segment: the head and one window at the end.
    assert len(reader.gets()) == 2 * VARIANTS[variant]
    media = EwfContainer(parts, chunks=4).open(EwfLayer(size=facts.size, chunk=facts.chunk))
    data = await read_all(media, 0, facts.size + 1)
    assert hashlib.md5(data).hexdigest() == facts.md5
    for a, b in [(CHUNK - 3, CHUNK + 3), (100, 5 * CHUNK + 7), (facts.tables[1].first * CHUNK - 9, facts.size)]:
        assert await read_all(media, a, b) == disk()[a:b]


@pytest.mark.parametrize("variant", list(VARIANTS))
async def test_ex01_found_from_its_first_segment_down_to_ntfs_files(variant):
    entries = {e["path"]: e for e in json.loads((NTFS / "ntfs.json").read_text())["entries"]}
    reader = MemoryReader(chunk=1 << 20)
    put(reader, variant)
    async with Client(reader) as client:
        scan = await client.scan("b", "disk.Ex01")
        assert scan.header.container_type == "part"
        assert [s.key for s in scan.header.source] == [f"disk.Ex{n:02d}" for n in range(1, VARIANTS[variant] + 1)]
        assert scan.header.prefix == (EwfLayer(size=len(disk()), chunk=CHUNK),)
        (partition,) = [r async for r in scan]
        inner = await client.scan_member(scan.pointer(partition))
        assert inner.header.container_type == "ntfs"
        files = {r.path: str(inner.pointer(r)) async for r in inner}
    async with Client(reader) as client:  # a fresh worker: the pointer alone is enough
        for path in ("frag.bin", "small.txt", "a/b/c/d/deep.txt", "a/sizes_300000.bin", "sparse.bin"):
            data = await client.fetch(MemberPointer.decode(files[path]))
            assert hashlib.sha256(data).hexdigest() == entries[path]["sha256"], path


async def chunk_entries(parts: Parts):
    facts = await scan_ewf(parts)
    out = []
    for t in facts.tables:
        table = await load_table(parts, t, facts.chunk)
        out += [table.entry(k) for k in range(t.count)]
    return facts, out


async def test_a_run_of_raw_chunks_costs_one_get_and_pattern_fill_none():
    reader = MemoryReader()
    parts = Parts(reader, tuple(put(reader, "none")))
    facts, entries = await chunk_entries(parts)
    flags = [s >> 29 for _, s in entries]
    k = next(k for k in range(len(flags) - 3) if flags[k:k + 3] == [0, 0, 0])  # three raw chunks in a row
    z = flags.index(2)  # a pattern fill chunk
    container = EwfContainer(parts)
    media = container.open(EwfLayer(size=facts.size, chunk=CHUNK))
    await read_all(media, 0, 1)
    reader.calls.clear()
    assert await read_all(media, k * CHUNK + 5, (k + 3) * CHUNK - 5) == disk()[k * CHUNK + 5:(k + 3) * CHUNK - 5]
    (get,) = reader.gets()
    assert get[2:] == (entries[k][0], entries[k + 2][0] + CHUNK + 4)  # across the 12 bytes of padding
    reader.calls.clear()
    assert await read_all(media, z * CHUNK, (z + 1) * CHUNK) == disk()[z * CHUNK:(z + 1) * CHUNK]
    assert reader.gets() == []


@pytest.mark.parametrize("variant", list(VARIANTS))
async def test_corrupt_chunk_raises(variant):
    reader = MemoryReader()
    parts = Parts(reader, tuple(put(reader, variant)))
    facts, entries = await chunk_entries(parts)
    k, (off, size) = next((k, e) for k, e in enumerate(entries) if not e[1] & (1 << 30) and k < 300)
    seg = bytearray(segment(f"{variant}.Ex01"))
    seg[off + (size & 0x1FFFFFFF) // 2] ^= 0xFF
    parts = Parts(reader, (reader.put(bytes(seg), key="disk.Ex01"), *parts.source[1:]))
    media = EwfContainer(parts).open(EwfLayer(size=facts.size, chunk=CHUNK))
    with pytest.raises(CorruptData):
        await read_all(media, k * CHUNK, k * CHUNK + 1)


def test_ewf2_naming_and_series():
    keys = series_keys("d.Ex01", 2127, "ewf2")
    assert keys[98:101] == ["d.Ex99", "d.ExAA", "d.ExAB"] and keys[775] == "d.EyAA" and keys[-1] == "d.EzZZ"
    assert series_keys("d.ex01", 101, "ewf2")[-1] == "d.exab"
    with pytest.raises(ValueError):
        series_keys("d.Ex01", 2128, "ewf2")
    # A new rule is tried last: up to Ex99 the keys are a "num" series, as before.
    objs = [SourceObject(bucket="b", key=k, etag=str(n)) for n, k in enumerate(keys[:120])]
    assert make_series(tuple(objs[:12])).naming == "num"
    assert make_series(tuple(objs)).naming == "ewf2"
    e01 = [SourceObject(bucket="b", key=k, etag="e") for k in series_keys("d.E01", 120, "ewf")]
    assert make_series(tuple(e01)).naming == "ewf"


# Hostile segments.


async def scan_bytes(*segs: bytes, key: str = "x"):
    reader = MemoryReader()
    for n, s in enumerate(segs):
        reader.put(s, key=f"{key}.Ex{n + 1:02d}")
    async with Client(reader) as client:
        scan = await client.scan("b", f"{key}.Ex01")
        return reader, scan, [r async for r in scan]


ZEROS = [raw_chunk(bytes(CHUNK))]


async def test_built_segment_reads_every_chunk_kind():
    text = b"deepfetch " * 3276 + b"Ex01 ok!"
    seg = build([(zlib.compress(text), 1), pattern(0x0807060504030201), raw_chunk(text), (text, 0)])
    reader, scan, (record,) = await scan_bytes(seg)
    assert scan.header.container_type == "ewf" and record.size == 4 * CHUNK
    async with Client(reader) as client:
        data = await client.fetch(scan.pointer(record))
    assert data == text + bytes(range(1, 9)) * 4096 + text + text


@pytest.mark.parametrize("kwargs, match", [
    (dict(per_chunk=0), "'sb'"),
    (dict(sectors=10 ** 6), "does not fit"),
    (dict(per_chunk=1 << 16), "does not fit"),  # a 32 MiB chunk
    (dict(count=5), "tables list"),
    (dict(first=3), "starts at chunk 3"),
    (dict(device={"ts": "1e9", "bp": 512}), "'ts'"),
    (dict(device={"ts": "9" * 5000, "bp": 512}), "'ts'"),
    (dict(case={"sb": 64}), "'tb'"),
    (dict(method=7), "compression method 7"),
    (dict(number=2), "is segment 2"),
])
async def test_bad_geometry_is_rejected(kwargs, match):
    with pytest.raises(InvalidArchive, match=match):
        await scan_bytes(build(ZEROS, **kwargs))


async def test_metadata_bomb_is_bounded():
    with pytest.raises(InvalidArchive, match="larger than"):
        await scan_bytes(build(ZEROS, case_raw=zlib.compress(bytes(64 << 20))))


async def test_metadata_that_is_not_utf16_raises():
    with pytest.raises(InvalidArchive, match="UTF-16|main object"):
        await scan_bytes(build(ZEROS, case_raw=zlib.compress(b"\xff\xfe\x00\xd8abc")))


@pytest.mark.parametrize("kwargs", [dict(section_flags=2), dict(extra=[(KEYS, b"\x10" * 32)])])
async def test_encrypted_ex01_raises(kwargs):
    with pytest.raises(EncryptedMember, match="encrypted") as e:
        await scan_bytes(build(ZEROS, **kwargs))
    assert not e.value.password_helps


async def test_logical_evidence_file_without_a_file_list_raises():
    reader = MemoryReader()
    reader.put(b"LEF2\r\n\x81\x00" + build(ZEROS)[8:], key="x.Lx01")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="0 file lists"):
            await client.scan("b", "x.Lx01")


def patch_desc(seg: bytes, pos: int, **fields) -> bytes:
    """Rewrite fields of the descriptor at `pos` and fix its Adler-32."""
    names = ["kind", "flags", "prev", "size", "desc_size"]
    values = dict(zip(names, struct.unpack_from("<IIQQI", seg, pos)))
    values.update(fields)
    d = struct.pack("<IIQQII", *(values[n] for n in names), 0) + seg[pos + 32:pos + 60]
    return seg[:pos] + d + struct.pack("<I", zlib.adler32(d)) + seg[pos + 64:]


@pytest.mark.parametrize("fields", [dict(prev=10 ** 12), dict(prev=8), dict(size=10 ** 12), dict(desc_size=76)])
async def test_bad_descriptor_chain_raises(fields):
    seg = build(ZEROS)
    last = len(seg) - 64  # done, whose prev is the table descriptor
    with pytest.raises(InvalidArchive, match="not consistent"):
        await scan_bytes(patch_desc(seg, last, **fields))


async def test_descriptor_chain_that_loops_raises():
    seg = build(ZEROS)
    table = struct.unpack_from("<Q", seg, len(seg) - 56)[0]
    with pytest.raises(InvalidArchive):  # the table descriptor points at the done descriptor after it
        await scan_bytes(patch_desc(seg, table, prev=len(seg) - 64))


async def test_corrupt_descriptor_raises():
    seg = bytearray(build(ZEROS))
    seg[-30] ^= 1
    with pytest.raises(CorruptData):
        await scan_bytes(bytes(seg))


async def test_segment_without_done_raises():
    seg = build(ZEROS)
    table = struct.unpack_from("<Q", seg, len(seg) - 56)[0]
    with pytest.raises(InvalidArchive, match="next or done"):
        await scan_bytes(seg[:table + 64])


async def test_tiny_segment_raises_without_a_negative_range():
    with pytest.raises(InvalidArchive, match="too small"):
        await scan_bytes(b"EVF2\r\n\x81\x00" + bytes(40))


def table_entry_patch(seg: bytes, k: int, entry: tuple[int, int, int]) -> bytes:
    """Rewrite sector table entry k and the entries' Adler-32."""
    table = struct.unpack_from("<Q", seg, len(seg) - 56)[0]  # the table descriptor
    start = struct.unpack_from("<Q", seg, table + 8)[0] + 64
    first, n = struct.unpack_from("<QI", seg, start)
    seg = bytearray(seg)
    struct.pack_into("<QII", seg, start + 32 + 16 * k, *entry)
    struct.pack_into("<I", seg, start + 32 + 16 * n, zlib.adler32(bytes(seg[start + 32:start + 32 + 16 * n])))
    return bytes(seg)


@pytest.mark.parametrize("entry", [(400, 1 << 30, 2), (1 << 40, 100, 1), (8, 100, 1), (400, 0, 2)])
async def test_bad_table_entry_raises(entry):
    reader = MemoryReader()
    parts = Parts(reader, (reader.put(table_entry_patch(build(ZEROS), 0, entry)),))
    media = EwfContainer(parts).open(EwfLayer(size=CHUNK, chunk=CHUNK))
    with pytest.raises(InvalidArchive, match="stored bytes"):
        await read_all(media, 0, 1)


async def test_huge_table_count_is_refused_before_reading_entries():
    seg = build(ZEROS)
    table = struct.unpack_from("<Q", seg, len(seg) - 56)[0]
    start = struct.unpack_from("<Q", seg, table + 8)[0] + 64
    seg = bytearray(seg)
    struct.pack_into("<QI", seg, start, 0, 1 << 30)
    struct.pack_into("<I", seg, start + 16, zlib.adler32(bytes(seg[start:start + 16])))
    reader = MemoryReader()
    reader.put(bytes(seg), key="x.Ex01")
    with pytest.raises(InvalidArchive, match="entries"):
        await scan_ewf(Parts(reader, (SourceObject(bucket="b", key="x.Ex01", etag=hashlib.md5(seg).hexdigest(),
                                                   size=len(seg)),)))
    assert all(c[3] - c[2] <= 64 << 10 for c in reader.gets())


async def test_hash_section_with_a_bad_checksum_raises():
    with pytest.raises(CorruptData, match="MD5"):
        await scan_bytes(build(ZEROS, extra=[(MD5, bytes(16) + b"\1\0\0\0")]))


def test_chunk_inflation_is_bounded():
    with pytest.raises(CorruptData, match="32768"):
        decode_chunk(bz2.compress(bytes(64 << 20)), True, CHUNK, 0, method=2)
    with pytest.raises(CorruptData, match="decode"):
        decode_chunk(b"BZh9" + bytes(100), True, CHUNK, 0, method=2)
    with pytest.raises(CorruptData, match="no compression method"):
        decode_chunk(b"x", True, CHUNK, 0, method=0)
    with pytest.raises(CorruptData):
        decode_chunk(bytes(CHUNK - 1), False, CHUNK, 0, checked=False)
    assert decode_chunk(bytes(CHUNK), False, CHUNK, 0, checked=False) == bytes(CHUNK)


async def test_mixed_e01_and_ex01_segments_raise():
    from ewffix import build as build_e01, raw_chunk as raw_e01

    reader = MemoryReader()
    objs = (reader.put(build(ZEROS, last=False), key="m.Ex01"),
            reader.put(build_e01([(raw_e01(bytes(CHUNK)), False)])[:9] + b"\x02\x00" + build_e01([])[11:],
                       key="m.Ex02"))
    with pytest.raises(InvalidArchive, match="mixes"):
        await scan_ewf(Parts(reader, objs))
