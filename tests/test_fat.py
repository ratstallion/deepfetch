"""scan_fat and FatContainer against real FAT12, FAT16 and FAT32 images built by
mkfs.fat and mtools, and an exFAT image written by the Linux kernel driver
(tests/fixtures/fat/make_fat.sh). fat.json is the listing each writer was given:
paths, kinds, sizes, mtimes and SHA-256 of each file."""

import hashlib
import json
import lzma
import random
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deepfetch import Client, CorruptData, InvalidArchive, MemberMismatch
from deepfetch.filesystems.fat import FatContainer, is_fat, mount_fat, scan_fat
from deepfetch.models import FatLayer, MemberPointer, SourceObject

from memory import MemoryReader
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "fat"
TRUTH = {i["image"].split(".")[0]: i for i in json.loads((FIXTURE / "fat.json").read_text("utf-8"))["images"]}
NAMES = ["fat12", "fat16", "fat32", "exfat"]
_IMAGES: dict[str, bytes] = {}


def image(name: str) -> bytes:
    if name not in _IMAGES:
        _IMAGES[name] = lzma.decompress((FIXTURE / f"{name}.img.xz").read_bytes())
    return _IMAGES[name]


def entries(name: str) -> dict[str, dict]:
    return {e["path"]: e for e in TRUTH[name]["entries"]}


async def scan(data: bytes, **kw) -> dict:
    return {r.path: r async for r in scan_fat(BytesSource(data), **kw)}


async def fetch(container: FatContainer, layer: FatLayer, start=0, end=1 << 62) -> bytes:
    return b"".join([c async for c in container.open(layer).read(start, end)])


def set_fat(img: bytearray, vol, cluster: int, value: int) -> None:
    """Write one FAT entry of a fixture copy."""
    if vol.kind == "fat12":
        at = vol.fat_off + cluster + cluster // 2
        old = int.from_bytes(img[at : at + 2], "little")
        new = (old & 0x000F) | value << 4 if cluster & 1 else (old & 0xF000) | value
        img[at : at + 2] = new.to_bytes(2, "little")
    elif vol.kind == "fat16":
        struct.pack_into("<H", img, vol.fat_off + 2 * cluster, value)
    else:
        struct.pack_into("<I", img, vol.fat_off + 4 * cluster, value)


def first_cluster(img: bytes, kind: str, entry: int) -> int:
    if kind == "exfat":
        return struct.unpack_from("<I", img, entry + 20)[0]
    lo, hi = struct.unpack_from("<H", img, entry + 26)[0], struct.unpack_from("<H", img, entry + 20)[0]
    return lo | (hi << 16 if kind == "fat32" else 0)


@pytest.mark.parametrize("name", NAMES)
async def test_scan_matches_the_writers_listing(name):
    got = await scan(image(name), chunk_size=4096)
    want = entries(name)
    assert sorted(got) == sorted(want)
    for path, r in got.items():
        e = want[path]
        assert (r.kind, r.name) == (e["kind"], path.rsplit("/", 1)[-1]), path
        if r.kind == "file":
            assert r.size == e["size"], path
            utc = datetime.fromtimestamp(e["mtime"], timezone.utc).replace(tzinfo=None)
            assert r.mtime == utc.isoformat() + ("+00:00" if name == "exfat" else ""), path
    for gone in ("deleted.txt", "filler1", "filler3"):
        assert gone not in got
    assert got["日本語のファイル名.txt"].kind == "file" and got["a/b/c/d"].kind == "dir"


@pytest.mark.parametrize("name", NAMES)
async def test_every_file_matches_its_hash(name):
    data = image(name)
    container = FatContainer(BytesSource(data))
    for r in (await scan(data)).values():
        if r.kind == "file":
            got = await fetch(container, r.layer())
            assert hashlib.sha256(got).hexdigest() == entries(name)[r.path]["sha256"], r.path


@pytest.mark.parametrize("name, path", [
    ("fat12", "frag.bin"), ("fat16", "frag.bin"), ("fat32", "frag.bin"), ("fat32", "big.txt"),
    ("fat16", "exact.bin"), ("exfat", "fa.bin"), ("exfat", "vdl.bin"), ("exfat", "big.txt"),
])
async def test_random_ranges(name, path):
    data = image(name)
    container = FatContainer(BytesSource(data))
    layer = (await scan(data))[path].layer()
    whole = await fetch(container, layer)
    assert hashlib.sha256(whole).hexdigest() == entries(name)[path]["sha256"]
    rnd = random.Random(path)
    for _ in range(40):
        a = rnd.randrange(layer.size)
        b = min(layer.size, a + rnd.choice([1, 100, 511, 512, 513, 4096, 9000]))
        assert await fetch(container, layer, a, b) == whole[a:b]


@pytest.mark.parametrize("name, path, runs", [
    ("fat12", "frag.bin", 4), ("fat16", "frag.bin", 4), ("fat32", "frag.bin", 4), ("exfat", "fa.bin", 6),
])
async def test_fragmented_files_follow_the_chain(name, path, runs):
    data = image(name)
    container = FatContainer(BytesSource(data))
    f = container.open((await scan(data))[path].layer())
    async for _ in f.read(0, f.size):
        pass
    assert len(f._chain.starts) == runs  # each gap the writer left is a separate run


async def test_exfat_bytes_past_the_valid_data_length_are_zeros():
    data = image("exfat")
    r = (await scan(data))["vdl.bin"]
    valid = struct.unpack_from("<Q", data, r.entry + 8)[0]
    assert 5000 <= valid < r.size
    got = await fetch(FatContainer(BytesSource(data)), r.layer())
    assert got[:5000] == b"v" * 5000 and got[valid:] == bytes(r.size - valid)


@pytest.mark.parametrize("name", NAMES)
async def test_fetch_reads_only_what_it_needs(name):
    """After the mount, a one-cluster file costs its entry and its data: no FAT read.
    A large contiguous file's data is one read."""
    data = image(name)
    records = await scan(data)
    src = BytesSource(data)
    container = FatContainer(src)
    await fetch(container, records["lower.txt"].layer())  # mounts: the boot sector
    before = len(src.reads)
    assert await fetch(container, records["UPPER.TXT"].layer()) == b"upper\n"
    assert len(src.reads) - before == 2
    before = len(src.reads)
    await fetch(container, records["big.txt"].layer())
    fat_reads = 0 if name == "exfat" else 1  # exFAT: the NoFatChain flag says it is contiguous
    assert len(src.reads) - before == 2 + fat_reads
    assert max(e - s for s, e in src.reads[before:]) == 150000


async def test_reads_inside_a_large_file_read_only_their_clusters():
    data = image("fat32")
    src = BytesSource(data)
    container = FatContainer(src)
    layer = (await scan(data))["big.txt"].layer()
    whole = await fetch(container, layer)
    before = len(src.reads)
    assert await fetch(container, FatLayer(**{f: getattr(layer, f) for f in layer.__struct_fields__}),
                       100000, 100010) == whole[100000:100010]
    assert [e - s for s, e in src.reads[before:]] == [32, 10]  # a new file: its entry, then 10 bytes


async def test_scan_reads_are_bounded():
    src = BytesSource(image("fat32"))
    async for _ in scan_fat(src, chunk_size=4096):
        pass
    assert max(e - s for s, e in src.reads) <= 1 << 20


@pytest.mark.parametrize("name", NAMES)
async def test_wrong_entry_or_size_raises(name):
    data = image(name)
    container = FatContainer(BytesSource(data))
    r = (await scan(data))["lower.txt"]
    with pytest.raises(MemberMismatch):
        await fetch(container, FatLayer(entry=r.entry + 32, ecrc=r.ecrc, name=r.name, size=r.size))
    with pytest.raises(MemberMismatch):
        await fetch(container, FatLayer(entry=r.entry, ecrc=r.ecrc, name=r.name, size=r.size + 1))
    # Every fetch reads the entry, even one of zero bytes.
    with pytest.raises(MemberMismatch):
        await fetch(container, FatLayer(entry=r.entry, ecrc=r.ecrc ^ 1, name=r.name, size=r.size), 0, 0)


async def test_a_bad_long_name_checksum_falls_back_to_the_short_name():
    img = bytearray(image("fat16"))
    r = (await scan(bytes(img)))["A long file name with spaces.txt"]
    k = r.entry - 32
    while img[k + 11] == 0x0F:  # every long-name entry before the short entry
        img[k + 13] ^= 0xFF
        k -= 32
    got = await scan(bytes(img))
    assert "A long file name with spaces.txt" not in got
    assert got["ALONGF~1.TXT"].entry == r.entry


def test_long_name_outside_the_bmp_decodes():
    from deepfetch.filesystems.fat import _fat_dir, _lfn_checksum

    short = b"EMOJI~1 TXT"
    units = "a\U0001F600".encode("utf-16-le") + b"\0\0" + b"\xff" * 20
    lfn = bytearray(32)
    lfn[0], lfn[11], lfn[13] = 0x41, 0x0F, _lfn_checksum(short)
    lfn[1:11], lfn[14:26], lfn[28:32] = units[:10], units[10:22], units[22:26]
    entry = bytearray(32)
    entry[:11], entry[11] = short, 0x20

    class Vol:
        kind = "fat16"
        parent = BytesSource(bytes(lfn) + bytes(entry) + bytes(32))

    async def names():
        return [f.name async for f in _fat_dir(Vol, [(0, 96)], 4096)]

    import asyncio

    assert asyncio.run(names()) == ["a\U0001F600"]


# Hostile volumes: each must raise a deepfetch error, read a bounded amount, and stop.


async def fat_and_record(name: str, path: str):
    img = bytearray(image(name))
    vol = await mount_fat(BytesSource(bytes(img)))
    r = (await scan(bytes(img)))[path]
    return img, vol, r


@pytest.mark.parametrize("name", ["fat12", "fat16", "fat32"])
@pytest.mark.parametrize("damage, match", [
    ("loop", "twice"), ("end", "ends after"), ("free", "holds 0x0"), ("past", "holds"),
])
async def test_broken_cluster_chains_raise(name, damage, match):
    img, vol, r = await fat_and_record(name, "big.txt")
    first = first_cluster(img, vol.kind, r.entry)
    eoc = {"fat12": 0xFFF, "fat16": 0xFFFF, "fat32": 0x0FFFFFFF}[vol.kind]
    value = {"loop": first, "end": eoc, "free": 0, "past": vol.count + 2}[damage]
    set_fat(img, vol, first + 5, value)
    src = BytesSource(bytes(img))
    with pytest.raises(CorruptData, match=match):
        await fetch(FatContainer(src), r.layer())
    assert sum(e - s for s, e in src.reads) < 4 << 20


async def test_a_chain_longer_than_the_file_is_not_walked():
    img, vol, r = await fat_and_record("fat32", "UPPER.TXT")
    first = first_cluster(img, vol.kind, r.entry)
    set_fat(img, vol, first, first)  # loops forever, but the file needs one cluster
    assert await fetch(FatContainer(BytesSource(bytes(img))), r.layer()) == b"upper\n"


async def test_a_looping_directory_raises():
    img, vol, r = await fat_and_record("fat16", "a/b")
    a = (await scan(bytes(img)))["a"]
    struct.pack_into("<H", img, r.entry + 26, first_cluster(img, vol.kind, a.entry))
    with pytest.raises(CorruptData, match="twice"):
        await scan(bytes(img))


async def test_a_directory_chain_that_never_ends_raises():
    img, vol, r = await fat_and_record("fat32", "many")
    first = first_cluster(img, vol.kind, r.entry)
    set_fat(img, vol, first, first)
    src = BytesSource(bytes(img))
    with pytest.raises(CorruptData):
        async for _ in scan_fat(src):
            pass
    assert sum(e - s for s, e in src.reads) < 8 << 20


async def test_exfat_broken_entry_sets_raise():
    img, vol, r = await fat_and_record("exfat", "lower.txt")
    bad = bytearray(img)
    bad[r.entry + 40] ^= 1  # a name character: the set checksum no longer matches
    with pytest.raises(CorruptData, match="checksum"):
        await scan(bytes(bad))
    bad = bytearray(img)
    bad[r.entry - 32 + 1] = 0  # the File entry's secondary count
    with pytest.raises(CorruptData, match="secondary"):
        await scan(bytes(bad))


def patched_layer(img: bytearray, r, offset: int, fmt: str, value: int, size: int | None = None) -> FatLayer:
    """Write a field of a file's entry and return a Layer that matches the new entry."""
    struct.pack_into(fmt, img, r.entry + offset, value)
    crc = zlib.crc32(bytes(img[r.entry : r.entry + 32]))
    return FatLayer(entry=r.entry, ecrc=crc, name=r.name, size=r.size if size is None else size)


@pytest.mark.parametrize("name, offset, fmt, value, match", [
    ("fat32", 28, "<I", 0xFFFFFFFF, "larger than its volume"),
    ("exfat", 24, "<Q", 1 << 60, "larger than its volume"),
    ("exfat", 8, "<Q", 1 << 20, "valid data length"),
    ("exfat", 20, "<I", 1530, "runs past the volume"),
    ("fat16", 26, "<H", 1, "outside the volume"),
])
async def test_hostile_entries_raise(name, offset, fmt, value, match):
    img, vol, r = await fat_and_record(name, "big.txt")
    size = value if offset in (24, 28) else None
    layer = patched_layer(img, r, offset, fmt, value, size)
    with pytest.raises(CorruptData, match=match):
        await fetch(FatContainer(BytesSource(bytes(img))), layer)


async def test_exfat_directory_over_the_size_limit_raises():
    img, vol, r = await fat_and_record("exfat", "many")
    struct.pack_into("<Q", img, r.entry + 24, 1 << 40)
    head = r.entry - 32
    entry_set = [bytes(img[head + 32 * k : head + 32 * k + 32]) for k in range(img[head + 1] + 1)]
    from deepfetch.filesystems.fat import _exfat_checksum

    struct.pack_into("<H", img, head + 2, _exfat_checksum(entry_set))
    with pytest.raises(CorruptData, match="limit"):
        await scan(bytes(img))


@pytest.mark.parametrize("name, offset, value, error", [
    ("fat16", 13, b"\x03", InvalidArchive),               # 3 sectors per cluster
    ("fat16", 22, b"\x01\x00", InvalidArchive),           # a FAT of one sector for 8167 clusters
    ("fat32", 44, b"\xff\xff\xff\x7f", InvalidArchive),   # root cluster out of range
    ("exfat", 109, b"\x30", InvalidArchive),              # a cluster of 2^57 bytes
    ("exfat", 92, b"\xff\xff\xff\x7f", InvalidArchive),   # more clusters than the FAT holds
    ("exfat", 96, b"\x00\x00\x00\x00", InvalidArchive),   # root cluster 0
])
async def test_hostile_boot_sectors_raise(name, offset, value, error):
    img = bytearray(image(name))
    img[offset : offset + len(value)] = value
    with pytest.raises(error):
        await scan(bytes(img))


async def test_a_fat16_volume_past_65524_clusters_raises_before_reading_its_fat():
    img = bytearray(image("fat16"))
    struct.pack_into("<HBH", img, 19, 0, 0xF8, 0xFFFF)  # no 16-bit sector count, a 32 MiB FAT
    struct.pack_into("<I", img, 32, 0xFFFFFFF0)
    src = BytesSource(bytes(img))
    with pytest.raises(InvalidArchive, match="FAT16 volume of"):
        async for _ in scan_fat(src):
            pass
    assert src.reads == [(0, 512)]


@pytest.mark.parametrize("name", NAMES)
async def test_a_file_past_the_end_of_the_volume_is_invalid(name):
    data = image(name)
    r = (await scan(data))["big.txt"]
    cut = BytesSource(data[: r.entry + 64])
    with pytest.raises(InvalidArchive, match="past the end"):
        await fetch(FatContainer(cut), r.layer())


def test_detection():
    from deepfetch.images.part import is_partition_table

    for name in NAMES:
        boot = image(name)[:512]
        assert is_fat(boot) and not is_partition_table(boot)
    images = Path(__file__).parent / "fixtures" / "images"
    for disk in ("mbr.raw", "gpt.raw"):
        assert not is_fat(lzma.decompress((images / f"{disk}.xz").read_bytes())[:512])
    ntfs = bytearray(512)
    ntfs[:11] = b"\xebR\x90NTFS    "
    assert not is_fat(bytes(ntfs))


def test_layer_pointer_and_key():
    layer = FatLayer(entry=4096, ecrc=0x1234, name="a.txt", size=5)
    src = (SourceObject(bucket="b", key="v.dd", etag="e"),)
    pointer = MemberPointer.of(src, (layer,))
    assert MemberPointer.decode(str(pointer)) == pointer
    other = MemberPointer.of(src, (FatLayer(entry=4096, ecrc=0x9999, name="b.txt", size=7),))
    assert other.key() == pointer.key()  # the key is the entry's offset only (ADR 0012)


# End to end through Client.


def disk_with(volume: bytes, ptype: int) -> bytes:
    """A raw disk: an MBR with one partition at sector 2048."""
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", ptype, b"\0\0\0", 2048, len(volume) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2047 * 512) + volume


@pytest.mark.parametrize("name", NAMES)
async def test_client_scans_a_raw_volume(name):
    reader = MemoryReader(chunk=1 << 20)
    reader.put(image(name), key="vol.dd")
    async with Client(reader) as client:
        s = await client.scan("b", "vol.dd")
        assert s.header.container_type == "fat" and s.header.prefix == ()
        pointers = {r.path: str(s.pointer(r)) async for r in s}
    async with Client(reader) as client:
        for path in ("big.txt", "a/b/c/d/deep.txt", "empty.txt"):
            data = await client.fetch(pointers[path])
            assert hashlib.sha256(data).hexdigest() == entries(name)[path]["sha256"]


async def test_client_partition_to_fat_file():
    reader = MemoryReader(chunk=1 << 20)
    reader.put(disk_with(image("fat32"), 0x0C), key="disk.dd")
    async with Client(reader) as client:
        s = await client.scan("b", "disk.dd")
        assert s.header.container_type == "part"
        (part,) = [r async for r in s]
        inner = await client.scan_member(s.pointer(part))
        assert inner.header.container_type == "fat" and len(inner.header.prefix) == 1
        pointers = {r.path: str(inner.pointer(r)) async for r in inner}
    async with Client(reader) as client:
        data = await client.fetch(pointers["many/file number 007.txt"])
        assert hashlib.sha256(data).hexdigest() == entries("fat32")["many/file number 007.txt"]["sha256"]


async def test_client_e01_holding_a_fat_volume():
    from ewffix import build, raw_chunk

    volume = image("fat12")
    chunks = [(raw_chunk(volume[i : i + 32768]), False) for i in range(0, len(volume), 32768)]
    reader = MemoryReader(chunk=1 << 20)
    reader.put(build(chunks), key="floppy.E01")
    async with Client(reader) as client:
        s = await client.scan("b", "floppy.E01")
        assert s.header.container_type == "fat"
        assert [type(x).__name__ for x in s.header.prefix] == ["EwfLayer"]
        pointers = {r.path: str(s.pointer(r)) async for r in s}
    async with Client(reader) as client:
        data = await client.fetch(pointers["big.txt"])
        assert hashlib.sha256(data).hexdigest() == entries("fat12")["big.txt"]["sha256"]


async def test_exfat_entries_after_an_end_of_directory_entry_are_read():
    """Real exFAT volumes hold in-use entry sets after a type-0 entry, which Linux
    and The Sleuth Kit list (the Mendeley exFAT Images)."""
    img = bytearray(image("exfat"))
    before = await scan(bytes(img))
    r = before["lower.txt"]
    head = r.entry - 32
    img[head : head + 32 * (img[head + 1] + 1)] = bytes(32 * (img[head + 1] + 1))
    after = await scan(bytes(img))
    assert sorted(after) == sorted(p for p in before if p != "lower.txt")


@pytest.mark.parametrize("name", NAMES)
async def test_deleted_files_are_listed_only_when_asked_and_fetch_from_their_first_cluster(name):
    live = await scan(image(name))
    got = await scan(image(name), deleted=True)
    gone = {p: r for p, r in got.items() if r.deleted}
    assert gone and all(p not in live for p in gone)
    assert {p: r for p, r in got.items() if not r.deleted} == live
    for path, r in gone.items():
        data = await fetch(FatContainer(BytesSource(image(name))), r.layer())
        assert len(data) == r.size, path
        assert r.layer().address()["deleted"] is True
    # A deleted pointer does not fetch once its entry is live again.
    path, r = next(iter(gone.items()))
    img = bytearray(image(name))
    img[r.entry] = 0x41 if not name.startswith("exfat") else 0xC0
    with pytest.raises(MemberMismatch):
        await fetch(FatContainer(BytesSource(bytes(img))), r.layer())
