"""scan_ext and ExtContainer against ext2, ext3 and ext4 images built by mke2fs -d
and debugfs (tests/fixtures/ext/make_ext.sh). ext.json.gz is the listing debugfs
reported: paths, kinds, sizes, inodes, link targets and SHA-256 prefixes."""

import functools
import gzip
import hashlib
import json
import lzma
import random
import struct
from pathlib import Path

import pytest

from deepfetch import Client, DeepfetchError, MemberPointer
from deepfetch.errors import CorruptData, InvalidArchive, MemberMismatch
from deepfetch.filesystems.ext import ExtContainer, mount_ext, scan_ext
from deepfetch.models import ExtLayer

from memory import MemoryReader
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "ext"
TRUTH = json.loads(gzip.decompress((FIXTURE / "ext.json.gz").read_bytes()))
IMAGES = sorted(TRUTH)


@functools.cache
def image(name: str) -> bytes:
    return lzma.decompress((FIXTURE / f"{name}.xz").read_bytes())


def entry(name: str, path: str) -> dict:
    return next(e for e in TRUTH[name] if e["path"] == path)


async def scan(data: bytes, **kw) -> dict:
    return {r.path: r async for r in scan_ext(BytesSource(data), **kw)}


async def fetch(container: ExtContainer, layer: ExtLayer, start=0, end=1 << 62) -> bytes:
    return b"".join([c async for c in container.open(layer).read(start, end)])


def layer_of(name: str, path: str, gen: int = 0) -> ExtLayer:
    e = entry(name, path)
    return ExtLayer(inode=e["inode"], gen=gen, name=path.rsplit("/", 1)[-1], size=e["size"])


@pytest.mark.parametrize("name", IMAGES)
async def test_scan_matches_debugfs_listing(name):
    got = await scan(image(name), chunk_size=64 << 10)
    want = {e["path"]: e for e in TRUTH[name]}
    assert set(got) == set(want)
    for path, r in got.items():
        e = want[path]
        assert (r.kind, r.inode, r.size, r.mode, r.name) == (e["kind"], e["inode"], e["size"], e["mode"],
                                                              path.rsplit("/", 1)[-1])
        assert r.link == e.get("link")
        assert r.mtime is not None
    assert got["a/h2.bin"].inode == got["h1.bin"].inode  # a hard link appears once per name


@pytest.mark.parametrize("name", IMAGES)
async def test_every_file_matches_its_hash(name):
    data = image(name)
    container = ExtContainer(BytesSource(data))
    for r in (await scan(data)).values():
        if r.kind in ("file", "link"):
            got = await fetch(container, r.layer())
            if r.kind == "file":
                assert hashlib.sha256(got).hexdigest()[:16] == entry(name, r.path)["sha256"], r.path
            else:
                assert got.decode() == r.link


@pytest.mark.parametrize("name, path", [
    ("ext4.img", "frag.bin"),      # 400 one-block extents: a tree of depth 2
    ("ext4.img", "sparse.bin"),    # holes and uninitialized extents
    ("ext2.img", "frag.bin"),      # a fragmented block map
    ("ext2.img", "dbl.bin"),       # double-indirect blocks
    ("ext2.img", "tri.bin"),       # sparse into triple-indirect blocks
    ("ext4-64.img", "inline/i100"),  # inline data: 60 bytes in i_block, 40 in system.data
])
async def test_random_ranges(name, path):
    container = ExtContainer(BytesSource(image(name)))
    layer = layer_of(name, path)
    whole = await fetch(container, layer)
    assert hashlib.sha256(whole).hexdigest()[:16] == entry(name, path)["sha256"]
    rnd = random.Random(path)
    for _ in range(40):
        a = rnd.randrange(layer.size)
        b = min(layer.size, a + rnd.choice([1, 100, 1023, 1024, 1025, 70000]))
        assert await fetch(container, layer, a, b) == whole[a:b]


async def test_uninitialized_extents_read_as_zeros():
    """debugfs fallocate made blocks 100 to 1023 of sparse.bin uninitialized. Their
    blocks are allocated on disk but read as zeros, without a data read."""
    src = BytesSource(image("ext4.img"))
    container = ExtContainer(src)
    f = container.open(layer_of("ext4.img", "sparse.bin"))
    assert [c async for c in f.read(0, 1)] == [bytes(1)]  # loads the inode
    before = len(src.reads)
    assert b"".join([c async for c in f.read(100 * 1024, 1024 * 1024)]) == bytes(924 * 1024)
    assert len(src.reads) == before


async def test_generation_size_and_free_inode_are_checked():
    container = ExtContainer(BytesSource(image("ext4.img")))
    layer = layer_of("ext4.img", "docs/readme.txt", gen=4242)  # set by debugfs sif
    assert await fetch(container, layer) == b"read me\n"
    with pytest.raises(MemberMismatch, match="generation"):
        await fetch(container, ExtLayer(inode=layer.inode, gen=1, name=layer.name, size=layer.size))
    with pytest.raises(MemberMismatch, match="holds 8 bytes"):
        await fetch(container, ExtLayer(inode=layer.inode, gen=4242, name=layer.name, size=9))
    vol = await container.volume()
    for free in (vol.inodes, 0):  # the last inode is never used here; 0 is outside the table
        with pytest.raises(MemberMismatch):
            await fetch(container, ExtLayer(inode=free, gen=0, name="x", size=0))


async def test_reads_are_bounded():
    src = BytesSource(image("ext4.img"))
    await scan_ext(src, chunk_size=64 << 10).__anext__()
    assert max(e - s for s, e in src.reads) <= 64 << 10
    # Directory reads too, however long a directory's contiguous pieces: the whole scan.
    src = BytesSource(image("ext4.img"))
    assert len([r async for r in scan_ext(src, chunk_size=4096)]) > 3000
    assert max(e - s for s, e in src.reads) <= 4096

    src = BytesSource(image("ext4.img"))
    container = ExtContainer(src)
    await fetch(container, layer_of("ext4.img", "a/b/c/d/e/f/g/h/deep.txt"))  # mounts
    for path in ("h1.bin", "sizes/s1000", "big/n0001"):
        before = len(src.reads)
        await fetch(container, layer_of("ext4.img", path))
        assert len(src.reads) - before <= 2, path  # the inode, then the data
    before = len(src.reads)
    await fetch(container, layer_of("ext4.img", "frag.bin"), 300 * 1024, 300 * 1024 + 10)
    assert len(src.reads) - before <= 4  # the inode, an index block, a leaf, the data


def disk_with(volume: bytes, ptype: int = 0x83) -> bytes:
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", ptype, b"\0\0\0", 2048, len(volume) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2047 * 512) + volume


async def test_client_raw_partition_and_e01():
    """A raw ext3 volume, an MBR disk with an ext4 partition (type 83), and an E01
    of the ext2 volume: each scanned, then fetched by a fresh worker from the pointer."""
    from ewffix import build, raw_chunk

    reader = MemoryReader(chunk=1 << 20)
    reader.put(image("ext3.img"), key="vol.dd")
    reader.put(disk_with(image("ext4-64.img")), key="disk.dd")
    ext2 = image("ext2.img")
    reader.put(build([(raw_chunk(ext2[i : i + 32768]), False) for i in range(0, len(ext2), 32768)]), key="x.E01")
    pointers = {}
    async with Client(reader) as client:
        scan = await client.scan("b", "vol.dd")
        assert scan.header.container_type == "ext" and scan.header.prefix == ()
        pointers["ext3.img"] = {r.path: str(scan.pointer(r)) async for r in scan}

        scan = await client.scan("b", "disk.dd")
        (part,) = [r async for r in scan]
        inner = await client.scan_member(scan.pointer(part))
        assert inner.header.container_type == "ext" and len(inner.header.prefix) == 1
        pointers["ext4-64.img"] = {r.path: str(inner.pointer(r)) async for r in inner}

        scan = await client.scan("b", "x.E01")
        assert scan.header.container_type == "ext"
        assert [type(x).__name__ for x in scan.header.prefix] == ["EwfLayer"]
        pointers["ext2.img"] = {r.path: str(scan.pointer(r)) async for r in scan}
    async with Client(reader) as client:
        for name, paths in pointers.items():
            for path in ("sizes/s70001", "a/b/c/d/e/f/g/h/deep.txt", "sparse.bin"):
                data = await client.fetch(MemberPointer.decode(paths[path]))
                assert hashlib.sha256(data).hexdigest()[:16] == entry(name, path)["sha256"], (name, path)


# Hostile Filesystems: each must raise a DeepfetchError, never hang or raise a raw error.


async def inode_at(data: bytes, number: int) -> int:
    vol = await mount_ext(BytesSource(data))
    table, _, _ = await vol.group((number - 1) // vol.ipg)
    return table * vol.bs + (number - 1) % vol.ipg * vol.isize


def patched(data: bytes, at: int, value: bytes) -> bytes:
    out = bytearray(data)
    out[at : at + len(value)] = value
    return bytes(out)


async def fetch_broken(data: bytes, path: str, name: str = "ext4.img"):
    return await fetch(ExtContainer(BytesSource(data)), layer_of(name, path))


async def test_superblock_checks():
    data = image("ext4.img")
    with pytest.raises(InvalidArchive, match="inode count"):
        await scan(patched(data, 1024, struct.pack("<I", 12345)))
    with pytest.raises(InvalidArchive, match="no valid superblock"):
        await scan(patched(data, 1024 + 0x18, struct.pack("<I", 7)))  # 128 KiB blocks
    with pytest.raises(InvalidArchive, match="features"):
        await scan(patched(data, 1024 + 0x60, struct.pack("<I", 0x1002)))  # dirdata
    with pytest.raises(InvalidArchive, match="past the end"):
        await scan(data[: 1 << 20])  # the inode tables run past 1 MiB


@pytest.mark.parametrize("field, value, match", [
    (0x28, struct.pack("<H", 0x1234), "bad header"),               # extent magic
    (0x28 + 6, struct.pack("<H", 6), "bad header"),                # depth past 5
    (0x28 + 2, struct.pack("<H", 5), "bad header"),                # more entries than fit
    (0x28 + 12 + 8, struct.pack("<I", 0xFFFFFF00), "outside"),     # a block past the end
])
async def test_bad_extent_root_raises(field, value, match):
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "sizes/s70001")["inode"])
    with pytest.raises(CorruptData, match=match):
        await fetch_broken(patched(data, at + field, value), "sizes/s70001")


async def test_overlapping_extents_raise():
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "sparse.bin")["inode"])
    # The second extent of the root starts inside the first.
    first = struct.unpack_from("<I", data, at + 0x28 + 12)[0]
    with pytest.raises(CorruptData, match="overlap"):
        await fetch_broken(patched(data, at + 0x28 + 24, struct.pack("<I", first + 1)), "sparse.bin")


async def test_block_map_pointer_past_the_end_raises():
    data = image("ext2.img")
    at = await inode_at(data, entry("ext2.img", "dbl.bin")["inode"])
    with pytest.raises(CorruptData, match="outside"):
        await fetch_broken(patched(data, at + 0x28 + 13 * 4, struct.pack("<I", 1 << 30)), "dbl.bin", "ext2.img")


async def test_huge_size_is_refused():
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "sizes/s1")["inode"])
    bad = patched(data, at + 0x6C, struct.pack("<I", 1 << 30))
    container = ExtContainer(BytesSource(bad))
    e = entry("ext4.img", "sizes/s1")
    with pytest.raises(CorruptData, match="largest"):
        await fetch(container, ExtLayer(inode=e["inode"], gen=0, name="s1", size=1 | (1 << 62)))


async def test_bad_directory_entry_raises():
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "docs")["inode"])
    block = struct.unpack_from("<I", data, at + 0x28 + 20)[0]  # first extent's start
    with pytest.raises(CorruptData, match="bad length"):
        await scan(patched(data, block * 1024 + 4, struct.pack("<H", 0)))  # rec_len 0


async def test_directory_loop_ends():
    """An entry in docs/ that names the root: the root is walked once."""
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "docs")["inode"])
    block = struct.unpack_from("<I", data, at + 0x28 + 20)[0]
    p = block * 1024
    p += struct.unpack_from("<H", data, p + 4)[0]  # past "."
    p += struct.unpack_from("<H", data, p + 4)[0]  # past ".."
    assert data[p + 8 : p + 8 + data[p + 6]] == b"readme.txt"
    got = await scan(patched(data, p, struct.pack("<I", 2)))
    assert got["docs/readme.txt"].kind == "dir" and "docs/readme.txt/docs" not in got


async def test_directories_larger_than_the_volume_raise():
    data = image("ext4.img")
    at = await inode_at(data, entry("ext4.img", "docs")["inode"])
    with pytest.raises(CorruptData, match="larger than the Filesystem"):
        await scan(patched(data, at + 4, struct.pack("<I", 0xFFFFF000)))


async def test_unused_inodes_past_the_group_raise():
    data = image("ext4.img")
    vol = await mount_ext(BytesSource(data))
    at = (vol.first_data + 1) * vol.bs + 0x1C  # group 0's bg_itable_unused
    with pytest.raises(CorruptData, match="unused"):
        await scan(patched(data, at, struct.pack("<H", vol.ipg + 1)))


async def test_inline_attribute_overrun_raises():
    data = image("ext4-64.img")
    e = entry("ext4-64.img", "inline/i100")
    at = await inode_at(data, e["inode"])
    extra = struct.unpack_from("<H", data, at + 0x80)[0]
    entry_at = at + 128 + extra + 4
    with pytest.raises(CorruptData, match="overruns"):
        await fetch_broken(patched(data, entry_at + 8, struct.pack("<I", 4096)), "inline/i100", "ext4-64.img")


async def test_random_corruption_raises_only_deepfetch_errors():
    """Flip bytes in the metadata of a small image: a scan and fetches end, with
    records or with a DeepfetchError."""
    data = image("ext4-64.img")
    vol = await mount_ext(BytesSource(data))
    table, _, _ = await vol.group(0)
    rnd = random.Random(5)
    for _ in range(150):
        bad = bytearray(data)
        for _ in range(8):
            at = rnd.choice([rnd.randrange(1024, 4096 * 4), table * vol.bs + rnd.randrange(64 * vol.isize)])
            bad[at] = rnd.randrange(256)
        try:
            container = ExtContainer(BytesSource(bytes(bad)))
            async for r in scan_ext(BytesSource(bytes(bad))):
                if r.kind == "file" and r.size < 1 << 20:
                    try:
                        await fetch(container, r.layer())
                    except DeepfetchError:
                        pass
        except DeepfetchError:
            pass


async def test_ext_in_a_deflate_member_skips_the_zip_probe(monkeypatch):
    """Review 08: the head check before a nested zip probe read 512 bytes, short of
    the superblock at 1024, so an ext image in a compressed Member was decoded once
    more for a zip tail. The check now reads 2 KiB and recognises ext."""
    import io
    import zipfile

    import deepfetch.client

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("ext2.img", image("ext2.img"))
    reader = MemoryReader()
    reader.put(buf.getvalue(), key="o.zip")
    async with Client(reader) as client:
        outer = await client.scan("b", "o.zip")
        (member,) = [r async for r in outer]
        real = deepfetch.client.scan_zip

        async def no_nested_probe(*args, parent=None, **kw):
            assert parent is None, "a zip probe ran on the nested ext image"
            return await real(*args, parent=parent, **kw)

        monkeypatch.setattr(deepfetch.client, "scan_zip", no_nested_probe)
        inner = await client.scan_member(outer.pointer(member))
        assert inner.header.container_type == "ext"
        assert len([r async for r in inner]) > 5
