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
from collections import OrderedDict
from pathlib import Path

import msgspec
import pytest

from deepfetch import Client, DeepfetchError, MemberPointer
from deepfetch.errors import CorruptData, InvalidArchive, MemberMismatch
from deepfetch.filesystems.ext import ExtContainer, inode_checksum, mount_ext, scan_ext
from deepfetch.filesystems.jbd2 import chksum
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


async def patched_inode(data: bytes, number: int, field: int, value: bytes) -> bytes:
    """`data` with `value` at `field` of inode `number`, its checksum set again, so
    a fetch reaches the check behind the checksum."""
    vol = await mount_ext(BytesSource(data))
    at = await inode_at(data, number)
    out = bytearray(patched(data, at + field, value))
    _, computed, _ = inode_checksum(vol.seed, number, bytes(out[at : at + vol.isize]))
    struct.pack_into("<H", out, at + 0x7C, computed & 0xFFFF)
    if vol.isize > 128 and struct.unpack_from("<H", out, at + 0x80)[0] >= 4:
        struct.pack_into("<H", out, at + 0x82, computed >> 16)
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
    bad = await patched_inode(data, entry("ext4.img", "sizes/s70001")["inode"], field, value)
    with pytest.raises(CorruptData, match=match):
        await fetch_broken(bad, "sizes/s70001")


async def test_overlapping_extents_raise():
    data = image("ext4.img")
    number = entry("ext4.img", "sparse.bin")["inode"]
    at = await inode_at(data, number)
    # The second extent of the root starts inside the first.
    first = struct.unpack_from("<I", data, at + 0x28 + 12)[0]
    with pytest.raises(CorruptData, match="overlap"):
        await fetch_broken(await patched_inode(data, number, 0x28 + 24, struct.pack("<I", first + 1)), "sparse.bin")


async def test_block_map_pointer_past_the_end_raises():
    data = image("ext2.img")
    at = await inode_at(data, entry("ext2.img", "dbl.bin")["inode"])
    with pytest.raises(CorruptData, match="outside"):
        await fetch_broken(patched(data, at + 0x28 + 13 * 4, struct.pack("<I", 1 << 30)), "dbl.bin", "ext2.img")


async def test_huge_size_is_refused():
    data = image("ext4.img")
    bad = await patched_inode(data, entry("ext4.img", "sizes/s1")["inode"], 0x6C, struct.pack("<I", 1 << 30))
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
    at = (vol.first_data + 1) * vol.bs  # group 0's descriptor
    bad = bytearray(patched(data, at + 0x1C, struct.pack("<H", vol.ipg + 1)))  # bg_itable_unused
    desc = bytes(bad[at : at + vol.desc_size])
    struct.pack_into("<H", bad, at + 0x1E, chksum(vol.seed, bytes(4) + desc[:0x1E] + bytes(2) + desc[0x20:]) & 0xFFFF)
    with pytest.raises(CorruptData, match="unused"):
        await scan(bytes(bad))


async def test_inline_attribute_overrun_raises():
    data = image("ext4-64.img")
    e = entry("ext4-64.img", "inline/i100")
    at = await inode_at(data, e["inode"])
    extra = struct.unpack_from("<H", data, at + 0x80)[0]
    bad = await patched_inode(data, e["inode"], 128 + extra + 4 + 8, struct.pack("<I", 4096))
    with pytest.raises(CorruptData, match="overruns"):
        await fetch_broken(bad, "inline/i100", "ext4-64.img")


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


# Journal replay. make_journal.sh leaves three committed transactions in each image:
# newdir/ and newdir/new.bin (whose first block is escaped), keep.bin's first block
# rewritten, and a copy of gone.bin's first block that a later revoke cancels.
# journal.json.gz holds debugfs's listing after e2fsck replayed a copy, and of the
# dirty image itself, which debugfs reads without replay.

JOURNAL = json.loads(gzip.decompress((FIXTURE / "journal.json.gz").read_bytes()))
DIRTY = ["ext3j.img", "ext4j.img", "ext4j-64.img", "ext4j-gdt.img"]


async def listing(data: bytes, journal: bool, paths=None) -> dict:
    """{path: (inode, kind, size, SHA-256 prefix)} of a scan and a fetch of every
    file, or of `paths`, with each file's Layer set to `journal`."""
    container = ExtContainer(BytesSource(data))
    out = {}
    for path, r in (await scan(data)).items():
        if paths is not None and path not in paths:
            continue
        digest = None
        if r.kind == "file":
            layer = msgspec.structs.replace(r.layer(), journal=journal)
            digest = hashlib.sha256(await fetch(container, layer)).hexdigest()[:16]
        out[path] = (r.inode, r.kind, r.size, digest)
    return out


def truth(key: str) -> dict:
    return {e["path"]: (e["inode"], e["kind"], e["size"], e.get("sha256")) for e in JOURNAL[key]}


@pytest.mark.parametrize("name", DIRTY)
async def test_replayed_scan_matches_e2fsck(name):
    data = image(name)
    assert all(r.journal for r in (await scan(data)).values())
    assert await listing(data, True) == truth(name)


@pytest.mark.parametrize("name", DIRTY)
async def test_unreplayed_fetch_matches_debugfs(name):
    """A Layer without `journal`, as 1.4.2 made, reads the blocks as written back."""
    data = image(name)
    want = truth(f"{name} unreplayed")
    assert await listing(data, False, want) == want
    assert want["keep.bin"] != truth(name)["keep.bin"]


async def test_journal_layer_on_a_clean_filesystem_raises():
    with pytest.raises(CorruptData, match="needs no recovery"):
        await fetch(ExtContainer(BytesSource(image("ext4.img"))),
                    msgspec.structs.replace(layer_of("ext4.img", "docs/readme.txt", gen=4242), journal=True))


async def test_clean_journal_costs_at_most_the_journal_superblock():
    for name in ("ext2.img", "ext4.img"):  # no journal; a journal that needs no recovery
        src = BytesSource(image(name))
        assert not (await mount_ext(src, journal=None)).replayed
        assert len(src.reads) == 1
    # needs_recovery with s_start 0: the descriptor block, the inode, the journal superblock.
    data = image("ext3j.img")
    at = (await journal_blocks(data))[0]
    src = BytesSource(patched(data, at + 0x1C, bytes(4)))
    assert not (await mount_ext(src, journal=None)).replayed
    assert len(src.reads) == 4


async def journal_blocks(data: bytes) -> list[int]:
    """The byte offset of each journal block in the image."""
    vol = await mount_ext(BytesSource(data))
    jino = await vol.inode(vol.journal_inum)
    out = []
    async for off, n in vol.pieces(jino, 0, jino.size, OrderedDict()):
        out += range(off, off + n, vol.bs)
    return out


async def test_log_that_wraps_around():
    """The log moved to start 3 blocks before the end of the journal, so it wraps
    to s_first: a test-built image, as debugfs always starts the log at s_first."""
    data = bytearray(image("ext4j.img"))
    blocks = await journal_blocks(bytes(data))
    bs = blocks[1] - blocks[0]
    jsb = blocks[0]
    maxlen, first, _, start = struct.unpack_from(">IIII", data, jsb + 0x10)
    old = [bytes(data[blocks[p] : blocks[p] + bs]) for p in range(first, maxlen)]
    shift = maxlen - 3 - start
    for p in range(first, maxlen):
        data[blocks[p] : blocks[p] + bs] = old[(p - first - shift) % (maxlen - first)]
    struct.pack_into(">I", data, jsb + 0x1C, maxlen - 3)
    struct.pack_into(">I", data, jsb + 0xFC, 0)
    struct.pack_into(">I", data, jsb + 0xFC, chksum(0xFFFFFFFF, bytes(data[jsb : jsb + 1024])))
    assert await listing(bytes(data), True) == truth("ext4j.img")


async def test_failed_block_checksum_ends_the_log():
    """A flipped byte in the logged copy of keep.bin's block fails its tag checksum:
    replay stops before that transaction, so keep.bin and gone.bin read as written
    back and newdir/, from the first transaction, is there."""
    data = image("ext4j.img")
    vol = await mount_ext(BytesSource(data), journal=None)
    keep = (await scan(data))["keep.bin"]
    clean = await mount_ext(BytesSource(data))
    ino = await clean.inode(keep.inode)
    (off, _), *_ = [p async for p in clean.pieces(ino, 0, 1, OrderedDict())]
    overlay = vol.parent
    i = list(overlay.targets).index(off // vol.bs)
    bad = patched(data, (overlay.sources[i] & ~1) + 100, b"!")
    got = await listing(bad, True)
    want = truth("ext4j.img")
    for path in ("keep.bin", "gone.bin"):
        want[path] = truth("ext4j.img unreplayed")[path]
    assert got == want


async def test_uncommitted_transaction_is_dropped():
    """The first commit block zeroed: nothing is committed, so the scan reads the
    Filesystem as written back and its records do not say `journal`."""
    data = image("ext3j.img")
    blocks = await journal_blocks(data)
    commit = next(b for b in blocks[1:] if data[b : b + 8] == bytes.fromhex("c03b399800000002"))
    data = patched(data, commit, bytes(12))
    records = await scan(data)
    assert not any(r.journal for r in records.values())
    assert await listing(data, False) == truth("ext3j.img unreplayed")


async def test_random_journal_corruption_raises_only_deepfetch_errors():
    """Flip bytes in the log of a journal without checksums: a scan and fetches
    end, with records or with a DeepfetchError."""
    data = image("ext4j-gdt.img")
    blocks = await journal_blocks(data)
    rnd = random.Random(7)
    for _ in range(100):
        bad = bytearray(data)
        for _ in range(4):
            b = blocks[rnd.randrange(1, 24)]
            bad[b + rnd.randrange(64 if rnd.random() < 0.7 else 1024)] = rnd.randrange(256)
        try:
            container = ExtContainer(BytesSource(bytes(bad)))
            async for r in scan_ext(BytesSource(bytes(bad))):
                if r.kind == "file":
                    try:
                        await fetch(container, r.layer())
                    except DeepfetchError:
                        pass
        except DeepfetchError:
            pass


async def test_client_pointer_carries_journal():
    """A scan through the Client marks its pointers `journal`; a fetch of the same
    file by a pointer without it, through the same Client and mount cache, reads
    the unreplayed bytes."""
    reader = MemoryReader()
    reader.put(image("ext4j-64.img"), key="j.img")
    async with Client(reader) as client:
        scan_ = await client.scan("b", "j.img")
        records = {r.path: r async for r in scan_}
        pointer = scan_.pointer(records["keep.bin"])
        assert pointer.layers[-1].journal and b'"journal":true' in pointer.to_json()
        old = msgspec.structs.replace(pointer, layers=(msgspec.structs.replace(pointer.layers[-1], journal=False),))
        for p, key in ((pointer, "ext4j-64.img"), (old, "ext4j-64.img unreplayed"), (pointer, "ext4j-64.img")):
            data = await client.fetch(MemberPointer.decode(str(p)))
            assert hashlib.sha256(data).hexdigest()[:16] == truth(key)["keep.bin"][3]


# Checksums (metadata_csum and gdt_csum).


async def test_superblock_checksum_is_checked_at_mount():
    data = patched(image("ext4.img"), 1024 + 0x30, b"\x01")  # s_wtime
    with pytest.raises(CorruptData, match="superblock checksum"):
        await scan(data)
    with pytest.raises(CorruptData, match="superblock checksum"):
        await fetch_broken(data, "docs/readme.txt")


@pytest.mark.parametrize("name", ["ext4.img", "ext4j-gdt.img"])  # metadata_csum; gdt_csum only
async def test_group_descriptor_checksum_is_checked(name):
    data = image(name)
    vol = await mount_ext(BytesSource(data))
    bad = patched(data, (vol.first_data + 1) * vol.bs + 0x0C, b"\x7f")  # group 0's free block count
    with pytest.raises(CorruptData, match="group 0 descriptor checksum"):
        await scan(bad)
    first = next(r for r in (await scan(data)).values() if r.kind == "file" and r.inode <= vol.ipg)
    with pytest.raises(CorruptData, match="group 0 descriptor checksum"):
        await fetch(ExtContainer(BytesSource(bad)), msgspec.structs.replace(first.layer(), journal=False))


async def test_inode_checksum_is_checked_by_a_fetch_only():
    data = image("ext4.img")
    e = entry("ext4.img", "sizes/s70001")
    bad = patched(data, await inode_at(data, e["inode"]) + 0x08, b"\x01")  # i_atime
    records = await scan(bad)
    with pytest.raises(CorruptData, match=f"inode {e['inode']} checksum"):
        await fetch(ExtContainer(BytesSource(bad)), records["sizes/s70001"].layer())


async def test_extent_block_checksum_is_checked_by_a_fetch_only():
    """frag.bin's extent tree has depth 2: a flipped byte in its index block."""
    data = image("ext4.img")
    e = entry("ext4.img", "frag.bin")
    at = await inode_at(data, e["inode"])
    index = struct.unpack_from("<I", data, at + 0x28 + 16)[0]  # the root's first entry
    bad = patched(data, index * 1024 + 12 + 4, b"\x00")  # the first index entry's leaf block
    records = await scan(bad)
    with pytest.raises(CorruptData, match=f"extent block {index} checksum"):
        await fetch(ExtContainer(BytesSource(bad)), records["frag.bin"].layer())


async def test_third_party_metadata_csum_volume():
    """dfVFS's ext4.raw (Apache-2.0): metadata_csum seeded from the UUID, as it
    has no metadata_csum_seed. Every checksum a fetch checks passes."""
    data = image("dfvfs-ext4.raw")
    container = ExtContainer(BytesSource(data))
    files = [r for r in (await scan(data)).values() if r.kind == "file"]
    assert files
    for r in files:
        assert len(await fetch(container, r.layer())) == r.size


async def test_an_external_journal_that_needs_recovery_reads_as_written_back():
    # Review 5: s_journal_inum 0 names a journal device, which is not replayed.
    data = bytearray(image("ext3j.img"))
    struct.pack_into("<II", data, 1024 + 0xE0, 0, 0x0801)  # s_journal_inum, s_journal_dev
    records = await scan(bytes(data))
    assert records and not any(r.journal for r in records.values())
