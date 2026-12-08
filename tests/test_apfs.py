"""APFS against dfVFS's apfs.raw (tests/fixtures/apfs/make_apfs.py), whose
apfs.json is libfsapfs's reading of it, and against containers tests/apfsfix.py
writes. The written images were read once by libfsapfs and dissect.apfs outside
the suite, and every file they read the same way matched byte for byte."""

import hashlib
import json
import lzma
import random
import struct
import zlib
from pathlib import Path

import pytest

import apfsfix as F
from bytesource import BytesSource
from deepfetch import Client, detect_format
from deepfetch.filesystems.apfs import CACHE_BYTES, ApfsContainer, fletcher64, is_apfs
from deepfetch.errors import (CorruptData, DeepfetchError, EncryptedMember, InvalidArchive, MemberMismatch,
                              UnsupportedCompressionMethod)
from deepfetch.models import ApfsLayer, ApfsVolumeLayer
from deepfetch.times import unix_time
from memory import MemoryReader

FIXTURE = Path(__file__).parent / "fixtures" / "apfs"
TRUTH = json.loads((FIXTURE / "apfs.json").read_text())
TEXT = b"compressible text " * 5000  # 90,000 bytes: two 64 KiB chunks


def sample() -> bytes:
    return lzma.decompress((FIXTURE / "apfs.raw.xz").read_bytes())


async def volume_records(container: ApfsContainer, uuid: str, snapshot: int = 0) -> dict:
    vol = container.volume(ApfsVolumeLayer(volume=uuid, snapshot=snapshot))
    return {r.path: r async for r in vol.scan(chunk_size=1 << 20, concurrency=4)}


async def read(container: ApfsContainer, uuid: str, layer: ApfsLayer, start: int = 0, end: int | None = None, *,
               snapshot: int = 0, stored: bool = False) -> bytes:
    vol = container.volume(ApfsVolumeLayer(volume=uuid, snapshot=snapshot))
    source = vol.open_stored(layer) if stored else vol.open(layer)
    return b"".join([c async for c in source.read(start, layer.size if end is None else end)])


async def test_dfvfs_sample_matches_libfsapfs():
    data = sample()
    assert hashlib.sha256(data).hexdigest() == TRUTH["source_sha256"] and is_apfs(data[:512])
    c = ApfsContainer(BytesSource(data))
    vols = [v async for v in c.scan()]
    assert [(v.volume, v.name, v.encrypted) for v in vols] == [(t["uuid"], t["name"], False) for t in TRUTH["volumes"]]
    recs = await volume_records(c, vols[0].volume)
    for want in TRUTH["volumes"][0]["entries"]:
        r = recs.pop(want["path"])
        assert (r.kind, r.inode, r.size, r.created, r.link) == (
            want["kind"], want["inode"], want["size"], want["created"], want.get("link"))
        if r.kind == "file":
            assert hashlib.sha256(await read(c, vols[0].volume, r.layer())).hexdigest() == want["sha256"]
    assert not recs


def build_main(node_entries: int | None = 4) -> tuple[bytes, dict[str, bytes]]:
    """A container of four volumes: Data with a snapshot and every kind of file,
    a case-insensitive one, an encrypted one and a sealed one. Returns its bytes
    and Data's expected live file contents."""
    rnd = random.Random(1)
    img = F.ApfsImage(node_entries=node_entries)
    v = img.volume("Data", role=0x40)
    want: dict[str, bytes] = {}

    def add(path: str, data: bytes, **kw) -> None:
        v.file(path, data, **kw)
        want[path] = data if "size" not in kw else data.ljust(kw["size"], b"\0")

    v.mkdir("docs")
    v.mkdir("docs/deep")
    v.mkdir("empty")
    add("docs/a.txt", b"hello apfs\n")
    add("docs/many.bin", rnd.randbytes(5 * 4096 + 100), extent_blocks=1)
    sparse = bytearray(rnd.randbytes(8 * 4096))
    sparse[4096 : 3 * 4096] = bytes(8192)  # a hole with no extent
    sparse[6 * 4096 : 7 * 4096] = bytes(4096)  # a hole that is an extent at block 0
    add("docs/sparse.bin", bytes(sparse), holes=[(4096, 3 * 4096), (6 * 4096, 7 * 4096)], size=10 * 4096)
    add("docs/deep/private.bin", b"a stream id of its own " * 300, private_id=5000)
    add("zero", b"")
    for i in range(30):
        add(f"docs/deep/f{i:03d}", f"file {i}\n".encode() * (i + 1))
    v.symlink("docs/link", "a.txt")
    v.hardlink("docs/a.txt", "hard.txt")
    want["hard.txt"] = want["docs/a.txt"]
    v.clone("docs/many.bin", "clone.bin")
    want["clone.bin"] = want["docs/many.bin"]
    v.xattr("docs/a.txt", "user.note", b"n" * 5000, stream=True)
    v.compressed("z3", 3, 300, attr=zlib.compress(b"x" * 300))
    v.compressed("z4", 4, len(TEXT), fork=F.zlib_fork(TEXT), fork_inline=False)
    v.compressed("z4-inline", 4, 2000, fork=F.zlib_fork(b"y" * 2000))
    v.compressed("s1", 1, 5, attr=b"plain")
    v.compressed("s9", 9, 5, attr=b"\xccabcde")
    v.compressed("s10", 10, len(TEXT), fork=F.table_fork([b"\xcc" + TEXT[i : i + 65536] for i in range(0, len(TEXT), 65536)]),
                 fork_inline=False)
    v.compressed("raw7", 7, 5, attr=b"\x06abcde")  # LZVN's end marker first: stored
    v.compressed("raw8", 8, 5, fork=F.table_fork([b"\x06abcde"]))
    v.compressed("raw12", 12, 5, fork=F.table_fork([b"\xffabcde"]), fork_inline=False)
    want.update({"z3": b"x" * 300, "z4": TEXT, "z4-inline": b"y" * 2000, "s1": b"plain", "s9": b"abcde", "s10": TEXT,
                 "raw7": b"abcde", "raw8": b"abcde", "raw12": b"abcde"})
    v.compressed("dataless", 0x80000001, 1234)
    v.snapshot("first")
    add("docs/after.txt", b"written after the snapshot")
    v.remove("zero")
    del want["zero"]
    img.volume("Second", case_insensitive=True).file("Readme", b"second volume")
    img.volume("Plain keys", hashed=False).file("x", b"plain")
    img.volume("Locked", encrypted=True).file("x", b"x")
    img.volume("Sealed", role=0x1, sealed=True).file("x", b"x")
    return img.build(), want


_MAIN: dict = {}


def main_image(node_entries: int | None = 4) -> tuple[bytes, dict[str, bytes]]:
    if node_entries not in _MAIN:
        _MAIN[node_entries] = build_main(node_entries)
    return _MAIN[node_entries]


@pytest.mark.parametrize("node_entries", [4, None])
async def test_written_container_lists_and_reads_every_file(node_entries):
    data, want = main_image(node_entries)
    c = ApfsContainer(BytesSource(data))
    vols = [v async for v in c.scan()]
    assert [(v.name, v.role, v.encrypted) for v in vols] == [
        ("Data", "Data", False), ("Second", "", False), ("Plain keys", "", False), ("Locked", "", True),
        ("Sealed", "System", False)]
    recs = await volume_records(c, vols[0].volume)
    assert {p for p, r in recs.items() if r.kind == "file"} == set(want) | {"dataless"}
    assert {p for p, r in recs.items() if r.kind == "dir"} == {"docs", "docs/deep", "empty"}
    assert recs["docs/link"].kind == "link" and recs["docs/link"].link == "a.txt"
    assert recs["hard.txt"].inode == recs["docs/a.txt"].inode
    assert recs["clone.bin"].inode != recs["docs/many.bin"].inode
    a = recs["docs/a.txt"]
    assert (a.mode, a.uid, a.gid, a.flags) == (0o100644, 501, 20, 0)
    assert a.created == F.T0 + a.inode * 1000  # the writer's times: create, then mod, change, access 1 ns apart
    assert [a.btime, a.mtime, a.ctime, a.atime] == [unix_time(*divmod(a.created + i, 10**9))
                                                    for i in range(4)]
    assert recs["z4"].flags == F.UF_COMPRESSED and recs["dataless"].size == 1234
    rnd = random.Random(2)
    for path, content in want.items():
        r = recs[path]
        assert r.size == len(content), path
        assert await read(c, vols[0].volume, r.layer()) == content, path
        if len(content) > 2:
            s = rnd.randrange(len(content) - 1)
            e = rnd.randrange(s + 1, len(content) + 1)
            assert await read(c, vols[0].volume, r.layer(), s, e) == content[s:e], path
    for v, path, content in ((vols[1], "Readme", b"second volume"), (vols[2], "x", b"plain")):
        assert await read(c, v.volume, (await volume_records(c, v.volume))[path].layer()) == content


async def test_decmpfs_stored_bytes_and_dataless():
    data, _ = main_image()
    c = ApfsContainer(BytesSource(data))
    uuid = [v async for v in c.scan()][0].volume
    recs = await volume_records(c, uuid)
    # Stored: the resource fork, inline or a data stream, else the attribute.
    assert await read(c, uuid, recs["z4"].layer(), stored=True, end=1 << 30) == F.zlib_fork(TEXT)
    assert await read(c, uuid, recs["z4-inline"].layer(), stored=True, end=1 << 30) == F.zlib_fork(b"y" * 2000)
    assert await read(c, uuid, recs["s9"].layer(), stored=True, end=1 << 30) == b"fpmc\x09\0\0\0\x05" + bytes(7) + b"\xccabcde"
    assert await read(c, uuid, recs["docs/a.txt"].layer(), stored=True) == b"hello apfs\n"
    assert await read(c, uuid, recs["z4"].layer(), 65530, 65546) == TEXT[65530:65546]
    with pytest.raises(UnsupportedCompressionMethod, match="dataless"):
        await read(c, uuid, recs["dataless"].layer())


def _lzvn(data: bytes) -> bytes:
    """An LZVN stream of literals only: a small-literal opcode per 15 bytes, then
    the end-of-stream opcode and its 7 bytes of padding."""
    out = b"".join(bytes([0xE0 | len(data[i : i + 15])]) + data[i : i + 15] for i in range(0, len(data), 15))
    return out + b"\x06" + bytes(7)


def _lzfse(data: bytes) -> bytes:
    """An LZFSE stream of one uncompressed block, then the end-of-stream block."""
    return b"bvx-" + struct.pack("<I", len(data)) + data + b"bvx$"


async def test_lzvn_lzfse_and_lzbitmap_files():
    """Types 7, 8, 11 and 12 from hand-built streams, 13 and 14 from the
    LZBITMAP vectors of tests/fixtures/applelz, whose SHA-256 vectors.json holds."""
    plain = b"Apple LZ codecs in decmpfs " * 200
    vectors = Path(__file__).parent / "fixtures" / "applelz"
    zbm = (vectors / "zeros-64k.zbm").read_bytes()
    img = F.ApfsImage()
    v = img.volume("Data")
    v.compressed("t7", 7, 30, attr=_lzvn(plain[:30]))
    v.compressed("t8", 8, len(plain), fork=F.table_fork([_lzvn(plain)]), fork_inline=False)
    v.compressed("t11", 11, 30, attr=_lzfse(plain[:30]))
    v.compressed("t12", 12, len(plain), fork=F.table_fork([_lzfse(plain)]), fork_inline=False)
    v.compressed("t13", 13, 65536, attr=zbm)
    v.compressed("t14", 14, 2 * 65536, fork=F.table_fork([zbm, zbm]))
    c = ApfsContainer(BytesSource(img.build()))
    uuid = [v async for v in c.scan()][0].volume
    recs = await volume_records(c, uuid)
    for name, want in (("t7", plain[:30]), ("t8", plain), ("t11", plain[:30]), ("t12", plain),
                       ("t13", bytes(65536)), ("t14", bytes(2 * 65536))):
        assert await read(c, uuid, recs[name].layer()) == want, name


async def test_snapshots_read_older_mappings():
    data, want = main_image()
    c = ApfsContainer(BytesSource(data))
    uuid = [v async for v in c.scan()][0].volume
    live = c.volume(ApfsVolumeLayer(volume=uuid))
    snaps = [s async for s in live.snapshots()]
    assert [(s.name, s.volume, s.path) for s in snaps] == [("first", uuid, "@first")]
    assert snaps[0].created == "2023-11-14T22:13:20.123456791Z"
    old = await volume_records(c, uuid, snaps[0].snapshot)
    assert "zero" in old and "docs/after.txt" not in old
    assert await read(c, uuid, old["docs/many.bin"].layer(), snapshot=snaps[0].snapshot) == want["docs/many.bin"]
    assert await read(c, uuid, old["zero"].layer(), snapshot=snaps[0].snapshot) == b""
    with pytest.raises(MemberMismatch, match="no snapshot"):
        await volume_records(c, uuid, snaps[0].snapshot + 1)
    with pytest.raises(ValueError):
        [s async for s in c.volume(snaps[0].layer()).snapshots()]


async def test_encrypted_sealed_and_missing_volumes():
    data, _ = main_image()
    c = ApfsContainer(BytesSource(data))
    vols = {v.name: v async for v in c.scan()}
    file = ApfsLayer(inode=16, created=F.T0 + 16000, name="x", size=1)
    with pytest.raises(EncryptedMember) as e:
        await volume_records(c, vols["Locked"].volume)
    assert not e.value.password_helps
    with pytest.raises(EncryptedMember):
        await read(c, vols["Locked"].volume, file)
    with pytest.raises(InvalidArchive, match="sealed"):
        await volume_records(c, vols["Sealed"].volume)
    with pytest.raises(MemberMismatch, match="no volume"):
        await volume_records(c, "00000000-0000-0000-0000-000000000000")


async def test_a_file_that_is_not_the_layer_is_refused():
    data, _ = main_image()
    c = ApfsContainer(BytesSource(data))
    uuid = [v async for v in c.scan()][0].volume
    good = (await volume_records(c, uuid))["docs/a.txt"].layer()
    for bad in (ApfsLayer(inode=9999, created=good.created, name="gone", size=good.size),
                ApfsLayer(inode=good.inode, created=good.created + 1, name=good.name, size=good.size),
                ApfsLayer(inode=good.inode, created=good.created, name=good.name, size=good.size + 1)):
        with pytest.raises(MemberMismatch):
            await read(c, uuid, bad)


def _image(**kw) -> bytes:
    img = F.ApfsImage(**kw)
    img.volume("Data").file("a", b"a file")
    return img


async def test_checkpoints_fusion_and_checksums():
    # A newer superblock with a bad checksum is skipped; the older checkpoint,
    # whose object map is unusable, loses to the latest valid one.
    img = _image()
    img.torn = True
    c = ApfsContainer(BytesSource(img.build()))
    assert [v.name async for v in c.scan()] == ["Data"]
    with pytest.raises(InvalidArchive, match="Fusion"):
        [v async for v in ApfsContainer(BytesSource(_image(fusion=True).build())).scan()]
    data = bytearray(_image().build())
    struct.pack_into("<I", data, 104, 0x80000008)  # nx_xp_desc_blocks with its high bit: a B-tree
    data[: F.BS] = F.seal(data[: F.BS])
    with pytest.raises(InvalidArchive, match="B-tree"):
        [v async for v in ApfsContainer(BytesSource(bytes(data))).scan()]
    # One flipped byte in any metadata block fails its checksum.
    good = _image().build()
    uuid = [v async for v in ApfsContainer(BytesSource(good)).scan()][0].volume
    for b in range(13, len(good) // F.BS):
        blk = good[b * F.BS : (b + 1) * F.BS]
        if fletcher64(blk) != struct.unpack_from("<Q", blk)[0] or not blk[8:16].strip(b"\0"):
            continue  # a data block
        bad = bytearray(good)
        bad[b * F.BS + 40] ^= 1
        c = ApfsContainer(BytesSource(bytes(bad)))
        with pytest.raises((CorruptData, InvalidArchive)):
            await volume_records(c, uuid)
            [s async for s in c.volume(ApfsVolumeLayer(volume=uuid)).snapshots()]


async def test_reads_for_a_scan_and_a_warm_fetch():
    """A scan reads each tree a level at a time in merged reads, and a fetch on a
    warm mount reads one file-system leaf, then the file's one run of data."""
    img = F.ApfsImage(node_entries=8)
    v = img.volume("Data")
    for i in range(400):
        v.file(f"f{i:03d}", f"file {i}".encode())
    src = BytesSource(img.build())
    c = ApfsContainer(src)
    uuid = [v async for v in c.scan()][0].volume
    mount = len(src.reads)
    recs = await volume_records(c, uuid)
    scan = len(src.reads) - mount
    assert len(recs) == 400 and scan <= 8  # 3 object-map levels and 4 file-system levels
    assert 0 < c.nbytes <= CACHE_BYTES
    for name in ("f000", "f123", "f399"):
        before = len(src.reads)
        assert await read(c, uuid, recs[name].layer()) == f"file {int(name[1:])}".encode()
        assert len(src.reads) - before == 2  # the leaf, then the data
    before = len(src.reads)
    assert await read(c, uuid, recs["f007"].layer(), 0, 0) == b""
    assert len(src.reads) - before == 1  # an empty read still checks the inode


async def test_hostile_metadata_raises_only_deepfetch_errors():
    """Flip bytes in metadata blocks, half the time with the checksum fixed so
    the parsing behind it runs: a scan and fetches end, with records or with a
    DeepfetchError."""
    data, _ = main_image()
    meta = [b for b in range(len(data) // F.BS) if data[b * F.BS + 8 : b * F.BS + 16].strip(b"\0")
            and fletcher64(data[b * F.BS : (b + 1) * F.BS]) == struct.unpack_from("<Q", data, b * F.BS)[0]]
    rnd = random.Random(7)
    for case in range(150):
        bad = bytearray(data)
        for _ in range(rnd.choice((1, 2, 4))):
            b = rnd.choice(meta)
            at = b * F.BS + rnd.randrange(32, F.BS)
            bad[at] = rnd.choice((0, 0xFF, rnd.randrange(256), bad[at] ^ 1 << rnd.randrange(8)))
            if case % 2:
                blk = bytearray(bad[b * F.BS : (b + 1) * F.BS])
                bad[b * F.BS : (b + 1) * F.BS] = F.seal(blk)
        c = ApfsContainer(BytesSource(bytes(bad)))
        try:
            vols = [v async for v in c.scan()]
        except DeepfetchError:
            continue
        for v in vols:
            try:
                for r in (await volume_records(c, v.volume)).values():
                    if r.kind == "file" and r.size < 1 << 20:
                        try:
                            await read(c, v.volume, r.layer())
                        except DeepfetchError:
                            pass
            except DeepfetchError:
                pass


async def test_client_scans_walks_and_fetches():
    data, want = main_image(None)
    reader = MemoryReader()
    reader.put(data, key="mac.img")
    async with Client(reader) as client:
        scan = await client.scan("b", "mac.img")
        vols = {r.name: r async for r in scan}
        assert scan.header.container_type == "apfsvol" and len(vols) == 5
        inner = await client.scan_member(scan.pointer(vols["Data"]))
        files = {r.path: r async for r in inner}
        pointer = inner.pointer(files["docs/many.bin"])
        assert [type(layer).__name__ for layer in pointer.layers] == ["ApfsVolumeLayer", "ApfsLayer"]
        assert await client.fetch(pointer) == want["docs/many.bin"]
        assert await client.fetch(inner.pointer(files["z4"])) == TEXT
        # Review 1: a raw fetch returns the whole stored form, longer than the decoded size.
        assert await client.fetch(inner.pointer(files["z4"]), raw=True) == F.zlib_fork(TEXT)
        assert await client.fetch(inner.pointer(files["s9"]), raw=True) == (
            b"fpmc\x09\0\0\0\x05" + bytes(7) + b"\xccabcde")
        assert await client.fetch(inner.pointer(files["docs/many.bin"]), raw=True) == want["docs/many.bin"]
        # Review 2: volumes live in their container's mount, so the mount cache holds
        # only the container, which counts the node cache every volume shares.
        other = await client.scan_member(scan.pointer(next(v for n, v in vols.items() if n not in ("Data", "Locked"))))
        async for r in other:
            if r.kind == "file":
                await client.fetch(other.pointer(r))
        assert [type(c).__name__ for c in client._mounted.values()] == ["ApfsContainer"]
        walked = {p: r async for p, r, _ in client.walk("b", "mac.img", snapshots=True, nested=False)}
        assert "Data/docs/after.txt" in walked and "Data/@first/zero" in walked
        assert "Data/@first/docs/after.txt" not in walked and "Locked" in walked and "Locked/x" not in walked
        snap = walked["Data/@first"]
        assert snap.kind == "container" and snap.snapshot > 0
        layer = pointer.layers[-1]
        moved = pointer.__class__.of(pointer.source, (*pointer.layers[:-1], ApfsLayer(
            inode=layer.inode, created=layer.created + 1, name=layer.name, size=layer.size)), pointer.series)
        with pytest.raises(MemberMismatch):
            await client.fetch(moved)


async def test_a_container_whose_checksum_looks_like_gzip_is_still_apfs():
    """Review 3: block 0 starts with its checksum, which once in 65,536 containers
    starts 1f 8b. NXSB at byte 32 decides before the gzip magic does."""
    img = F.ApfsImage()
    img.volume("Data").file("a.txt", b"hello")
    data = bytearray(img.build())
    struct.pack_into("<I", data, 4000, 61066)  # padding past nx_superblock_t, found by search
    struct.pack_into("<Q", data, 0, fletcher64(bytes(data[:4096])))
    assert data[:2] == b"\x1f\x8b"
    assert detect_format(bytes(data[:2048])) == "apfs"
    reader = MemoryReader()
    reader.put(bytes(data), key="m.img")
    async with Client(reader) as client:
        scan = await client.scan("b", "m.img")
        assert [r.name async for r in scan] == ["Data"]


def test_times_before_1970_read_as_signed():
    """Review 6: macOS stores 1960-01-01 as a negative nanosecond count."""
    from deepfetch.filesystems.apfs import _ns

    assert _ns((-315619200 * 10**9 + 5) % (1 << 64)) == unix_time(-315619200, 5)
    assert _ns(10**9) == unix_time(1, 0)
