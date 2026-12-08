"""HfsContainer against dfVFS's hfsplus.raw, listed by libfshfs
(tests/fixtures/hfs/make_hfs.py), and against volumes tests/hfsfix.py writes. The
built volumes were each checked once against libfshfs, byte for byte."""

import functools
import hashlib
import json
import lzma
import random
import struct
import uuid
import zlib
from pathlib import Path

import msgspec
import pytest

from deepfetch import Client, DeepfetchError, MemberPointer
from deepfetch.errors import CorruptData, InvalidArchive, MemberMismatch, UnsupportedCompressionMethod
from deepfetch.filesystems.hfs import HfsContainer, is_hfs, mount_hfs
from deepfetch.models import HfsLayer
from deepfetch.times import hfs_time

from bytesource import BytesSource
from hfsfix import PRIVATE, PRIVATE_DIRS, S_IFDIR, Volume, decmpfs_header
from memory import MemoryReader

FIXTURE = Path(__file__).parent / "fixtures" / "hfs"
TRUTH = json.loads((FIXTURE / "hfsplus.json").read_text(encoding="utf-8"))
SHOWN_PRIVATE = PRIVATE.replace("\0", "␀")
TEXT = b"".join(b"line %d of a compressed file\n" % i for i in range(9000))


@functools.cache
def dfvfs() -> bytes:
    return lzma.decompress((FIXTURE / "hfsplus.raw.xz").read_bytes())


def rnd_bytes(n: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(n)


@functools.cache
def rich(hfsx: bool = False) -> tuple[bytes, dict[str, bytes]]:
    """A volume of every case, and the bytes each file path should read."""
    v = Volume(hfsx=hfsx, catalog_frags=10, stale=True)
    want = {}

    def add(path, data, make):
        make()
        want[path] = data

    v.mkdir("docs")
    add("docs/readme.txt", b"read me\n", lambda: v.file("docs/readme.txt", b"read me\n", owner_flags=0x01,
                                                       admin_flags=0x02))
    big = rnd_bytes(20 * 4096 + 123, 1)
    add("frag.bin", big, lambda: v.file("frag.bin", big, frags=20))
    add("empty.txt", b"", lambda: v.file("empty.txt"))
    v.symlink("docs/link", "../frag.bin")
    v.fifo("pipe")
    v.mkdir("many")
    for i in range(400):
        p = f"many/{i:04d}_{'n' * 100}.txt"  # long keys make a 3-level catalog
        add(p, b"file %d\n" % i, functools.partial(v.file, p, b"file %d\n" % i))
    inode = v.hardlink(["docs/h1.txt", "many/h2.txt"], b"shared bytes\n")
    want["docs/h1.txt"] = want["many/h2.txt"] = want[f"{SHOWN_PRIVATE}/{inode.name}"] = b"shared bytes\n"
    inner = v.dirlink(["docs/dlink"])
    add(f"{inner}/inside.txt", b"in a linked folder\n", lambda: v.file(f"{inner}/inside.txt", b"in a linked folder\n"))
    cases = [("z3.txt", TEXT[:3000], 3, {}), ("z4.txt", TEXT, 4, {"frags": 10}),
             ("z4rand.bin", rnd_bytes(70000, 2), 4, {}), ("z9.txt", TEXT[:2000], 9, {}),
             ("z10.bin", TEXT[:150000], 10, {}), ("z7.txt", TEXT[:1000], 7, {}), ("z8.txt", TEXT[:140000], 8, {}),
             ("zfork.bin", rnd_bytes(40000, 3), 3, {"attr_frags": 10})]
    for path, data, ctype, kw in cases:
        add(path, data, functools.partial(v.compressed, path, data, ctype, **kw))
    v.compressed("dataless", b"", 0, value=decmpfs_header(0x80000001, 5000))
    if hfsx:
        add("docs/README.txt", b"upper\n", lambda: v.file("docs/README.txt", b"upper\n"))
    v.file("slash", b"slash").name = "a/b"  # stored with a slash, which macOS shows as a colon
    want["a:b"] = b"slash"
    return v.build(), want


@functools.cache
def small() -> bytes:
    """512-byte blocks and nodes: a catalog of 12 extents whose leaves lie past the
    header node's map record, and forks of up to 11 extents."""
    v = Volume(bs=512, catalog_node=512, extents_node=512, attributes_node=512, catalog_first=2100,
               catalog_frags=12)
    v.mkdir("d")
    for i in range(60):
        v.file(f"d/f{i:03d}", bytes([i]) * (40 * i), frags=1 + i % 11)
    v.compressed("d/z4", b"abc" * 50000, 4, frags=12)
    return v.build()


async def scan(data: bytes, **kw) -> dict:
    return {r.path: r async for r in HfsContainer(BytesSource(data)).scan(**kw)}


async def fetch(container: HfsContainer, layer: HfsLayer, start: int = 0, end: int = 1 << 62, stored=False) -> bytes:
    src = container.open_stored(layer) if stored else container.open(layer)
    return b"".join([c async for c in src.read(start, end)])


async def test_dfvfs_sample_matches_libfshfs():
    got = await scan(dfvfs())
    want = {e["path"]: e for e in TRUTH["entries"]}
    assert set(got) == set(want)
    container = HfsContainer(BytesSource(dfvfs()))
    for path, e in want.items():
        r = got[path]
        assert (r.kind, r.size, r.link) == (e["kind"], e["size"], e.get("link")), path
        if r.kind == "file":
            assert hashlib.sha256(await fetch(container, r.layer())).hexdigest() == e["sha256"], path
    r = got["a_directory/a_file"]
    assert (r.mode, r.uid, r.gid, r.mtime) == (0o100644, 501, 20, "2022-01-14T07:19:42Z")


@pytest.mark.parametrize("hfsx", [False, True])
async def test_built_volume_reads_back(hfsx):
    data, want = rich(hfsx)
    got = await scan(data, chunk_size=64 << 10)
    container = HfsContainer(BytesSource(data))
    for path, body in want.items():
        r = got[path]
        assert (r.kind, r.size) == ("file", len(body)), path
        assert await fetch(container, r.layer()) == body, path
    assert "ghost" not in got  # a stale leaf in a free node
    assert got["docs/link"].kind == "link" and got["docs/link"].link == "../frag.bin"
    assert await fetch(container, got["docs/link"].layer()) == b"../frag.bin"
    assert got["pipe"].kind == "other" and got["docs"].kind == "dir" and got["docs"].size == 0
    assert got["a:b"].name == "a:b"
    assert ("docs/README.txt" in got) == hfsx
    vol = await container.volume()
    assert vol.catalog.depth >= 3 and len(vol.catalog.ext.runs) == 10
    readme = got["docs/readme.txt"]
    assert readme.flags == 0x01 | 0x02 << 16  # owner flags, then admin flags in bits 16-23
    assert (readme.mode, readme.uid, readme.gid) == (0o100644, 501, 20)
    assert readme.btime == hfs_time(readme.created) and readme.mtime == hfs_time(readme.created + 1)
    assert (readme.ctime, readme.atime) == (hfs_time(readme.created + 2), hfs_time(readme.created + 3))


async def test_hard_links_name_their_inode_file():
    data, _ = rich()
    got = await scan(data)
    inode = next(r for p, r in got.items() if p.startswith(f"{SHOWN_PRIVATE}/iNode"))
    for path in ("docs/h1.txt", "many/h2.txt"):
        r = got[path]
        assert (r.node, r.cnid, r.created, r.name, r.size) == (inode.node, inode.cnid, inode.created, inode.name,
                                                                inode.size)
    dlink = got["docs/dlink"]
    inner = got[PRIVATE_DIRS + "/" + dlink.name]
    assert dlink.kind == "dir" and dlink.cnid == inner.cnid and inner.mode == S_IFDIR | 0o755


async def test_decmpfs_ranges_stored_and_dataless():
    data, want = rich()
    got = await scan(data)
    container = HfsContainer(BytesSource(data))
    rnd = random.Random(4)
    for path in ("z4.txt", "z10.bin", "z8.txt", "z4rand.bin"):
        layer, whole = got[path].layer(), want[path]
        for _ in range(15):
            a = rnd.randrange(len(whole))
            b = min(len(whole), a + rnd.choice([1, 1000, 65536, 70000]))
            assert await fetch(container, layer, a, b) == whole[a:b], path
    rsrc = await fetch(container, got["z4.txt"].layer(), stored=True)
    assert rsrc[:4] == b"\0\0\1\0" and zlib.decompress(rsrc[0x104 + 4 + 8 * 5 :])[:20] == TEXT[:20]
    z3 = await fetch(container, got["z3.txt"].layer(), stored=True)
    assert z3[:16] == decmpfs_header(3, 3000)  # an attribute type's stored bytes are its attribute
    assert await fetch(container, got["docs/readme.txt"].layer(), stored=True) == b"read me\n"
    assert got["dataless"].size == 5000
    with pytest.raises(UnsupportedCompressionMethod):
        await fetch(container, got["dataless"].layer())



async def test_a_large_all_zeros_file_reads():
    """Review 4: type 5 holds no bytes and streams zeros, so the attribute size cap
    does not apply to it, as on APFS."""
    v = Volume()
    v.compressed("zeros5", b"", 5, value=decmpfs_header(5, 100 << 20))
    data = v.build()
    got = await scan(data)
    assert got["zeros5"].size == 100 << 20
    container = HfsContainer(BytesSource(data))
    assert await fetch(container, got["zeros5"].layer(), (100 << 20) - 16) == bytes(16)


async def test_small_nodes_map_node_and_overflow_extents():
    data = small()
    got = await scan(data, chunk_size=4096)
    container = HfsContainer(BytesSource(data))
    vol = await container.volume()
    assert vol.catalog.first_leaf >= 2100 and len(vol.catalog.ext.runs) == 12
    for i in range(60):
        assert await fetch(container, got[f"d/f{i:03d}"].layer()) == bytes([i]) * (40 * i)
    assert await fetch(container, got["d/z4"].layer()) == b"abc" * 50000


async def test_wrong_target_checks():
    data, _ = rich()
    got = await scan(data)
    container = HfsContainer(BytesSource(data))
    layer = got["docs/readme.txt"].layer()
    assert await fetch(container, layer) == b"read me\n"
    for change, match in (({"created": layer.created + 1}, "created"), ({"name": "other"}, "created"),
                          ({"size": 9}, "holds 8 bytes"), ({"cnid": 99999}, "no record"),
                          ({"node": got["many/h2.txt"].node + 1000}, "no record")):
        with pytest.raises(MemberMismatch, match=match):
            await fetch(container, msgspec.structs.replace(layer, **change))
    vol = await container.volume()
    free = [n for n in range(1, vol.catalog.total) if not await vol.catalog.in_use(n)][-1]
    with pytest.raises(MemberMismatch):  # the stale leaf's ghost record is never read
        await fetch(container, HfsLayer(node=free, cnid=9999, created=1, name="ghost", size=0))


async def test_reads_per_scan_and_warm_fetch():
    data, _ = rich()
    src = BytesSource(data)
    container = HfsContainer(src)
    got = {r.path: r async for r in container.scan(chunk_size=1 << 20)}
    # Volume header, the three B-tree header nodes, the catalog's leaves in one read
    # per extent (10), the attributes leaves, one symlink target and one 16-byte
    # read of a fork-held decmpfs attribute.
    assert len(src.reads) <= 20, src.reads
    assert 0 < container.nbytes <= 64 << 10
    # The catalog node, then one read per run. frag.bin's 20 extents cost one extents
    # overflow leaf; z3.txt's attribute costs one attributes leaf.
    for path, reads in (("docs/readme.txt", 2), ("empty.txt", 1), ("z3.txt", 2), ("frag.bin", 1 + 1 + 20)):
        before = len(src.reads)
        await fetch(container, got[path].layer())
        assert len(src.reads) - before == reads, path


def test_is_hfs_and_times():
    assert is_hfs(b"H+\0\4") and is_hfs(b"HX\0\5")
    assert not is_hfs(b"H+\0\5") and not is_hfs(b"BD\0\0")
    assert hfs_time(0) is None
    assert hfs_time(2082844800) == "1970-01-01T00:00:00Z"


@pytest.mark.parametrize("patch, error", [
    ((1024, b"BD"), InvalidArchive),  # classic HFS, or an HFS wrapper
    ((1024 + 40, struct.pack(">I", 1000)), InvalidArchive),  # a block size that is not a power of 2
])
async def test_volume_header_checks(patch, error):
    data = bytearray(rich()[0])
    at, value = patch
    data[at : at + len(value)] = value
    with pytest.raises(error):
        await mount_hfs(BytesSource(bytes(data)))


def gpt_disk(volume: bytes) -> bytes:
    """A GPT disk with `volume` as its one partition, of type Apple HFS+."""
    first = 2048
    entry = (uuid.UUID("48465300-0000-11AA-AA11-00306543ECAC").bytes_le + uuid.uuid4().bytes_le
             + struct.pack("<QQQ", first, first + len(volume) // 512 - 1, 0) + "data".encode("utf-16-le").ljust(72, b"\0"))
    array = entry.ljust(128 * 128, b"\0")
    head = bytearray(struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, 1, 0, 34, first - 1,
                                 uuid.uuid4().bytes_le, 2, 128, 128, zlib.crc32(array)))
    struct.pack_into("<I", head, 16, zlib.crc32(bytes(head)))
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, b"", 0xEE, b"", 1, 0xFFFFFFFF)
    mbr[510:] = b"\x55\xaa"
    return bytes(mbr) + bytes(head).ljust(512, b"\0") + array + bytes((first - 34) * 512) + volume


async def test_client_raw_and_gpt():
    """A raw volume and a GPT disk holding it: scanned, then fetched by a fresh
    worker from the pointer. A pointer with an edited `created` is refused."""
    data, want = rich()
    reader = MemoryReader(chunk=1 << 20)
    reader.put(data, key="vol.dd")
    reader.put(gpt_disk(data), key="disk.dd")
    pointers = {}
    async with Client(reader) as client:
        s = await client.scan("b", "vol.dd")
        assert s.header.container_type == "hfs"
        pointers["vol"] = {r.path: str(s.pointer(r)) async for r in s}
        s = await client.scan("b", "disk.dd")
        (part,) = [r async for r in s]
        inner = await client.scan_member(s.pointer(part))
        assert inner.header.container_type == "hfs" and len(inner.header.prefix) == 1
        pointers["disk"] = {r.path: str(inner.pointer(r)) async for r in inner}
    async with Client(reader) as client:
        for paths in pointers.values():
            for path in ("docs/readme.txt", "z4.txt", "many/h2.txt"):
                assert await client.fetch(MemberPointer.decode(paths[path])) == want[path]
        p = MemberPointer.decode(pointers["vol"]["docs/readme.txt"])
        bad = msgspec.structs.replace(p, layers=(msgspec.structs.replace(p.layers[-1], created=1),))
        with pytest.raises(MemberMismatch):
            await client.fetch(bad)


async def test_random_corruption_raises_only_deepfetch_errors():
    """Flip bytes in the volume header and B-tree files of a small volume: a scan
    and fetches end, with records or with a DeepfetchError."""
    data = small()
    vh = data[1024:1536]
    regions = [(1024, 1536)]
    for off in (0xC0, 0x110, 0x160):
        for i in range(8):
            s, c = struct.unpack_from(">II", vh, off + 16 + 8 * i)
            if c:
                regions.append((s * 512, (s + c) * 512))
    rnd = random.Random(5)
    for _ in range(150):
        bad = bytearray(data)
        for _ in range(rnd.choice((1, 4, 8))):
            a, b = rnd.choice(regions)
            bad[rnd.randrange(a, b)] = rnd.randrange(256)
        container = HfsContainer(BytesSource(bytes(bad)))
        try:
            async for r in container.scan(chunk_size=8192):
                if r.kind == "file":
                    try:
                        await fetch(container, r.layer())
                    except DeepfetchError:
                        pass
        except DeepfetchError:
            pass
