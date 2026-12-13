"""scan_ntfs and NtfsContainer against a real NTFS image built by mkntfs and
ntfs-3g (tests/fixtures/ntfs/make_ntfs.sh). ntfs.json is the listing the mount
reported: paths, kinds, sizes, mtimes, record numbers and SHA-256 of each file."""

import asyncio
import gzip
import hashlib
import json
import random
from datetime import datetime, timezone
from pathlib import Path

import pytest

from deepfetch.errors import CorruptData, MemberMismatch
from deepfetch.models import NtfsLayer
from deepfetch.filesystems.ntfs import NtfsContainer, mount_ntfs, scan_ntfs
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "ntfs"
IMAGE = gzip.decompress((FIXTURE / "ntfs.img.gz").read_bytes())
TRUTH = json.loads((FIXTURE / "ntfs.json").read_text())
ENTRIES = {e["path"]: e for e in TRUTH["entries"]}


async def scan(src=None, **kw) -> dict[str, object]:
    return {r.path: r async for r in scan_ntfs(src or BytesSource(IMAGE), **kw)}


async def fetch(container: NtfsContainer, layer: NtfsLayer, start=0, end=1 << 62, stored=False) -> bytes:
    f = container.open_stored(layer) if stored else container.open(layer)
    return b"".join([c async for c in f.read(start, end)])


def layer_of(path: str, seq: int = 1) -> NtfsLayer:
    e = ENTRIES[path]
    return NtfsLayer(record=e["record"], seq=seq, name=path.rsplit("/", 1)[-1], size=e["size"])


async def test_scan_matches_mount_listing():
    got = {p: r for p, r in (await scan(chunk_size=64 << 10)).items() if not r.stream}
    # One record per name: a hard-linked file under each of its names.
    assert sorted(got) == sorted(e["path"] for e in TRUTH["entries"])
    for path, r in got.items():
        e = ENTRIES[path]
        assert e["record"] == r.record
        assert (r.kind, r.size, r.name) == (e["kind"], e["size"], path.rsplit("/", 1)[-1])
        utc = datetime.fromtimestamp(e["mtime"], timezone.utc).replace(tzinfo=None)
        assert r.mtime[:19] == utc.isoformat() and r.mtime.endswith("Z")
    assert got["a/b/c/d/deep.txt"].kind == "file"
    assert got["link"].kind == "link"
    for name in TRUTH["deleted"]:
        assert name not in got


async def test_every_file_matches_its_hash():
    container = NtfsContainer(BytesSource(IMAGE))
    for r in (await scan()).values():
        if r.kind != "file" or r.stream or r.path.startswith("comp/"):
            continue
        data = await fetch(container, r.layer())
        assert hashlib.sha256(data).hexdigest() == ENTRIES[r.path]["sha256"], r.path


@pytest.mark.parametrize("path", ["frag.bin", "a/other.bin", "sparse.bin"])
async def test_random_ranges(path):
    container = NtfsContainer(BytesSource(IMAGE))
    layer = layer_of(path)
    whole = await fetch(container, layer)
    assert hashlib.sha256(whole).hexdigest() == ENTRIES[path]["sha256"]
    rnd = random.Random(path)
    for _ in range(40):
        a = rnd.randrange(layer.size)
        b = min(layer.size, a + rnd.choice([1, 100, 4095, 4096, 4097, 70000]))
        assert await fetch(container, layer, a, b) == whole[a:b]


async def test_fragmented_file_and_mft_have_many_runs():
    vol = await mount_ntfs(BytesSource(IMAGE))
    assert len(vol.mft_runs) > 1
    rec = await vol.record(ENTRIES["frag.bin"]["record"])
    runs = [r for a in rec.attrs if a.type == 0x80 for r in a.runs]
    assert len(runs) > 10


async def test_resident_file():
    container = NtfsContainer(BytesSource(IMAGE))
    assert await fetch(container, layer_of("small.txt")) == b"tiny resident file\n"
    assert await fetch(container, layer_of("small.txt"), 5, 13) == b"resident"


async def test_named_stream_is_listed_and_fetched():
    """ads.txt has the named stream `secret`, which ntfs-3g wrote from a user.* xattr."""
    got = await scan()
    ads, secret = got["ads.txt"], got["ads.txt:secret"]
    assert (secret.kind, secret.record, secret.name, secret.stream, secret.size) == (
        "file", ads.record, "ads.txt", "secret", 18)
    assert [p for p, r in got.items() if r.stream] == ["ads.txt:secret"]
    container = NtfsContainer(BytesSource(IMAGE))
    assert await fetch(container, secret.layer()) == b"named stream bytes"
    assert await fetch(container, secret.layer(), 6, 12) == b"stream"
    assert await fetch(container, ads.layer()) == b"main stream\n"
    with pytest.raises(MemberMismatch, match="no stream"):
        await fetch(container, NtfsLayer(record=ads.record, seq=ads.seq, name="ads.txt", size=18, stream="other"))


async def test_wrong_seq_or_name_raises():
    container = NtfsContainer(BytesSource(IMAGE))
    with pytest.raises(MemberMismatch):
        await fetch(container, layer_of("small.txt", seq=2))
    layer = layer_of("small.txt")
    with pytest.raises(MemberMismatch):
        await fetch(container, NtfsLayer(record=layer.record, seq=1, name="other.txt", size=layer.size))


async def test_compressed_file_decodes_by_unit():
    """comp/packed.txt is LZNT1-compressed by ntfs-3g. Any range decodes to the same
    bytes as the whole file, reading only the compression units it covers."""
    src = BytesSource(IMAGE)
    container = NtfsContainer(src)
    layer = layer_of("comp/packed.txt")
    whole = await fetch(container, layer)
    assert hashlib.sha256(whole).hexdigest() == ENTRIES["comp/packed.txt"]["sha256"]
    rng = random.Random(3)
    for _ in range(40):
        s = rng.randrange(layer.size)
        e = rng.randrange(s, layer.size + 1)
        assert await fetch(container, layer, s, e) == whole[s:e]
    unit = (await container.volume()).cluster << 4
    before = len(src.reads)
    assert await fetch(container, layer, unit + 10, unit + 20) == whole[unit + 10 : unit + 20]
    assert len(src.reads) - before == 2  # the MFT record, then one unit's stored clusters
    stored = await fetch(container, layer, stored=True)
    assert len(stored) == layer.size and stored != whole


def _chunk(body: bytes, compressed: bool = True) -> bytes:
    return ((0xB000 if compressed else 0x3000) | len(body) - 1).to_bytes(2, "little") + body


def test_lznt1_literals_and_back_references():
    from deepfetch.filesystems.ntfs import lznt1_decompress

    # Flags 0b1000: three literals, then a back reference 3 bytes back, 10 long.
    first = _chunk(bytes([0b1000]) + b"abc" + ((3 - 1) << 12 | 10 - 3).to_bytes(2, "little"))
    # 20 literals, then at position 20 the split is 11 bits of length: 20 back, 5 long.
    lit = bytes(range(65, 85))
    second = _chunk(b"\0" + lit[:8] + b"\0" + lit[8:16] + bytes([0b10000]) + lit[16:]
                    + ((20 - 1) << 11 | 5 - 3).to_bytes(2, "little"))
    third = _chunk(bytes(range(256)) * 16, compressed=False)
    out = lznt1_decompress(first + second + third + b"\0\0", 1 << 16)
    assert out[:13] == b"abcabcabcabca" and out[13:4096] == bytes(4083)  # short chunks are zero-filled
    assert out[4096:4121] == lit + lit[:5]
    assert out[8192:] == bytes(range(256)) * 16


@pytest.mark.parametrize("stream, limit, match", [
    (_chunk(b"\x01" + (5).to_bytes(2, "little")), 8192, "outside"),   # a back reference before any output
    (_chunk(b"\x00abc")[:4], 8192, "past"),                            # the chunk runs past the unit
    (_chunk(b"x" * 100, compressed=False), 8192, "stored chunk"),      # a stored chunk must be 4 KiB
    (_chunk(bytes(4096), compressed=False), 1024, "decodes past"),     # more than a small unit holds
])
def test_lznt1_hostile_streams_raise(stream, limit, match):
    from deepfetch.filesystems.ntfs import lznt1_decompress

    with pytest.raises(CorruptData, match=match):
        lznt1_decompress(stream, limit)


async def test_compressed_units_stored_sparse_and_lznt1():
    """A file of three 8 KiB units: LZNT1 in one stored cluster, then two stored
    clusters of plain data, then a sparse unit, and a short last unit."""
    from ntfsfix import CL, MFT_LCN, RS, filename, nonres, record, runs, volume

    unit0 = (b"abc" * 1366)[:4096] + b"xyz" + bytes(4093)
    lz = _chunk(bytes([0b1000]) + b"abc" + ((3 - 1) << 12 | 4093 - 3).to_bytes(2, "little")) + _chunk(b"\0xyz")
    plain1 = bytes(random.Random(1).randbytes(2 * CL))
    size = 3 * 2 * CL - 100
    want = unit0 + plain1 + bytes(2 * CL - 100)
    data = nonres(0x80, runs([(1, 20), (1, None), (2, 2), (2, None)]), size, flags=0x0001, cunit=1)
    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    img = volume([mft] + [bytes(RS)] * 23 + [record([filename(5, 5, "f.bin"), data])])
    img[20 * CL : 20 * CL + len(lz)] = lz
    img[22 * CL : 24 * CL] = plain1
    container = NtfsContainer(BytesSource(bytes(img)))
    layer = NtfsLayer(record=24, seq=1, name="f.bin", size=size)
    assert await fetch(container, layer) == want
    for s, e in [(0, 5), (4090, 4100), (8190, 8200), (2 * CL, 4 * CL), (5 * CL, size), (100, size - 100)]:
        assert await fetch(container, layer, s, e) == want[s:e]


async def test_corrupted_fixup_raises():
    vol = await mount_ntfs(BytesSource(IMAGE))
    record = ENTRIES["small.txt"]["record"]
    run = vol.mft_runs[0]
    assert record * vol.rsize < run.length * vol.cluster
    at = run.lcn * vol.cluster + record * vol.rsize + 510  # end of the record's first sector
    bad = bytearray(IMAGE)
    bad[at] ^= 0xFF
    with pytest.raises(CorruptData):
        await fetch(NtfsContainer(BytesSource(bytes(bad))), layer_of("small.txt"))


async def test_reads_are_bounded():
    src = BytesSource(IMAGE)
    await scan(src, chunk_size=64 << 10)
    assert max(e - s for s, e in src.reads) <= 64 << 10

    src = BytesSource(IMAGE)
    container = NtfsContainer(src)
    await fetch(container, layer_of("docs/readme.txt"))  # mounts
    for path in ("hard1.bin", "small.txt", "sizes_4096.bin"):
        before = len(src.reads)
        await fetch(container, layer_of(path))
        assert len(src.reads) - before <= 2, path


async def test_client_scans_and_fetches_an_ntfs_image():
    """End to end through Client: a raw NTFS image in storage, detected and fetched."""
    import gzip as _gzip
    import hashlib
    import json
    import pathlib

    from deepfetch import Client
    from memory import MemoryReader

    here = pathlib.Path(__file__).parent / "fixtures" / "ntfs"
    reader = MemoryReader(chunk=1 << 20)
    reader.put(_gzip.decompress((here / "ntfs.img.gz").read_bytes()), key="vol.dd")
    expected = {e["path"]: e for e in json.loads((here / "ntfs.json").read_text())["entries"] if e["kind"] == "file"}
    async with Client(reader) as client:
        scan = await client.scan("b", "vol.dd")
        assert scan.header.container_type == "ntfs"
        records = {r.path: r async for r in scan}
        for path in ("small.txt", "frag.bin", "a/b/c/d/deep.txt"):
            data = await client.fetch(scan.pointer(records[path]))
            assert hashlib.sha256(data).hexdigest() == expected[path]["sha256"]


async def test_name_with_a_lone_surrogate_fits_in_a_pointer():
    """Windows allows unpaired UTF-16 surrogates in names. They decode with
    backslashreplace, so the pointer encodes and the fetch's name check agrees."""
    import struct

    from ntfsfix import CL, MFT_LCN, RS, nonres, record, resident, runs, volume

    from deepfetch import MemberPointer

    name = "a\ud800b.txt".encode("utf-16-le", "surrogatepass")
    fn = bytearray(0x42) + name
    struct.pack_into("<Q", fn, 0, 5 | 5 << 48)
    fn[0x40], fn[0x41] = len(name) // 2, 1
    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    img = volume([mft] + [bytes(RS)] * 23 + [record([resident(0x30, bytes(fn)), resident(0x80, b"hello")])])
    records = await scan(BytesSource(bytes(img)))
    (path,) = records
    assert path == r"a\x00\xd8b.txt"
    layer = records[path].layer()
    assert MemberPointer.decode(str(MemberPointer.of((), (layer,)))).layers[0] == layer
    assert await fetch(NtfsContainer(BytesSource(bytes(img))), layer) == b"hello"


async def test_scattered_reads_overlap_and_close_in_file_order():
    from deepfetch.filesystems import ntfs

    unit = 4096
    ready = asyncio.Event()
    blocked = asyncio.Event()
    pending = set()

    class Scattered(BytesSource):
        async def read(self, start, end, **kw):
            if start == 128 * unit + 3:
                await asyncio.wait_for(ready.wait(), 1)
            elif start == 0:
                ready.set()
            else:
                pending.add(start)
                blocked.set()
                try:
                    await asyncio.sleep(10)
                finally:
                    pending.remove(start)
            yield self.data[start:end]

    src = Scattered(b"a" * unit + bytes(127 * unit) + b"b" * unit)
    vol = ntfs._Volume(src, unit, 1024, [], 0)
    runs = [ntfs.Run(i, 1, off) for i, off in enumerate([128, 0, 32, 64])]
    stream = vol.read_mapped(runs, 3, 4 * unit)
    try:
        assert await anext(stream) == b"b" * (unit - 3)
        assert await anext(stream) == b"a" * unit
        await asyncio.wait_for(blocked.wait(), 1)
        assert pending
    finally:
        await stream.aclose()
    assert not pending


async def test_scattered_short_read_preserves_prior_bytes():
    from deepfetch.errors import ShortRead
    from deepfetch.filesystems import ntfs

    src = BytesSource(b"a" * 4096)
    src.size = 128 * 4096
    vol = ntfs._Volume(src, 4096, 1024, [], 0)
    runs = [ntfs.Run(i, 1, i * 32) for i in range(4)]
    stream = vol.read_mapped(runs, 0, 16384)
    assert await anext(stream) == b"a" * 4096
    with pytest.raises(ShortRead):
        await anext(stream)


async def test_failed_stretch_closes_other_reads():
    from deepfetch.filesystems.ntfs import _read_stretches

    started = asyncio.Event()
    closed = asyncio.Event()

    class Fragmented(BytesSource):
        async def read(self, start, end, **kw):
            if start == 0:
                await started.wait()
                raise OSError("read failed")
            started.set()
            try:
                await asyncio.sleep(10)
                yield b"x"
            finally:
                closed.set()

    with pytest.raises(OSError, match="read failed"):
        await _read_stretches(Fragmented(bytes(1 << 20)), [(0, 1), (128 << 10, 1)])
    assert closed.is_set()


async def test_closing_compressed_stream_drains_read_ahead(monkeypatch):
    from deepfetch.filesystems import ntfs

    unit = 8192
    monkeypatch.setattr(ntfs.readahead, "BATCH", unit)
    pending = set()

    class Slow(BytesSource):
        async def read(self, start, end, **kw):
            if start:
                pending.add(start)
                try:
                    await asyncio.sleep(10)
                finally:
                    pending.remove(start)
            yield self.data[start:end]

    size = 4 * unit
    vol = ntfs._Volume(Slow(bytes(size)), 4096, 1024, [], 0)
    data = ntfs._Stream(None, [ntfs.Run(0, 8, 0)], size, size, ntfs._COMPRESSED, 1)
    stream = ntfs._read_stream(vol, data, 0, size, stored=False)
    assert await anext(stream) == bytes(unit)
    assert pending
    await stream.aclose()
    assert not pending


async def test_compressed_reads_merge_into_bounded_stretches():
    """Pieces under 64 KiB apart merge, but a stretch never passes 2 x the batch."""
    from deepfetch.filesystems.ntfs import _UNIT_BATCH, _read_stretches

    src = BytesSource(bytes(64 << 20))
    pieces = [(k * (60 << 10), 512) for k in range(1000)]  # about 60 MiB apart in all
    disk = await _read_stretches(src, pieces)
    assert all(disk(o, n) == bytes(n) for o, n in pieces)
    assert max(e - s for s, e in src.reads) <= 2 * _UNIT_BATCH and len(src.reads) >= 3


async def test_deleted_files_are_listed_only_when_asked_and_keep_their_own_key():
    from ntfsfix import CL, MFT_LCN, RS, filename, nonres, record, resident, runs, volume

    from deepfetch import MemberPointer
    from deepfetch.errors import MemberMismatch

    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    gone = record([filename(5, 5, "gone.txt"), resident(0x80, b"was here")], seq=3, flags=0)
    live = record([filename(5, 5, "live.txt"), resident(0x80, b"live")], seq=3)
    img = volume([mft] + [bytes(RS)] * 23 + [gone, live])
    assert list(await scan(BytesSource(img))) == ["live.txt"]
    found = {r.path: r async for r in scan_ntfs(BytesSource(img), deleted=True)}
    assert found["gone.txt"].deleted and not found["live.txt"].deleted
    layer = found["gone.txt"].layer()
    assert await fetch(NtfsContainer(BytesSource(img)), layer) == b"was here"
    # The same record and seq, in use, is another file: another key, and no fetch.
    assert MemberPointer.of((), (layer,)).key() != MemberPointer.of((), (layer.__class__(
        record=layer.record, seq=layer.seq, name=layer.name, size=layer.size),)).key()
    reused = volume([mft] + [bytes(RS)] * 23 + [record([filename(5, 5, "gone.txt"),
                                                         resident(0x80, b"was here")], seq=3), live])
    with pytest.raises(MemberMismatch):
        await fetch(NtfsContainer(BytesSource(reused)), layer)
