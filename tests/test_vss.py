"""Volume Shadow Copies against a volume Windows made (tests/fixtures/vss/make_vss.py).
vss.json is libvshadow's reading of it. When libvshadow-python is installed,
random synthetic volumes are also read by both and compared byte for byte, which
covers forwarders and repeated descriptors that the real volume lacks."""

import hashlib
import io
import json
import lzma
import random
import struct
import uuid
from pathlib import Path

import pytest

from deepfetch import Client
from deepfetch.errors import InvalidArchive, MemberMismatch
from deepfetch.models import VssLayer
from deepfetch.storage.local import LocalReader
from deepfetch.times import filetime
from deepfetch.images.vss import BLOCK, VSS_ID, VssContainer, read_catalog, scan_vss
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "vss"
VOLUME = lzma.decompress((FIXTURE / "vss.raw.xz").read_bytes())
TRUTH = json.loads((FIXTURE / "vss.json").read_text())


async def read(container: VssContainer, layer: VssLayer, start: int = 0, end: int | None = None) -> bytes:
    end = layer.size if end is None else end
    return b"".join([c async for c in container.open(layer).read(start, end)])


async def test_snapshots_match_libvshadow():
    assert hashlib.sha256(VOLUME).hexdigest() == TRUTH["volume_sha256"]
    recs = [r async for r in scan_vss(BytesSource(VOLUME))]
    assert [(r.store, r.copy, r.created, r.size) for r in recs] == [
        (s["store"], s["copy"], filetime(s["created"]), s["size"]) for s in TRUTH["snapshots"]]
    assert [r.path for r in recs] == ["@GMT-2021.05.01-17.40.03", "@GMT-2021.05.01-17.41.28"]
    container = VssContainer(BytesSource(VOLUME, chunk=1 << 20))
    for r, want in zip(recs, TRUTH["snapshots"]):
        data = await read(container, r.layer())
        pieces = [hashlib.sha256(data[p : p + 65536]).hexdigest()[:16] for p in range(0, len(data), 65536)]
        assert [p for p, (a, b) in enumerate(zip(pieces, want["pieces"])) if a != b] == []
        assert hashlib.sha256(data).hexdigest() == want["sha256"]
        assert data != VOLUME[: r.size]  # each snapshot differs from the live volume


async def test_unaligned_reads():
    recs = [r async for r in scan_vss(BytesSource(VOLUME))]
    container = VssContainer(BytesSource(VOLUME, chunk=1 << 20))
    full = await read(container, recs[0].layer())
    rng = random.Random(3)
    for _ in range(200):
        a = rng.randrange(len(full))
        b = min(len(full), a + rng.randrange(1, 3 * BLOCK))
        assert await read(container, recs[0].layer(), a, b) == full[a:b]


async def test_wrong_store_or_size_is_refused():
    container = VssContainer(BytesSource(VOLUME))
    rec = [r async for r in scan_vss(BytesSource(VOLUME))][0]
    with pytest.raises(MemberMismatch):
        await read(container, VssLayer(store=str(uuid.UUID(int=1)), size=rec.size), 0, 1)
    with pytest.raises(MemberMismatch):
        await read(container, VssLayer(store=rec.store, size=rec.size + 512), 0, 1)
    await read(container, rec.layer(), 0, 1)
    with pytest.raises(MemberMismatch):  # also once the snapshot is cached
        await read(container, VssLayer(store=rec.store, size=rec.size + 512), 0, 1)


async def _patched(edit) -> bytes:
    """VOLUME after `edit(volume, stores, catalog entry offsets by (kind, store GUID))`."""
    vol = bytearray(VOLUME)
    stores = await read_catalog(BytesSource(VOLUME))
    at = int.from_bytes(VOLUME[0x1E00 + 48 : 0x1E00 + 56], "little")
    entries = {(int.from_bytes(vol[p : p + 8], "little"), str(uuid.UUID(bytes_le=bytes(vol[p + 16 : p + 32])))): p
               for p in range(at + 128, at + BLOCK, 128)}
    edit(vol, stores, entries)
    return bytes(vol)


async def test_a_descriptor_off_a_block_boundary_is_refused():
    def edit(vol, stores, entries):
        p = stores[-1].block_list + 128
        vol[p : p + 8] = (int.from_bytes(vol[p : p + 8], "little") + 512).to_bytes(8, "little")

    data = await _patched(edit)
    rec = [r async for r in scan_vss(BytesSource(data))][-1]
    with pytest.raises(InvalidArchive, match="descriptor"):
        await read(VssContainer(BytesSource(data)), rec.layer(), 0, 1)


async def test_stores_sharing_a_block_list_are_refused():
    def edit(vol, stores, entries):
        p = entries[3, stores[0].guid]
        vol[p + 8 : p + 16] = stores[1].block_list.to_bytes(8, "little")

    data = await _patched(edit)
    rec = [r async for r in scan_vss(BytesSource(data))][0]
    with pytest.raises(InvalidArchive, match="repeated"):
        await read(VssContainer(BytesSource(data)), rec.layer(), 0, 1)


async def test_a_store_without_a_header_is_refused():
    def edit(vol, stores, entries):
        p = entries[3, stores[0].guid]
        vol[p + 32 : p + 40] = bytes(8)

    with pytest.raises(InvalidArchive, match="no store header"):
        [r async for r in scan_vss(BytesSource(await _patched(edit)))]


async def test_a_parent_of_unknown_size():
    def unsized(data: bytes) -> BytesSource:
        src = BytesSource(data)
        src.size = None  # a decoded stream, such as gzip
        return src

    stores = await read_catalog(BytesSource(VOLUME))
    end = stores[-1].header + BLOCK  # the data ends right after a store header
    recs = [r async for r in scan_vss(unsized(VOLUME[:end]))]
    assert [r.store for r in recs] == [s["store"] for s in TRUTH["snapshots"]]
    data = await read(VssContainer(unsized(VOLUME)), recs[-1].layer())
    assert hashlib.sha256(data).hexdigest() == TRUTH["snapshots"][-1]["sha256"]


async def test_volume_without_snapshots():
    assert [r async for r in scan_vss(BytesSource(bytes(64 << 10)))] == []


@pytest.fixture
def evidence(tmp_path):
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "vss.raw").write_bytes(VOLUME)
    return tmp_path


async def test_client_lists_and_enters_snapshots(evidence):
    async with Client(LocalReader(evidence)) as c:
        live = [r async for r in await c.scan("ev", "vss.raw")]
        snaps = await c.scan("ev", "vss.raw", snapshots=True)
        assert snaps.header.container_type == "vss"
        recs = [r async for r in snaps]
        assert [r.kind for r in recs] == ["container", "container"]
        counts = []
        for r in recs:
            inner = await c.scan_member(snaps.pointer(r))
            files = [f async for f in inner]
            assert all(isinstance(layer, VssLayer) for layer in inner.header.prefix)
            counts.append(len(files))
            for f in files:
                if f.kind == "file":
                    assert len(await c.fetch(inner.pointer(f))) == f.size
        assert counts == [9, 11]
        walked = [path async for path, _, _ in c.walk("ev", "vss.raw", snapshots=True, nested=False)]
        assert len(walked) == len(live) + 2 + sum(counts)
        assert sum(p.startswith("@GMT-2021.05.01-17.41.28/") for p in walked) == 11
        assert len([p async for p, _, _ in c.walk("ev", "vss.raw", nested=False)]) == len(live)


async def test_walk_lists_a_volume_whose_snapshots_cannot_be_read(tmp_path):
    vol = bytearray(VOLUME)
    at = int.from_bytes(VOLUME[0x1E00 + 48 : 0x1E00 + 56], "little")
    vol[at : at + 16] = bytes(16)  # the catalog block's header
    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "vss.raw").write_bytes(bytes(vol))
    async with Client(LocalReader(tmp_path)) as c:
        live = [p async for p, _, _ in c.walk("ev", "vss.raw", nested=False)]
        assert [p async for p, _, _ in c.walk("ev", "vss.raw", nested=False, snapshots=True)] == live


async def test_snapshots_of_a_snapshot_raise(evidence):
    async with Client(LocalReader(evidence)) as c:
        snaps = await c.scan("ev", "vss.raw", snapshots=True)
        rec = [r async for r in snaps][0]
        with pytest.raises(ValueError, match="already a snapshot"):
            await c.scan_member(snaps.pointer(rec), snapshots=True)


async def test_snapshots_of_something_else_raises(tmp_path):
    (tmp_path / "ev").mkdir()
    import zipfile

    with zipfile.ZipFile(tmp_path / "ev" / "a.zip", "w") as z:
        z.writestr("a", b"a")
    async with Client(LocalReader(tmp_path)) as c:
        with pytest.raises(ValueError, match="NTFS"):
            await c.scan("ev", "a.zip", snapshots=True)


# Synthetic volumes read by deepfetch and by libvshadow.

_BOOT = VOLUME[:512]
_NB = 64  # volume blocks


def _block_header(record: int, own: int, nxt: int) -> bytes:
    return VSS_ID + struct.pack("<IIQQQ", 1, record, 0, own, nxt) + bytes(128 - 48)


def _synthetic(rng: random.Random, hot: int) -> bytes:
    """A volume with 1 to 3 stores of random descriptors (plain, forwarder, overlay,
    not used), whose original and forwarded offsets fall in the first `hot` blocks so
    that they repeat and chain, with random bitmaps and chained block lists."""
    vol = bytearray(rng.randbytes(_NB * BLOCK))
    boot = bytearray(_BOOT)
    boot[40:48] = struct.pack("<Q", _NB * BLOCK // 512 - 1)
    vol[:512] = vol[-512:] = boot
    free = list(range(4, _NB - 1))
    rng.shuffle(free)

    def put(record: int, body: bytes = b"", nxt: int = 0, at: int | None = None) -> int:
        at = free.pop() * BLOCK if at is None else at
        vol[at : at + BLOCK] = _block_header(record, at, nxt) + body + bytes(BLOCK - 128 - len(body))
        return at

    catalog = free.pop() * BLOCK
    vol[0x1E00 : 0x1E00 + 64] = VSS_ID + struct.pack("<II", 1, 1) + bytes(24) + struct.pack("<QQ", catalog, 0)
    entries = b""
    for s in range(rng.randint(1, 3)):
        guid = uuid.UUID(int=rng.getrandbits(128)).bytes_le
        header = put(4, bytes(16) + uuid.UUID(int=rng.getrandbits(128)).bytes_le)
        descs = []
        for _ in range(rng.randint(0, 40)):
            flags = rng.choice([0, 0, 0, 1, 1, 2, 2, 4])
            orig = rng.randrange(hot) * BLOCK
            rel = rng.randrange(hot) * BLOCK if flags & 1 else (1 if flags & 2 else 0)
            off = 0 if flags & 1 else rng.randrange(_NB) * BLOCK
            descs.append(struct.pack("<QQQII", orig, rel, off, flags, rng.getrandbits(32) if flags & 2 else 0))
        second = put(3, b"".join(descs[20:])) if len(descs) > 20 else 0
        first = put(3, b"".join(descs[:20]), second)
        bitmap = put(6, rng.randbytes(BLOCK - 128))
        previous = put(6, rng.randbytes(BLOCK - 128)) if rng.random() < 0.5 else 0
        entries += struct.pack("<QQ", 2, _NB * BLOCK) + guid + bytes(16) + struct.pack("<Q", 13 * 10**16 + s) + bytes(72)
        entries += (struct.pack("<QQ", 3, first) + guid + struct.pack("<QQQQQQ", header, 0, bitmap, 0, 0, previous)
                    + bytes(48))
    put(2, entries, at=catalog)
    return bytes(vol)


@pytest.mark.parametrize("hot", [3, 8, _NB])
async def test_synthetic_volumes_match_libvshadow(hot):
    pyvshadow = pytest.importorskip("pyvshadow")
    rng = random.Random(hot)
    for _ in range(40):
        data = _synthetic(rng, hot)
        v = pyvshadow.volume()
        v.open_file_object(io.BytesIO(data))
        recs = [r async for r in scan_vss(BytesSource(data))]
        assert [r.store for r in recs] == [v.get_store(i).identifier for i in range(v.number_of_stores)]
        container = VssContainer(BytesSource(data, chunk=1 << 20))
        for i, r in enumerate(recs):
            store = v.get_store(i)
            assert await read(container, r.layer()) == store.read_buffer_at_offset(store.volume_size, 0)
