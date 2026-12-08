"""DMG: dfVFS's UDIF and sparseimage samples against 7-Zip's files and qemu-img's
media (fixtures/dmg/NOTICE), and UDIF images that dmgfix builds with a chunk of
every type. 7-Zip 26.02 reads dmgfix's images, every chunk type included, to the
same media; dmg2img 1.6.7 agrees on ADC and zlib, the types it decodes."""

import base64
import functools
import hashlib
import io
import lzma
import struct
import tarfile
import zipfile
from pathlib import Path

import msgspec
import pytest

import dmgfix
from deepfetch import Client, CorruptData, InvalidArchive
from deepfetch.codecs.adc import adc_decompress
from deepfetch.codecs.applelz import lzfse_decompress
from deepfetch.errors import MemberMismatch
from deepfetch.images import dmg
from deepfetch.images.dmg import DmgContainer
from deepfetch.models import DmgLayer, DmgRecord
from deepfetch.source import read_all
from bytesource import BytesSource
from memory import MemoryReader

HERE = Path(__file__).parent / "fixtures" / "dmg"
WANT: dict[str, dict[str, str]] = {}
for _line in (HERE / "files.sha256").read_text().splitlines():
    _digest, _path = _line.split("  ")
    _image, _, _name = _path.partition("/")
    WANT.setdefault(_image, {})[_name] = _digest
UDIF_MEDIA = "c86d3616818e175caca2f6022f49e190e5b1cfe39b2e8f9373119e22aa7eaf58"  # qemu-img convert


@functools.cache
def image(name: str) -> bytes:
    return lzma.decompress((HERE / f"{name}.xz").read_bytes())


@functools.cache
def sample() -> tuple[bytes, bytes]:
    """(image, media) of dmgfix's plan with a chunk of every type, in three blkx
    tables listed out of order."""
    stream = (Path(__file__).parent / "fixtures" / "applelz" / "text-64k.lzfse").read_bytes()
    return dmgfix.udif(dmgfix.sample_plan((lzfse_decompress(stream, 65536), stream)), tables=3, shuffle=True)


async def files(client, key) -> dict:
    """The sha256 of each file a walk finds, by its path inside the volume."""
    out = {}
    async for path, record, pointer in client.walk("b", key):
        if record.kind == "file" and record.size is not None:
            out[path.split("/", 1)[1]] = hashlib.sha256(await client.fetch(pointer)).hexdigest()
    return out


async def media_of(client, key) -> tuple:
    scan = await client.scan("b", key)
    records = [r async for r in scan]
    layer = scan.header.prefix[-1] if scan.header.prefix else records[0].layer()
    src = client._opened(scan.pointer(records[0]).source, (layer,))
    return scan, records, await read_all(src, 0, src.size)


@pytest.mark.parametrize("name,kind", [("hfsplus_zlib.dmg", "udif"), ("hfsplus.sparseimage", "sparse")])
async def test_sample_media_and_files_match_the_oracles(name, kind):
    reader = MemoryReader()
    reader.put(image(name), key=name)
    async with Client(reader) as client:
        scan, records, media = await media_of(client, name)
        assert scan.header.container_type == "part" and scan.header.prefix == (DmgLayer(kind=kind, size=len(media)),)
        if kind == "udif":
            assert hashlib.sha256(media).hexdigest() == UDIF_MEDIA
        else:  # the band table maps slot k to band table[k], from 4096 (keramics.github.io/sparseimage.html)
            raw = image(name)
            want = bytearray(len(media))
            for k, band in enumerate(struct.unpack_from(">4I", raw, 64)):
                want[(band - 1) << 20 : band << 20] = raw[4096 + (k << 20) : 4096 + (k + 1 << 20)]
            assert media == want
        got = await files(client, name)
    assert {p: d for p, d in got.items() if p in WANT[name]} == WANT[name]


async def test_apm_disk_walks_to_its_hfs_files():
    reader = MemoryReader()
    reader.put(image("apm.dmg"), key="apm.dmg")
    async with Client(reader) as client:
        scan = await client.scan("b", "apm.dmg")
        assert scan.header.container_type == "part" and scan.header.prefix == ()
        assert await files(client, "apm.dmg") == WANT["apm.dmg"]


async def test_every_chunk_type_and_a_gap_read_back_exactly():
    data, media = sample()
    container = DmgContainer(BytesSource(data), "udif")
    src = container.open(DmgLayer(kind="udif", size=len(media)))
    assert await read_all(src, 0, src.size + 100) == media
    for start, end in ((100, 70000), (16383, 16385), (len(media) - 600, len(media))):
        assert await read_all(src, start, end) == media[start:end]


async def test_a_dmg_with_no_volume_is_one_record_and_a_wrong_size_is_caught():
    data, media = dmgfix.udif([(dmgfix.ZLIB, b"no volume here".ljust(4096, b"."))])
    reader = MemoryReader()
    reader.put(data, key="x.dmg")
    async with Client(reader) as client:
        scan = await client.scan("b", "x.dmg")
        [record] = [r async for r in scan]
        assert record == DmgRecord(kind="udif", size=4096)
        pointer = scan.pointer(record)
        assert await client.fetch(pointer) == media
        wrong = msgspec.structs.replace(pointer, layers=(DmgLayer(kind="udif", size=8192),))
        with pytest.raises(MemberMismatch):
            await client.fetch(wrong)


async def test_a_udif_whose_first_chunk_is_raw_disk_bytes_is_read_as_a_dmg():
    # Review 1: a raw first chunk holding the MBR reads as a partition table, but a
    # later ZERO chunk takes no space in the file, so the raw-disk view is shifted.
    raw = lzma.decompress((Path(__file__).parent / "fixtures" / "vdisk" / "disk.raw.xz").read_bytes())
    zero = next(s for s in range(1 << 20, len(raw), 512) if raw[s : s + 512] == bytes(512))
    data, media = dmgfix.udif([(dmgfix.RAW, raw[:zero]), (dmgfix.ZERO, raw[zero : zero + 512]),
                               (dmgfix.RAW, raw[zero + 512 :])])
    assert media == raw
    reader = MemoryReader()
    reader.put(data, key="d.dmg")
    reader.put(raw, key="d.raw")
    async with Client(reader) as client:
        scan = await client.scan("b", "d.dmg")
        assert scan.header.prefix == (DmgLayer(kind="udif", size=len(raw)),)
        assert await files(client, "d.dmg") == await files(client, "d.raw")


async def test_a_block_table_data_offset_moves_its_chunks():
    # Review 2: a mish table's DataOffset counts its chunks' offsets, as 7-Zip reads them.
    payload = bytes(range(256)) * 16
    data, media = dmgfix.udif([(dmgfix.RAW, payload)])
    at = data.index(b"<data>")
    blob = base64.b64decode(b"".join(data[at + 6 : data.index(b"</data>", at)].split()))
    blob = blob[:24] + struct.pack(">Q", 4096) + blob[32:]
    xml = data[len(payload) : len(data) - 512].replace(data[at + 6 : data.index(b"</data>", at)],
                                                        base64.b64encode(blob))
    koly = bytearray(data[-512:])
    struct.pack_into(">QQ", koly, 216, 4096 + len(payload), len(xml))
    struct.pack_into(">QQ", koly, 24, 0, 4096 + len(payload))  # data fork at 0, junk then the payload
    shifted = bytes([0xAA]) * 4096 + payload + xml + bytes(koly)
    container = DmgContainer(BytesSource(shifted), "udif")
    src = container.open(DmgLayer(kind="udif", size=len(media)))
    assert await read_all(src, 0, src.size) == media


async def test_a_sparseimage_storing_more_bands_than_its_header_names_is_invalid():
    # Review 3: bands past the header's 1008 slots must not read as zeros.
    head = bytearray(image("hfsplus.sparseimage")[:4096])
    band = struct.unpack_from(">I", head, 8)[0] * 512
    reader = MemoryReader()
    reader.put(bytes(head) + bytes(1009 * band), key="big.sparseimage")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="more than"):
            await client.scan("b", "big.sparseimage")


async def test_a_broken_property_list_is_invalid_not_a_parser_error():
    # Review 4: an XML parse error must stay inside the DeepfetchError tree.
    data = image("hfsplus_zlib.dmg").replace(b"<key>", b"<key", 1)
    container = DmgContainer(BytesSource(data), "udif")
    with pytest.raises(InvalidArchive):
        await container.open(DmgLayer(kind="udif", size=512)).read(0, 512).__anext__()


@pytest.mark.parametrize("kind", [dmgfix.BZIP2, dmgfix.LZMA])
async def test_a_udif_starting_with_a_bzip2_or_xz_chunk_is_a_dmg_not_a_stream(kind):
    data, media = dmgfix.udif([(kind, b"no volume here".ljust(4096, b"."))])
    reader = MemoryReader()
    reader.put(data, key="x.dmg")
    async with Client(reader) as client:
        [record] = [r async for r in await client.scan("b", "x.dmg")]
    assert record == DmgRecord(kind="udif", size=4096)


@pytest.mark.parametrize("wrap", ["zip", "tar"])
async def test_a_dmg_stored_in_a_zip_or_tar_is_walked_through(wrap):
    out = io.BytesIO()
    if wrap == "zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
            zf.writestr("readme.txt", b"hello")
            zf.writestr("disk/hfsplus_zlib.dmg", image("hfsplus_zlib.dmg"))
    else:
        with tarfile.open(fileobj=out, mode="w") as tf:
            info = tarfile.TarInfo("hfsplus_zlib.dmg")
            info.size = len(image("hfsplus_zlib.dmg"))
            tf.addfile(info, io.BytesIO(image("hfsplus_zlib.dmg")))
    reader = MemoryReader()
    reader.put(out.getvalue(), key=f"a.{wrap}")
    async with Client(reader) as client:
        paths = {path async for path, record, _ in client.walk("b", f"a.{wrap}") if record.kind == "file"}
    assert any(p.endswith("hfsplus_zlib.dmg/partition1/passwords.txt") for p in paths)


async def test_a_file_fetch_gets_only_its_chunk_after_the_mount():
    reader = MemoryReader()
    reader.put(image("hfsplus_zlib.dmg"), key="z.dmg")
    async with Client(reader) as client:
        _, _, media = await media_of(client, "z.dmg")
    # The same media in zlib chunks of 8 sectors, so a small file sits in one chunk.
    data, _ = dmgfix.udif([(dmgfix.ZLIB, media[k : k + 4096]) for k in range(0, len(media), 4096)])
    reader.put(data, key="small.dmg")
    async with Client(reader) as client:
        pointers = {path: p async for path, r, p in client.walk("b", "small.dmg", nested=False)
                    if r.kind == "file"}
        [mounted] = [c for c in client._mounted.values() if isinstance(c, DmgContainer)]
        mounted._chunks.clear()  # the walk decoded every chunk: the cache holds the whole small disk
        reader.calls.clear()
        assert hashlib.sha256(await client.fetch(pointers["partition1/passwords.txt"])).hexdigest() == \
            WANT["hfsplus_zlib.dmg"]["passwords.txt"]
        # The catalog node the HFS Layer checks, then the file's block: one compressed
        # chunk of 4 KiB of media each.
        node, block = reader.gets()
        assert all(end - start < 1024 for _, _, start, end in (node, block))


@pytest.mark.parametrize("head,tail", [(b"encrcdsa", b""), (b"", b"cdsaencr".rjust(512, b"\0"))])
async def test_an_encrypted_dmg_is_invalid(head, tail):
    reader = MemoryReader()
    reader.put(head + bytes(8192) + tail, key="e.dmg")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="encrypted DMG"):
            await client.scan("b", "e.dmg")


def _blkx(data: bytes, change) -> bytes:
    """`data` with `change(mish)` applied to its one blkx table, and a new trailer."""
    import plistlib

    koly = bytearray(data[-512:])
    at, n = struct.unpack_from(">QQ", koly, 216)
    plist = plistlib.loads(data[at : at + n])
    mish = bytearray(plist["resource-fork"]["blkx"][0]["Data"])
    change(mish)
    plist["resource-fork"]["blkx"][0]["Data"] = bytes(mish)
    xml = plistlib.dumps(plist)
    struct.pack_into(">Q", koly, 224, len(xml))
    return data[:at] + xml + bytes(koly)


@pytest.mark.parametrize("change,error,match", [
    (lambda m: struct.pack_into(">I", m, 244, 0x80000009), InvalidArchive, "chunk type 0x80000009"),
    (lambda m: struct.pack_into(">Q", m, 260, 4), CorruptData, "does not end"),  # 8 sectors -> 4
    (lambda m: struct.pack_into(">Q", m, 260, 1 << 20), InvalidArchive, "runs past"),
    (lambda m: struct.pack_into(">I", m, 200, 1000), InvalidArchive, "runs past its"),
])
async def test_a_bad_block_table_raises(change, error, match):
    data, _ = dmgfix.udif([(dmgfix.ZLIB, bytes(range(256)) * 16)])
    container = DmgContainer(BytesSource(_blkx(data, change)), "udif")
    with pytest.raises(error, match=match):
        m = await container.mapping()
        await read_all(container.open(DmgLayer(kind="udif", size=m.size)), 0, m.size)


async def test_a_damaged_chunk_raises():
    data, _ = dmgfix.udif([(dmgfix.ZLIB, bytes(range(256)) * 16)])
    container = DmgContainer(BytesSource(data[:2] + bytes(10) + data[12:]), "udif")
    with pytest.raises(CorruptData, match="does not decode"):
        await read_all(container.open(DmgLayer(kind="udif", size=4096)), 0, 4096)


async def test_a_property_list_past_the_limit_is_invalid(monkeypatch):
    data, _ = dmgfix.udif([(dmgfix.RAW, bytes(512))])
    monkeypatch.setattr(dmg, "_MAX_PLIST", 100)
    with pytest.raises(InvalidArchive, match="property list"):
        await DmgContainer(BytesSource(data), "udif").mapping()


async def test_the_chunk_cache_stays_under_its_limit(monkeypatch):
    data, media = sample()
    monkeypatch.setattr(dmg, "_CACHE_BYTES", 40 << 10)
    container = DmgContainer(BytesSource(data), "udif")
    assert await read_all(container.open(DmgLayer(kind="udif", size=len(media))), 0, len(media)) == media
    assert container.nbytes - container._map.nbytes <= 64 << 10  # the limit, or one chunk past it


async def test_a_sparse_band_the_table_does_not_name_is_zeros():
    raw = bytearray(image("hfsplus.sparseimage"))
    struct.pack_into(">I", raw, 64 + 4, 0)  # slot 1 held band 4
    container = DmgContainer(BytesSource(bytes(raw)), "sparse")
    src = container.open(DmgLayer(kind="sparse", size=4 << 20))
    assert await read_all(src, 3 << 20, 4 << 20) == bytes(1 << 20)
    assert await read_all(src, 0, 1 << 20) == bytes(raw[4096 : 4096 + (1 << 20)])


def test_adc_round_trips_and_a_copy_before_the_start_raises():
    text = b"".join(b"%d abcabcabc " % i for i in range(3000)) + bytes(500)
    stream = dmgfix.adc_encode(text)
    assert {b >> 6 for b in stream} >= {0, 1, 2}  # every opcode form appears
    assert adc_decompress(stream, len(text)) == text
    with pytest.raises(CorruptData, match="more than"):
        adc_decompress(stream, len(text) - 1)
    with pytest.raises(CorruptData, match="before the start"):
        adc_decompress(b"\x80a\x40\x00\x05", 100)
