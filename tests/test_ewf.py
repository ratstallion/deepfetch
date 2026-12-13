"""scan_ewf and EwfContainer against E01 Images made by ewfacquire
(tests/fixtures/images/make_images.sh)."""

import functools
import lzma
import pathlib
import random

import pytest

from deepfetch.errors import CorruptData, MemberMismatch
from deepfetch.images.ewf import EwfContainer, load_table, scan_ewf
from deepfetch.models import EwfLayer
from deepfetch.source import read_all
from deepfetch.archives.zip import Parts
from memory import MemoryReader

IMAGES = pathlib.Path(__file__).parent / "fixtures" / "images"
CHUNK = 32 << 10


@functools.cache
def fixture(name: str) -> bytes:
    return lzma.decompress((IMAGES / f"{name}.xz").read_bytes())


def segments(disk: str) -> list[bytes]:
    return [fixture(p.name[:-3]) for p in sorted(IMAGES.glob(f"{disk}.E0?.xz"))]


def mount(disk: str, segs: list[bytes] | None = None) -> tuple[MemoryReader, Parts]:
    reader = MemoryReader()
    segs = segments(disk) if segs is None else segs
    source = tuple(reader.put(s, key=f"{disk}.E{n + 1:02d}") for n, s in enumerate(segs))
    return reader, Parts(reader, source)


async def entries(parts: Parts):
    """(Parts offset, stored size, compressed) of every chunk."""
    facts = await scan_ewf(parts)
    out = []
    for t in facts.tables:
        table = await load_table(parts, t)
        out += [(o, s & 0x7FFFFFFF, bool(s >> 31)) for o, s in map(table.entry, range(t.count))]
    return out


@pytest.mark.parametrize("disk,segs", [("mbr", 3), ("gpt", 5)])
async def test_scan_matches_raw_disk(disk, segs):
    _, parts = mount(disk)
    facts = await scan_ewf(parts)
    raw = fixture(f"{disk}.raw")
    assert len(parts.source) == segs
    assert (facts.size, facts.chunk, facts.chunk_count) == (len(raw), CHUNK, -(-len(raw) // CHUNK))


async def test_deflate_image_has_both_chunk_kinds():
    _, parts = mount("mbr")
    kinds = {c for _, _, c in await entries(parts)}
    assert kinds == {True, False}


@pytest.mark.parametrize("disk", ["mbr", "gpt"])
async def test_media_matches_raw_disk(disk):
    _, parts = mount(disk)
    facts = await scan_ewf(parts)
    media = EwfContainer(parts, chunks=4).open(EwfLayer(size=facts.size, chunk=facts.chunk))
    raw = fixture(f"{disk}.raw")
    assert await read_all(media, 0, len(raw) + 100) == raw
    # Ranges across chunk and segment boundaries: the first table ends at a segment end.
    edges = [t.first * CHUNK for t in facts.tables[1:]] + [CHUNK * k for k in (1, 7, 40)]
    ranges = [(e - 5, e + 5) for e in edges] + [(max(e - CHUNK - 1, 0), e + CHUNK + 1) for e in edges]
    rng = random.Random(3)
    for _ in range(40):
        a = rng.randrange(len(raw))
        ranges.append((a, a + rng.randrange(1, 3 * CHUNK)))
    for a, b in ranges:
        assert await read_all(media, a, b) == raw[a:b], (a, b)


async def test_reads_only_covering_chunks():
    reader, parts = mount("mbr")
    chunks = await entries(parts)
    container = EwfContainer(parts)
    media = container.open(EwfLayer(size=len(fixture("mbr.raw")), chunk=CHUNK))
    await read_all(media, 0, 1)  # scan and first table load
    reader.calls.clear()
    await read_all(media, 10 * CHUNK + 100, 13 * CHUNK - 100)  # chunks 10, 11, 12
    first, last = chunks[10], chunks[12]
    assert reader.gets() == [("get", "mbr.E01", first[0], last[0] + last[1])]
    reader.calls.clear()
    await read_all(media, 11 * CHUNK, 12 * CHUNK)
    assert reader.gets() == []  # cached


@pytest.mark.parametrize("compressed", [True, False])
async def test_corrupt_chunk_raises(compressed):
    _, parts = mount("mbr")
    n, (off, size, _) = next((n, e) for n, e in enumerate(await entries(parts)) if e[2] == compressed and n < 77)
    seg = bytearray(segments("mbr")[0])
    seg[off + size // 2] ^= 0xFF
    _, parts = mount("mbr", [bytes(seg), *segments("mbr")[1:]])
    media = EwfContainer(parts).open(EwfLayer(size=len(fixture("mbr.raw")), chunk=CHUNK))
    with pytest.raises(CorruptData):
        await read_all(media, n * CHUNK, n * CHUNK + 1)


@pytest.mark.parametrize("layer", [EwfLayer(size=4 << 20 | 512, chunk=CHUNK), EwfLayer(size=4 << 20, chunk=CHUNK * 2)])
async def test_wrong_layer_raises(layer):
    _, parts = mount("mbr")
    with pytest.raises(MemberMismatch):
        await read_all(EwfContainer(parts).open(layer), 0, 10)


async def test_a_run_of_tiny_compressed_chunks_decodes_at_most_8_mib_at_once():
    """Zeroed chunks compress to a few bytes each, so a run capped only by its stored
    size would hold gigabytes of decoded chunks. Runs stop at 8 MiB decoded too."""
    import zlib

    import ewffix

    zero = zlib.compress(bytes(CHUNK))
    reader = MemoryReader()
    parts = Parts(reader, (reader.put(ewffix.build([(zero, True)] * 2000), key="z.E01"),))
    facts = await scan_ewf(parts)
    container = EwfContainer(parts)
    runs = []
    fetch_run = container._fetch_run

    async def spy(*args):
        out = await fetch_run(*args)
        runs.append(len(out))
        return out

    container._fetch_run = spy
    media = container.open(EwfLayer(size=facts.size, chunk=facts.chunk))
    total = 0
    async for piece in media.read(0, facts.size):
        assert not any(piece)
        total += len(piece)
    assert total == 2000 * CHUNK and max(runs) * CHUNK <= 8 << 20


async def test_concurrent_reads_share_table_and_chunk_loads():
    import asyncio

    reader, parts = mount("mbr")
    facts = await scan_ewf(parts)
    layer = EwfLayer(size=facts.size, chunk=facts.chunk)
    raw = fixture("mbr.raw")

    async def gets(concurrent: bool) -> int:
        container = EwfContainer(parts)
        await container.facts()
        reader.calls.clear()
        reads = [read_all(container.open(layer), 20 * CHUNK, 24 * CHUNK) for _ in range(16)]
        got = await asyncio.gather(*reads) if concurrent else [await r for r in reads]
        assert all(g == raw[20 * CHUNK : 24 * CHUNK] for g in got)
        return len(reader.gets())

    assert await gets(True) == await gets(False) == 2  # one table, one run


async def test_a_shared_run_longer_than_a_read_yields_only_that_read():
    """Two reads that start at the same chunk share one run; the shorter read must
    stop at its own end, not take the rest of the longer read's run."""
    import asyncio

    _, parts = mount("mbr")
    facts = await scan_ewf(parts)
    raw = fixture("mbr.raw")
    container = EwfContainer(parts)
    media = container.open(EwfLayer(size=facts.size, chunk=facts.chunk))
    wide, narrow = await asyncio.gather(read_all(media, 30 * CHUNK, 40 * CHUNK),
                                        read_all(media, 30 * CHUNK + 10, 31 * CHUNK - 10))
    assert wide == raw[30 * CHUNK : 40 * CHUNK]
    assert narrow == raw[30 * CHUNK + 10 : 31 * CHUNK - 10]


async def test_scan_reports_the_images_stored_hashes_and_acquisition_fields():
    import hashlib

    from deepfetch import Client

    reader, parts = mount("gpt")
    async with Client(reader) as client:
        scan = await client.scan("b", "gpt.E01")
        image = scan.header.image
        await scan.aclose()
    raw = fixture("gpt.raw")
    assert image.md5 == hashlib.md5(raw).hexdigest()
    assert image.sha1 in (None, hashlib.sha1(raw).hexdigest())
    assert isinstance(image.info, dict)


async def test_a_fetch_after_scan_reuses_the_mounted_image():
    from deepfetch import Client

    reader, _ = mount("mbr")
    async with Client(reader) as client:
        scan = await client.scan("b", "mbr.E01")
        pointers = [scan.pointer(r) async for r in scan if r.size]
        reader.calls.clear()
        await client.fetch(pointers[0], first=4096)
    assert len(reader.gets()) <= 2  # the chunks under the bytes; a fresh mount reads the segment headers again


async def test_tables_stay_cached_up_to_a_limit_in_bytes(monkeypatch):
    from deepfetch.images import ewf

    _, parts = mount("gpt")
    facts = await scan_ewf(parts)
    assert len(facts.tables) > 2
    layer = EwfLayer(size=facts.size, chunk=facts.chunk)

    async def touch_every_table(container: EwfContainer) -> None:
        for t in facts.tables:
            assert await read_all(container.open(layer), t.first * CHUNK, t.first * CHUNK + 1)

    container = EwfContainer(parts, chunks=1)
    await touch_every_table(container)
    assert len(container._tables) == len(facts.tables)
    # Raw 4-byte entries and a fixed cost per table, so tables of one entry cannot fill
    # memory under the limit; plus one decoded chunk.
    assert container.nbytes == 4 * facts.chunk_count + len(facts.tables) * ewf._TABLE_OVERHEAD + CHUNK

    biggest = ewf._TABLE_OVERHEAD + 4 * max(t.count for t in facts.tables)
    monkeypatch.setattr(ewf, "_TABLE_BYTES", biggest)
    container = EwfContainer(parts, chunks=1)
    await touch_every_table(container)
    assert 1 <= len(container._tables) < len(facts.tables)
    assert container._table_bytes <= biggest


async def test_cached_prefix_does_not_multiply_read_ahead(monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from deepfetch.images import ewf

    monkeypatch.setattr(ewf, "_MAX_RUN", 8)
    facts = SimpleNamespace(size=64, chunk=1)
    runs = []

    class Container:
        async def facts(self):
            return facts

        def _cached(self, i):
            return bytes([i]) if i < 8 else None

        async def _fetch_run(self, facts, start, last):
            runs.append((start, last))
            return [bytes([i]) for i in range(start, last + 1)]

    media = ewf.EwfMedia(Container(), facts)
    data = bytearray()
    async for piece in media.read(0, 64):
        data.extend(piece)
        await asyncio.sleep(0)
        if len(data) <= 8:
            assert len(runs) <= ewf._AHEAD
    assert data == bytes(range(64))
    assert sorted(runs) == [(i, i + 7) for i in range(8, 64, 8)]
