"""EWF layouts (Client.layout, Client.add_layout): a client given an Image's layout
fetches the same bytes as one without it, with no HEAD and no section read."""

import lzma
import pathlib
import zipfile
import zlib
from io import BytesIO

import msgspec
import pytest

from deepfetch import Client, MemberPointer, SyncClient
from deepfetch.errors import ObjectChanged
from deepfetch.images.ewf import EwfContainer
from deepfetch.models import EwfLayer, make_series
from deepfetch.parts import Parts
from ewffix import build_segments, raw_chunk
from memory import MemoryReader
from test_e01_fs import segment

FIXTURES = pathlib.Path(__file__).parent / "fixtures"


def put_disk(reader: MemoryReader) -> None:
    """The 2-segment E01 of an MBR disk holding NTFS (tests/fixtures/e01)."""
    for name in ("disk.E01", "disk.E02"):
        reader.put(segment(name), key=name)


async def scanned(reader: MemoryReader, key: str) -> tuple[list[MemberPointer], bytes]:
    """Every file's pointer from a walk, and the layout the walking client gives."""
    async with Client(reader) as client:
        pointers = [p async for _, r, p in client.walk("b", key) if r.kind == "file" and r.size]
        layout = await client.layout(pointers[0])
    assert pointers and layout is not None
    return pointers, layout


async def section_reads(reader: MemoryReader, source) -> set[tuple]:
    """The GETs a mount makes to walk the segments' section chains."""
    reader.calls.clear()
    await EwfContainer(Parts(reader, source)).facts()
    return set(reader.gets())


async def fetch_all(reader: MemoryReader, pointers, layout: bytes | None) -> list[bytes]:
    reader.calls.clear()
    async with Client(reader) as client:
        if layout is not None:
            client.add_layout(layout)
        return [await client.fetch(p) for p in pointers]


@pytest.mark.parametrize("key", ["disk.E01", "ntfs.L01", "ntfs.Lx01"])
async def test_a_primed_client_fetches_the_same_bytes_with_no_head_or_section_read(key):
    reader = MemoryReader()
    if key == "disk.E01":
        put_disk(reader)
    else:
        reader.put(lzma.decompress((FIXTURES / "l01" / f"{key}.xz").read_bytes()), key=key)
    pointers, layout = await scanned(reader, key)

    want = await fetch_all(reader, pointers, None)
    cold = list(reader.calls)
    assert await fetch_all(reader, pointers, layout) == want
    assert not [c for c in reader.calls if c[0] == "head"]
    assert not set(reader.gets()) & await section_reads(reader, pointers[0].source)
    assert len(reader.calls) < len(cold)


def series_image(reader: MemoryReader, stem: str, fill: bytes) -> MemberPointer:
    """A 10-segment E01 stored as a series, and a pointer to its whole media."""
    segs = build_segments([[(raw_chunk(fill * 32768), False)] for _ in range(10)])
    source = tuple(reader.put(s, key=f"{stem}.E{n + 1:02d}") for n, s in enumerate(segs))
    series = make_series(source)
    assert series is not None
    return MemberPointer.of((), (EwfLayer(size=10 * 32768, chunk=32768),), series)


async def test_sync_layout_survives_mount_eviction_until_close():
    from test_ex01 import put

    reader = MemoryReader()
    jobs = []
    for name in ("deflate", "bzip2"):
        put(reader, name, stem=name)
        pointers, layout = await scanned(reader, name + ".Ex01")
        async with Client(reader) as client:
            jobs.append((layout, str(pointers[0]), await client.fetch(pointers[0])))

    reader.calls.clear()
    with SyncClient(reader, mount_cache_size=1) as worker:
        for layout, _, _ in jobs:
            worker.add_layout(layout)
        for _, pointer, expected in jobs + jobs:
            assert worker.fetch(pointer) == expected
        assert not any(call[0] == "head" for call in reader.calls)
    assert not worker.client._layouts


async def test_a_series_layout_skips_every_head_and_is_not_used_for_another_image():
    reader = MemoryReader()
    one, two = series_image(reader, "one", b"1"), series_image(reader, "two", b"2")
    async with Client(reader) as client:
        layout = await client.layout(one)
    assert len(layout) < 1000

    assert await fetch_all(reader, [one], layout) == [b"1" * 10 * 32768]
    assert not [c for c in reader.calls if c[0] == "head"]
    # Image two mounts as with no layout: a HEAD per segment, then the section walk.
    assert await fetch_all(reader, [two], layout) == [b"2" * 10 * 32768]
    assert len([c for c in reader.calls if c[0] == "head"]) == 10


async def test_a_segment_replaced_after_the_layout_raises_object_changed():
    reader = MemoryReader()
    put_disk(reader)
    pointers, layout = await scanned(reader, "disk.E01")
    reader.put(reader.objects["b", "disk.E01"] + b"\0", key="disk.E01")  # a new ETag
    async with Client(reader) as client:
        client.add_layout(layout)
        with pytest.raises(ObjectChanged):
            await client.fetch(pointers[0])


def edit(layout: bytes, change) -> bytes:
    """The layout with `change` applied to its decoded msgpack document."""
    doc = msgspec.msgpack.decode(zlib.decompress(layout[4:]))
    change(doc)
    return layout[:4] + zlib.compress(msgspec.msgpack.encode(doc))


def other_etag(doc):
    doc[1][1][1] = "0" * 32  # segment 2's ETag


async def test_bad_layouts_raise_value_error():
    reader = MemoryReader()
    put_disk(reader)
    _, layout = await scanned(reader, "disk.E01")
    series = series_image(reader, "s", b"x")
    async with Client(reader) as client:
        series_layout = await client.layout(series)
    middle = len(layout) // 2
    bad = [b"", layout[:-5], b"dfl2" + layout[4:], layout[:middle] + bytes([layout[middle] ^ 1]) + layout[middle + 1:],
           layout + b"x", edit(layout, other_etag), edit(series_layout, other_etag),
           edit(layout, lambda doc: doc[1].pop()), edit(layout, lambda doc: doc.__setitem__(4, doc[4] + 1))]
    client = Client(reader)
    for blob in bad:
        with pytest.raises(ValueError):
            client.add_layout(blob)
    client.add_layout(layout)


async def test_layout_is_none_for_a_pointer_not_into_an_ewf_image():
    reader = MemoryReader()
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", b"hello")
    reader.put(buf.getvalue(), key="a.zip")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        pointer = [scan.pointer(r) async for r in scan][0]
        assert await client.layout(pointer) is None
