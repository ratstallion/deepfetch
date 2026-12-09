"""PPMd: zip method 98 (variant I) and the 7z PPMd coder (variant H).

7z-ppmd.zip comes from 7-Zip 24.08 (see fixtures/make_compression.py) and
sevenzip/ppmd.7z from 7-Zip 25.01. test_compression.py round-trips the zip.
"""

import pathlib
import struct
import sys
import zlib

import msgspec
import pytest

pytest.importorskip("pyppmd")

from deepfetch import (Client, CorruptData, InvalidArchive, SizeMismatch,  # noqa: E402
                       UnsupportedCompressionMethod)
from deepfetch.archives import sevenzip  # noqa: E402
from deepfetch.codecs import decode  # noqa: E402
from deepfetch.codecs.ppmd import MAX_MEMORY, ZipPpmd, ppmd7_factory  # noqa: E402
from deepfetch.models import SevenZipCoder  # noqa: E402

import zipfix  # noqa: E402
from memory import MemoryReader  # noqa: E402

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
sys.path.insert(0, str(FIXTURES))
from make_compression import members  # noqa: E402

TEXT = members()["text.txt"]


def _shortened(prefix: int) -> bytes:
    """7z-ppmd.zip with text.txt's declared size and CRC set to its first `prefix`
    bytes, as a writer that leaves out the end mark would leave it."""
    body, entries, comment = zipfix.split((FIXTURES / "7z-ppmd.zip").read_bytes())
    e = next(e for e in entries if e["name"] == b"text.txt")
    e.update(usize=prefix, crc=zlib.crc32(TEXT[:prefix]))
    body = bytearray(body)
    struct.pack_into("<III", body, e["lho"] + 14, e["crc"], e["csize"], prefix)
    return zipfix.join(bytes(body), entries, comment)


async def _largest_file(scan):
    """The pointer of the scan's largest file, which PPMd compressed."""
    records = [r async for r in scan if r.kind == "file"]
    return scan.pointer(max(records, key=lambda r: r.size))


async def _fetch_text(data: bytes, **client_kwargs) -> bytes:
    reader = MemoryReader()
    reader.put(data)
    async with Client(reader, **client_kwargs) as client:
        scan = await client.scan("b", "a.zip")
        [record] = [r async for r in scan if r.name == "text.txt"]
        return await client.fetch(scan.pointer(record))


async def test_zip_ppmd_stops_at_the_declared_size():
    assert await _fetch_text(_shortened(1_000_001)) == TEXT[:1_000_001]


async def test_a_callers_ppmd_decoder_keeps_the_overrun_check():
    with pytest.raises(SizeMismatch, match="past its declared size"):
        await _fetch_text(_shortened(1_000_001), decoders={98: ZipPpmd})


def _decode(stored: bytes, pieces: list[int]) -> bytes:
    d, out, at = ZipPpmd(), bytearray(), 0
    for n in pieces:
        out += d.decompress(stored[at:at + n], 1 << 20)
        at += n
    out += d.decompress(stored[at:], 1 << 20)
    while not d.eof and not d.needs_input:
        out += d.decompress(b"", 1 << 20)
    assert d.eof
    return bytes(out)


def _stored(name: str) -> bytes:
    data = (FIXTURES / "7z-ppmd.zip").read_bytes()
    _, entries, _ = zipfix.split(data)
    e = next(e for e in entries if e["name"] == name.encode())
    start = e["lho"] + 30 + sum(struct.unpack_from("<HH", data, e["lho"] + 26))
    return data[start:start + e["csize"]]


def test_the_header_may_arrive_split_across_calls():
    stored = _stored("window.bin")
    assert _decode(stored, [1, 1, 1, 1, 1, 1, 5]) == members()["window.bin"]


@pytest.mark.parametrize("header", [struct.pack("<H", 7 | 15 << 4 | 2 << 12), struct.pack("<H", 0 | 15 << 4)],
                         ids=["restore method 2", "order 1"])
def test_bad_zip_ppmd_headers_raise_corrupt_data(header):
    with pytest.raises(CorruptData, match="restore method"):
        ZipPpmd().decompress(header + bytes(20), 100)


@pytest.mark.parametrize("props, error", [
    (b"\x06\x00\x00\x00", InvalidArchive),  # 4 bytes
    (b"\x01" + (16 << 20).to_bytes(4, "little"), InvalidArchive),  # order 1
    (b"\x06" + (MAX_MEMORY + 1).to_bytes(4, "little"), UnsupportedCompressionMethod),
])
def test_bad_7z_ppmd_properties_raise_at_factory_time(props, error):
    with pytest.raises(error):
        ppmd7_factory(props)


def test_a_zip_model_over_the_cap_raises_corrupt_data():
    word = 5 | ((MAX_MEMORY >> 20) << 4)  # order 6, a model 1 MiB over the cap
    with pytest.raises(CorruptData, match="MAX_MEMORY"):
        ZipPpmd().decompress(word.to_bytes(2, "little") + bytes(20), 100)


async def test_a_7z_model_over_the_cap_raises_before_any_get():
    reader = MemoryReader()
    reader.put((FIXTURES / "sevenzip" / "ppmd.7z").read_bytes(), key="a.7z")
    async with Client(reader) as client:
        scan = await client.scan("b", "a.7z")
        pointer = await _largest_file(scan)
        layer = pointer.layers[-1]
        props = layer.coders[0].props[:1] + (512 << 20).to_bytes(4, "little")
        big = msgspec.structs.replace(layer.coders[0], props=props)
        pointer = msgspec.structs.replace(pointer, layers=(*pointer.layers[:-1],
                                                           msgspec.structs.replace(layer, coders=(big,))))
        before = len(reader.gets())
        with pytest.raises(UnsupportedCompressionMethod, match="model"):
            await client.fetch(pointer)
        assert len(reader.gets()) == before


@pytest.mark.parametrize("name", ["7z-ppmd.zip", "sevenzip/ppmd.7z"])
async def test_missing_extra_raises_naming_it_before_any_get(monkeypatch, name):
    monkeypatch.setattr(decode, "_available", {decode.PPMD: False})
    reader = MemoryReader()
    reader.put((FIXTURES / name).read_bytes())
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        pointer = await _largest_file(scan)
        before = len(reader.gets())
        with pytest.raises(UnsupportedCompressionMethod, match=r"deepfetch\[ppmd\]") as e:
            await client.fetch(pointer)
    assert e.value.extra == "ppmd" and len(reader.gets()) == before


def test_7z_ppmd_coder_in_the_chain_raises_naming_the_extra(monkeypatch):
    monkeypatch.setattr(decode, "_available", {decode.PPMD: False})
    coder = SevenZipCoder(method=sevenzip.PPMD, size=10, props=b"\x06" + (16 << 20).to_bytes(4, "little"))
    with pytest.raises(UnsupportedCompressionMethod, match=r"deepfetch\[ppmd\]"):
        sevenzip.chain_factory((coder,), 10, None)
