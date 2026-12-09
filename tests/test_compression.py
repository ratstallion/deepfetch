"""Deflate64, BZIP2, LZMA, XZ, Zstandard and PPMd Members, end to end and at the decoder.

7-Zip fixtures live in tests/fixtures (see make_compression.py). XZ and Zstandard
zips are Stored zips with the method and sizes patched in, because neither 7-Zip
nor zipfile on Python 3.11 writes them.
"""

import bz2
import lzma
import pathlib
import sys
import zipfile
import zlib

import inflate64
import pytest

from deepfetch import Client, CorruptData, SizeMismatch, UnsupportedCompressionMethod
from deepfetch.codecs import decode
from deepfetch.codecs.decode import OUTPUT_WINDOW, Brotli, CheckedDecoder, Deflate64, ZipLZMA, resolve_decoder

import zipfix
from memory import MemoryReader

sys.path.insert(0, str(pathlib.Path(__file__).parent / "fixtures"))
from make_compression import members  # noqa: E402

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
MEMBERS = members()

if sys.version_info >= (3, 14):
    from compression import zstd
else:
    from backports import zstd


async def fetch_all(data: bytes, *, chunk: int = 4096):
    """Scan `data` as b/a.zip and return ({name: bytes}, {name: pointer}, reader)."""
    reader = MemoryReader(chunk=chunk)
    reader.put(data)
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        ptrs = {r.name: scan.pointer(r) async for r in scan}
        return {n: await client.fetch(p) for n, p in ptrs.items()}, ptrs, reader


def patched(streams: dict[str, tuple[int, bytes, bytes]]) -> bytes:
    """A zip whose Members hold `stored` bytes under `method`: {name: (method, stored, plain)}."""
    body, entries, comment = zipfix.split(zipfix.make([(n, s) for n, (_, s, _) in streams.items()]))
    for e in entries:
        method, _, plain = streams[e["name"].decode()]
        e.update(method=method, crc=zlib.crc32(plain), usize=len(plain))
    return zipfix.join(body, entries, comment)


@pytest.mark.parametrize("name", ["7z-deflate64.zip", "7z-bzip2.zip", "7z-lzma.zip", "7z-lzma-noeos.zip",
                                  "7z-ppmd.zip"])
async def test_7zip_fixtures_round_trip(name):
    got, ptrs, reader = await fetch_all((FIXTURES / name).read_bytes())
    assert got == MEMBERS
    async with Client(reader) as client:
        assert await client.fetch(ptrs["text.txt"], first=5000) == MEMBERS["text.txt"][:5000]
        pieces = [p async for p in client.stream(ptrs["text.txt"])]
        assert max(map(len, pieces)) <= OUTPUT_WINDOW and b"".join(pieces) == MEMBERS["text.txt"]


@pytest.mark.parametrize("compression", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
async def test_zipfile_written_members_round_trip(compression):
    got, _, _ = await fetch_all(zipfix.make(MEMBERS.items(), compression=compression))
    assert got == MEMBERS


def _xz(data: bytes) -> bytes:
    return lzma.compress(data, format=lzma.FORMAT_XZ)


async def test_xz_and_zstandard_including_concatenated_streams():
    text, window = MEMBERS["text.txt"], MEMBERS["window.bin"]
    half = len(text) // 2
    streams = {
        "xz.txt": (95, _xz(text), text),
        "xz-two.txt": (95, _xz(text[:half]) + _xz(text[half:]), text),
        "zstd.txt": (93, zstd.compress(text), text),
        "zstd-frames.bin": (93, b"".join(zstd.compress(window[i:i + 9000]) for i in range(0, len(window), 9000)), window),
        "zstd-old-code.txt": (20, zstd.compress(window), window),
        "bzip2-two.txt": (12, bz2.compress(text[:half]) + bz2.compress(text[half:]), text),
    }
    got, _, _ = await fetch_all(patched(streams))
    assert got == {n: plain for n, (_, _, plain) in streams.items()}


async def test_trailing_garbage_after_a_stream_is_corrupt():
    text = MEMBERS["small.txt"]
    with pytest.raises(CorruptData) as e:
        await fetch_all(patched({"z.txt": (93, zstd.compress(text) + b"not a frame", text)}))
    assert e.value.__cause__ is not None


@pytest.mark.parametrize("method, extra", [(9, "deflate64"), (93, "zstd"), (20, "zstd"), (34, "brotli")])
async def test_missing_extra_fails_before_any_get(monkeypatch, method, extra):
    def missing():
        raise ImportError("not installed")

    monkeypatch.setitem(decode._EXTRAS, method, (extra, missing))
    monkeypatch.setattr(decode, "_available", {})
    with pytest.raises(UnsupportedCompressionMethod, match=rf"deepfetch\[{extra}\]") as e:
        resolve_decoder(method)
    assert e.value.extra == extra
    assert resolve_decoder(method, overrides={method: Deflate64}) is Deflate64


async def test_corrupt_stream_raises_corrupt_data():
    data = bytearray((FIXTURES / "7z-bzip2.zip").read_bytes())
    _, entries, _ = zipfix.split(bytes(data))
    e = next(e for e in entries if e["name"] == b"window.bin")
    at = e["lho"] + 30 + e["nlen"] + 200  # well inside the BZIP2 stream
    data[at:at + 64] = bytes(64)
    with pytest.raises(CorruptData, match="does not decode") as err:
        await fetch_all(bytes(data))
    assert isinstance(err.value.__cause__, OSError)


def _feed(checked: CheckedDecoder, stored: bytes, size: int) -> bytes:
    out = bytearray()
    for i in range(0, len(stored), size):
        for piece in checked.feed(stored[i:i + size]):
            assert len(piece) <= OUTPUT_WINDOW
            out += piece
    checked.finish()
    return bytes(out)


def _deflate64(data: bytes) -> bytes:
    d = inflate64.Deflater()
    return d.deflate(data) + d.flush()


@pytest.mark.parametrize("size", [1, 7, 300, 1 << 20])
def test_deflate64_any_input_split(size):
    data = MEMBERS["window.bin"] + MEMBERS["text.txt"][:500_000]
    checked = CheckedDecoder(Deflate64, len(data), zlib.crc32(data))
    assert _feed(checked, _deflate64(data), size) == data


def test_deflate64_bomb_is_bounded():
    bomb = _deflate64(bytes(256 << 20))
    checked = CheckedDecoder(Deflate64, 3 * OUTPUT_WINDOW + 5, 0)
    with pytest.raises(SizeMismatch):
        _feed(checked, bomb, len(bomb))
    held = checked._decoder._out
    assert len(held) <= Deflate64.SLICE * 65_538  # one slice's output at most


def test_zip_lzma_header_split_byte_by_byte():
    data = MEMBERS["text.txt"][:200_000]
    c = zipfile.LZMACompressor()  # zipfile's writer: header, properties, end marker
    stored = c.compress(data) + c.flush()
    assert len(stored) < 5000
    checked = CheckedDecoder(ZipLZMA, len(data), zlib.crc32(data))
    assert _feed(checked, stored, 1) == data


def test_zip_lzma_bad_properties_length():
    checked = CheckedDecoder(ZipLZMA, 10, 0)
    with pytest.raises(CorruptData, match="properties are 9 bytes"):
        _feed(checked, b"\x09\x14\x09\x00" + bytes(20), 4)


async def test_brotli_method_34_round_trips():
    """Microsoft Store apps write Brotli as method 34, outside APPNOTE."""
    import brotli

    text, window = MEMBERS["text.txt"], MEMBERS["window.bin"]
    streams = {"br.txt": (34, brotli.compress(text), text), "br.bin": (34, brotli.compress(window, quality=5), window)}
    got, ptrs, reader = await fetch_all(patched(streams))
    assert got == {n: plain for n, (_, _, plain) in streams.items()}
    async with Client(reader) as client:
        assert await client.fetch(ptrs["br.txt"], first=7000) == text[:7000]


@pytest.mark.parametrize("size", [1, 300, 1 << 20])
def test_brotli_any_input_split(size):
    import brotli

    data = MEMBERS["window.bin"] + MEMBERS["text.txt"][:500_000]
    checked = CheckedDecoder(Brotli, len(data), zlib.crc32(data))
    assert _feed(checked, brotli.compress(data), size) == data


def test_brotli_bomb_is_bounded():
    import brotli

    bomb = brotli.compress(bytes(64 << 20), quality=11)
    checked = CheckedDecoder(Brotli, 3 * OUTPUT_WINDOW + 5, 0)
    with pytest.raises(SizeMismatch):
        _feed(checked, bomb, len(bomb))  # _feed asserts every piece fits OUTPUT_WINDOW
    assert len(checked._decoder._out) <= 4 * OUTPUT_WINDOW


async def test_corrupt_brotli_raises_corrupt_data():
    import brotli

    text = MEMBERS["text.txt"]
    stored = bytearray(brotli.compress(text))
    stored[len(stored) // 2 : len(stored) // 2 + 32] = bytes(32)
    with pytest.raises(CorruptData):
        await fetch_all(patched({"br.txt": (34, bytes(stored), text)}))


def _skippable(n: int) -> bytes:
    """A Zstandard skippable frame holding n bytes, as pzstd writes before each frame."""
    return (0x184D2A50).to_bytes(4, "little") + n.to_bytes(4, "little") + bytes(n)


@pytest.mark.parametrize("size", [1, 4096, 1 << 20])
def test_streams_that_decode_to_nothing_are_skipped(size):
    data = MEMBERS["window.bin"]
    half = len(data) // 2
    cases = [
        (decode.zstd_decoder, _skippable(4) + zstd.compress(data[:half]) + _skippable(4) + zstd.compress(data[half:])),
        (decode.bzip2_decoder, bz2.compress(b"") + bz2.compress(b"") + bz2.compress(data)),
    ]
    for factory, stored in cases:
        assert _feed(CheckedDecoder(factory, len(data), zlib.crc32(data)), stored, size) == data


def test_overrun_after_an_empty_stream_is_caught():
    data = MEMBERS["small.txt"]
    stored = bz2.compress(data) + bz2.compress(b"") + bz2.compress(b"x")
    with pytest.raises(SizeMismatch):
        _feed(CheckedDecoder(decode.bzip2_decoder, len(data), zlib.crc32(data)), stored, len(stored))


def test_many_tiny_frames_feed_in_bounded_slices():
    frames = b"".join(zstd.compress(b"ab") for _ in range(50_000))
    d = decode.zstd_decoder()
    out = bytearray()
    out += d.decompress(frames, OUTPUT_WINDOW)
    while not d.needs_input:
        out += d.decompress(b"", OUTPUT_WINDOW)
    assert out == b"ab" * 50_000
    assert len(d._d.unused_data) <= decode.Concatenated.SLICE


def test_huge_dictionaries_are_refused():
    props = bytes([0x5D]) + (decode.MAX_WINDOW + 1).to_bytes(4, "little")
    with pytest.raises(CorruptData, match="over MAX_WINDOW"):
        _feed(CheckedDecoder(ZipLZMA, 10, 0), b"\x09\x14\x05\x00" + props + bytes(64), 100)
    xz = lzma.compress(b"x", format=lzma.FORMAT_XZ, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 30}])
    with pytest.raises(CorruptData, match="xz_decoder"):
        _feed(CheckedDecoder(decode.xz_decoder, 1, zlib.crc32(b"x")), xz, 100)


def test_brotli_large_input_chunks_are_not_quadratic():
    """Review 08: slicing 4 KiB off the front of the input copied the rest each time."""
    import os
    import time

    import brotli

    plain = os.urandom(8 << 20)  # incompressible, so the stream is as long as the data
    checked = CheckedDecoder(Brotli, len(plain), zlib.crc32(plain))
    started = time.perf_counter()
    assert _feed(checked, brotli.compress(plain, quality=1), 8 << 20) == plain
    assert time.perf_counter() - started < 2  # 0.02 s fixed, about 1.4 s before
