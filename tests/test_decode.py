import os
import zlib

import pytest

from deepfetch.codecs.decode import (
    BUILTIN_DECODERS,
    OUTPUT_WINDOW,
    CheckedDecoder,
    ZlibDeflate,
    crc32,
    deflate_decoder,
    resolve_decoder,
)
from deepfetch.errors import CRCMismatch, EncryptedMember, SizeMismatch, UnsupportedCompressionMethod

DECODERS = pytest.mark.parametrize("factory", [deflate_decoder, ZlibDeflate], ids=["isal", "zlib"])


def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def chunks(data: bytes, size: int):
    for i in range(0, len(data), size):
        yield data[i:i + size]


def run(checked: CheckedDecoder, data: bytes, size: int) -> bytes:
    out = bytearray()
    for chunk in chunks(data, size):
        for piece in checked.feed(chunk):
            assert len(piece) <= OUTPUT_WINDOW
            out += piece
    checked.finish()
    return bytes(out)


def sample(n: int) -> bytes:
    # Compressible but not trivial: repeated random blocks.
    return (os.urandom(4096) * (n // 4096 + 1))[:n]


@DECODERS
@pytest.mark.parametrize("n,size", [(0, 7), (1000, 7), (3 * OUTPUT_WINDOW + 17, 65_537)])
def test_deflate_round_trip(factory, n, size):
    data = sample(n)
    checked = CheckedDecoder(factory, len(data), zlib.crc32(data))
    assert run(checked, deflate(data), size) == data
    assert checked.done


@DECODERS
def test_bomb_is_bounded(factory):
    bomb = deflate(bytes(200_000_000))
    usize = 3 * OUTPUT_WINDOW + 5
    checked = CheckedDecoder(factory, usize, 0)
    pieces = []
    with pytest.raises(SizeMismatch):
        for piece in checked.feed(bomb):
            assert len(piece) <= OUTPUT_WINDOW
            pieces.append(len(piece))
    # The piece that overruns raises instead of being yielded.
    assert pieces == [OUTPUT_WINDOW] * 3
    assert checked.produced == usize + 1


@DECODERS
def test_overrun_in_a_later_chunk_raises(factory):
    data = sample(5000)
    stream = deflate(data)
    checked = CheckedDecoder(factory, 4000, zlib.crc32(data[:4000]))
    with pytest.raises(SizeMismatch):
        for chunk in chunks(stream, 1):
            list(checked.feed(chunk))
        checked.finish()


@DECODERS
def test_crc_mismatch(factory):
    data = sample(10_000)
    with pytest.raises(CRCMismatch, match=f"{zlib.crc32(data):08x}"):
        run(CheckedDecoder(factory, len(data), zlib.crc32(data) ^ 1), deflate(data), 999)


@DECODERS
def test_truncated_input_fails_at_finish(factory):
    data = os.urandom(50_000)
    stream = deflate(data)[:-1000]
    checked = CheckedDecoder(factory, len(data), zlib.crc32(data))
    with pytest.raises(SizeMismatch, match="50000"):
        run(checked, stream, 4096)


@DECODERS
def test_partial_read_stops_at_limit_without_crc(factory):
    data = sample(2 * OUTPUT_WINDOW + 3)
    checked = CheckedDecoder(factory, len(data), 12345, limit=OUTPUT_WINDOW + 1)
    assert run(checked, deflate(data), 100_000) == data[:OUTPUT_WINDOW + 1]
    assert checked.done
    assert list(checked.feed(b"more")) == []


@DECODERS
def test_limit_at_or_past_usize_is_a_full_read(factory):
    data = sample(1000)
    with pytest.raises(CRCMismatch):
        run(CheckedDecoder(factory, len(data), 0, limit=5000), deflate(data), 100)


def test_stored_round_trip_and_partial():
    data = os.urandom(2 * OUTPUT_WINDOW + 10)
    assert run(CheckedDecoder(None, len(data), zlib.crc32(data)), data, 3 * OUTPUT_WINDOW) == data
    part = CheckedDecoder(None, len(data), 0, limit=10)
    assert run(part, data, 7) == data[:10]


def test_stored_size_errors():
    with pytest.raises(SizeMismatch):
        run(CheckedDecoder(None, 5, 0), b"123456", 10)
    with pytest.raises(SizeMismatch):
        run(CheckedDecoder(None, 10, 0), b"12345", 10)
    with pytest.raises(CRCMismatch):
        run(CheckedDecoder(None, 5, 0), b"12345", 2)


def test_resolve_decoder():
    assert resolve_decoder(0) is None
    assert resolve_decoder(8) is BUILTIN_DECODERS[8]
    with pytest.raises(EncryptedMember):
        resolve_decoder(8, encrypted=True)
    with pytest.raises(EncryptedMember):
        resolve_decoder(99)
    with pytest.raises(UnsupportedCompressionMethod, match="Imploded") as e:
        resolve_decoder(6)
    assert e.value.method == 6
    with pytest.raises(UnsupportedCompressionMethod):
        resolve_decoder(4242)
    assert resolve_decoder(98, overrides={98: ZlibDeflate}) is ZlibDeflate
    assert resolve_decoder(8, overrides={8: ZlibDeflate}) is ZlibDeflate


def test_crc32_matches_zlib():
    data = os.urandom(10_000)
    assert crc32(data) == zlib.crc32(data)
    assert crc32(data[5000:], crc32(data[:5000])) == zlib.crc32(data)


def test_zlib_adapter_protocol():
    data = sample(100_000)
    d = ZlibDeflate()
    out = d.decompress(deflate(data), 10)
    assert out == data[:10] and not d.needs_input and not d.eof
    while not d.eof:
        out += d.decompress(b"", 4096)
    assert out == data
    with pytest.raises(ValueError):
        ZlibDeflate().decompress(b"", 0)


def test_overrun_caught_when_size_is_a_window_multiple():
    # Review finding: with usize an exact multiple of OUTPUT_WINDOW, the last call
    # filled the size and extra output stayed hidden inside the decoder.
    import zlib

    from deepfetch.codecs.decode import CheckedDecoder, OUTPUT_WINDOW, crc32, deflate_decoder
    from deepfetch.errors import SizeMismatch

    good = b"A" * (2 * OUTPUT_WINDOW)
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    stream = c.compress(good + b"EXTRA" * 1000) + c.flush()
    dec = CheckedDecoder(deflate_decoder, len(good), crc32(good))
    list(dec.feed(stream))
    with pytest.raises(SizeMismatch):
        dec.finish()
