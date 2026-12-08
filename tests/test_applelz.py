"""LZVN, LZFSE and LZBITMAP against vectors from Apple's reference encoder and
libzbitmap (see tests/fixtures/applelz/make_vectors.py), hand-built streams for
each opcode and block kind, and hostile input."""

from __future__ import annotations

import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from deepfetch.codecs.applelz import lzbitmap_decompress, lzfse_decompress, lzvn_decompress
from deepfetch.errors import CorruptData

FIXTURE = Path(__file__).parent / "fixtures" / "applelz"
VECTORS = json.loads((FIXTURE / "vectors.json").read_text())
DECODE = {"lzvn": lzvn_decompress, "lzfse": lzfse_decompress, "lzbitmap": lzbitmap_decompress}
EOS = b"\x06" + bytes(7)


def vector(name: str) -> bytes:
    return (FIXTURE / name).read_bytes()


@pytest.mark.parametrize("name", sorted(VECTORS))
def test_vector_decodes_to_its_digest(name):
    v = VECTORS[name]
    out = DECODE[v["codec"]](vector(name), v["size"])
    assert len(out) == v["size"]
    assert hashlib.sha256(out).hexdigest() == v["sha256"]


@pytest.mark.parametrize("name", ["text-64k.lzvn", "text-64k.lzfse", "binary-64k.zbm"])
def test_vector_with_room_to_spare_and_without_enough(name):
    v = VECTORS[name]
    decode = DECODE[v["codec"]]
    assert len(decode(vector(name), v["size"] + 100)) == v["size"]
    with pytest.raises(CorruptData):
        decode(vector(name), v["size"] - 1)


def test_vectors_cover_every_lzfse_block_kind():
    blocks = b"".join(vector(n) for n, v in VECTORS.items() if v["codec"] == "lzfse")
    for magic in (b"bvx1", b"bvx2", b"bvxn", b"bvx-", b"bvx$"):
        assert magic in blocks
    assert vector("records-256k.lzfse").count(b"bvx2") >= 2  # matches reach into the previous block


# LZVN, opcode by opcode

def sml_d(lit: bytes, m: int, d: int) -> bytes:  # LLMMMDDD DDDDDDDD
    return bytes([len(lit) << 6 | (m - 3) << 3 | d >> 8, d & 0xFF]) + lit


def med_d(lit: bytes, m: int, d: int) -> bytes:  # 101LLMMM DDDDDDMM DDDDDDDD
    return bytes([0xA0 | len(lit) << 3 | (m - 3) >> 2]) + struct.pack("<H", d << 2 | (m - 3) & 3) + lit


def lrg_d(lit: bytes, m: int, d: int) -> bytes:  # LLMMM111 DDDDDDDD DDDDDDDD
    return bytes([len(lit) << 6 | (m - 3) << 3 | 7]) + struct.pack("<H", d) + lit


def pre_d(lit: bytes, m: int) -> bytes:  # LLMMM110
    return bytes([len(lit) << 6 | (m - 3) << 3 | 6]) + lit


def literal(lit: bytes) -> bytes:  # 1110LLLL or 11100000 LLLLLLLL
    return (bytes([0xE0 | len(lit)]) if len(lit) < 16 else bytes([0xE0, len(lit) - 16])) + lit


def match(m: int) -> bytes:  # 1111MMMM or 11110000 MMMMMMMM
    return bytes([0xF0 | m]) if m < 16 else bytes([0xF0, m - 16])


class Plain:
    """The expected output, built one literal or byte-by-byte match at a time."""

    def __init__(self):
        self.out = bytearray()

    def lit(self, b: bytes) -> Plain:
        self.out += b
        return self

    def copy(self, m: int, d: int) -> Plain:
        for _ in range(m):
            self.out.append(self.out[-d])
        return self


def test_lzvn_every_opcode():
    stream = (literal(b"abc") + sml_d(b"d", 3, 4) + pre_d(b"e", 4) + b"\x0e" + med_d(b"", 20, 2)
              + lrg_d(b"fg", 5, 34) + match(5) + match(20) + literal(bytes(range(20))) + b"\x16" + EOS)
    want = (Plain().lit(b"abc").lit(b"d").copy(3, 4).lit(b"e").copy(4, 4).copy(20, 2).lit(b"fg").copy(5, 34)
            .copy(5, 34).copy(20, 34).lit(bytes(range(20)))).out
    assert lzvn_decompress(stream, len(want)) == want
    assert lzvn_decompress(stream, len(want) + 50) == want  # the end-of-stream opcode ends it early


def test_lzvn_full_output_may_end_without_its_end_of_stream_opcode():
    assert lzvn_decompress(literal(b"abcd"), 4) == b"abcd"
    assert lzvn_decompress(literal(b"abcd") + EOS[:3], 4) == b"abcd"


@pytest.mark.parametrize("stream, size, msg", [
    (b"\x70" + EOS, 10, "undefined"),
    (b"\x1e" + EOS, 10, "undefined"),
    (sml_d(b"", 3, 5) + EOS, 10, "does not fit"),                # a match before the start of the output
    (pre_d(b"a", 3) + EOS, 10, "does not fit"),                  # no previous distance yet
    (literal(b"abc") + match(4) + EOS, 10, "does not fit"),      # likewise
    (literal(b"abc") + sml_d(b"", 10, 3) + EOS, 8, "does not fit"),  # a match past the decoded size
    (literal(b"abcdef") + EOS, 4, "runs past"),                  # a literal past the decoded size
    (literal(b"abcdef")[:4], 10, "runs past"),                   # a literal past the input
    (sml_d(b"ab", 3, 1)[:3], 10, "runs past"),
    (literal(b"abc"), 10, "runs past its input"),                # no end-of-stream opcode
    (literal(b"abc") + EOS[:4], 10, "cut short"),
    (lrg_d(b"", 3, 1)[:2], 10, "runs past its input"),
    (b"", 1, "runs past its input"),
])
def test_lzvn_hostile_streams_raise(stream, size, msg):
    with pytest.raises(CorruptData, match=msg):
        lzvn_decompress(stream, size)


# LZFSE blocks

def test_lzfse_stored_and_lzvn_blocks_chain():
    lzvn = literal(b"world") + sml_d(b"", 6, 11) + EOS  # reaches back into the stored block
    stream = (b"bvx-" + struct.pack("<I", 6) + b"hello " + b"bvxn" + struct.pack("<II", 11, len(lzvn)) + lzvn
              + b"bvx-" + struct.pack("<I", 0) + b"bvx$" + b"trailing bytes")
    assert lzfse_decompress(stream, 100) == b"hello worldhello "


def v1_with(offset: int, fmt: str, value: int) -> bytes:
    """text-64k-v1.lzfse with one field of its bvx1 header replaced."""
    b = bytearray(vector("text-64k-v1.lzfse"))
    struct.pack_into(fmt, b, offset, value)
    return bytes(b)


def v2_with(offset: int, fmt: str, value: int) -> bytes:
    b = bytearray(vector("text-64k.lzfse"))
    struct.pack_into(fmt, b, offset, value)
    return bytes(b)


TEXT = vector("text-64k.lzfse")


@pytest.mark.parametrize("stream, size, msg", [
    (b"", 0, "ends without its end-of-stream"),
    (b"bvx", 0, "ends without its end-of-stream"),
    (b"bvxX" + bytes(12), 10, "magic"),
    (b"bvx-" + struct.pack("<I", 10) + b"abc", 10, "stored block of 10"),
    (b"bvx-" + struct.pack("<I", 10) + bytes(10) + b"bvx$", 5, "stored block of 10"),
    (b"bvx-\x01", 10, "cut short"),
    (b"bvxn" + struct.pack("<II", 3, 4) + literal(b"abc") + b"bvx$", 10, "end-of-stream opcode"),
    (b"bvxn" + struct.pack("<II", 4, 12) + literal(b"abc") + EOS + b"bvx$", 10, "end-of-stream opcode"),
    (b"bvxn" + struct.pack("<II", 3, 99) + literal(b"abc") + EOS + b"bvx$", 10, "does not fit"),
    (b"bvxn" + struct.pack("<I", 3), 10, "cut short"),
    (TEXT[:-4], 65536, "ends without its end-of-stream"),
    (TEXT[: len(TEXT) // 2], 65536, "runs past its input"),
    (TEXT[:20], 65536, "cut short"),
    (TEXT, 65535, "runs past the output"),
    (v2_with(24, "<I", 16), 65536, "does not fit"),              # a header shorter than its fixed fields
    (v2_with(24, "<I", 40), 65536, "inside its frequency"),     # one too short for its frequencies
    (v1_with(50, "<H", 65), 65536, "out of range"),              # L frequencies summing past 64 states
    (v1_with(32, "<H", 1024), 65536, "out of range"),            # a literal state past 1024
    (v1_with(12, "<I", 40004), 65536, "out of range"),           # more literals than a block holds
    (v1_with(28, "<i", 3), 65536, "too short|start"),            # a literal bit count past 0
    (v1_with(4, "<I", 65535), 65536, "do not fit"),              # n_raw_bytes below what the triples make
    (v1_with(4, "<I", 65537), 70000, "decoded 65536 bytes"),     # and above it
    (vector("text-64k-v1.lzfse")[:700], 65536, "cut short"),
])
def test_lzfse_hostile_streams_raise(stream, size, msg):
    with pytest.raises(CorruptData, match=msg):
        lzfse_decompress(stream, size)


# LZBITMAP chunks

def zbm(dlen: int, data: bytes = b"", periods: bytes = b"", inline: bytes = b"", nibbles: list[int] = (),
        bitmaps: list[tuple[int, int]] = ()) -> bytes:
    """One compressed LZBITMAP chunk: the 15-byte header, literals, periods, inline
    bitmaps, bitmap number nibbles (low nibble first) and 12 packed bitmaps."""
    nib = list(nibbles) + [0] * (len(nibbles) & 1)
    nib_bytes = bytes(nib[i] | nib[i + 1] << 4 for i in range(0, len(nib), 2))
    packed = 0
    for i, (bmp, nper) in enumerate(list(bitmaps) + [(0, 0)] * (12 - len(bitmaps))):
        packed |= (bmp | nper << 8) << (10 * i)
    m1 = 15 + len(data)
    m2 = m1 + len(periods)
    m3 = m2 + len(inline)
    body = data + periods + inline + nib_bytes + packed.to_bytes(17, "little")
    u24 = lambda v: struct.pack("<I", v)[:3]  # noqa: E731
    return u24(15 + len(body)) + u24(dlen) + u24(m1) + u24(m2) + u24(m3) + body


def stream(*chunks: bytes) -> bytes:
    return b"ZBM\x09" + b"".join(chunks) + bytes([6, 0, 0, 0, 0, 0])


LITERAL8 = (0xFF, 0)
BACK = (0x00, 0)


def test_lzbitmap_literals_then_period_copies():
    # Bitmap 3 is 8 literals, bitmap 4 copies 8 bytes from 8 back: 3, 4, 4, 4.
    assert lzbitmap_decompress(stream(zbm(32, b"abcdefgh", nibbles=[3, 4, 4, 4], bitmaps=[LITERAL8, BACK])),
                               32) == b"abcdefgh" * 4


def test_lzbitmap_repeat_counts_and_a_short_period():
    # 4 then 0xF, 0xF, 0: bitmap 4 applies 4 + 15 + 0 = 19 times.
    s = stream(zbm(160, b"abcdefgh", nibbles=[3, 4, 15, 15, 0], bitmaps=[LITERAL8, BACK]))
    assert lzbitmap_decompress(s, 160) == b"abcdefgh" * 20
    # Number 1: the next inline bitmap, with one period byte. 3 literals, then
    # bytes 3 back, which overlap the bytes being written.
    assert lzbitmap_decompress(stream(zbm(8, b"abc", bytes([3]), bytes([0x07]), [1])), 8) == b"abcabcab"


def test_lzbitmap_mixed_bitmap_stored_chunk_and_reach_into_earlier_chunks():
    first = zbm(16, b"abcdefghWXYZ", nibbles=[3, 4], bitmaps=[LITERAL8, (0x0F, 0)])
    stored = bytes([6 + 3, 0, 0, 3, 0, 0]) + b"123"
    second = zbm(8, nibbles=[3], bitmaps=[(0x00, 2)], periods=struct.pack("<H", 11))
    assert lzbitmap_decompress(stream(first, stored, second), 100) == b"abcdefghWXYZefgh123" + b"WXYZefgh"


def test_lzbitmap_stops_at_its_end_chunk_and_repeats_past_the_end_are_ignored():
    s = stream(zbm(20, b"abcdefgh", nibbles=[3, 4, 15, 15, 15, 0], bitmaps=[LITERAL8, BACK]))
    assert lzbitmap_decompress(s + b"junk", 20) == b"abcdefgh" * 2 + b"abcd"


@pytest.mark.parametrize("data, size, msg", [
    (b"ZBM\x08" + bytes(6), 10, "ZBM"),
    (b"ZBM\x09", 10, "end chunk"),
    (b"ZBM\x09" + bytes([3, 0, 0, 0, 0, 0]), 10, "does not fit"),                 # a chunk shorter than its header
    (b"ZBM\x09" + bytes([60, 0, 0, 3, 0, 0]) + b"abc", 10, "does not fit"),       # a chunk past the input
    (b"ZBM\x09" + bytes([9, 0, 0, 3, 0, 0]) + b"abc" + bytes(6), 2, "decoded bytes"),  # past the decoded size
    (b"ZBM\x09" + bytes([7, 0x80, 0, 1, 0x80, 0]) + bytes(0x8001), 1 << 20, "decoded bytes"),  # past 32 KiB
    (stream(zbm(16, b"abcdefgh", nibbles=[4, 4], bitmaps=[LITERAL8, BACK])), 16, "reaches before"),
    (stream(zbm(8, b"ab", nibbles=[4], bitmaps=[LITERAL8, (0x03, 0)])), 8, "reaches before"),
    (stream(zbm(8, b"abc", nibbles=[15])), 8, "number 15"),
    (stream(zbm(64, nibbles=[3] * 8, bitmaps=[LITERAL8])), 64, "literals run past"),
    (stream(zbm(8, b"a", bytes([0]), b"\x01", [1])), 8, "period is 0"),
    (stream(zbm(8, nibbles=[3], bitmaps=[(0, 3)])), 8, "more than 2 period bytes"),
    (b"ZBM\x09" + bytes([16, 0, 0, 8, 0, 0]) + bytes(10), 8, "too short for its bitmaps"),
    (b"ZBM\x09" + bytes([30, 0, 0, 8, 0, 0, 99, 0, 0, 15, 0, 0, 15, 0, 0]) + bytes(15), 8, "offset is past"),
])
def test_lzbitmap_hostile_streams_raise(data, size, msg):
    with pytest.raises(CorruptData, match=msg):
        lzbitmap_decompress(data, size)


def at_chunk_end(chunk: bytes, field: int) -> bytes:
    """`chunk` with metadata offset `field` (0 periods, 1 inline bitmaps) moved to
    its last byte, which becomes 0xFF as a bitmap or 8 as a period."""
    c = bytearray(chunk)
    c[-1] = 0xFF if field else 8
    c[6 + 3 * field : 9 + 3 * field] = struct.pack("<I", len(c) - 1)[:3]
    return bytes(c)


def test_lzbitmap_metadata_that_runs_past_the_chunk_raises():
    with pytest.raises(CorruptData, match="inline bitmaps run past"):
        lzbitmap_decompress(stream(at_chunk_end(zbm(16, b"abcdefgh" * 2, nibbles=[0, 0]), 1)), 16)
    chunk = zbm(16, b"abcdefgh" * 2, inline=bytes([0xFF, 0xFF]), nibbles=[1, 1])
    with pytest.raises(CorruptData, match="periods run past"):
        lzbitmap_decompress(stream(at_chunk_end(chunk, 0)), 16)


def test_lzbitmap_repeat_count_overflow_raises():
    s = stream(zbm(0x8000, b"abcdefgh", nibbles=[3, 4] + [15] * 4400 + [0], bitmaps=[LITERAL8, BACK]))
    with pytest.raises(CorruptData, match="overflows"):
        lzbitmap_decompress(s, 0x8000)


@pytest.mark.parametrize("codec", ["lzvn", "lzfse", "lzbitmap"])
def test_mutated_vectors_raise_only_corrupt_data(codec):
    rng = random.Random(codec)
    names = [n for n, v in VECTORS.items() if v["codec"] == codec and v["size"] <= 65536]
    for _ in range(150):
        name = rng.choice(names)
        b = bytearray(vector(name))
        if rng.random() < 0.2:
            del b[rng.randrange(len(b) + 1) :]
        else:
            for _ in range(rng.randint(1, 4)):
                b[rng.randrange(min(len(b), 64)) if rng.random() < 0.5 else rng.randrange(len(b))] = rng.randrange(256)
        size = VECTORS[name]["size"]
        try:
            assert len(DECODE[codec](bytes(b), size)) <= size
        except CorruptData:
            pass
