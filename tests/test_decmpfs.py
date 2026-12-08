"""decmpfs: attribute payloads and resource forks of every type, built here around
the codec vectors in tests/fixtures/applelz, range reads, read counts and hostile
tables."""

from __future__ import annotations

import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest

from deepfetch.codecs import applelz
from deepfetch.filesystems.decmpfs import Decmpfs, check, decmpfs_read, parse, read_inline
from deepfetch.errors import CorruptData, InvalidArchive, UnsupportedCompressionMethod

FIXTURE = Path(__file__).parent / "fixtures" / "applelz"
VECTORS = json.loads((FIXTURE / "vectors.json").read_text())
DECODE = {"lzvn": applelz.lzvn_decompress, "lzfse": applelz.lzfse_decompress, "lzbitmap": applelz.lzbitmap_decompress}
K64 = 1 << 16


def vector(name: str) -> tuple[bytes, bytes]:
    """(encoded, decoded) bytes of a fixture vector, the decoded ones checked against its digest."""
    enc = (FIXTURE / name).read_bytes()
    v = VECTORS[name]
    plain = DECODE[v["codec"]](enc, v["size"])
    assert hashlib.sha256(plain).hexdigest() == v["sha256"]
    return enc, plain


def attr(kind: int, size: int, payload: bytes = b"") -> bytes:
    return struct.pack("<4sIQ", b"fpmc", kind, size) + payload


def fork_table(chunks: list[bytes]) -> bytes:
    """A type 8, 10, 12 or 14 resource fork: chunk offsets from the start of the
    fork, one more than there are chunks, then the chunks."""
    offs = [4 * (len(chunks) + 1)]
    for c in chunks:
        offs.append(offs[-1] + len(c))
    return struct.pack(f"<{len(offs)}I", *offs) + b"".join(chunks)


def fork_zlib(chunks: list[bytes]) -> bytes:
    """A type 4 resource fork: a 256-byte resource fork header, the 4-byte
    big-endian resource length, then the chunk count and (offset, size) pairs
    counted from the count, then the chunks, then a stand-in resource map."""
    table = struct.pack("<I", len(chunks))
    off = 4 + 8 * len(chunks)
    for c in chunks:
        table += struct.pack("<II", off, len(c))
        off += len(c)
    res = table + b"".join(chunks)
    rmap = bytes(50)
    head = struct.pack(">IIII", 0x100, 0x100 + 4 + len(res), 4 + len(res), len(rmap))
    return head + bytes(0x100 - 16) + struct.pack(">I", len(res)) + res + rmap


class Fork:
    """A resource fork as `fork(s, e)`, recording each read."""

    def __init__(self, data: bytes):
        self.data, self.reads = data, []

    async def __call__(self, s, e):
        self.reads.append((s, e))
        yield self.data[s:e]


async def read(info: Decmpfs, fork: bytes | None, start: int = 0, end: int | None = None,
               size: int | None = None) -> tuple[bytes, list]:
    f = Fork(fork) if fork is not None else None
    end = info.size if end is None else end
    out = b"".join([c async for c in decmpfs_read(info, f, len(fork) if size is None and fork else size or 0,
                                                  start, end)])
    return out, f.reads if f else []


TEXT_LZVN, TEXT = vector("text-64k.lzvn")
BIN_LZVN, BIN = vector("binary-64k.lzvn")
SHORT_LZVN, SHORT = vector("short-200.lzvn")


# Attribute types

@pytest.mark.parametrize("kind, payload, plain", [
    (1, b"hello there", b"hello"),                                  # type 1 keeps the plain bytes after the header
    (3, zlib.compress(b"zlib attr " * 30), b"zlib attr " * 30),
    (3, b"\xff" + b"stored zlib", b"stored zlib"),                 # low nibble 0xF: stored
    (3, b"\x0f" + b"stored zlib", b"stored zlib"),
    (5, b"", bytes(3000)),
    (7, SHORT_LZVN, SHORT),
    (7, b"\x06" + b"stored lzvn", b"stored lzvn"),
    (9, b"\xcc" + b"plain nine", b"plain nine"),
    (11, vector("short-200.lzfse")[0], SHORT),
    (11, b"\xff" + b"stored lzfse", b"stored lzfse"),
    (13, vector("libzbitmap-005.zbm")[0], vector("libzbitmap-005.zbm")[1]),
    (13, b"\xff" + b"stored lzbitmap", b"stored lzbitmap"),
])
async def test_attribute_types(kind, payload, plain):
    info = parse(attr(kind, len(plain), payload))
    assert not info.in_fork
    assert read_inline(info) == plain
    assert (await read(info, None, 2, len(plain) - 1))[0] == plain[2:-1]


async def test_type_5_reads_zeros_in_pieces_without_building_the_file():
    info = parse(attr(5, 1 << 50))
    pieces = []
    async for piece in decmpfs_read(info, None, 0, 5, 3 * (1 << 20) + 7):
        pieces.append(len(piece))
    assert pieces == [1 << 20, 1 << 20, 1 << 20, 2]


# Resource fork types

def chunked(plain: bytes) -> list[bytes]:
    return [plain[i : i + K64] for i in range(0, len(plain), K64)]


PLAIN3 = TEXT + BIN + SHORT
FORKS = {
    4: fork_zlib([zlib.compress(TEXT), b"\xff" + BIN, zlib.compress(SHORT)]),
    8: fork_table([TEXT_LZVN, b"\x06" + BIN, SHORT_LZVN]),
    10: fork_table([b"\xcc" + c for c in chunked(PLAIN3)]),
    12: fork_table([vector("text-64k.lzfse")[0], b"\xff" + BIN, vector("short-200.lzfse")[0]]),
    14: fork_table([b"\xff" + TEXT, vector("binary-64k.zbm")[0], b"\xff" + SHORT]),
}


@pytest.mark.parametrize("kind", sorted(FORKS))
async def test_fork_types_whole_and_ranges(kind):
    info = parse(attr(kind, len(PLAIN3)))
    assert info.in_fork
    out, reads = await read(info, FORKS[kind])
    assert out == PLAIN3
    assert len(reads) == 2  # review 5: a zlib fork reads its header, count and table entries in one read
    # A range that starts and ends mid-chunk, inside one chunk, and the last byte.
    for s, e in [(K64 - 10, 2 * K64 + 5), (100, 200), (K64 + 1, 2 * K64 - 1), (len(PLAIN3) - 1, len(PLAIN3))]:
        assert (await read(info, FORKS[kind], s, e))[0] == PLAIN3[s:e]


async def test_fork_read_touches_only_the_chunks_and_entries_it_needs():
    info = parse(attr(8, len(PLAIN3)))
    out, reads = await read(info, FORKS[8], K64 + 5, K64 + 10)
    assert out == PLAIN3[K64 + 5 : K64 + 10]
    first = 16  # 4 offsets
    assert reads == [(4, 12), (first + len(TEXT_LZVN), first + len(TEXT_LZVN) + len(BIN) + 1)]


async def test_one_table_read_and_one_chunk_read_per_batch():
    plain = bytes(17 * K64 + 3)
    chunks = [vector("zeros-64k.lzvn")[0]] * 17 + [b"\x06\x00\x00\x00"]
    info = parse(attr(8, len(plain)))
    out, reads = await read(info, fork_table(chunks))
    assert out == plain
    assert len(reads) == 4  # 16 chunks, then 2
    assert reads[0] == (0, 4 * 17) and reads[2] == (4 * 16, 4 * 19)


# Hostile tables and chunks

@pytest.mark.parametrize("kind, fork, size, msg", [
    (8, fork_table([SHORT_LZVN])[:6], 200, "chunk table ends"),            # truncated table
    (8, struct.pack("<II", 8, 9000) + SHORT_LZVN, 200, "spans"),           # a chunk past the fork
    (8, struct.pack("<II", 300, 8) + SHORT_LZVN, 200, "spans"),            # a chunk that ends before it starts
    (10, fork_table([b"\xcc" + bytes(K64 + 1)]), K64, "spans"),            # a chunk of 65538 bytes
    (8, fork_table([SHORT_LZVN]), 300, "decoded"),                         # decodes short of its size
    (8, fork_table([SHORT_LZVN]), 100, "LZVN"),                            # decodes past its size
    (10, fork_table([b"\xcc" + bytes(10)]), 11, "stored bytes"),
    (10, fork_table([b""]), 11, "stored bytes"),                           # an empty chunk
    (12, fork_table([b"\x00" * 30]), 200, "LZFSE"),
    (14, fork_table([b"ZBM\x09"]), 200, "LZBITMAP"),
    (4, fork_zlib([zlib.compress(b"x" * 100)])[:12], 100, "shorter than its header"),
    (4, fork_zlib([zlib.compress(b"x" * 100)])[:0x104], 100, "past its"),  # the count past the fork
    (4, fork_zlib([zlib.compress(b"x" * 100)]), K64 + 1, "lists 1 chunks"),
    (4, fork_zlib([zlib.compress(b"x" * 100)] * 2)[:0x10C], 2 * K64, "chunk table ends"),
    (4, fork_zlib([b"not zlib at all"]), 100, "zlib"),
])
async def test_hostile_forks_raise(kind, fork, size, msg):
    with pytest.raises(CorruptData, match=msg):
        await read(parse(attr(kind, size)), fork)


async def test_chunks_spread_across_the_fork_raise():
    # Type 4 lists each chunk's offset and size, so two chunks of a batch may sit
    # far apart: reading the bytes between them would cost far more than they need.
    c0, c1 = zlib.compress(TEXT), zlib.compress(BIN)
    good = fork_zlib([c0, c1])
    far = bytearray(good + bytes(1 << 20) + c1)
    struct.pack_into("<I", far, 0x104 + 12, len(far) - len(c1) - 0x104)  # chunk 1's offset, from the count
    with pytest.raises(CorruptData, match="spread over"):
        await read(parse(attr(4, 2 * K64)), bytes(far))
    assert (await read(parse(attr(4, 2 * K64)), good))[0] == TEXT + BIN


@pytest.mark.parametrize("value, error", [
    (b"fpmc\x07\x00", InvalidArchive),                         # shorter than the header
    (b"cmpf" + bytes(12), InvalidArchive),                     # the magic backwards
])
def test_bad_attributes_raise(value, error):
    with pytest.raises(error):
        parse(value)


@pytest.mark.parametrize("kind", [0x80000001, 0x80000002, 2, 6, 15])
def test_dataless_and_unknown_types_are_unsupported(kind):
    with pytest.raises(UnsupportedCompressionMethod):
        check(parse(attr(kind, 10)))


async def test_fork_type_without_a_fork_raises():
    with pytest.raises(InvalidArchive, match="no resource fork"):
        await read(parse(attr(8, 10)), None)


@pytest.mark.parametrize("kind, payload, size, msg", [
    (1, b"abc", 10, "holds 3 bytes"),
    (3, b"\xff" + b"ab", 5, "stored bytes"),
    (7, SHORT_LZVN, 201, "LZVN"),
    (9, b"", 5, "stored bytes"),
    (11, b"junk", 5, "LZFSE"),
    (13, b"junk", 5, "LZBITMAP"),
])
def test_hostile_attributes_raise(kind, payload, size, msg):
    with pytest.raises(CorruptData, match=msg):
        read_inline(parse(attr(kind, size, payload)))
