"""WOF (CompactOS) files and named streams against tests/fixtures/wof, whose chunks
wimlib's compressors wrote (make_wof.sh). wof.json holds each file's SHA-256 from
the bytes before compression. Hostile inputs go straight to the decoders and to
`wof_read`."""

import gzip
import hashlib
import json
import random
import struct
from pathlib import Path

import pytest

from deepfetch.errors import CorruptData, InvalidArchive, UnsupportedCompressionMethod
from deepfetch.models import NtfsLayer
from deepfetch.filesystems.ntfs import NtfsContainer, _data, scan_ntfs
from deepfetch.filesystems.wof import lzx_decompress, wof_read, xpress_huffman_decompress
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "wof"
IMAGE = gzip.decompress((FIXTURE / "wof.img.gz").read_bytes())
TRUTH = json.loads((FIXTURE / "wof.json").read_text())
ENTRIES = {e["path"]: e for e in TRUTH["entries"]}
ALL = ["xpress4k.txt", "xpress8k.txt", "xpress16k.txt", "big/xpress4k.log", "lzx.txt", "big/lzx.log"]


async def scan(src=None) -> dict:
    return {r.path: r async for r in scan_ntfs(src or BytesSource(IMAGE))}


async def fetch(container, layer, start=0, end=1 << 62, stored=False) -> bytes:
    f = container.open_stored(layer) if stored else container.open(layer)
    return b"".join([c async for c in f.read(start, end)])


async def test_scan_lists_wof_files_as_files():
    got = await scan()
    for e in TRUTH["entries"]:
        r = got[e["path"]]
        assert (r.record, r.size, r.kind) == (e["record"], e["size"], "file" if e["provider"] == 2 else "link")
    # The compressed bytes are the file's storage, not a stream of its own.
    assert not any(r.stream == "WofCompressedData" for r in got.values())
    zone = got["xpress4k.txt:Zone.Identifier"]
    assert (zone.stream, zone.size) == ("Zone.Identifier", len(TRUTH["zone"]))
    assert await fetch(NtfsContainer(BytesSource(IMAGE)), zone.layer()) == TRUTH["zone"].encode()


@pytest.mark.parametrize("path", ALL)
async def test_wof_file_matches_its_hash_at_any_range(path):
    container = NtfsContainer(BytesSource(IMAGE))
    layer = (await scan())[path].layer()
    whole = await fetch(container, layer)
    assert hashlib.sha256(whole).hexdigest() == ENTRIES[path]["sha256"]
    rnd = random.Random(path)
    for _ in range(30):
        a = rnd.randrange(layer.size)
        b = min(layer.size, a + rnd.choice([1, 100, 4095, 4096, 4097, 40000]))
        assert await fetch(container, layer, a, b) == whole[a:b]


async def test_wof_read_touches_only_the_chunks_it_covers():
    src = BytesSource(IMAGE)
    container = NtfsContainer(src)
    found = await scan()
    layer = found["big/xpress4k.log"].layer()
    await fetch(container, found["xpress8k.txt"].layer(), 0, 1)  # mounts
    before = len(src.reads)
    got = await fetch(container, layer, 500_000, 500_010)
    assert len(src.reads) - before == 3  # the MFT record, two table entries, one chunk
    assert max(e - s for s, e in src.reads[-1:]) < 4096
    before = len(src.reads)
    whole = await fetch(container, layer)
    assert got == whole[500_000:500_010]
    assert len(src.reads) - before == 3  # 400 chunks: the MFT record, one table read, one batch of chunks


async def test_stored_read_and_the_packed_stream():
    """Raw fetch of a WOF file reads its sparse unnamed $DATA. A pointer that names
    the WofCompressedData stream reads the packed bytes, which decode to the file."""
    container = NtfsContainer(BytesSource(IMAGE))
    r = (await scan())["xpress8k.txt"]
    assert await fetch(container, r.layer(), stored=True) == bytes(r.size)
    vol = await container.volume()
    size = _data(await vol.attrs(await vol.record(r.record)), "WofCompressedData").size
    packed = await fetch(container, NtfsLayer(record=r.record, seq=r.seq, name=r.name, size=size,
                                              stream="WofCompressedData"))
    assert len(packed) == size < r.size
    assert await wof(2, r.size, packed) == await fetch(container, r.layer())


async def test_client_fetches_wof_file_and_stream_by_pointer_string():
    from deepfetch import Client, MemberPointer
    from memory import MemoryReader

    reader = MemoryReader(chunk=1 << 20)
    reader.put(IMAGE, key="wof.dd")
    async with Client(reader) as client:
        found = await client.scan("b", "wof.dd")
        records = {r.path: r async for r in found}
        for path in ("xpress16k.txt", "xpress4k.txt:Zone.Identifier"):
            pointer = MemberPointer.decode(str(found.pointer(records[path])))
            data = await client.fetch(pointer)
            want = ENTRIES[path]["sha256"] if path in ENTRIES else hashlib.sha256(TRUTH["zone"].encode()).hexdigest()
            assert hashlib.sha256(data).hexdigest() == want


# XPRESS Huffman streams built by hand. Every symbol gets a 9-bit code, so symbol s
# is written as the 9 bits of s; a match symbol is 256 + offset bits * 16 + length - 3.

FLAT = bytes([0x99]) * 256  # 512 lengths of 9: a complete code


def xpress(symbols, extra_bits=(), table=FLAT) -> bytes:
    bits = "".join(f"{s:09b}" for s in symbols) + "".join(extra_bits)
    bits += "0" * (-len(bits) % 16 + 32)
    words = [int(bits[i : i + 16], 2) for i in range(0, len(bits), 16)]
    return table + b"".join(struct.pack("<H", w) for w in words)


def test_xpress_literals_and_matches():
    # "ab", then a match 2 back and 6 long (one offset bit: 1 << 1 | 0), then 'c'.
    stream = xpress([97, 98, 256 + (1 << 4) + 3], ["0"])
    assert xpress_huffman_decompress(stream, 8) == b"abababab"
    # An overlapping match one back.
    assert xpress_huffman_decompress(xpress([120, 256 + 9]), 13) == b"x" * 13


@pytest.mark.parametrize("stream, size, match", [
    (xpress([256]), 10, "does not fit"),                               # a match before any output
    (xpress([97, 256 + 14]), 5, "does not fit"),                        # a match past the decoded size
    (xpress([97], table=bytes([0x11]) * 256), 4, "over-subscribed"),   # 512 codes of 1 bit
    (xpress([97], table=bytes([0x01]) + bytes(255)), 4, "incomplete"),  # one code of 1 bit
    (xpress([97], table=bytes(256)), 4, "incomplete"),                  # no codes at all
    (FLAT + b"\0\0", 4, "cut short"),                                   # no room for the first words
    (xpress([97] * 4), 1 << 30, "runs past its input"),                 # far more output than input
])
def test_xpress_hostile_streams_raise(stream, size, match):
    with pytest.raises(CorruptData, match=match):
        xpress_huffman_decompress(stream, size)


# The chunk table, through wof_read with an in-memory WofCompressedData stream.

def reader(packed: bytes, short: bool = False):
    async def read(s, e):
        yield packed[s : e - 1 if short else e]
    return read


async def wof(algorithm, size, packed, start=0, end=None, short=False) -> bytes:
    return b"".join([c async for c in wof_read(algorithm, size, len(packed), reader(packed, short),
                                               start, size if end is None else end)])


async def test_pure_wof_range_across_decode_slices(monkeypatch):
    from deepfetch.codecs import native

    monkeypatch.setattr(native, "_fwnt", False)
    data = random.Random(8).randbytes((1 << 20) + 19)
    offsets = range(4096, len(data), 4096)
    packed = struct.pack(f"<{len(offsets)}I", *offsets) + data
    source = BytesSource(packed)
    chunks = wof_read(0, len(data), len(packed), source.read, 37, len(data) - 3)
    assert b"".join([chunk async for chunk in chunks]) == data[37:-3]
    assert len(source.reads) == 2  # one chunk table, one data read


async def test_wof_read_stored_chunks():
    data = random.Random(5).randbytes(4096 * 2 + 10)
    packed = struct.pack("<II", 4096, 8192) + data  # every chunk stored at its full size
    assert await wof(0, len(data), packed) == data
    assert await wof(0, len(data), packed, 4000, 8200) == data[4000:8200]


@pytest.mark.parametrize("algorithm, size, packed, error, match", [
    (0, 3 * 4096, struct.pack("<II", 4096, 100) + bytes(8192), CorruptData, "chunk 1"),   # offsets go back
    (0, 2 * 4096, struct.pack("<I", 5000) + bytes(9000), CorruptData, "chunk 0"),         # a chunk past its size
    (0, 2 * 4096, struct.pack("<I", 4096) + bytes(4000), CorruptData, "chunk 0"),         # the body ends early
    (0, 1 << 60, bytes(100), CorruptData, "table"),                                       # a table past the stream
    (7, 4096, bytes(4096), UnsupportedCompressionMethod, "algorithm 7"),
])
async def test_wof_read_hostile_tables_raise(algorithm, size, packed, error, match):
    with pytest.raises(error, match=match):
        await wof(algorithm, size, packed)


async def test_wof_read_short_stream_raises():
    with pytest.raises(InvalidArchive, match="ends at"):
        await wof(0, 4096, bytes(4096), short=True)


@pytest.mark.parametrize("algorithm, packed, error", [
    (0, None, CorruptData),                         # no WofCompressedData stream
    (9, bytes(16), UnsupportedCompressionMethod),   # an algorithm Windows does not define
])
async def test_wof_record_without_its_stream_or_with_an_unknown_algorithm(algorithm, packed, error):
    from ntfsfix import CL, MFT_LCN, RS, filename, nonres, record, resident, runs, volume

    wof = struct.pack("<IHHIIII", 0x80000017, 16, 0, 1, 2, 1, algorithm)
    attrs = [filename(5, 5, "w.bin"), nonres(0x80, runs([(2, None)]), 2 * CL), resident(0xC0, wof)]
    if packed is not None:
        name = "WofCompressedData".encode("utf-16-le")
        voff = 0x18 + len(name) + (-len(name) % 8)
        named = bytearray(voff) + packed
        struct.pack_into("<IIBBHHHIH", named, 0, 0x80, len(named), 0, len(name) // 2, 0x18, 0, 0, len(packed), voff)
        named[0x18 : 0x18 + len(name)] = name
        attrs.insert(2, bytes(named))
    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    img = volume([mft] + [bytes(RS)] * 23 + [record(attrs)])
    found = await scan(BytesSource(bytes(img)))
    assert found["w.bin"].kind == "file"
    with pytest.raises(error):
        await fetch(NtfsContainer(BytesSource(bytes(img))), found["w.bin"].layer())


def lzx_header(bits: str) -> bytes:
    """Bits of an LZX stream as 16-bit little-endian words, most significant bit first."""
    bits += "0" * (-len(bits) % 16)
    return b"".join(struct.pack("<H", int(bits[i : i + 16], 2)) for i in range(0, len(bits), 16))


def lzx_stored(body: bytes, offsets=(1, 1, 1)) -> bytes:
    """One uncompressed LZX block: type 3, an explicit 16-bit size, alignment to the
    next word, the three recent offsets, the bytes and a pad byte to an even length."""
    return lzx_header("011" + "0" + f"{len(body):016b}") + struct.pack("<III", *offsets) + body + bytes(len(body) & 1)


def test_lzx_uncompressed_block_and_e8_translation():
    assert lzx_decompress(lzx_stored(b"hello"), 5) == b"hello"
    # An E8 byte followed by absolute target 100 at position 1 becomes relative 99.
    body = b"x\xe8" + struct.pack("<i", 100) + bytes(10)
    assert lzx_decompress(lzx_stored(body), len(body)) == b"x\xe8" + struct.pack("<i", 99) + bytes(10)


@pytest.mark.parametrize("stream, size, match", [
    (lzx_stored(b"hello"), 4, "block of 5"),                        # a block past the decoded size
    (lzx_stored(b"hello")[:-3], 5, "cut short"),                     # bytes missing
    (lzx_stored(b"hello", (1, 0, 1)), 5, "zero recent offset"),
    (lzx_header("000" + "0" + f"{10:016b}"), 10, "block type 0"),
    (lzx_header("111" + "0" + f"{10:016b}"), 10, "block type 7"),
    (lzx_header("001" + "0" + f"{10:016b}" + "0001" * 20), 10, "over-subscribed"),  # 20 one-bit pretree codes
    (lzx_header("001" + "0" + f"{10:016b}"), 10, "runs past"),     # input ends inside the pretree
    (b"", 40000, "window"),
])
def test_lzx_hostile_streams_raise(stream, size, match):
    with pytest.raises(CorruptData, match=match):
        lzx_decompress(stream, size)
