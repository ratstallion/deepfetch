import asyncio
import gzip
import random
import struct
import zlib

import pytest
from isal.igzip_lib import IsalError

from deepfetch.codecs.checkpoint import WINDOW, CheckpointDecoder, IndexWriter, libz, read_window, restore_decoder
from deepfetch.errors import CorruptData

needs_libz = pytest.mark.skipif(libz() is None, reason="no loadable zlib: set DEEPFETCH_ZLIB")
MODES = pytest.mark.parametrize("gz", [False, True], ids=["deflate", "gzip"])


def mixed(size: int, seed: int) -> bytes:
    """Deterministic text with random stretches, so blocks are both Huffman and stored."""
    rnd = random.Random(seed)
    words = [b"alpha", b"beta", b"gamma", b"delta", b"omega", b"\n"]
    out = bytearray()
    while len(out) < size:
        out += b" ".join(rnd.choice(words) for _ in range(rnd.randrange(300, 10000)))
        out += rnd.randbytes(rnd.randrange(20000, 40000))
    return bytes(out[:size])


def deflate(data: bytes) -> bytes:
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


def gzip_members(data: bytes, parts: int = 3) -> bytes:
    step = -(-len(data) // parts)
    return b"".join(gzip.compress(data[i:i + step], mtime=0) for i in range(0, len(data), step))


def stored(data: bytes, gz: bool) -> bytes:
    return gzip_members(data) if gz else deflate(data)


def drain(d, data: bytes, chunk: int, max_length: int) -> bytes:
    """Feed `data` in `chunk`-byte pieces, asking for more output until each piece is used."""
    out = bytearray()
    for i in range(0, len(data), chunk):
        got = d.decompress(data[i:i + chunk], max_length)
        while True:
            assert len(got) <= max_length
            out += got
            if d.eof or d.needs_input:
                break
            got = d.decompress(b"", max_length)
            assert got or d.needs_input or d.eof, "no progress without input"
    return bytes(out)


def synced(data: bytes, at: list[int]) -> tuple[bytes, list[tuple[int, int, bytes]]]:
    """Raw Deflate with a sync flush at each offset in `at`, and a checkpoint
    (cin, uout, window) at each flush. Needs only stdlib zlib."""
    c = zlib.compressobj(6, zlib.DEFLATED, -15)
    out, points, prev = bytearray(), [], 0
    for u in at:
        out += c.compress(data[prev:u]) + c.flush(zlib.Z_SYNC_FLUSH)
        points.append((len(out), u, data[max(0, u - WINDOW):u]))
        prev = u
    out += c.compress(data[prev:]) + c.flush()
    return bytes(out), points


def gzip_member(raw: bytes, data: bytes) -> bytes:
    return b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff" + raw + struct.pack("<II", zlib.crc32(data), len(data))


# Restoring, with checkpoints made by sync flushes


@pytest.mark.parametrize("max_length", [1, 1000, 1 << 20])
@MODES
def test_restore_reproduces_the_rest(gz, max_length):
    data = mixed(300_000, 1)
    raw, points = synced(data, [5, 40_000, 100_000, 250_000])
    s, extra = (gzip_member(raw, data), gzip_members(b"later member " * 5000)) if gz else (raw, b"")
    shift = 10 if gz else 0
    for cin, uout, window in [(0, 0, b"")] + points:
        d = restore_decoder(window, gzip=gz)
        got = drain(d, s[cin + shift:] + extra, 7 if max_length == 1 else 1 << 20, max_length)
        assert got == data[uout:] + (gzip.decompress(extra) if gz else b"")
        assert d.eof is not gz


def test_restore_without_the_window_fails():
    data = (b"repeat me " * 10_000)
    raw, [(cin, _, _)] = synced(data, [50_000])
    d = restore_decoder(b"", gzip=False)
    with pytest.raises(IsalError):  # isal's inflate, which CheckedDecoder turns into CorruptData
        d.decompress(raw[cin:], 1 << 20)


# The index


def test_index_round_trip_and_crc():
    index = bytearray()

    async def write(b: bytes) -> None:
        index.extend(b)

    async def run():
        w = IndexWriter(write)
        entries = [await w.add(win) for win in (b"", mixed(WINDOW, 2), b"x" * 100)]
        await w.close()
        return entries

    entries = asyncio.run(run())
    assert entries[0][0] == 0 and sum(n for _, n, _ in entries) == len(index)
    for (at, n, crc), win in zip(entries, (b"", mixed(WINDOW, 2), b"x" * 100)):
        assert read_window(bytes(index[at:at + n]), crc) == win
    at, n, crc = entries[1]
    changed = bytearray(index[at:at + n])
    changed[3] ^= 1
    with pytest.raises(CorruptData, match="checkpoint index entry changed"):
        read_window(bytes(changed), crc)


def test_read_window_rejects_an_oversized_entry():
    entry = deflate(b"\0" * (WINDOW + 1))
    with pytest.raises(CorruptData):
        read_window(entry, zlib.crc32(entry))


# Building, through libz


@needs_libz
@pytest.mark.parametrize("max_length", [1, 1000, 1 << 20])
@pytest.mark.parametrize("chunk", [1, 7, 1 << 20])
@MODES
def test_builder_output_matches_zlib_and_finds_each_sync_flush(gz, chunk, max_length):
    part = mixed(60_000, 3)
    raw, points = synced(part, range(10_000, 60_000, 10_000))
    if gz:
        # Two gzip members: the second one's checkpoints sit past the first.
        member = gzip_member(raw, part)
        s, data = member * 2, part * 2
        points = [uout + k * len(part) for k in (0, 1) for _, uout, _ in points]
    else:
        s, data = raw, part
        points = [0] + [uout for _, uout, _ in points]
    d = CheckpointDecoder(gzip=gz, spacing=1)
    assert drain(d, s, chunk, max_length) == data
    assert d.eof is not gz
    # A flush right after a stored block adds a second boundary at the same uout,
    # which spacing skips, so compare decoded offsets only.
    assert set(points) <= {uout for _, uout, _ in d.found}
    for _, uout, window in d.found:
        assert window == data[max(0, uout - WINDOW):uout]


@needs_libz
@MODES
def test_checkpoints_are_spaced_and_all_restore(gz):
    data = mixed(4 << 20, 4)
    s = stored(data, gz)
    spacing = 64 << 10
    d = CheckpointDecoder(gzip=gz, spacing=spacing)
    assert drain(d, s, 1 << 20, 1 << 20) == data
    found = d.found
    if not gz:
        assert found[0] == (0, 0, b"")
    gaps = [b.uout - a.uout for a, b in zip(found, found[1:])]
    assert min(gaps) >= spacing and max(gaps) < 4 * spacing
    assert len(found) > len(data) // (2 * spacing)
    for cin, uout, window in found:
        assert window == data[max(0, uout - WINDOW):uout]
        assert drain(restore_decoder(window, gzip=gz), s[cin:], 1 << 20, 1 << 20) == data[uout:]


@needs_libz
@MODES
def test_corrupt_input_raises(gz):
    data = mixed(100_000, 5)
    s = bytearray(stored(data, gz))
    if gz:
        s[-8] ^= 1  # first member's CRC-32 is fine, the last one's is not
    else:
        s[0] |= 0b110  # block type 3 is reserved
    with pytest.raises(CorruptData):
        drain(CheckpointDecoder(gzip=gz), bytes(s), 1 << 20, 1 << 20)


@pytest.fixture
def fresh_libz(monkeypatch):
    """libz() as if no zlib had loaded yet in this process."""
    from deepfetch.codecs import checkpoint

    monkeypatch.setattr(checkpoint, "_lib", [])
    return checkpoint


def test_override_is_the_only_candidate(fresh_libz, monkeypatch, tmp_path):
    missing = str(tmp_path / "no-zlib.dll")
    monkeypatch.setenv("DEEPFETCH_ZLIB", missing)
    assert fresh_libz.candidates() == [missing]
    assert fresh_libz.libz() is None


def test_windows_looks_beside_python(fresh_libz, monkeypatch):
    import os
    import sys

    monkeypatch.delenv("DEEPFETCH_ZLIB", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    assert fresh_libz.candidates()[-1] == os.path.join(sys.base_prefix, "DLLs", "zlib1.dll")


def test_zlib_with_another_ulong_size_is_skipped(fresh_libz, monkeypatch):
    import ctypes

    class Fn:
        def __init__(self, value=0):
            self.value = value

        def __call__(self, *a):
            return self.value

    class FakeZlib:
        def __init__(self, name):
            # Bits 2 and 3 of zlibCompileFlags: 0 means a 16-bit uLong, never c_ulong.
            self.zlibCompileFlags = Fn(0)
            self.zlibVersion = Fn(b"1.3.1")

    monkeypatch.setattr(ctypes, "CDLL", FakeZlib)
    monkeypatch.setenv("DEEPFETCH_ZLIB", "fake")
    assert fresh_libz.libz() is None


async def test_scan_names_the_override_when_no_zlib_loads(fresh_libz, monkeypatch, tmp_path):
    from deepfetch import Client, LocalReader

    monkeypatch.setenv("DEEPFETCH_ZLIB", str(tmp_path / "no-zlib.dll"))
    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "a.tar.gz").write_bytes(gzip.compress(b"x"))
    async with Client(LocalReader(tmp_path)) as client:
        with pytest.raises(ValueError, match="DEEPFETCH_ZLIB"):
            await client.scan("b", "a.tar.gz", checkpoints="s3://b/a.dfi")
