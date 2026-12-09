"""lz4 frames: bare `.lz4` and `.tar.lz4` streams and the 7-Zip zstd fork's LZ4 coder."""

import io
import struct
import tarfile

import pytest

lz4_frame = pytest.importorskip("lz4.frame")

from deepfetch import (Client, CorruptData, InvalidPointer, StreamRecord, UnsupportedCompressionMethod,  # noqa: E402
                       detect_format)
from deepfetch.archives import sevenzip  # noqa: E402
from deepfetch.archives.stream import StreamContainer  # noqa: E402
from deepfetch.codecs import decode  # noqa: E402
from deepfetch.models import SevenZipCoder, StreamLayer  # noqa: E402

from memory import MemoryReader  # noqa: E402

TEXT = b"".join(b"line %d of a log\n" % i for i in range(60_000))


def _skippable(payload: bytes, n: int = 0) -> bytes:
    return struct.pack("<II", 0x184D2A50 + n, len(payload)) + payload


def _framed(data: bytes) -> bytes:
    """A skippable frame, a frame, an empty frame, a skippable frame and a frame."""
    half = len(data) // 2
    return (_skippable(b"meta") + lz4_frame.compress(data[:half]) + lz4_frame.compress(b"")
            + _skippable(b"\0" * 9, 15) + lz4_frame.compress(data[half:], content_checksum=True))


def _tar(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


async def test_bare_lz4_scans_as_one_file_and_fetches():
    stream = lz4_frame.compress(TEXT)
    assert detect_format(stream[:2048]) == "lz4"
    reader = MemoryReader(chunk=777)
    reader.put(stream, key="log.lz4")
    async with Client(reader) as client:
        scan = await client.scan("b", "log.lz4")
        [record] = [r async for r in scan]
        assert isinstance(record, StreamRecord) and record.method == "lz4"
        assert await client.fetch(scan.pointer(record)) == TEXT


async def test_tar_lz4_scans_as_tar_through_skippable_frames():
    files = {"a.txt": TEXT, "b/c.bin": bytes(range(256)) * 100}
    reader = MemoryReader(chunk=777)
    reader.put(lz4_frame.compress(b"") + _framed(_tar(files)), key="t.tar.lz4")
    async with Client(reader) as client:
        scan = await client.scan("b", "t.tar.lz4")
        assert scan.header.container_type == "tar"
        got = {r.path: await client.fetch(scan.pointer(r)) async for r in scan}
    assert got == files


async def test_a_truncated_stream_raises_corrupt_data():
    reader = MemoryReader()
    reader.put(lz4_frame.compress(TEXT)[:-100], key="log.lz4")
    async with Client(reader) as client:
        scan = await client.scan("b", "log.lz4")
        [record] = [r async for r in scan]
        with pytest.raises(CorruptData):
            await client.fetch(scan.pointer(record))


def test_7z_lz4_coder_decodes_frames_and_stops_at_its_size():
    stream = _framed(TEXT)
    coder = SevenZipCoder(method=sevenzip.LZ4, size=len(TEXT), props=bytes([1, 9, 5, 0, 3]))
    d = sevenzip.chain_factory((coder,), len(stream), None)()
    out = bytearray()
    for i in range(0, len(stream), 4095):
        out += d.decompress(stream[i:i + 4095], 1 << 20)
        while not d.needs_input and not d.eof:
            out += d.decompress(b"", 1 << 20)
    assert out == TEXT and d.eof


def test_an_unknown_stream_method_raises_invalid_pointer():
    with pytest.raises(InvalidPointer, match="lz5"):
        StreamContainer(None).open(StreamLayer(method="lz5"))


async def test_missing_extra_raises_naming_it_before_any_get(monkeypatch):
    reader = MemoryReader()
    reader.put(lz4_frame.compress(TEXT), key="log.lz4")
    async with Client(reader) as client:
        scan = await client.scan("b", "log.lz4")
        [record] = [r async for r in scan]
        monkeypatch.setattr(decode, "_available", {decode.LZ4: False})
        before = len(reader.gets())
        with pytest.raises(UnsupportedCompressionMethod, match=r"deepfetch\[lz4\]"):
            await client.fetch(scan.pointer(record))
        assert len(reader.gets()) == before
