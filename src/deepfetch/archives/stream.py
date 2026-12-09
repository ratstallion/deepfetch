"""Bare compressed streams: an xz, bzip2, Zstandard or lz4 file that is not inside
an Archive, such as `logs.tar.xz`, `dump.sql.zst` or `trace.lz4` (docs/spec/1.0.md).

Like gzip, the Layer has nothing to address inside the stream: its bytes are
the decoded stream. A tar inside one is scanned as tar; anything else is one
record. Concatenated streams (pbzip2, pixz, multi-frame Zstandard, lz4 frames)
decode in order, and Zstandard and lz4 skippable frames are skipped.
"""

from __future__ import annotations

from ..codecs.decode import LZ4, DecoderFactory, bzip2_decoder, lz4_decoder, require_extra, xz_decoder, zstd_decoder
from ..errors import InvalidPointer
from ..models import StreamLayer, StreamRecord
from ..source import DecodedSource
from ..storage.base import ByteSource

# Each method: its method code (for the extra it needs), magic and decoder. lz4
# frames have no zip method, so lz4 uses the 7z method ID that also names its extra.
METHODS: dict[str, tuple[int, bytes, DecoderFactory]] = {
    "xz": (95, b"\xfd7zXZ\x00", xz_decoder),
    "bzip2": (12, b"BZh", bzip2_decoder),
    "zstd": (93, b"\x28\xb5\x2f\xfd", zstd_decoder),
    "lz4": (LZ4, b"\x04\x22\x4d\x18", lz4_decoder),
}


def stream_method(head: bytes) -> str | None:
    """The method a stream's first bytes name, or None. bzip2 also needs its block
    size digit and the first block's magic, since `BZh` alone is common text. A
    stream that starts with a skippable frame is not known."""
    if head[:6] == METHODS["xz"][1]:
        return "xz"
    if head[:4] == METHODS["zstd"][1]:
        return "zstd"
    if head[:4] == METHODS["lz4"][1]:
        return "lz4"
    if head[:3] == b"BZh" and head[3:4] in b"123456789" and head[3:4] and head[4:10] in (
            b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90"):
        return "bzip2"
    return None


class StreamContainer:
    """A mounted compressed stream over its parent ByteSource. Mounting reads nothing."""

    def __init__(self, parent: ByteSource):
        self.parent = parent

    def open(self, layer: StreamLayer) -> DecodedSource:
        """The decoded stream. Its size is unknown until it is decoded. Before any
        read: InvalidPointer for a method this release does not know, and
        UnsupportedCompressionMethod when its extra is missing."""
        method = METHODS.get(layer.method)
        if method is None:
            raise InvalidPointer(f"stream Layer has method {layer.method!r}, which this deepfetch does not know")
        code, _, factory = method
        require_extra(code)
        restart = None
        if layer.method == "bzip2" and self.parent.seekable:
            # A tar inside starts each Member's fetch at its block (codecs.bzip2).
            from ..codecs.bzip2 import RestartDecoder as restart
        return DecodedSource(self.parent, factory, None, None, restart=restart)

    def open_stored(self, layer: StreamLayer) -> ByteSource:
        return self.parent


def stream_record(method: str) -> StreamRecord:
    """The record for a stream that holds no tar: its decoded bytes."""
    return StreamRecord(method=method)
