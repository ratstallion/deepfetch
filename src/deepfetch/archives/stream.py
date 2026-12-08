"""Bare compressed streams: an xz, bzip2 or Zstandard file that is not inside an
Archive, such as `logs.tar.xz` or `dump.sql.zst` (docs/spec/1.0.md).

Like gzip, the Layer has nothing to address inside the stream: its bytes are
the decoded stream. A tar inside one is scanned as tar; anything else is one
record. Concatenated streams (pbzip2, pixz, multi-frame Zstandard) decode in order.
"""

from __future__ import annotations

from ..codecs.decode import BUILTIN_DECODERS, require_extra
from ..models import StreamLayer, StreamRecord
from ..source import DecodedSource
from ..storage.base import ByteSource

# Each method: its zip method code (for the decoder and the extra it needs) and magic.
METHODS = {"xz": (95, b"\xfd7zXZ\x00"), "bzip2": (12, b"BZh"), "zstd": (93, b"\x28\xb5\x2f\xfd")}


def stream_method(head: bytes) -> str | None:
    """The method a stream's first bytes name, or None. bzip2 also needs its block
    size digit and the first block's magic, since `BZh` alone is common text."""
    if head[:6] == METHODS["xz"][1]:
        return "xz"
    if head[:4] == METHODS["zstd"][1]:
        return "zstd"
    if head[:3] == b"BZh" and head[3:4] in b"123456789" and head[3:4] and head[4:10] in (
            b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90"):
        return "bzip2"
    return None


class StreamContainer:
    """A mounted compressed stream over its parent ByteSource. Mounting reads nothing."""

    def __init__(self, parent: ByteSource):
        self.parent = parent

    def open(self, layer: StreamLayer) -> DecodedSource:
        """The decoded stream. Its size is unknown until it is decoded.
        UnsupportedCompressionMethod, before any read, when its extra is missing."""
        code = METHODS[layer.method][0]
        require_extra(code)
        return DecodedSource(self.parent, BUILTIN_DECODERS[code], None, None)

    def open_stored(self, layer: StreamLayer) -> ByteSource:
        return self.parent


def stream_record(method: str) -> StreamRecord:
    """The record for a stream that holds no tar: its decoded bytes."""
    return StreamRecord(method=method)
