"""The gzip format ("Decide the gzip Layer"): one Layer with no fields, whose
bytes are the decoded stream, every gzip member in order."""

from __future__ import annotations

import struct

from ..codecs.decode import gzip_decoder
from ..models import GzipLayer, GzipRecord
from ..source import DecodedSource, Restore
from ..storage.base import ByteSource
from ..times import unix_time

MAGIC = b"\x1f\x8b"
_FEXTRA, _FNAME = 4, 8


class GzipContainer:
    """A mounted gzip stream over its parent ByteSource. Mounting reads nothing."""

    def __init__(self, parent: ByteSource, *, restore: Restore | None = None):
        self.parent = parent
        self._restore = restore

    def open(self, layer: GzipLayer) -> DecodedSource:
        """The decoded stream. Its size is unknown until it is decoded."""
        return DecodedSource(self.parent, gzip_decoder, None, None, kind="gzip", restore=self._restore)

    def open_stored(self, layer: GzipLayer) -> ByteSource:
        return self.parent


def gzip_record(head: bytes) -> GzipRecord:
    """The record for a gzip stream that holds no tar, from its first header bytes:
    FNAME when the header has one and it fits in `head`, and MTIME when not 0."""
    name = ""
    flags = head[3] if len(head) > 3 else 0
    (mtime,) = struct.unpack_from("<I", head, 4) if len(head) >= 8 else (0,)
    pos = 10
    if flags & _FEXTRA and len(head) >= pos + 2:
        pos += 2 + struct.unpack_from("<H", head, pos)[0]
    if flags & _FNAME:
        end = head.find(b"\0", pos)
        if end >= 0:
            name = head[pos:end].decode("latin-1")  # RFC 1952: ISO 8859-1
    return GzipRecord(name=name, mtime=unix_time(mtime) if mtime else None)
