"""HFS+ and HFSX volumes (ADR 0022).

Placeholder: the interface the client calls. The reader lands in the HFS+ build.
"""

from __future__ import annotations

from typing import AsyncIterator

from .models import HfsLayer, HfsRecord
from .storage.base import ByteSource


def is_hfs(header: bytes) -> bool:
    """Whether `header`, bytes [1024, 2048) of a parent, is an HFS+ (`H+`, version
    4) or HFSX (`HX`, version 5) volume header."""
    return len(header) >= 4 and header[:4] in (b"H+\x00\x04", b"HX\x00\x05")


class HfsContainer:
    """A mounted HFS+ or HFSX volume (ADR 0007)."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self.nbytes = 0

    def scan(self, *, chunk_size: int, concurrency: int) -> AsyncIterator[HfsRecord]:
        raise NotImplementedError

    def open(self, layer: HfsLayer) -> ByteSource:
        raise NotImplementedError

    def open_stored(self, layer: HfsLayer) -> ByteSource:
        raise NotImplementedError
