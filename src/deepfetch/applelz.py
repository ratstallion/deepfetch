"""Apple's LZ codecs for decmpfs: LZVN, LZFSE and LZBITMAP, in pure Python.

Placeholder: each decoder raises until the codec work lands.
"""

from __future__ import annotations

from .errors import UnsupportedCompressionMethod


def lzvn_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZVN stream, decoded to at most `size` bytes."""
    raise UnsupportedCompressionMethod(7, "LZVN")


def lzfse_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZFSE stream, decoded to at most `size` bytes."""
    raise UnsupportedCompressionMethod(11, "LZFSE")


def lzbitmap_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZBITMAP stream, decoded to at most `size` bytes."""
    raise UnsupportedCompressionMethod(13, "LZBITMAP")
