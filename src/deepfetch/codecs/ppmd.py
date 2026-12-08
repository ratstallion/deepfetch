"""PPMd decoders over pyppmd (`deepfetch[ppmd]`, LGPL-2.1-or-later).

Zip method 98 is PPMd variant I revision 1 behind a 2-byte header. The 7z PPMd
coder (030401) is variant H with 5 property bytes. pyppmd is imported only when
a decoder is made.
"""

from __future__ import annotations

from .decode import DecoderFactory

# The largest PPMd model a decoder allocates: the zip header's own maximum.
MAX_MEMORY = 256 << 20


class ZipPpmd:
    """Zip PPMd (method 98): the 2-byte header gives the order (low 4 bits, plus 1),
    the model size in MiB (next 8 bits, plus 1) and the restore method (top 4 bits),
    then pyppmd.Ppmd8Decoder decodes the rest. Restore method 2 raises CorruptData."""

    def __init__(self) -> None:
        raise NotImplementedError

    def decompress(self, data: bytes, max_length: int) -> bytes:
        raise NotImplementedError

    @property
    def needs_input(self) -> bool:
        raise NotImplementedError

    @property
    def eof(self) -> bool:
        raise NotImplementedError


def ppmd7_factory(props: bytes) -> DecoderFactory:
    """The decoder factory for a 7z PPMd coder with these 5 property bytes: the
    order, then the model size as a 32-bit little-endian number. Raises
    InvalidArchive for bad properties and UnsupportedCompressionMethod for a model
    over MAX_MEMORY, before any I/O. The decoder has no end mark: the caller stops
    it at the coder's size."""
    raise NotImplementedError
