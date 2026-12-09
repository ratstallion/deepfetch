"""PPMd decoders over pyppmd (`deepfetch[ppmd]`, LGPL-2.1-or-later).

Zip method 98 is PPMd variant I revision 1 behind a 2-byte header. The 7z PPMd
coder (030401) is variant H with 5 property bytes. pyppmd is imported only when
a decoder is made.
"""

from __future__ import annotations

import struct

from ..errors import CorruptData, InvalidArchive, UnsupportedCompressionMethod
from .decode import MAX_WINDOW, DecoderFactory

# The largest PPMd model a decoder allocates, as for an LZMA dictionary: pyppmd
# commits the whole model when the decoder is made. 7-Zip writes at most 64 MiB.
MAX_MEMORY = MAX_WINDOW

_PPMD7_METHOD = 0x030401


class _Ppmd:
    """A pyppmd decoder adapted to the Decoder protocol: pyppmd's decode(data,
    length) already keeps input it has not decoded, so this maps names and stops
    after `size` bytes of output when a size is given. pyppmd raises on a first
    call with under START bytes, so input waits here until it has them."""

    START = 5

    def __init__(self, decoder, size: int | None = None):
        self._d = decoder
        self._left = size
        self._head: bytes | None = b""  # None once decoding has started

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._left is not None:
            if self._left <= 0:
                return b""
            max_length = min(max_length, self._left)
        if self._head is not None:
            data = self._head + data
            if len(data) < self.START:
                self._head = data
                return b""
            self._head = None
        out = self._d.decode(data, max_length)
        if self._left is not None:
            self._left -= len(out)
        return out

    @property
    def needs_input(self) -> bool:
        return not self.eof and (self._head is not None or self._d.needs_input)

    @property
    def eof(self) -> bool:
        return self._d.eof or (self._left is not None and self._left <= 0)


class ZipPpmd:
    """Zip PPMd (method 98): the 2-byte header gives the order (low 4 bits, plus 1),
    the model size in MiB (next 8 bits, plus 1) and the restore method (top 4 bits),
    then pyppmd.Ppmd8Decoder decodes the rest. Restore method 2 and a model over
    MAX_MEMORY raise CorruptData.

    `size`, when given, stops the output there, as 7-Zip's decoder does: a writer
    may leave out the end mark."""

    def __init__(self, size: int | None = None) -> None:
        self._size = size
        self._head = b""
        self._d: _Ppmd | None = None

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._d is None:
            self._head += data
            if len(self._head) < 2:
                return b""
            (word,) = struct.unpack_from("<H", self._head)
            order, mem, restore = (word & 0xF) + 1, ((word >> 4) & 0xFF) + 1, word >> 12
            if order < 2 or restore > 1:
                raise CorruptData(f"zip PPMd header has order {order} and restore method {restore}; "
                                  "only orders 2 to 16 and restore methods 0 and 1 decode")
            if mem << 20 > MAX_MEMORY:
                raise CorruptData(f"zip PPMd model of {mem} MiB is over MAX_MEMORY ({MAX_MEMORY})")
            import pyppmd

            self._d = _Ppmd(pyppmd.Ppmd8Decoder(order, mem << 20, restore_method=restore), self._size)
            data, self._head = self._head[2:], b""
        return self._d.decompress(data, max_length)

    @property
    def needs_input(self) -> bool:
        return self._d is None or self._d.needs_input

    @property
    def eof(self) -> bool:
        return self._d is not None and self._d.eof


def ppmd7_factory(props: bytes) -> DecoderFactory:
    """The decoder factory for a 7z PPMd coder with these 5 property bytes: the
    order, then the model size as a 32-bit little-endian number. Raises
    InvalidArchive for bad properties and UnsupportedCompressionMethod for a model
    over MAX_MEMORY, before any I/O. The decoder has no end mark: the caller stops
    it at the coder's size."""
    if len(props) != 5:
        raise InvalidArchive(f"7z PPMd properties are {len(props)} bytes, expected 5")
    order, mem = props[0], int.from_bytes(props[1:], "little")
    if not 2 <= order <= 64 or mem < 1 << 11:
        raise InvalidArchive(f"7z PPMd properties give order {order} and model size {mem}")
    if mem > MAX_MEMORY:
        raise UnsupportedCompressionMethod(_PPMD7_METHOD, f"PPMd with a {mem}-byte model, over {MAX_MEMORY}")

    def ppmd7_decoder() -> _Ppmd:
        import pyppmd

        return _Ppmd(pyppmd.Ppmd7Decoder(order, mem))

    return ppmd7_decoder
