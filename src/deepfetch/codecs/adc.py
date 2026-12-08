"""ADC (Apple Data Compression), the LZ77 codec of `UDCO` disk image chunks.

Each opcode byte starts a literal run or a back reference:

- `1nnnnnnn`: the next n + 1 bytes are literals.
- `01nnnnnn` and two bytes of distance d (big-endian): copy n + 4 bytes from d + 1 back.
- `00nnnndd` and one byte of distance: copy n + 3 bytes from (dd << 8 | byte) + 1 back.

A copy may overlap the bytes it writes, which repeats them.
"""

from __future__ import annotations

from ..errors import CorruptData


def adc_decompress(src: bytes, size: int) -> bytes:
    """`src`, one ADC stream, decoded. CorruptData when it decodes to more than
    `size` bytes or reaches back before its start."""
    out = bytearray()
    pos, n = 0, len(src)
    try:
        while pos < n:
            op = src[pos]
            if op & 0x80:
                length = (op & 0x7F) + 1
                out += src[pos + 1 : pos + 1 + length]
                pos += 1 + length
                if pos > n:
                    raise CorruptData("ADC literal run is cut short")
            else:
                if op & 0x40:
                    length, dist = (op & 0x3F) + 4, (src[pos + 1] << 8 | src[pos + 2]) + 1
                    pos += 3
                else:
                    length, dist = ((op >> 2) & 0x0F) + 3, ((op & 3) << 8 | src[pos + 1]) + 1
                    pos += 2
                if dist > len(out):
                    raise CorruptData(f"ADC copy reaches {dist} bytes back, before the start")
                if dist >= length:
                    out += out[-dist : len(out) - dist + length]
                else:
                    out += (out[-dist:] * (length // dist + 1))[:length]
            if len(out) > size:
                raise CorruptData(f"ADC stream decodes to more than {size} bytes")
    except IndexError:
        raise CorruptData("ADC opcode is cut short") from None
    return bytes(out)
