"""CRC-32C (Castagnoli), as VHDX, ext4 metadata_csum and jbd2 checksums use it.

Pure Python: about 16 µs for 256 bytes and 260 µs for 4 KiB, so callers check
small structures, not bulk data.
"""

from __future__ import annotations

_TABLE = []
for _n in range(256):
    _c = _n
    for _ in range(8):
        _c = _c >> 1 ^ 0x82F63B78 if _c & 1 else _c >> 1
    _TABLE.append(_c)


def crc32c(data: bytes, crc: int = 0) -> int:
    """The CRC-32C of `data`. Pass a previous result as `crc` to continue it over
    more bytes, as zlib.crc32 does."""
    crc ^= 0xFFFFFFFF
    table = _TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ crc >> 8
    return crc ^ 0xFFFFFFFF
