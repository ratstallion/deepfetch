"""The ARM64 and RISC-V branch filters in pure Python, for 7z folders on Pythons
whose `lzma` has no FILTER_ARM64 or FILTER_RISCV (before 3.16).

Ported from liblzma's simple/arm64.c and simple/riscv.c (XZ Utils 5.8.1, 0BSD).
Each filter is a Decoder over its coder's `insize` input bytes. It holds back the
bytes it cannot convert yet and, once all input has arrived, passes them through
unconverted, as liblzma's simple coder does at the end of a stream.

A regex over a strided slice of the input (each word's top byte for ARM64, each
even byte for RISC-V) finds the instructions the filter may convert, so Python
runs only at those candidates, not once per instruction. The slice is a copy, so
conversions in place do not change what it matches; every byte a conversion
writes lies past the candidate and is skipped.
"""

from __future__ import annotations

import re
import struct

_MASK = 0xFFFFFFFF
_LE = struct.Struct("<I")
_BE = struct.Struct(">I")

# The top byte of a BL (0x94 to 0x97) or an ADRP (0x90, 0xB0, 0xD0, 0xF0).
_ARM64_TOP = re.compile(rb"[\x90\x94-\x97\xb0\xd0\xf0]")
# The low byte of a JAL (0xEF) or an AUIPC (low 7 bits 0x17).
_RISCV_LOW = re.compile(rb"[\x17\x97\xef]")


def _arm64(buf: bytearray, pos: int) -> int:
    """Undo the ARM64 filter in place on whole 4-byte words of `buf`, whose first
    byte is at address `pos`. Returns how many bytes are done."""
    size = len(buf) & ~3
    unpack, pack = _LE.unpack_from, _LE.pack_into
    for m in _ARM64_TOP.finditer(buf[3:size:4]):
        i = m.start() << 2
        (instr,) = unpack(buf, i)
        pc = (pos + i) & _MASK
        if instr >> 26 == 0x25:  # BL
            pack(buf, i, 0x94000000 | ((instr - (pc >> 2)) & 0x03FFFFFF))
        else:  # ADRP, converted only within +/-512 MiB
            src = ((instr >> 29) & 3) | ((instr >> 3) & 0x001FFFFC)
            if (src + 0x00020000) & 0x001C0000:
                continue
            dest = (src - (pc >> 12)) & _MASK
            pack(buf, i, (instr & 0x9000001F) | ((dest & 3) << 29) | ((dest & 0x0003FFFC) << 3)
                 | (-(dest & 0x00020000) & 0x00E00000))
    return size


def _riscv(buf: bytearray, pos: int) -> int:
    """Undo the RISC-V filter in place on `buf`, whose first byte is at address
    `pos`, stepping 2 bytes as riscv_decode does. Returns how many bytes are done:
    under 8 are left, since a candidate needs 8 bytes."""
    if len(buf) < 8:
        return 0
    limit = len(buf) - 8
    unpack, pack, unpack_be = _LE.unpack_from, _LE.pack_into, _BE.unpack_from
    i = 0  # the next position the C loop visits; candidates before it are skipped
    for m in _RISCV_LOW.finditer(buf[: limit + 1 : 2]):
        c = m.start() << 1
        if c < i:
            continue
        i = c
        if buf[i] == 0xEF:  # JAL
            b1 = buf[i + 1]
            if b1 & 0x0D:  # only rd x1 (ra) and x5 (t0)
                i += 2
                continue
            b2, b3 = buf[i + 2], buf[i + 3]
            addr = ((((b1 & 0xF0) << 13) | (b2 << 9) | (b3 << 1)) - pos - i) & _MASK
            buf[i + 1] = (b1 & 0x0F) | ((addr >> 8) & 0xF0)
            buf[i + 2] = ((addr >> 16) & 0x0F) | ((addr >> 7) & 0x10) | ((addr << 4) & 0xE0)
            buf[i + 3] = ((addr >> 4) & 0x7F) | ((addr >> 13) & 0x80)
            i += 4
            continue
        (inst,) = unpack(buf, i)  # AUIPC
        if inst & 0xE80:
            # rd is not x0 or x2: a "fake" pair the encoder left as it was.
            (inst2,) = unpack(buf, i + 4)
            if ((inst << 8) ^ (inst2 - 3)) & 0xF8003:
                i += 6
                continue
            addr = ((inst & 0xFFFFF000) + (inst2 >> 20)) & _MASK
            inst = (0x17 | (2 << 7) | (inst2 << 12)) & _MASK
            inst2 = addr
        else:
            # rd is x0 or x2: the encoder's special format for a converted pair.
            rs1 = inst >> 27
            if (((inst - 0x3117) << 18) & _MASK) >= (rs1 & 0x1D):
                i += 4
                continue
            (addr,) = unpack_be(buf, i + 4)
            addr = (addr - pos - i) & _MASK
            inst2 = (inst >> 12) | ((addr << 20) & _MASK)
            inst = 0x17 | (rs1 << 7) | ((addr + 0x800) & 0xFFFFF000)
        pack(buf, i, inst)
        pack(buf, i + 4, inst2)
        i += 8
    return max(i, (limit // 2 + 1) * 2)


class _BranchFilter:
    """A branch filter Decoder over exactly `insize` input bytes. `_convert(buf,
    pos)` undoes the filter in place and returns how many bytes are done. Output
    that does not fit max_length waits here."""

    def __init__(self, start: int, insize: int) -> None:
        self._pos = start & _MASK  # the address of _buf[0]
        self._left = insize
        self._buf = bytearray()  # input not converted yet
        self._out = b""
        self._at = 0  # next byte of _out to return

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if data and self._left > 0:
            data = data[: self._left]
            self._left -= len(data)
            buf = self._buf
            buf += data
            done = self._convert(buf, self._pos)
            if self._left == 0:
                done = len(buf)  # the end of input: the rest passes through
            self._pos = (self._pos + done) & _MASK
            ready = bytes(buf[:done])
            del buf[:done]
            self._out = self._out[self._at:] + ready if self._at < len(self._out) else ready
            self._at = 0
        out = self._out[self._at : self._at + max_length]
        self._at += len(out)
        return out

    @property
    def needs_input(self) -> bool:
        return self._left > 0 and self._at >= len(self._out)

    @property
    def eof(self) -> bool:
        return self._left <= 0 and not self._buf and self._at >= len(self._out)


class Arm64Filter(_BranchFilter):
    """Undoes the ARM64 filter: BL and ADRP instructions, 4-byte aligned. `start` is
    the 7z start offset (the address of the first input byte)."""

    _convert = staticmethod(_arm64)


class RiscvFilter(_BranchFilter):
    """Undoes the RISC-V filter: JAL, and AUIPC paired with the next instruction,
    2-byte aligned. `start` is the 7z start offset."""

    _convert = staticmethod(_riscv)
