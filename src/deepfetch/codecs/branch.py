"""The ARM64 and RISC-V branch filters in pure Python, for 7z folders on Pythons
whose `lzma` has no FILTER_ARM64 or FILTER_RISCV (before 3.16).

Ported from liblzma's simple/arm64.c and simple/riscv.c (XZ Utils 5.8.1, 0BSD).
Each filter is a Decoder over its coder's `insize` input bytes. It holds back the
bytes it cannot convert yet and, once all input has arrived, passes them through
unconverted, as liblzma's simple coder does at the end of a stream.
"""

from __future__ import annotations


class Arm64Filter:
    """Undoes the ARM64 filter: BL and ADRP instructions, 4-byte aligned. `start` is
    the 7z start offset (the address of the first input byte)."""

    def __init__(self, start: int, insize: int) -> None:
        raise NotImplementedError

    def decompress(self, data: bytes, max_length: int) -> bytes:
        raise NotImplementedError

    @property
    def needs_input(self) -> bool:
        raise NotImplementedError

    @property
    def eof(self) -> bool:
        raise NotImplementedError


class RiscvFilter:
    """Undoes the RISC-V filter: JAL, and AUIPC paired with the next instruction,
    2-byte aligned. `start` is the 7z start offset."""

    def __init__(self, start: int, insize: int) -> None:
        raise NotImplementedError

    def decompress(self, data: bytes, max_length: int) -> bytes:
        raise NotImplementedError

    @property
    def needs_input(self) -> bool:
        raise NotImplementedError

    @property
    def eof(self) -> bool:
        raise NotImplementedError
