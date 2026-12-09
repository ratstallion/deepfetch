"""Rebuild the ARM64 and RISC-V branch filter vectors in this directory.

    python tests/fixtures/branch/make_branch.py

Made with XZ Utils 5.8.4 (`xz` on PATH). Each vector is one input from `inputs()`
run through `xz --format=raw --<filter>[=start=N] --lzma2=preset=0 -c`, so a test
decodes the LZMA2 stage with stdlib lzma, undoes the branch filter with deepfetch
and compares with the regenerated input. `VECTORS` lists the file names, filters
and start offsets. Input lengths are not multiples of 4 or 8, so each vector ends
in bytes the filter leaves unconverted.
"""

import pathlib
import random
import struct
import subprocess

HERE = pathlib.Path(__file__).parent

# file name: (input name, xz filter option, start offset)
VECTORS = {
    "arm64.xz": ("arm64", "--arm64", 0),
    "arm64-start.xz": ("arm64", "--arm64=start=4100", 4100),
    "riscv.xz": ("riscv", "--riscv", 0),
    "riscv-start.xz": ("riscv", "--riscv=start=4098", 4098),
}


def _arm64_code(rnd: random.Random, n: int) -> bytes:
    """Words that look like ARM64 code: BL, ADRP (in and out of range), and other
    words, some with a top byte that only looks like BL or ADRP."""
    out = bytearray()
    while len(out) < n:
        r = rnd.random()
        if r < 0.25:
            w = 0x94000000 | rnd.getrandbits(26)  # BL
        elif r < 0.4:
            w = 0x90000000 | rnd.getrandbits(2) << 29 | rnd.getrandbits(19) << 5 | rnd.getrandbits(5)  # ADRP
            if rnd.random() < 0.6:
                w &= ~(0x7FFF << 8)  # small immediates, within +/-512 MiB
        else:
            w = rnd.getrandbits(32)
        out += struct.pack("<I", w)
    return bytes(out)


def _riscv_code(rnd: random.Random, n: int) -> bytes:
    """A mix of 16- and 32-bit RISC-V instructions: JAL with rd ra, t0 and others,
    AUIPC paired with a matching I-type instruction, AUIPC with rd x0 or x2, and
    other words."""
    out = bytearray()
    while len(out) < n:
        r = rnd.random()
        if r < 0.15:
            rd = rnd.choice((0, 1, 5, 10))
            out += struct.pack("<I", 0x6F | rd << 7 | rnd.getrandbits(20) << 12)  # JAL
        elif r < 0.35:
            rd = rnd.choice((1, 5, 6, 10, 15))
            rs1 = rd if rnd.random() < 0.8 else rnd.choice((7, 11))
            out += struct.pack("<I", 0x17 | rd << 7 | rnd.getrandbits(20) << 12)  # AUIPC
            out += struct.pack("<I", rnd.choice((0x67, 0x13, 0x03)) | rnd.getrandbits(5) << 7
                               | rnd.getrandbits(3) << 12 | rs1 << 15 | rnd.getrandbits(12) << 20)
        elif r < 0.4:
            out += struct.pack("<I", 0x17 | rnd.choice((0, 2)) << 7 | rnd.getrandbits(20) << 12)  # AUIPC x0 or x2
        elif r < 0.7:
            out += struct.pack("<H", rnd.getrandbits(16) & ~3 | rnd.getrandbits(1))  # a 16-bit instruction
        else:
            out += struct.pack("<I", rnd.getrandbits(32) | 3)
    return bytes(out)


def inputs() -> dict[str, bytes]:
    """Deterministic code-like inputs, a few bytes past a multiple of 8."""
    return {"arm64": _arm64_code(random.Random(20261209), 12_008)[:12_003],
            "riscv": _riscv_code(random.Random(20261210), 12_008)[:12_005]}


def main() -> None:
    data = inputs()
    for name, (source, option, _) in VECTORS.items():
        out = subprocess.run(["xz", "--format=raw", option, "--lzma2=preset=0", "-c"], input=data[source],
                             check=True, capture_output=True).stdout
        (HERE / name).write_bytes(out)


if __name__ == "__main__":
    main()
