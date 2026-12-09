"""Make rtl.json.gz: LZNT1 and XPRESS Huffman streams that Windows itself compressed.

    python make_rtl.py      (on Windows: it calls ntdll's RtlCompressBuffer)

Inputs come from seeded generators here, so only the compressed bytes are kept:
`text` is word salad, `code` is x86-like bytes (common opcodes, E8 and E9 with
near targets, runs of zeros and padding), `mixed` is text with random bytes in it.
LZNT1 is compressed per 64 KiB compression unit, as NTFS does with 4 KiB
clusters. XPRESS Huffman is compressed per WOF chunk of 4 and 16 KiB. A unit
or chunk that does not shrink is stored, as NTFS and WOF keep it, and is left out.

Each entry: codec, unit size, input name, then the units as [compressed base64,
decoded size], and the SHA-256 of the decoded units in order. Every unit is
checked with RtlDecompressBufferEx before it is kept.
"""

import base64
import ctypes
import gzip
import hashlib
import json
import random
from ctypes import wintypes
from pathlib import Path

nt = ctypes.WinDLL("ntdll")
LZNT1, XPRESS_HUFF, MAXIMUM = 2, 4, 0x0100
SIZE = 64 << 10  # bytes of each input


def text(seed: int, n: int) -> bytes:
    rng = random.Random(seed)
    words = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(rng.randint(2, 9))) for _ in range(500)]
    out = bytearray()
    while len(out) < n:
        out += (" ".join(rng.choice(words) for _ in range(rng.randint(3, 12))) + ".\r\n").encode()
    return bytes(out[:n])


def code(seed: int, n: int) -> bytes:
    rng = random.Random(seed)
    ops = [b"\x48\x89\x5c\x24\x08", b"\x48\x83\xec\x28", b"\x33\xc0", b"\xc3", b"\x48\x8b\xc1", b"\x0f\x1f\x44\x00\x00",
           b"\x48\x8d\x0d", b"\x85\xc0\x74", b"\x0f\x84", b"\xff\x15", b"\xcc\xcc\xcc\xcc"]
    out = bytearray()
    while len(out) < n:
        r = rng.random()
        if r < 0.12:
            out += bytes([0xE8 if r < 0.08 else 0xE9]) + rng.randrange(-20000, 20000).to_bytes(4, "little", signed=True)
        elif r < 0.15:
            out += bytes(rng.randrange(4, 64))
        elif r < 0.25:
            out += rng.randbytes(rng.randrange(1, 8))
        else:
            out += rng.choice(ops)
    return bytes(out[:n])


def mixed(seed: int, n: int) -> bytes:
    t = bytearray(text(seed, n))
    rng = random.Random(seed + 1)
    for _ in range(6):
        at = rng.randrange(n - 3000)
        t[at : at + 3000] = rng.randbytes(3000)
    return bytes(t)


def workspace(fmt: int):
    cw, fw = wintypes.ULONG(), wintypes.ULONG()
    assert nt.RtlGetCompressionWorkSpaceSize(fmt, ctypes.byref(cw), ctypes.byref(fw)) == 0
    return ctypes.create_string_buffer(max(cw.value, fw.value))


def compress(fmt: int, data: bytes, ws) -> bytes | None:
    out = ctypes.create_string_buffer(len(data) * 2 + 4096)
    n = wintypes.ULONG()
    status = nt.RtlCompressBuffer(fmt, data, len(data), out, len(out), 4096, ctypes.byref(n), ws)
    if status == 0x117:  # STATUS_BUFFER_ALL_ZEROS
        return None
    assert status == 0, hex(status & 0xFFFFFFFF)
    return out.raw[: n.value]


def decompress(fmt: int, packed: bytes, size: int, ws) -> bytes:
    out = ctypes.create_string_buffer(size)
    n = wintypes.ULONG()
    status = nt.RtlDecompressBufferEx(fmt, out, size, packed, len(packed), ctypes.byref(n), ws)
    assert status == 0, hex(status & 0xFFFFFFFF)
    return out.raw[: n.value]


def main() -> None:
    inputs = {"text": text(1, SIZE), "code": code(2, SIZE), "mixed": mixed(3, SIZE)}
    entries = []
    for fmt, codec, units in ((LZNT1, "lznt1", [65536]), (XPRESS_HUFF, "xpress", [4096, 16384])):
        ws = workspace(fmt | MAXIMUM if fmt == XPRESS_HUFF else fmt)
        for unit in units:
            for name, data in inputs.items():
                kept, plain = [], b""
                for i in range(0, len(data), unit):
                    raw = data[i : i + unit]
                    packed = compress(fmt, raw, ws)
                    if packed is None or len(packed) >= len(raw):
                        continue
                    assert decompress(fmt, packed, len(raw), ws) == raw
                    kept.append([base64.b64encode(packed).decode(), len(raw)])
                    plain += raw
                entries.append({"codec": codec, "unit": unit, "input": name, "units": kept,
                                "sha256": hashlib.sha256(plain).hexdigest()})
    out = Path(__file__).with_name("rtl.json.gz")
    out.write_bytes(gzip.compress(json.dumps(entries, indent=0).encode(), 9, mtime=0))


main()
