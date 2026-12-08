"""Build UDIF disk images for tests: hdiutil does not run off macOS. `udif` wraps
media bytes in chunks of the types a plan names, over one or more blkx tables.
Its output was checked against 7-Zip and dmg2img (tests/test_dmg.py says which)."""

import bz2
import lzma
import plistlib
import random
import struct
import zlib

ZERO, RAW, IGNORE, COMMENT, END = 0x00000000, 0x00000001, 0x00000002, 0x7FFFFFFE, 0xFFFFFFFF
ADC, ZLIB, BZIP2, LZFSE, LZMA = 0x80000004, 0x80000005, 0x80000006, 0x80000007, 0x80000008


def adc_encode(data: bytes) -> bytes:
    """A greedy ADC encoder that uses literal runs and both copy forms."""
    out, lit, i = bytearray(), bytearray(), 0

    def flush():
        while lit:
            n = min(128, len(lit))
            out.append(0x80 | (n - 1))
            out.extend(lit[:n])
            del lit[:n]

    while i < len(data):
        best_n, best_d = 0, 0
        for dist in (1, 2, 3, 4, 8, 16, 100, 512, 1024, 4096, 40000):
            if dist > i:
                break
            n = 0
            while n < 67 and i + n < len(data) and data[i + n] == data[i + n - dist]:
                n += 1
            if n > best_n:
                best_n, best_d = n, dist
        if 3 <= best_n <= 18 and best_d <= 1024:
            flush()
            out += bytes((((best_n - 3) << 2) | ((best_d - 1) >> 8), (best_d - 1) & 0xFF))
            i += best_n
        elif best_n >= 4:
            flush()
            out += bytes((0x40 | (best_n - 4),)) + struct.pack(">H", best_d - 1)
            i += best_n
        else:
            lit.append(data[i])
            i += 1
    flush()
    return bytes(out)


def _stored(kind: int, data: bytes) -> bytes:
    if kind in (ZERO, IGNORE):
        return b""
    if kind == RAW:
        return data
    if kind == ADC:
        return adc_encode(data)
    if kind == ZLIB:
        return zlib.compress(data)
    if kind == BZIP2:
        return bz2.compress(data)
    if kind == LZMA:
        return lzma.compress(data)
    raise ValueError(f"no encoder for chunk type {kind:#x}")


def udif(plan: list[tuple], tables: int = 1, shuffle: bool = False) -> tuple[bytes, bytes]:
    """(image, media) for `plan`, a list of (type, media bytes) or (type, media
    bytes, stored bytes) for a stream encoded elsewhere (LZFSE). A None type leaves
    the sectors to no chunk: the media there is zeros. Every media piece is whole
    sectors. The chunks split over `tables` blkx tables, listed in reverse order
    when `shuffle`; each table starts with a comment chunk and ends in a terminator."""
    fork, media, chunks = bytearray(), bytearray(), []
    for kind, data, *pre in plan:
        assert len(data) % 512 == 0
        sector = len(media) // 512
        media += data if kind not in (ZERO, IGNORE, None) else bytes(len(data))
        if kind is None:
            continue
        stored = pre[0] if pre else _stored(kind, data)
        chunks.append((kind, sector, len(data) // 512, len(fork) if stored else 0, len(stored)))
        fork += stored
    per = -(-len(chunks) // tables)
    blkx = []
    for t in range(tables):
        group = chunks[t * per : (t + 1) * per]
        first = group[0][1]
        count = group[-1][1] + group[-1][2] - first
        rows = [(COMMENT, 0, 0, 0, 0, 0)]
        rows += [(kind, 0, sec - first, n, off, ln) for kind, sec, n, off, ln in group]
        rows.append((END, 0, count, 0, 0, 0))
        mish = struct.pack(">4sIQQQII24x", b"mish", 1, first, count, 0, 0, len(rows))
        mish += bytes(136) + struct.pack(">I", len(rows))  # no checksum, then the chunk count
        mish += b"".join(struct.pack(">IIQQQQ", *r) for r in rows)
        blkx.append({"Attributes": "0x0050", "Data": mish, "ID": str(t), "Name": f"table {t}"})
    if shuffle:
        blkx.reverse()
    xml = plistlib.dumps({"resource-fork": {"blkx": blkx}})
    koly = bytearray(512)
    struct.pack_into(">4sIIIQQQ", koly, 0, b"koly", 4, 512, 1, 0, 0, len(fork))
    struct.pack_into(">I", koly, 60, 1)
    struct.pack_into(">QQ", koly, 216, len(fork), len(xml))
    struct.pack_into(">IQ", koly, 488, 1, len(media) // 512)
    return bytes(fork) + xml + bytes(koly), bytes(media)


def sample_plan(lzfse: tuple[bytes, bytes]) -> list[tuple]:
    """A plan with a chunk of every type, a gap, and a raw run that spans tables.
    `lzfse` is (decoded, stream) of an LZFSE stream from tests/fixtures/applelz."""
    rnd = random.Random(1)
    text = b"".join(b"line %d of the disk image\n" % i for i in range(4000))[: 64 << 10]
    noise = rnd.randbytes(32 << 10)
    return [
        (ZLIB, text[: 16 << 10]),
        (RAW, noise[: 8 << 10]),
        (ZERO, bytes(4 << 10)),
        (ADC, text[16 << 10 : 40 << 10]),
        (None, bytes(2 << 10)),
        (BZIP2, text[40 << 10 :] + noise[: 8 << 10]),
        (IGNORE, bytes(1 << 10)),
        (LZMA, noise[8 << 10 :] + text[: 4 << 10]),
        (LZFSE, *lzfse),
        (RAW, noise[: 1 << 10]),
        (ZLIB, bytes(8 << 10)),
    ]
