"""Write WOF-compressed files into an ntfs-3g mount and print wof.json (see make_wof.sh).

    python3 make_wof.py <mount point, mounted with streams_interface=windows>

Each file's chunks are compressed by libwim's compressor and checked with libwim's
decompressor. A chunk that does not shrink is stored, as Windows and wimlib do.
wof.json lists path, record, size, algorithm and SHA-256 of each file's bytes.
"""

import ctypes
import hashlib
import json
import os
import random
import struct
import sys

M = sys.argv[1]
wim = ctypes.CDLL("libwim.so.15")
wim.wimlib_compress.restype = ctypes.c_size_t
wim.wimlib_compress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
wim.wimlib_decompress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]

# WOF algorithm -> (chunk size, wimlib compression type: 1 XPRESS, 2 LZX)
ALGORITHMS = {"xpress4k": (0, 4096, 1), "lzx": (1, 32768, 2), "xpress8k": (2, 8192, 1), "xpress16k": (3, 16384, 1)}
WORDS = ("the quick brown fox jumps over a lazy dog while seven wizards quietly hex "
         "zebras jumping across fjords of vexing black quartz judge my vow").split()


def text(seed: int, n: int) -> bytes:
    rnd = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        out += (" ".join(rnd.choice(WORDS) for _ in range(rnd.randrange(4, 14))) + f" {rnd.randrange(10**6)}\n").encode()
    return bytes(out[:n])


def handles(ctype: int, chunk: int):
    c, d = ctypes.c_void_p(), ctypes.c_void_p()
    assert wim.wimlib_create_compressor(ctype, chunk, 0, ctypes.byref(c)) == 0
    assert wim.wimlib_create_decompressor(ctype, chunk, ctypes.byref(d)) == 0
    return c, d


def wof_stream(data: bytes, chunk: int, ctype: int) -> bytes:
    """The WofCompressedData stream: (chunks - 1) offsets, then the chunks."""
    comp, decomp = handles(ctype, chunk)
    chunks = []
    for i in range(0, len(data), chunk):
        raw = data[i : i + chunk]
        out = ctypes.create_string_buffer(len(raw))
        n = wim.wimlib_compress(raw, len(raw), out, len(raw) - 1, comp)
        if n:
            back = ctypes.create_string_buffer(len(raw))
            assert wim.wimlib_decompress(out.raw[:n], n, back, len(raw), decomp) == 0 and back.raw == raw
            chunks.append(out.raw[:n])
        else:
            chunks.append(raw)
    offsets, at = [], 0
    for c in chunks[:-1]:
        at += len(c)
        offsets.append(at)
    fmt = "<Q" if len(data) > 0xFFFFFFFF else "<I"
    return b"".join(struct.pack(fmt, o) for o in offsets) + b"".join(chunks)


def reparse(provider: int, algorithm: int) -> bytes:
    """IO_REPARSE_TAG_WOF: WOF_EXTERNAL_INFO (version, provider), then the file
    provider's version and algorithm, 16 bytes in all as Windows 10 writes them."""
    body = struct.pack("<IIII", 1, provider, 1, algorithm)
    return struct.pack("<IHH", 0x80000017, len(body), 0) + body


def write_wof(rel: str, data: bytes, name: str, provider: int = 2, streams: dict | None = None) -> dict:
    algorithm, chunk, ctype = ALGORITHMS[name]
    path = os.path.join(M, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb"):
        pass
    os.truncate(path, len(data))  # a sparse unnamed $DATA of the decoded size
    if provider == 2:
        with open(path + ":WofCompressedData", "wb") as f:
            f.write(wof_stream(data, chunk, ctype))
    for sname, value in (streams or {}).items():
        with open(f"{path}:{sname}", "wb") as f:
            f.write(value)
    os.utime(path, (1700000000, 1700000000))
    record = os.stat(path).st_ino
    os.setxattr(path, "system.ntfs_reparse_data", reparse(provider, algorithm))
    return {"path": rel, "record": record, "size": len(data), "algorithm": algorithm,
            "provider": provider, "sha256": hashlib.sha256(data).hexdigest()}


def mixed(seed: int, n: int) -> bytes:
    """Text with 3 KiB of random bytes in the middle, so some chunks are stored."""
    t = text(seed, n)
    noise = random.Random(seed + 1).randbytes(3000)
    return t[: n // 2] + noise + t[n // 2 + 3000 :]


entries = []
zone = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.com/x.zip\r\n"
entries.append(write_wof("xpress4k.txt", mixed(1, 30001), "xpress4k", streams={"Zone.Identifier": zone}))
entries.append(write_wof("xpress8k.txt", mixed(2, 40003), "xpress8k"))
entries.append(write_wof("xpress16k.txt", mixed(3, 50005), "xpress16k"))
entries.append(write_wof("lzx.txt", mixed(4, 100007), "lzx"))
# Over 1 MiB, so a whole read takes more than one batch of chunks.
log = b"".join(b"2026-12-01 12:00:%02d worker %d took %d ms\n" % (i % 20, i % 4, i % 20 * 37) for i in range(40000))
entries.append(write_wof("big/xpress4k.log", log, "xpress4k"))
entries.append(write_wof("big/lzx.log", log, "lzx"))
# WIMBoot (provider 1): the data lives in a WIM file outside the volume.
entries.append(write_wof("wimboot.bin", bytes(5000), "xpress4k", provider=1))
print(json.dumps({"entries": entries, "zone": zone.decode()}, indent=1))
