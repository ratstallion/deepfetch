"""Make the LZVN, LZFSE and LZBITMAP test vectors in this directory.

    python make_vectors.py LZFSE_DIR LIBZBITMAP_DIR

LZFSE_DIR is a checkout of https://github.com/lzfse/lzfse at commit
e634ca58b4821d9f3d560cdc6df5dec02ffc93fd, Apple's reference encoder (BSD-3-Clause).
LIBZBITMAP_DIR is a git clone of https://github.com/eafer/libzbitmap at commit
2fcb0809f5879697c6f97df8058e9f7b1df96e0d (MIT). The script compiles two small C
wrappers around them with the zig C compiler (`pip install ziglang==0.17.1` in
the venv that runs it), encodes the inputs below, and writes the encoded files
and vectors.json: for each file its codec, the decoded size and the SHA-256 of
the decoded bytes. Only the encoded bytes are checked in; the inputs come from
seeded generators here and need not be kept.

- `*.lzfse`: lzfse_encode_buffer. Inputs under 4 KiB become one `bvxn` (LZVN)
  block, or a `bvx-` stored block when under 8 bytes or LZVN does not shrink
  them; larger inputs become `bvx2` blocks, several for records-256k.
  `text-64k-v1.lzfse` is `text-64k.lzfse` with its `bvx2` header rewritten as
  the uncompressed `bvx1` header, since the encoder never writes `bvx1`.
- `*.lzvn`: lzvn_encode_buffer, the raw LZVN stream decmpfs types 7 and 8 hold.
- `*.zbm` from binary and zeros: libzbitmap's zbm_compress, an encoder
  written by testing Apple's. `libzbitmap-NNN.zbm`: the files
  test/files/NNN-compressed of libzbitmap's test suite, with the digest of
  NNN-original. NOTICE holds libzbitmap's licence.
"""

from __future__ import annotations

import hashlib
import json
import random
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent

LZFSE_TOOL = r"""
#include <stdio.h>
#include <stdlib.h>
#include "lzfse.h"
#include "lzfse_internal.h"
/* tool e|v IN OUT: lzfse_encode_buffer or lzvn_encode_buffer */
int main(int argc, char **argv) {
  FILE *f = fopen(argv[2], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  unsigned char *in = malloc(n + 1); fread(in, 1, n, f); fclose(f);
  size_t cap = (size_t)n * 2 + 4096, m;
  unsigned char *out = malloc(cap);
  if (argv[1][0] == 'e') m = lzfse_encode_buffer(out, cap, in, n, NULL);
  else m = lzvn_encode_buffer(out, cap, in, n, malloc(lzvn_encode_scratch_size()));
  FILE *g = fopen(argv[3], "wb"); fwrite(out, 1, m, g); fclose(g);
  return m == 0;
}
"""

ZBM_TOOL = r"""
#include <stdio.h>
#include <stdlib.h>
#include "libzbitmap.h"
/* tool IN OUT: zbm_compress */
int main(int argc, char **argv) {
  FILE *f = fopen(argv[1], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  unsigned char *in = malloc(n + 1); fread(in, 1, n, f); fclose(f);
  size_t cap = 0, m = 0;
  zbm_compress(NULL, 0, in, n, &cap);
  unsigned char *out = malloc(cap);
  if (zbm_compress(out, cap, in, n, &m)) return 1;
  FILE *g = fopen(argv[2], "wb"); fwrite(out, 1, m, g); fclose(g);
  return 0;
}
"""

LZFSE_SOURCES = ["lzfse_decode.c", "lzfse_decode_base.c", "lzfse_encode.c", "lzfse_encode_base.c", "lzfse_fse.c",
                 "lzvn_decode_base.c", "lzvn_encode_base.c"]
LIBZBITMAP_TESTS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14, 15, 16, 19]  # 13 and 17-18 are 98 KiB to 10 MiB


def text(n: int, seed: int = 1) -> bytes:
    """`n` bytes of word-like text: a 400-word vocabulary, common words far more often."""
    rng = random.Random(seed)
    vocab = ["".join(rng.choice("etaoinshrdlucmfwypvbgkjqxz"[: rng.randint(6, 26)]) for _ in range(rng.randint(1, 10)))
             for _ in range(400)]
    weights = [1 / (i + 1) for i in range(len(vocab))]
    out, size = [], 0
    while size < n:
        line = " ".join(rng.choices(vocab, weights, k=rng.randint(4, 14))).capitalize() + ".\n"
        out.append(line)
        size += len(line)
    return "".join(out).encode()[:n]


def binary(n: int, seed: int = 2, noise: float = 0.03) -> bytes:
    """`n` bytes like a binary file: fixed-layout records with counters, small
    integers, timestamps and names, and a `noise` share of short runs of random bytes."""
    rng = random.Random(seed)
    out = bytearray()
    i = 0
    while len(out) < n:
        if rng.random() < noise:
            out += rng.randbytes(rng.randint(1, 20))
        else:
            name = b"item%07d" % (i * 13 % 9999)
            out += struct.pack("<IHhQ12s", i, rng.randint(0, 9), -i % 300, 1700000000 + 60 * i, name)
        i += 1
    return bytes(out[:n])


def records(n: int) -> bytes:
    """`n` bytes of 16-byte records that differ only in a counter: many short
    matches, so the encoder needs several blocks."""
    return b"".join(struct.pack("<I12s", i, b"record") for i in range(-(-n // 16)))[:n]


def inputs() -> dict[str, bytes]:
    return {
        "text-64k": text(65536),
        "binary-64k": binary(65536),
        "zeros-64k": bytes(65536),
        "random-2k": random.Random(3).randbytes(2048),
        "short-200": text(200, seed=4),
        "tiny-5": b"tiny.",
        "records-256k": records(262144),
    }


def v2_to_v1(stream: bytes) -> bytes:
    """`stream`, one bvx2 block and bvx$, with the block's header rewritten as a
    bvx1 header: the packed fields unpacked and the frequencies stored as 16-bit
    values (lzfse_decode_v1 in lzfse_decode_base.c, run in reverse)."""
    assert stream[:4] == b"bvx2"
    raw, v0, v1, v2 = struct.unpack_from("<IQQQ", stream, 4)
    hsize = v2 & 0xFFFFFFFF
    nbits = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14] * 2
    value = [0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1]
    bits = int.from_bytes(stream[32:hsize], "little")
    freqs = []
    for _ in range(360):
        k = nbits[bits & 31]
        freqs.append(8 + (bits >> 4 & 0xF) if k == 8 else 24 + (bits >> 4 & 0x3FF) if k == 14 else value[bits & 31])
        bits >>= k
    field = lambda v, at, n: v >> at & ((1 << n) - 1)  # noqa: E731
    n_lits, lit_bytes, n_matches = field(v0, 0, 20), field(v0, 20, 20), field(v0, 40, 20)
    lmd_bytes = field(v1, 40, 20)
    header = struct.pack("<4sIIIIIIiHHHHiHHH", b"bvx1", raw, lit_bytes + lmd_bytes, n_lits, n_matches, lit_bytes,
                         lmd_bytes, field(v0, 60, 3) - 7, *(field(v1, 10 * i, 10) for i in range(4)),
                         field(v1, 60, 3) - 7, field(v2, 32, 10), field(v2, 42, 10), field(v2, 52, 10))
    header += struct.pack("<360H", *freqs) + bytes(2)  # 772 bytes: the C struct's tail padding
    rest = stream[hsize:]
    assert rest[lit_bytes + lmd_bytes :] == b"bvx$"
    return header + rest


def main(lzfse_dir: Path, zbm_dir: Path) -> None:
    work = Path(tempfile.mkdtemp())
    zig = [sys.executable, "-m", "ziglang", "cc", "-O2"]
    (work / "lzfse_tool.c").write_text(LZFSE_TOOL)
    (work / "zbm_tool.c").write_text(ZBM_TOOL)
    lzfse_tool, zbm_tool = work / "lzfse_tool.exe", work / "zbm_tool.exe"
    src = lzfse_dir / "src"
    subprocess.run(zig + [f"-I{src}", str(work / "lzfse_tool.c"), *(str(src / s) for s in LZFSE_SOURCES),
                          "-o", str(lzfse_tool)], check=True)
    subprocess.run(zig + [f"-I{zbm_dir}", str(work / "zbm_tool.c"), str(zbm_dir / "libzbitmap.c"),
                          "-o", str(zbm_tool)], check=True)

    def run(tool: list, data: bytes) -> bytes:
        (work / "in").write_bytes(data)
        subprocess.run(tool + [str(work / "in"), str(work / "out")], check=True)
        return (work / "out").read_bytes()

    for old in HERE.glob("*.lz*"):
        old.unlink()
    for old in HERE.glob("*.zbm"):
        old.unlink()
    vectors = {}

    def add(name: str, codec: str, encoded: bytes, decoded: bytes) -> None:
        (HERE / name).write_bytes(encoded)
        vectors[name] = {"codec": codec, "size": len(decoded), "sha256": hashlib.sha256(decoded).hexdigest()}

    for name, data in inputs().items():
        add(f"{name}.lzfse", "lzfse", run([str(lzfse_tool), "e"], data), data)
        if name not in ("records-256k", "tiny-5"):
            add(f"{name}.lzvn", "lzvn", run([str(lzfse_tool), "v"], data), data)
        if name in ("binary-64k", "zeros-64k"):
            add(f"{name}.zbm", "lzbitmap", run([str(zbm_tool)], data), data)
    add("text-64k-v1.lzfse", "lzfse", v2_to_v1((HERE / "text-64k.lzfse").read_bytes()), inputs()["text-64k"])
    def blob(path: str) -> bytes:
        # From git's object store: a Windows checkout may have turned LF into CRLF.
        return subprocess.run(["git", "-C", str(zbm_dir), "show", f"HEAD:{path}"], check=True,
                              capture_output=True).stdout

    for i in LIBZBITMAP_TESTS:
        add(f"libzbitmap-{i:03}.zbm", "lzbitmap", blob(f"test/files/{i:03}-compressed"),
            blob(f"test/files/{i:03}-original"))
    (HERE / "vectors.json").write_bytes((json.dumps(vectors, indent=1, sort_keys=True) + "\n").encode())
    shutil.rmtree(work)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
