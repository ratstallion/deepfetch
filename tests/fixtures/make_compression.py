"""Rebuild the 7-Zip compression fixtures in this directory.

    python tests/fixtures/make_compression.py "C:/Program Files/7-Zip/7z.exe"

Made with 7-Zip 24.08 (x64). Each zip holds the members from `members()`, written
with one method: 7z-deflate64.zip (-mm=Deflate64), 7z-bzip2.zip (-mm=BZip2),
7z-lzma.zip (-mm=LZMA, end marker, flag bit 1), 7z-lzma-noeos.zip
(-mm=LZMA:eos=off, no end marker) and 7z-ppmd.zip (-mm=PPMd: order 8, 16 MiB
model, restore method 0, end mark). 7-Zip stores members that do not shrink. The
tests rebuild the same members to compare bytes.
"""

import pathlib
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).parent
METHODS = {
    "7z-deflate64.zip": "Deflate64",
    "7z-bzip2.zip": "BZip2",
    "7z-lzma.zip": "LZMA",
    "7z-lzma-noeos.zip": "LZMA:eos=off",
    "7z-ppmd.zip": "PPMd",
}


def members() -> dict[str, bytes]:
    """Deterministic members. `window.bin` repeats a 40 KiB random block, so its
    matches sit past Deflate's 32 KiB window and only a Deflate64 decoder reads it.
    `text.txt` is past 3 MiB, so a decode takes several 1 MiB output windows."""
    rnd = random.Random(20261130)
    block = rnd.randbytes(40 << 10)
    words = [b"alpha", b"beta", b"gamma", b"delta", b"epsilon", b"zeta", b"eta", b"theta"]
    lines = b"".join(b" ".join(rnd.choice(words) for _ in range(6)) + b"\n" for _ in range(100))
    return {
        "empty.txt": b"",
        "small.txt": b"hello, compressed world\n",
        "window.bin": block * 3,
        "text.txt": (lines * (3_300_000 // len(lines) + 1))[:3_300_000],
    }


def main(seven_zip: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src = pathlib.Path(tmp)
        for name, data in members().items():
            (src / name).write_bytes(data)
        for zip_name, method in METHODS.items():
            out = HERE / zip_name
            out.unlink(missing_ok=True)
            subprocess.run([seven_zip, "a", "-tzip", f"-mm={method}", "-mmt=1", str(out), *sorted(members())],
                           cwd=src, check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main(sys.argv[1])
