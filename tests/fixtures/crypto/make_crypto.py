"""Rebuild the encrypted zip fixtures in this directory.

    python tests/fixtures/crypto/make_crypto.py "C:/Program Files/7-Zip/7z.exe"

Made with 7-Zip 24.08 (x64), password PASSWORD. Each fixture is one call:

    7z a -tzip -p<PASSWORD> -mem=<cipher> -mm=<method> -mmt=1 <zip> <members>

with the cipher and method from FIXTURES. Stored fixtures hold STORED_NAMES, the
others every member of `members()`. The NESTED fixtures hold one Stored member,
inner.zip, a plain Deflate zip from `inner_zip()`.

7-Zip 24.08 writes every AES Member as AE-2 (vendor version 2 in the 0x9901
extra, CRC 0), so the tests patch AE-1 in. AES salts are random, so a rebuild
changes the bytes but not the members.
"""

import io
import pathlib
import random
import subprocess
import sys
import tempfile
import zipfile

HERE = pathlib.Path(__file__).parent
PASSWORD = "deepfetch-pw"
STORED_NAMES = ["empty.txt", "small.txt", "noise.bin"]
FIXTURES = {
    "zc-stored.zip": ("ZipCrypto", "Copy"),
    "zc-deflate.zip": ("ZipCrypto", "Deflate"),
    "aes128-stored.zip": ("AES128", "Copy"),
    "aes128-deflate.zip": ("AES128", "Deflate"),
    "aes192-stored.zip": ("AES192", "Copy"),
    "aes192-deflate.zip": ("AES192", "Deflate"),
    "aes256-stored.zip": ("AES256", "Copy"),
    "aes256-deflate.zip": ("AES256", "Deflate"),
    "aes256-bzip2.zip": ("AES256", "BZip2"),
}
NESTED = {"nested-aes.zip": "AES256", "nested-zc.zip": "ZipCrypto"}


def members() -> dict[str, bytes]:
    """Deterministic members. `text.txt` is past 2 MiB, so a decode takes several
    1 MiB output windows. `noise.bin` is random, so it never compresses."""
    rnd = random.Random(20261201)
    words = [b"alpha", b"beta", b"gamma", b"delta", b"epsilon", b"zeta", b"eta", b"theta"]
    lines = b"".join(b" ".join(rnd.choice(words) for _ in range(6)) + b"\n" for _ in range(100))
    return {
        "empty.txt": b"",
        "small.txt": b"hello, encrypted world\n",
        "noise.bin": rnd.randbytes(40_000),
        "text.txt": (lines * (2_400_000 // len(lines) + 1))[:2_400_000],
    }


def inner_zip() -> bytes:
    """A plain Deflate zip of small.txt and noise.bin, with a fixed timestamp."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for name in ("small.txt", "noise.bin"):
            info = zipfile.ZipInfo(name, (2026, 12, 1, 0, 0, 0))
            info.create_system = 0  # zipfile picks 0 on Windows and 3 elsewhere
            zf.writestr(info, members()[name], zipfile.ZIP_DEFLATED)
    return out.getvalue()


def main(seven_zip: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src = pathlib.Path(tmp)
        for name, data in members().items():
            (src / name).write_bytes(data)
        for zip_name, (cipher, method) in FIXTURES.items():
            out = HERE / zip_name
            out.unlink(missing_ok=True)
            names = STORED_NAMES if method == "Copy" else sorted(members())
            subprocess.run([seven_zip, "a", "-tzip", f"-p{PASSWORD}", f"-mem={cipher}", f"-mm={method}", "-mmt=1",
                            str(out), *names], cwd=src, check=True, stdout=subprocess.DEVNULL)
        (src / "inner.zip").write_bytes(inner_zip())
        for zip_name, cipher in NESTED.items():
            out = HERE / zip_name
            out.unlink(missing_ok=True)
            subprocess.run([seven_zip, "a", "-tzip", f"-p{PASSWORD}", f"-mem={cipher}", "-mm=Copy", "-mmt=1",
                            str(out), "inner.zip"], cwd=src, check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    main(sys.argv[1])
