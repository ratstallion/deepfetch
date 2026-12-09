"""Mutation fuzzing of every format deepfetch reads. Not part of the test suite.

    python tests/fuzz.py [seconds] [seed]

Takes one sample of each format from tests/fixtures, flips a few bytes (most in
the first and last 64 KiB, where headers and indexes live), then scans it and
fetches every record it lists. A DeepfetchError is the expected outcome for
damaged input. Anything else, or a case that runs past 20 seconds, is a finding:
it is printed once per place it was raised, with the sample and seed to repeat it.
"""

from __future__ import annotations

import asyncio
import gzip
import io
import lzma
import random
import sys
import tarfile
import time
import traceback
import zipfile
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))

from deepfetch import Client, DeepfetchError  # noqa: E402
from memory import MemoryReader  # noqa: E402

F = HERE / "fixtures"


def _xz(path: Path) -> bytes:
    return lzma.decompress(path.read_bytes())


def samples() -> dict[str, bytes]:
    text = b"".join(b"line %d of a log\n" % i for i in range(3000))
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", text)
        z.writestr("dir/b.bin", bytes(range(256)) * 50)
    tbuf = io.BytesIO()
    with tarfile.open(fileobj=tbuf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, data in (("a.txt", text), ("b/c.bin", bytes(5000))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return {
        "zip": zbuf.getvalue(),
        "tar": tbuf.getvalue(),
        "tar.gz": gzip.compress(tbuf.getvalue()),
        "xz": lzma.compress(text),
        "7z": (F / "sevenzip" / "lzma2-solid.7z").read_bytes(),
        "7z-aes": (F / "sevenzip" / "aes.7z").read_bytes(),
        "7z-bcj2": (F / "sevenzip" / "bcj2-x86.7z").read_bytes(),
        "E01": _xz(F / "images" / "mbr.E01.xz"),
        "ntfs": gzip.decompress((F / "ntfs" / "ntfs.img.gz").read_bytes()),
        "ext4": _xz(F / "ext" / "ext4.img.xz"),
        "fat12": _xz(F / "fat" / "fat12.img.xz"),
        "exfat": _xz(F / "fat" / "exfat.img.xz"),
        "vhdx": _xz(F / "vdisk" / "disk.vhdx.xz"),
        "vmdk": _xz(F / "vdisk" / "stream.vmdk.xz"),
        "vhd": _xz(F / "vdisk" / "dynamic.vhd.xz"),
        "apfs": _xz(F / "apfs" / "apfs.raw.xz"),
        "hfs": _xz(F / "hfs" / "hfsplus.raw.xz"),
    }


def mutate(data: bytes, rng: random.Random) -> bytes:
    out = bytearray(data)
    for _ in range(rng.choice((1, 1, 2, 4, 16))):
        region = rng.random()
        if region < 0.45:
            i = rng.randrange(min(len(out), 65536))
        elif region < 0.8:
            i = len(out) - 1 - rng.randrange(min(len(out), 65536))
        else:
            i = rng.randrange(len(out))
        out[i] = rng.choice((0, 0xFF, rng.randrange(256), out[i] ^ (1 << rng.randrange(8))))
    return bytes(out)


async def run_case(data: bytes, key: str) -> None:
    reader = MemoryReader()
    reader.put(data, key=key)
    async with Client(reader, discard_limit=None) as client:
        n = 0
        async for _, record, pointer in client.walk("b", key, password="password"):
            n += 1
            if record.kind == "file":
                await client.fetch(pointer, first=1 << 20, password="password")
            if n > 300:
                break


def main() -> None:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 60
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
    found: dict[str, tuple[str, int, str]] = {}
    base = samples()
    names = sorted(base)
    keys = {"E01": "d.E01", "vhdx": "d.vhdx", "vmdk": "d.vmdk", "vhd": "d.vhd"}
    rng = random.Random(seed)
    cases, start = 0, time.monotonic()
    while time.monotonic() - start < seconds:
        name = names[cases % len(names)]
        case_seed = rng.randrange(1 << 30)
        data = mutate(base[name], random.Random(case_seed))
        cases += 1
        try:
            asyncio.run(asyncio.wait_for(run_case(data, keys.get(name, "a")), 20))
        except (DeepfetchError, FileNotFoundError):
            pass  # damaged input, or a storage object it names that is not there
        except (asyncio.TimeoutError, TimeoutError):
            found.setdefault(f"{name}: timeout", (name, case_seed, "ran past 20 s"))
        except Exception as e:  # anything else is a finding
            tb = traceback.extract_tb(e.__traceback__)
            frame = next((f for f in reversed(tb) if "deepfetch" in f.filename), tb[-1])
            where = f"{type(e).__name__} at {Path(frame.filename).name}:{frame.lineno}"
            if where not in found:
                found[where] = (name, case_seed, f"{e}"[:200])
                print(f"FINDING {where} ({name}, case seed {case_seed}): {str(e)[:200]}", flush=True)
    print(f"{cases} cases in {time.monotonic() - start:.0f}s, {len(found)} distinct findings")
    for where, (name, case_seed, msg) in found.items():
        print(f"  {where}  [{name} seed {case_seed}] {msg}")


if __name__ == "__main__":
    main()
