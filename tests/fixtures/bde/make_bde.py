"""Builds the BitLocker fixtures and bde.json for test_bde.py.

The samples are Apache-2.0 test data, downloaded at pinned commits:
- bde_aes128.vhd and bde_aes128_used_space.vhd from keramics
  (https://github.com/keramics/keramics, test_data/bde/): NTFS, AES-128-CBC,
  password KeRaMiCs; the second encrypts used space only.
- bdetogo.raw from dfVFS (https://github.com/log2timeline/dfvfs, test_data/):
  BitLocker To Go on FAT, AES-128-CBC with the Elephant diffuser, password bde-TEST.

Each BitLocker volume is cut out of its disk with deepfetch's own VHD and partition
reading, then trimmed: every sector deepfetch reads to unlock the volume, scan its
filesystem and fetch every file is kept, with the three metadata blocks, and the
rest is zeroed so the .xz stays small. bde.json is libbde's reading of each
trimmed volume (pip install libbde-python): GUID, method, size, the SHA-256 of
the decrypted volume and of each 64 KiB piece, and each file's path, size and
SHA-256, listed by scanning libbde's plaintext with deepfetch's NTFS or FAT reader.
libbde is LGPL; it is used here only to write the listing.

Run from this directory: python make_bde.py
"""

import asyncio
import hashlib
import io
import json
import lzma
import sys
import tempfile
import urllib.request
from pathlib import Path

import pybde

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from bytesource import BytesSource  # noqa: E402
from deepfetch import Client  # noqa: E402
from deepfetch.images.bde import BdeContainer, VolumeKey, read_info  # noqa: E402
from deepfetch.filesystems.fat import FatContainer, scan_fat  # noqa: E402
from deepfetch.models import BdeLayer  # noqa: E402
from deepfetch.filesystems.ntfs import NtfsContainer, scan_ntfs  # noqa: E402
from deepfetch.source import read_all  # noqa: E402
from deepfetch.storage.local import LocalReader  # noqa: E402

KERAMICS = "ddf4cfba8a5a6c467b0b863d7a5c3ba1cc40ac45"
DFVFS = "64fde7c153ae63983d18c5f446bdc0ce3ef796ba"
SAMPLES = {
    "bde_aes128": (f"https://raw.githubusercontent.com/keramics/keramics/{KERAMICS}/test_data/bde/bde_aes128.vhd",
                   "KeRaMiCs"),
    "bde_aes128_used_space": (
        f"https://raw.githubusercontent.com/keramics/keramics/{KERAMICS}/test_data/bde/bde_aes128_used_space.vhd",
        "KeRaMiCs"),
    "bdetogo": (f"https://raw.githubusercontent.com/log2timeline/dfvfs/{DFVFS}/test_data/bdetogo.raw", "bde-TEST"),
}
SECTOR = 512
PIECE = 65536


async def extract(name: str, raw: bytes) -> bytes:
    """The BitLocker volume: the first partition of a VHD, or the whole raw image."""
    if not name.endswith(".vhd"):
        return raw
    with tempfile.TemporaryDirectory() as d:
        Path(d, "disk").mkdir()
        Path(d, "disk", name).write_bytes(raw)
        async with Client(LocalReader(d)) as c:
            scan = await c.scan("disk", name)
            async for r in scan:
                return await c.fetch(scan.pointer(r))
    raise SystemExit(f"{name}: no partition")


async def files(media) -> list[tuple[str, int, bytes]]:
    """(path, size, bytes) of every file in the NTFS or FAT filesystem on `media`."""
    head = await read_all(media, 0, SECTOR)
    scan, container = (scan_ntfs, NtfsContainer) if head[3:11] == b"NTFS    " else (scan_fat, FatContainer)
    fs = container(media)
    out = []
    async for r in scan(media):
        if r.kind == "file":
            out.append((r.path, r.size, await read_all(fs.open(r.layer()), 0, r.size)))
    return out


async def trimmed(volume: bytes, password: str) -> bytes:
    """`volume` with every sector deepfetch does not read zeroed."""
    src = BytesSource(volume)
    info = await read_info(src)
    media = BdeContainer(src, (VolumeKey.password(password),)).open(BdeLayer(volume=info.volume, size=info.size))
    await files(media)
    keep = bytearray(len(volume))
    boot = volume[:SECTOR]
    blocks = [int.from_bytes(boot[o : o + 8], "little") for o in ((440, 448, 456) if boot[3:11] == b"MSWIN4.1" else
                                                                   (176, 184, 192))]
    for start, end in src.reads + [(b, b + PIECE) for b in blocks]:
        start -= start % SECTOR
        keep[start:end] = volume[start:end]
    return bytes(keep)


def libbde(volume: bytes, password: str) -> tuple[pybde.volume, bytes]:
    v = pybde.volume()
    v.open_file_object(io.BytesIO(volume))
    v.set_password(password)
    assert v.unlock()
    return v, v.read_buffer_at_offset(v.get_size(), 0)


async def main() -> None:
    truth = {}
    for name, (url, password) in SAMPLES.items():
        raw = urllib.request.urlopen(url).read()
        volume = await trimmed(await extract(url.rsplit("/", 1)[1], raw), password)
        Path(f"{name}.vol.xz").write_bytes(lzma.compress(volume, preset=9 | lzma.PRESET_EXTREME))
        v, plain = libbde(volume, password)
        listing = await files(BytesSource(plain))
        truth[name] = {
            "source": url, "source_sha256": hashlib.sha256(raw).hexdigest(), "password": password,
            "volume_sha256": hashlib.sha256(volume).hexdigest(),
            "guid": v.get_volume_identifier(), "method": v.get_encryption_method(), "size": v.get_size(),
            "sha256": hashlib.sha256(plain).hexdigest(),
            "pieces": [hashlib.sha256(plain[p : p + PIECE]).hexdigest()[:16] for p in range(0, len(plain), PIECE)],
            "files": [[path, size, hashlib.sha256(data).hexdigest()] for path, size, data in listing],
        }
        print(name, len(volume), Path(f"{name}.vol.xz").stat().st_size, len(listing), "files")
    Path("bde.json").write_text(json.dumps(truth, indent=1) + "\n", newline="\n")


asyncio.run(main())
