"""E01 Images that hold a Filesystem (tests/fixtures/e01/make_e01.sh): an MBR disk
with an NTFS partition, and a FAT16 volume alone. Every file matches the listing
of the mount that wrote it (tests/fixtures/ntfs/ntfs.json, tests/fixtures/fat/fat.json)."""

import functools
import gzip
import hashlib
import json
import lzma
import pathlib
import struct

import pytest

from deepfetch import Client, MemberPointer
from memory import MemoryReader

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
META = json.loads((FIXTURES / "e01" / "e01.json").read_text())
CHUNK = 32 << 10


@functools.cache
def disk() -> bytes:
    """The acquired disk: an MBR with the NTFS fixture volume at sector 2048."""
    volume = gzip.decompress((FIXTURES / "ntfs" / "ntfs.img.gz").read_bytes())
    mbr = bytearray(512)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, len(volume) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2047 * 512) + volume


def segment(name: str) -> bytes:
    """One segment as ewfacquire wrote it: the stored media chunks the make script
    zeroed are copied back from the disk."""
    seg = bytearray(lzma.decompress((FIXTURES / "e01" / f"{name}.xz").read_bytes()))
    for pos, k in META["holes"][name]:
        seg[pos:pos + CHUNK] = disk()[k * CHUNK:(k + 1) * CHUNK]
    return bytes(seg)


def truth(name: str) -> dict[str, str]:
    """{path: SHA-256} of every file the mount listed."""
    if name == "disk":
        entries = json.loads((FIXTURES / "ntfs" / "ntfs.json").read_text())["entries"]
    else:
        images = json.loads((FIXTURES / "fat" / "fat.json").read_text("utf-8"))["images"]
        entries = next(i for i in images if i["image"] == "fat16.img")["entries"]
    return {e["path"]: e["sha256"] for e in entries if e["kind"] == "file"}


@pytest.mark.parametrize("name, prefix", [("disk", "partition1/"), ("fat", "")])
async def test_every_file_of_an_e01_holding_a_filesystem_matches_the_mount(name, prefix):
    want = truth(name)
    reader = MemoryReader(chunk=1 << 20)
    for seg in sorted(META["holes"]):
        if seg.startswith(f"{name}."):
            reader.put(segment(seg), key=seg)
    files = {}
    async with Client(reader) as client:
        async for path, record, pointer in client.walk("b", f"{name}.E01", nested=False):
            # The mount listed no named streams (ads.txt:secret); test_ntfs.py reads those.
            if record.kind == "file" and path == prefix + record.path and ":" not in record.path:
                files[record.path] = str(pointer)
        manifest = {e.path: e.pointer async for e in client.manifest("b", f"{name}.E01")}
        assert {p: manifest[prefix + p] for p in files} == files
        scan = await client.scan("b", f"{name}.E01")
        assert scan.header.image.md5 == META["md5"][name]
        await scan.aclose()
    assert set(files) == set(want)
    async with Client(reader) as client:  # a fresh worker: the pointer alone is enough
        for path, pointer in files.items():
            data = await client.fetch(MemberPointer.decode(pointer))
            assert hashlib.sha256(data).hexdigest() == want[path], path
