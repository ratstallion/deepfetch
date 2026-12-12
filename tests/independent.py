"""Opt-in tests against public reference files. See tests/fixtures/README.md."""

import gzip
import hashlib
import os
from pathlib import Path
import xml.etree.ElementTree as ET

import pytest

from deepfetch import Client, LocalReader
from deepfetch.codecs import native
from deepfetch.filesystems.decmpfs import Decmpfs, decmpfs_read
from deepfetch.filesystems.ntfs import lznt1_decompress
from memory import MemoryReader


@pytest.fixture(params=["installed", "pure"], autouse=True)
def decoders(request, monkeypatch):
    if request.param == "pure":
        monkeypatch.setattr(native, "_fwnt", False)
        monkeypatch.setattr(native, "_lzfse", False)


@pytest.fixture(scope="module")
def samples():
    root = Path(os.environ["DEEPFETCH_SAMPLES"]).resolve()
    manifest = Path(__file__).parent / "fixtures" / "independent.txt"
    for line in manifest.read_text().splitlines():
        digest, url = line.split()
        path = root / url.rsplit("/", 1)[1]
        with path.open("rb") as f:
            assert hashlib.file_digest(f, "sha256").hexdigest() == digest, path
    return root


async def files(client, bucket, key):
    return {path: pointer async for path, record, pointer in client.walk(bucket, key, nested=False)
            if record.kind == "file"}


async def test_windows_wof(samples):
    reader = MemoryReader()
    reader.put(gzip.decompress((samples / "ntfs-windows.img.gz").read_bytes()), key="disk.img")
    lines = (samples / "ntfs-windows.known.tsv").read_text().splitlines()
    rows = [line.split("\t") for line in lines if line.startswith("wof/")]
    assert len(rows) == 20
    async with Client(reader) as client:
        pointers = await files(client, "b", "disk.img")
        for name, size, _, _, digest, _ in rows:
            data = await client.fetch(pointers["partition1/" + name])
            assert len(data) == int(size) and hashlib.sha256(data).hexdigest() == digest, name


def test_lznt1_unit(samples):
    unit = lznt1_decompress((samples / "lznt1_real.bin").read_bytes(), 65536)
    assert unit == (samples / "lznt1_real.expected").read_bytes().ljust(65536, b"\0")


async def test_nps_compressed_files_and_layout(samples):
    # The 2011 fiwalk export uses an undeclared dc prefix in its metadata.
    xml = (samples / "ntfs1-gen2.xml").read_bytes().replace(b"<fiwalk>", b'<fiwalk xmlns:dc="urn:dc">', 1)
    expected = {f.findtext("filename"): f.findtext("sha1") for f in ET.fromstring(xml).iter("fileobject")
                if f.findtext("filename", "").startswith("Compressed/")}
    assert len(expected) == 5
    async with Client(LocalReader(samples.parent)) as scanner:
        pointers = await files(scanner, samples.name, "ntfs1-gen2.E01")
        layout = await scanner.layout(pointers[next(iter(expected))])
        async with Client(LocalReader(samples.parent)) as worker:
            worker.add_layout(layout)
            for name, digest in expected.items():
                pointer = pointers[name]
                original = await scanner.fetch(pointers["RAW/" + name.split("/")[1]])
                assert hashlib.sha1(original).hexdigest() == digest
                assert await scanner.fetch(pointer) == original
                assert await worker.fetch(str(pointer)) == original


async def test_apple_volumes(samples):
    async with Client(LocalReader(samples.parent)) as client:
        apfs = await files(client, samples.name, "apfs_content.bin")
        expected = b"The quick brown fox jumps over the lazy dog. " * 4000
        assert await client.fetch(apfs["APFSP4/compressed.txt"]) == expected
        hfs = await files(client, samples.name, "hfs_decmpfs_volume.bin")
        original = await client.fetch(hfs["plain.bin"])
        assert len(original) == 262144
        assert await client.fetch(hfs["comp.bin"]) == original


@pytest.mark.parametrize("kind,source,original", [
    (3, "real_zlib_inline.payload", "real_zlib_inline.expected"),
    (4, "real_zlib_rsrc.rsrc", "zlib.expected"),
    (8, "lzvn.rsrc", "lzvn.expected"),
    (8, "tahoe_type8.rsrc", "tahoe_type8.expected"),
    (11, "real_lzfse_inline.payload", "real_zlib_inline.expected"),
    (12, "real_lzfse_rsrc.rsrc", "zlib.expected"),
])
async def test_apple_compressed_bytes(samples, kind, source, original):
    packed = (samples / source).read_bytes()
    expected = (samples / original).read_bytes()

    async def read(start, end):
        yield packed[start:end]

    info = Decmpfs(kind, len(expected), packed if source.endswith(".payload") else b"")
    for start, end in [(0, len(expected)), (33, min(66000, len(expected)))]:
        chunks = decmpfs_read(info, read if info.in_fork else None, len(packed), start, end)
        assert b"".join([part async for part in chunks]) == expected[start:end]
