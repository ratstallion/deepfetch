"""Virtual disks (VHD, VHDX, VMDK) against the raw disk qemu-img made them from.
fixtures/vdisk/make.sh builds them: an MBR disk with one FAT12 partition."""

import functools
import hashlib
import io
import lzma
import struct
import tarfile
from pathlib import Path

import pytest

from deepfetch import Client, CorruptData, InvalidArchive
from deepfetch.source import read_all
from memory import MemoryReader

HERE = Path(__file__).parent / "fixtures" / "vdisk"
DISKS = ["fixed.vhd", "dynamic.vhd", "disk.vhdx", "sparse.vmdk", "stream.vmdk"]
WANT = {line.split()[1]: line.split()[0] for line in (HERE / "files.sha256").read_text().splitlines()}


@functools.cache
def disk(name: str) -> bytes:
    return lzma.decompress((HERE / f"{name}.xz").read_bytes())


async def files(client, key) -> dict:
    out = {}
    async for path, record, pointer in client.walk("b", key):
        if record.kind == "file":
            out[path.rsplit("/", 1)[-1].lower()] = hashlib.sha256(await client.fetch(pointer)).hexdigest()
    return out


@pytest.mark.parametrize("name", DISKS)
async def test_media_is_the_raw_disk_and_its_files_read(name):
    reader = MemoryReader()
    reader.put(disk(name), key=name)
    raw = disk("disk.raw")
    async with Client(reader) as client:
        scan = await client.scan("b", name)
        [part] = [r async for r in scan]
        assert part.kind == "container"
        if name != "fixed.vhd":  # a fixed VHD is the raw disk with a footer after it
            media_layer = scan.header.prefix[-1]
            media = client._opened(scan.pointer(part).source, (media_layer,))
            got = await read_all(media, 0, media.size)
            assert got[: len(raw)] == raw and not any(got[len(raw) :])
        assert await files(client, name) == WANT


async def test_a_vmdk_inside_an_ova_tar_is_walked_through():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        for name, data in (("appliance.ovf", b"<Envelope/>"), ("appliance-disk1.vmdk", disk("stream.vmdk"))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    reader = MemoryReader()
    reader.put(out.getvalue(), key="appliance.ova")
    async with Client(reader) as client:
        got = await files(client, "appliance.ova")
    assert got["hello.txt"] == WANT["hello.txt"] and got["big.bin"] == WANT["big.bin"]


def _vhd_with_footer(change) -> bytes:
    data = bytearray(disk("dynamic.vhd"))
    footer = bytearray(data[:512])
    change(footer)
    footer[64:68] = bytes(4)
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
    data[:512] = footer
    return bytes(data)


@pytest.mark.parametrize("change,error,match", [
    (lambda f: struct.pack_into(">I", f, 60, 4), InvalidArchive, "differencing"),
    (lambda f: None, None, None),
])
async def test_differencing_vhd_raises_and_a_bad_footer_is_caught(change, error, match):
    reader = MemoryReader()
    reader.put(_vhd_with_footer(change), key="a.vhd")
    bad = bytearray(disk("dynamic.vhd"))
    bad[40] ^= 1  # inside the footer copy, not its checksum
    reader.put(bytes(bad), key="bad.vhd")
    async with Client(reader) as client:
        if error is None:
            assert await files(client, "a.vhd") == WANT
        else:
            with pytest.raises(error, match=match):
                await client.scan("b", "a.vhd")
        with pytest.raises(CorruptData, match="checksum"):
            await client.scan("b", "bad.vhd")


async def test_a_vmdk_grain_size_past_the_limit_is_invalid():
    """Found by fuzzing: a huge grain size made a grain read allocate it."""
    data = bytearray(disk("stream.vmdk"))
    struct.pack_into("<Q", data, 20, 1 << 40)  # grainSize in the header qemu writes first
    reader = MemoryReader()
    reader.put(bytes(data), key="d.vmdk")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match="grains"):
            await client.scan("b", "d.vmdk")
