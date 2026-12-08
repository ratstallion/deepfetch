"""scan_partitions and PartitionContainer against disks made by sfdisk and sgdisk
(tests/fixtures/images/make_images.sh). The expected tables are their `sfdisk --json`."""

import json
import struct

import msgspec
import pytest

from deepfetch.errors import MemberMismatch
from deepfetch.images.ewf import EwfContainer
from deepfetch.models import EwfLayer
from deepfetch.images.part import PartitionContainer, is_partition_table, scan_partitions
from deepfetch.source import read_all
from test_ewf import IMAGES, fixture, mount
from bytesource import BytesSource


def expected(disk: str) -> list[dict]:
    """sfdisk's partitions as records, without the extended partition (type 5)."""
    table = json.loads((IMAGES / f"{disk}.sfdisk.json").read_text())["partitiontable"]
    return [
        {"index": int(p["node"].rsplit("raw", 1)[1]), "start": p["start"] * 512, "size": p["size"] * 512,
         "type": p["type"] if disk == "gpt" else f"{int(p['type'], 16):02x}", "name": p.get("name", "")}
        for p in table["partitions"] if p["type"] != "5"
    ]


@pytest.mark.parametrize("disk", ["mbr", "gpt"])
async def test_scan_matches_sfdisk(disk):
    recs = [r async for r in scan_partitions(BytesSource(fixture(f"{disk}.raw")))]
    got = [{"index": r.index, "start": r.start, "size": r.size, "type": r.type, "name": r.name} for r in recs]
    assert got == expected(disk)
    assert all(r.kind == "container" for r in recs)


def test_is_partition_table():
    assert is_partition_table(fixture("mbr.raw")[:512])
    assert is_partition_table(fixture("gpt.raw")[:512])
    assert not is_partition_table(bytes(512))
    # An NTFS boot sector whose boot code happens to look like one sane entry.
    ntfs = bytearray(512)
    ntfs[:11] = b"\xebR\x90NTFS    "
    ntfs[446:462] = struct.pack("<B3sB3sII", 0, b"", 7, b"", 2048, 4096)
    ntfs[510:] = b"\x55\xaa"
    assert not is_partition_table(bytes(ntfs))
    ntfs[3:11] = b"ABCDEFGH"
    assert is_partition_table(bytes(ntfs))


@pytest.mark.parametrize("disk", ["mbr", "gpt"])
async def test_partition_over_ewf_media(disk):
    _, parts = mount(disk)
    raw = fixture(f"{disk}.raw")
    media = EwfContainer(parts).open(EwfLayer(size=len(raw), chunk=32 << 10))
    container = PartitionContainer(media)
    for rec in [r async for r in scan_partitions(media)]:
        src = container.open(rec.layer())
        assert src.size == rec.size and src.seekable
        assert await read_all(src, 0, rec.size + 10) == raw[rec.start : rec.start + rec.size]
        assert await read_all(src, 1000, 1500) == raw[rec.start + 1000 : rec.start + 1500]


async def test_entry_checked_once_and_mismatch_raises():
    parent = BytesSource(fixture("mbr.raw"))
    recs = [r async for r in scan_partitions(parent)]
    container = PartitionContainer(parent)
    logical = recs[-1].layer()
    src = container.open(logical)
    await read_all(src, 0, 10)
    parent.reads.clear()
    await read_all(src, 0, 10)
    assert len(parent.reads) == 1  # the table walk is not repeated
    with pytest.raises(MemberMismatch):
        await read_all(container.open(msgspec.structs.replace(logical, ecrc=logical.ecrc ^ 1)), 0, 10)
    with pytest.raises(MemberMismatch):
        await read_all(container.open(msgspec.structs.replace(logical, index=9)), 0, 10)
