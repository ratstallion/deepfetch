"""Virtual disks (VHD, VHDX, VMDK) against the raw disk qemu-img made them from.
fixtures/vdisk/make.sh builds them: an MBR disk with one FAT12 partition.
make_chains.sh builds VMDK descriptors, extents and snapshot chains from them, and
samples.sh reads the differencing disks from dfVFS with libvhdi and libvmdk."""

import functools
import hashlib
import io
import lzma
import struct
import tarfile
from pathlib import Path

import msgspec
import pytest

import vhdx_log
from deepfetch import Client, CorruptData, InvalidArchive, VdiskLayer
from deepfetch.source import read_all
from memory import MemoryReader

HERE = Path(__file__).parent / "fixtures" / "vdisk"
DISKS = ["fixed.vhd", "dynamic.vhd", "disk.vhdx", "sparse.vmdk", "stream.vmdk"]
WANT = {line.split()[1]: line.split()[0] for line in (HERE / "files.sha256").read_text().splitlines()}


ORACLE = {line.split()[1]: line.split()[0] for f in ("media.sha256", "samples.sha256")
          for line in (HERE / f).read_text().splitlines()}


@functools.cache
def disk(name: str) -> bytes:
    if name == "flat-flat.vmdk":  # make_chains.sh checks it is disk.raw
        return disk("disk.raw")
    if (HERE / name).exists():  # a text descriptor
        return (HERE / name).read_bytes()
    data = lzma.decompress((HERE / f"{name}.xz").read_bytes())
    if name.startswith("image"):
        data = _vhd_checksums(data)
    return data


def _vhd_checksums(data: bytes) -> bytes:
    """The dfVFS image VHDs were edited into a chain without updating the footer
    checksums: set them, as a writer would have."""
    out = bytearray(data)
    for at in (0, len(out) - 512):
        footer = out[at : at + 512]
        footer[64:68] = bytes(4)
        struct.pack_into(">I", footer, 64, ~sum(footer) & 0xFFFFFFFF)
        out[at : at + 512] = footer
    return bytes(out)


async def media(client, scan) -> bytes:
    """The media bytes of a scan's vdisk Layer."""
    layer = next(layer for layer in scan.header.prefix if isinstance(layer, VdiskLayer))
    src = client._opened(scan.header.source, (layer,))
    return await read_all(src, 0, src.size)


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


async def test_a_bad_vhd_footer_is_caught():
    bad = bytearray(disk("dynamic.vhd"))
    bad[40] ^= 1  # inside the footer copy, not its checksum
    reader = MemoryReader()
    reader.put(bytes(bad), key="bad.vhd")
    async with Client(reader) as client:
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


# Each top disk, then the objects a scan finds after it, in pointer order.
CHAINS = [
    ("fat-differential.vhd", ["fat-parent.vhd"]),  # a fixed VHD parent, sector bitmaps
    ("image-differential.vhd", ["image.vhd"]),  # a dynamic parent named only by the header
    ("ntfs-differential.vhdx", ["ntfs-parent.vhdx"]),  # partially present blocks
    ("ext2-differential.vmdk", ["ext2.vmdk"]),
    ("flat.vmdk", ["flat-flat.vmdk"]),
    ("split.vmdk", ["split-s001.vmdk"]),
    ("snap2.vmdk", ["snap.vmdk", "sparse.vmdk"]),
    ("dchild.vmdk", ["dchild-s001.vmdk", "flat.vmdk", "flat-flat.vmdk"]),  # a chain of descriptors
]


@pytest.mark.parametrize("top,more", CHAINS)
async def test_a_chain_or_extent_list_reads_as_its_oracle(top, more):
    reader = MemoryReader()
    for name in (top, *more):
        reader.put(disk(name), key=f"vm/{name}")
    async with Client(reader) as client:
        scan = await client.scan("b", f"vm/{top}")
        assert [obj.key for obj in scan.header.source] == [f"vm/{name}" for name in (top, *more)]
        got = oracle = await media(client, scan)
        if top == "fat-differential.vhd":
            # Sector 186's bit is clear, so it is the parent's (WPSettings.dat);
            # libvhdi returns the child's zeros there.
            assert got[186 * 512 : 187 * 512] == disk("fat-parent.vhd")[186 * 512 : 187 * 512] != bytes(512)
            oracle = got[: 186 * 512] + bytes(512) + got[187 * 512 :]
        assert hashlib.sha256(oracle).hexdigest() == ORACLE[top]
        found = await files(client, f"vm/{top}")
    reader.put(got, key="media.raw")
    async with Client(reader) as client:
        assert found and found == await files(client, "media.raw")


async def test_a_descriptor_of_sparse_zero_and_flat_extents():
    descriptor = b"""# Disk DescriptorFile
version=1
CID=12345678
parentCID=ffffffff
createType="custom"
RW 1 SPARSE "s.vmdk"
RW 2047 ZERO
RW 14336 FLAT "disk.raw" 2048
"""
    reader = MemoryReader()
    reader.put(descriptor, key="d.vmdk")
    reader.put(disk("split-s001.vmdk"), key="s.vmdk")
    reader.put(disk("disk.raw"), key="disk.raw")
    async with Client(reader) as client:
        scan = await client.scan("b", "d.vmdk")
        assert [obj.key for obj in scan.header.source] == ["d.vmdk", "s.vmdk", "disk.raw"]
        assert await media(client, scan) == disk("disk.raw")
        assert await files(client, "d.vmdk") == WANT


def _ext2_naming_itself() -> bytes:
    """ext2.vmdk whose embedded descriptor names itself as its parent, CID and all."""
    data = bytearray(disk("ext2.vmdk"))
    start = data.index(b"# Disk DescriptorFile")
    end = data.index(b"\0", start)
    text = data[start:end].replace(b"parentCID=ffffffff", b'parentCID=dc80b6c7\nparentFileNameHint="ext2.vmdk"')
    data[start : start + len(text)] = text
    return bytes(data)


@pytest.mark.parametrize("objects,match", [
    ({"snap2.vmdk": "snap2.vmdk"}, r"'snap.vmdk' is not at s3://b/vm/snap.vmdk"),
    ({"ext2-differential.vmdk": "ext2-differential.vmdk", "ext2.vmdk": "sparse.vmdk"}, "not the one"),
    ({"ext2.vmdk": _ext2_naming_itself}, "more than 16 parents"),
    ({"d.vmdk": b'# Disk DescriptorFile\nCID=1\nRW 8 VMFSSPARSE "x.vmdk"\n'}, "VMFSSPARSE"),
    ({"d.vmdk": b'# Disk DescriptorFile\nCID=1\nRW 8 FLAT "gone.vmdk" 0\n'}, r"extent 'gone.vmdk'"),
])
async def test_a_missing_wrong_or_unread_object_is_invalid(objects, match):
    reader = MemoryReader()
    for key, what in objects.items():
        reader.put(what() if callable(what) else what if isinstance(what, bytes) else disk(what), key=f"vm/{key}")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive, match=match):
            await client.scan("b", f"vm/{next(iter(objects))}")


async def test_a_chain_inside_another_format_is_skipped_by_walk():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        for name in ("snap2.vmdk", "snap.vmdk", "sparse.vmdk"):
            info = tarfile.TarInfo(name)
            info.size = len(disk(name))
            tf.addfile(info, io.BytesIO(disk(name)))
    reader = MemoryReader()
    reader.put(out.getvalue(), key="vms.tar")
    skipped: list = []
    async with Client(reader) as client:
        paths = [path async for path, record, pointer in client.walk("b", "vms.tar", skipped=skipped)]
    assert any(path.endswith("hello.txt") for path in paths)  # sparse.vmdk, which needs no other object
    assert [(path, type(e)) for path, e in skipped if "snap" in path] == [
        ("snap2.vmdk", InvalidArchive), ("snap.vmdk", InvalidArchive)]


async def test_a_scan_heads_each_parent_once_and_a_child_file_needs_no_parent():
    reader = MemoryReader()
    for name in ("ext2-differential.vmdk", "ext2.vmdk"):
        reader.put(disk(name), key=name)
    async with Client(reader) as client:
        pointers = {path: pointer async for path, record, pointer in client.walk("b", "ext2-differential.vmdk")}
    assert [c for c in reader.calls if c[0] == "head"] == [("head", "ext2-differential.vmdk"), ("head", "ext2.vmdk")]
    reader.calls.clear()
    async with Client(reader) as client:  # a fresh Client, as a worker that holds only the pointer
        await client.fetch(pointers["a_directory/new_file"])  # written after the snapshot
    assert reader.gets() and all(c[1] == "ext2-differential.vmdk" for c in reader.gets())


# qemu-img check -r all replays vhdx_log.dirty(blocks.vhdx); qemu-img convert -O raw then reads this.
REPLAYED = "063bf3e978b556367680facaf26f1280b183989553b2d01428aa07c64786f1dd"


@pytest.mark.parametrize("torn", [False, True])
async def test_a_vhdx_log_is_replayed_as_qemu_replays_it(torn):
    """Only the header with the higher sequence number names the log, so this also
    checks the active header is chosen by sequence number."""
    reader = MemoryReader()
    reader.put(vhdx_log.dirty(disk("blocks.vhdx"), torn=torn), key="d.vhdx")
    async with Client(reader) as client:
        scan = await client.scan("b", "d.vhdx")
        assert hashlib.sha256(await media(client, scan)).hexdigest() == REPLAYED
        got = await files(client, "d.vhdx")
    assert got == {**WANT, "hello.txt": hashlib.sha256(vhdx_log.NEW_HELLO).hexdigest()}


async def test_a_vhdx_log_with_no_valid_sequence_is_corrupt():
    reader = MemoryReader()
    reader.put(vhdx_log.dirty(disk("blocks.vhdx"), only_torn=True), key="d.vhdx")
    async with Client(reader) as client:
        with pytest.raises(CorruptData, match="no valid sequence"):
            await client.scan("b", "d.vhdx")


async def test_a_vhdx_metadata_count_past_its_table_is_invalid():
    # Review 6: the entry count must not run the parse past the metadata read.
    data = bytearray(disk("disk.vhdx"))
    regions = data[192 << 10 : 256 << 10]
    count = struct.unpack_from("<I", regions, 8)[0]
    for k in range(count):
        e = regions[16 + 32 * k : 48 + 32 * k]
        if e[:16] == bytes.fromhex("06A27C8B90479A4BB8FE575F050F886E"):
            moff = struct.unpack_from("<Q", e, 16)[0]
    struct.pack_into("<H", data, moff + 10, 0xFFFF)
    reader = MemoryReader()
    reader.put(bytes(data), key="m.vhdx")
    async with Client(reader) as client:
        with pytest.raises(InvalidArchive):
            await client.scan("b", "m.vhdx")


async def test_a_pointer_with_a_wrong_kind_leaves_no_mount_for_the_right_one():
    reader = MemoryReader()
    reader.put(disk("disk.vhdx"), key="d.vhdx")
    async with Client(reader) as client:
        pointer = next(iter([p async for _, r, p in client.walk("b", "d.vhdx") if r.kind == "file" and r.size]))
        want = await client.fetch(pointer)
        wrong = msgspec.structs.replace(pointer.layers[0], kind="vhd")
        edited = msgspec.structs.replace(pointer, layers=(wrong, *pointer.layers[1:]))
        client._mounted.clear()
        with pytest.raises(InvalidArchive):
            await client.fetch(edited)
        assert await client.fetch(pointer) == want
