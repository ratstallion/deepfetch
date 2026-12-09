"""File metadata in every record type (ADR 0016), each read from crafted bytes."""

import io
import struct
import tarfile
import zipfile
from pathlib import Path

from bytesource import BytesSource
from ntfsfix import CL, MFT_LCN, RS, nonres, record, resident, runs, volume

from deepfetch.filesystems.ext import _meta as ext_meta
from deepfetch.filesystems.ext import _meta_bytes
from deepfetch.filesystems.fat import _exfat_meta, _fat_meta
from deepfetch.models import TarRecord, decode_record
from deepfetch.filesystems.ntfs import scan_ntfs
from deepfetch.archives.tar import scan_tar
from deepfetch.archives.zip import scan_zip
from memory import MemoryReader
from zipfix import make

FT = 133_000_000_000_000_000  # 2022-06-18T04:26:40Z as a FILETIME


async def test_zip_extra_fields_give_utc_times_owner_and_attributes():
    ntfs = struct.pack("<HHIHHQQQ", 0x000A, 32, 0, 1, 24, FT + 1, FT + 2, FT + 3)
    ut = struct.pack("<HHBi", 0x5455, 5, 1, 1_700_000_000)
    owner = struct.pack("<HHBBHBH", 0x7875, 7, 1, 2, 1000, 2, 50)
    members = []
    for name, extra, system, attr in (("ntfs.txt", ntfs + ut, 0, 0x21), ("ut.txt", ut + owner, 3, 0o100600 << 16),
                                      ("dos.txt", b"", 0, 0x01)):
        info = zipfile.ZipInfo(name, date_time=(2020, 2, 29, 23, 59, 58))
        info.extra, info.create_system, info.external_attr = extra, system, attr
        members.append((info, b"x"))
    reader = MemoryReader()
    _, it = await scan_zip(reader, (reader.put(make(members)),))
    a, b, c = [r async for r in it]
    assert (a.mtime, a.atime, a.btime, a.attrib) == ("2022-06-18T04:26:40.0000001Z", "2022-06-18T04:26:40.0000002Z",
                                                     "2022-06-18T04:26:40.0000003Z", 0x21)
    assert (b.mtime, b.uid, b.gid, b.mode, b.attrib) == ("2023-11-14T22:13:20Z", 1000, 50, 0o100600, None)
    assert (c.mtime, c.attrib, c.uid) == ("2020-02-29T23:59:58", 0x01, None)


async def test_zip_ntfs_extra_leaves_out_zero_times():
    """7-Zip writes zero for an access or creation time it did not keep."""
    info = zipfile.ZipInfo("a.txt", date_time=(2020, 2, 29, 23, 59, 58))
    info.extra = struct.pack("<HHIHHQQQ", 0x000A, 32, 0, 1, 24, FT, 0, 0)
    reader = MemoryReader()
    _, it = await scan_zip(reader, (reader.put(make([(info, b"x")])),))
    (a,) = [r async for r in it]
    assert (a.mtime, a.atime, a.btime) == ("2022-06-18T04:26:40Z", None, None)


async def test_tar_pax_times_keep_their_fraction_and_owner_fields():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a")
        info.size, info.mtime, info.mode, info.uid, info.gid = 1, 1_700_000_000, 0o640, 7, 8
        info.uname, info.gname = "ann", "staff"
        info.pax_headers = {"mtime": "1700000000.123456789", "atime": "1700000001.5", "ctime": "1700000002",
                            "uid": "3000000"}
        tf.addfile(info, io.BytesIO(b"x"))
    [r] = [r async for r in scan_tar(BytesSource(out.getvalue()))]
    assert (r.mtime, r.atime, r.ctime) == ("2023-11-14T22:13:20.123456789Z", "2023-11-14T22:13:21.5Z",
                                           "2023-11-14T22:13:22Z")
    assert (r.mode, r.uid, r.gid, r.uname, r.gname) == (0o640, 3_000_000, 8, "ann", "staff")


async def test_ntfs_standard_information_and_file_name_times():
    si = resident(0x10, struct.pack("<QQQQI", FT + 1, FT + 2, FT + 3, FT + 4, 0x20) + bytes(0x24))
    fn = bytearray(0x42) + "f.txt".encode("utf-16-le")
    struct.pack_into("<QQQQQ", fn, 0, 5 | 5 << 48, FT + 5, FT + 6, FT + 7, FT + 8)
    fn[0x40], fn[0x41] = 5, 1
    mft = record([nonres(0x80, runs([(8, MFT_LCN)]), 8 * CL)])
    img = volume([mft] + [bytes(RS)] * 23 + [record([si, resident(0x30, bytes(fn)), resident(0x80, b"hi")])])
    [r] = [r async for r in scan_ntfs(BytesSource(bytes(img)))]
    t = "2022-06-18T04:26:40.000000{}Z".format
    assert (r.btime, r.mtime, r.ctime, r.atime, r.attrib) == (t(1), t(2), t(3), t(4), 0x20)
    assert (r.fn_btime, r.fn_mtime, r.fn_ctime, r.fn_atime) == (t(5), t(6), t(7), t(8))


def _inode(isize: int, extra: bytes = b"") -> bytes:
    raw = bytearray(128 + isize)
    struct.pack_into("<HHIiii", raw, 0, 0o100644, 1000, 0, 10, 20, 30)  # mode, uid, size, atime, ctime, mtime
    struct.pack_into("<H", raw, 0x18, 100)  # gid
    struct.pack_into("<HH", raw, 0x78, 1, 2)  # uid and gid high halves
    if isize:
        raw[0x80 : 0x80 + len(extra)] = extra
        struct.pack_into("<H", raw, 0x80, isize)
    return bytes(raw)


def test_ext_times_owner_and_extra_fields():
    small = ext_meta(_meta_bytes(_inode(0)), 0o100644)
    assert small == {"mtime": "1970-01-01T00:00:30Z", "atime": "1970-01-01T00:00:10Z",
                     "ctime": "1970-01-01T00:00:20Z", "mode": 0o100644, "uid": 1000 | 1 << 16, "gid": 100 | 2 << 16}
    # ns << 2 | epoch bits: mtime gets 1 epoch (2^32 s) and 5 ns; crtime 40 s and 7 ns.
    extra = struct.pack("<HHIIIiI", 0, 0, 1 << 2, 5 << 2 | 1, 3 << 2, 40, 7 << 2)
    big = ext_meta(_meta_bytes(_inode(32, extra)), 0o100644)
    assert big["mtime"] == "2106-02-07T06:28:46.000000005Z"
    assert (big["ctime"], big["atime"]) == ("1970-01-01T00:00:20.000000001Z", "1970-01-01T00:00:10.000000003Z")
    assert big["btime"] == "1970-01-01T00:00:40.000000007Z"
    # With i_extra_isize 16 the creation time is not there.
    assert "btime" not in ext_meta(_meta_bytes(_inode(16, extra)), 0o100644)


def test_fat_and_exfat_entry_times():
    date, time = (44 << 9) | (5 << 5) | 17, (13 << 11) | (45 << 5) | 15
    e = bytearray(32)
    e[11] = 0x21
    struct.pack_into("<BHHH", e, 13, 150, time, date, date)
    struct.pack_into("<HH", e, 22, time, date)
    assert _fat_meta(bytes(e)) == {"attrib": 0x21, "mtime": "2024-05-17T13:45:30",
                                   "btime": "2024-05-17T13:45:31.5", "atime": "2024-05-17"}
    x = bytearray(32)
    stamp = date << 16 | time
    struct.pack_into("<HxxIII", x, 4, 0x20, stamp, stamp, stamp)
    x[20:25] = bytes([10, 199, 0x80 | 40, 0, 0x80 | (0x80 - 4)])
    assert _exfat_meta(bytes(x)) == {"attrib": 0x20, "btime": "2024-05-17T13:45:30.1+10:00",
                                     "mtime": "2024-05-17T13:45:31.99", "atime": "2024-05-17T13:45:30-01:00"}


def test_format_version_2_tar_and_gzip_times_were_integers():
    line = b'{"hcrc":1,"kind":"file","mtime":1700000000,"name":"a","offset":512,"size":1}'
    assert decode_record(line, "tar", 2) == TarRecord(kind="file", name="a", offset=512, size=1, hcrc=1,
                                                      mtime="2023-11-14T22:13:20Z")
    assert decode_record(b'{"mtime":1700000000}', "gzip", 1).mtime == "2023-11-14T22:13:20Z"


def test_meta_holds_only_the_metadata_a_record_has():
    from deepfetch import NtfsRecord, ZipRecord

    r = NtfsRecord(kind="file", record=40, seq=1, name="a", size=1, path="a", mtime="t", attrib=0x20, fn_btime="b")
    assert r.meta() == {"mtime": "t", "attrib": 0x20, "fn_btime": "b"}
    z = ZipRecord("file", "a", 0, 1, 1, 0, 0, 0, 0, mtime="t")
    assert z.meta() == {"mtime": "t"} and (z.path, z.size) == ("a", 1)


def test_detect_format_names_each_format_by_its_first_bytes():
    from deepfetch import detect_format

    assert detect_format(make([("a", b"x")])) == "zip"
    assert detect_format(b"\x1f\x8b\x08" + bytes(2045)) == "gzip"
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        tf.addfile(tarfile.TarInfo("a"), io.BytesIO(b""))
    assert detect_format(out.getvalue()) == "tar"
    assert detect_format(b"just text" * 300) is None


async def test_zip_owner_extra_does_not_hide_the_extra_fields_after_it():
    """Info-ZIP on Unix writes `ux` before others; every field after it is read."""
    from zipfix import join, split, zip64_extra

    owner = struct.pack("<HHBBIBI", 0x7875, 11, 1, 4, 1000, 4, 50)
    ntfs = struct.pack("<HHIHHQQQ", 0x000A, 32, 0, 1, 24, FT, FT, FT)
    body, entries, cd = split(make([("x.txt", b"x")]))
    entries[0]["extra"] = owner + ntfs + zip64_extra(usize=1)
    entries[0]["usize"] = 0xFFFFFFFF
    reader = MemoryReader()
    _, it = await scan_zip(reader, (reader.put(join(body, entries, cd)),))
    [r] = [r async for r in it]
    assert (r.uid, r.gid, r.mtime, r.usize) == (1000, 50, "2022-06-18T04:26:40Z", 1)


async def test_zip_extra_fields_cut_short_are_ignored():
    for extra in (struct.pack("<HHBB", 0x5455, 5, 1, 0), struct.pack("<HHBBB", 0x7875, 11, 1, 4, 0)):
        from zipfix import join, split

        body, entries, cd = split(make([("x.txt", b"x")]))
        entries[0]["extra"] = extra
        reader = MemoryReader()
        _, it = await scan_zip(reader, (reader.put(join(body, entries, cd)),))
        [r] = [r async for r in it]
        assert r.uid is None and r.mtime is not None  # the MS-DOS time


async def test_pax_owner_ids_that_are_not_ascii_digits_fall_back_to_the_header():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT) as tf:
        info = tarfile.TarInfo("a")
        info.uid, info.pax_headers = 7, {"uid": "²"}
        tf.addfile(info, io.BytesIO(b""))
    [r] = [r async for r in scan_tar(BytesSource(out.getvalue()))]
    assert r.uid == 7


def test_ext_nanoseconds_past_a_second_are_dropped():
    extra = struct.pack("<HHIIIiI", 0, 0, 0, (999_999_999 + 1) << 2, 0, 0, 0)
    assert ext_meta(_meta_bytes(_inode(16, extra)), 0o100644)["mtime"] == "1970-01-01T00:00:30Z"


def test_docs_hold_no_control_characters():
    """A backslash escape in a script that writes docs can leave a control byte,
    such as a backspace for `\b`."""
    root = Path(__file__).parent.parent
    for doc in [*root.glob("*.md"), *(root / "docs").rglob("*.md"), *(root / "tests" / "fixtures").glob("*.md")]:
        text = doc.read_text(encoding="utf-8")
        bad = [c for c in set(text) if ord(c) < 32 and c not in "\t\r\n"]
        assert not bad, (doc.name, bad)
