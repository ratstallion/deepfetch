"""L01 and Lx01 logical evidence files against EnCase-made samples
(tests/fixtures/l01/make_l01.py). l01.json is libewf's reading of them."""

import hashlib
import json
import lzma
import random
from pathlib import Path

import msgspec
import pytest

from deepfetch import Client
from deepfetch.client import detect_format
from deepfetch.errors import CorruptData, InvalidArchive
from deepfetch.archives.l01 import L01Container, _Parser
from deepfetch.models import L01Layer, series_keys
from deepfetch.storage.local import LocalReader
from deepfetch.times import unix_time
from bytesource import BytesSource

FIXTURE = Path(__file__).parent / "fixtures" / "l01"
TRUTH = json.loads((FIXTURE / "l01.json").read_text())
NAMES = ("ntfs.L01", "ntfs.Lx01")


def evidence(tmp_path: Path, name: str, change=None) -> bytes:
    data = lzma.decompress((FIXTURE / f"{name}.xz").read_bytes())
    assert hashlib.sha256(data).hexdigest() == TRUTH[name]["sha256"]
    data = change(data) if change else data
    (tmp_path / "ev").mkdir(exist_ok=True)
    (tmp_path / "ev" / name).write_bytes(data)
    return data


@pytest.mark.parametrize("name", NAMES)
async def test_entries_match_libewf(tmp_path, name):
    evidence(tmp_path, name)
    truth = TRUTH[name]
    async with Client(LocalReader(tmp_path)) as c:
        scan = await c.scan("ev", name)
        assert scan.header.container_type == "l01"
        assert scan.header.prefix[0].size == truth["media"]
        records = [r async for r in scan]
        assert len(records) == len(truth["entries"])
        for r, t in zip(records, truth["entries"]):
            assert (r.name, r.mtime, r.btime) == (t["name"], t["mtime"] and unix_time(t["mtime"]),
                                                   t["btime"] and unix_time(t["btime"])), r.path
            if r.kind == "file":
                assert (r.size, r.md5) == (t["size"], t["md5"]), r.path
                data = await c.fetch(scan.pointer(r))
                assert hashlib.sha256(data).hexdigest() == t["sha256"], r.path


async def test_paths_streams_and_deleted(tmp_path):
    evidence(tmp_path, "ntfs.L01")
    async with Client(LocalReader(tmp_path)) as c:
        by_path = {r.path: r async for r in await c.scan("ev", "ntfs.L01")}
    assert by_path["Disk Image/C/testdir1"].kind == "dir"
    # Streams: of an earlier sibling, of the directory holding the entry, of a file listed much earlier.
    assert by_path["Disk Image/C/$Extend/$Quota:$Q"].size == 208
    assert by_path["Disk Image/C:$TXF_DATA"].size == 56
    assert by_path["Disk Image/C/directory_ads1:myads"].size == 19
    # Sparse entries whose bytes are another file's (`du`) share its offset.
    assert by_path["Disk Image/C/testdir1/lzx_compressed1"].offset == 1068112
    unnamed = [r for p, r in by_path.items() if p.startswith("Disk Image/C/Lost Files/")]
    assert [(r.name, r.path.rsplit("/", 1)[1], r.deleted) for r in unnamed] == [("", unnamed[0].id, True)]


async def test_partial_reads(tmp_path):
    evidence(tmp_path, "ntfs.L01")
    async with Client(LocalReader(tmp_path)) as c:
        scan = await c.scan("ev", "ntfs.L01")
        big = [r async for r in scan if r.path == "Disk Image/C/$Extend/$RmMetadata/$TxfLog/$Tops:$T"][0]
        pointer = scan.pointer(big)
        whole = await c.fetch(pointer)
        source = c._opened(pointer.series or pointer.source, pointer.layers)
        rng = random.Random(5)
        for _ in range(50):
            a = rng.randrange(len(whole))
            b = min(len(whole), a + rng.randrange(1, 600_000))
            assert b"".join([x async for x in source.read(a, b)]) == whole[a:b]


async def test_a_wrong_md5_raises(tmp_path):
    evidence(tmp_path, "ntfs.Lx01")
    async with Client(LocalReader(tmp_path)) as c:
        scan = await c.scan("ev", "ntfs.Lx01")
        r = [r async for r in scan if r.kind == "file" and r.size > 100][0]
        pointer = scan.pointer(r)
        bad = msgspec.structs.replace(pointer, layers=(*pointer.layers[:-1],
                                                       msgspec.structs.replace(r.layer(), md5="0" * 31 + "1")))
        with pytest.raises(CorruptData):
            await c.fetch(bad)
        assert len(await c.fetch(bad, first=10)) == 10  # a partial read checks nothing


@pytest.mark.parametrize("name", NAMES)
async def test_a_changed_file_list_raises(tmp_path, name):
    def change(data: bytes) -> bytes:
        at = data.index("testfile2".encode("utf-16-le"))
        return data[:at] + "T".encode("utf-16-le") + data[at + 2 :]

    evidence(tmp_path, name, change)
    async with Client(LocalReader(tmp_path)) as c:
        with pytest.raises(CorruptData):
            [r async for r in await c.scan("ev", name)]


async def test_fill_entry_repeats_its_byte():
    container = L01Container(BytesSource(b"ab\x07cd"))
    layer = L01Layer(id="x", name="f", offset=2, size=3_000_000, fill=True,
                     md5=hashlib.md5(b"\x07" * 3_000_000).hexdigest())
    data = b"".join([x async for x in container.open(layer).read(0, layer.size)])
    assert data == b"\x07" * 3_000_000


def lines(*rows: str) -> list[str]:
    return [row.replace("|", "\t") for row in rows]


def test_parser_resolves_stream_names():
    parser = _Parser(entries=True, media=100)
    entry = lambda mid, n, p="", opr="0", be="1 0 0": f"{mid}|{n}|{p}|{opr}|{be}|"
    records = parser.feed(lines(
        "1", "entry", "1|1", "mid|n|p|opr|be|ls",
        "26|1", entry("r", "LogicalEntries", "1", be="0"),
        "26|4", entry("d", "a·b", "1", "33554432"),
        "26|0", entry("f1", "a·b"),  # a file whose name holds a middle dot
        "26|0", entry("s1", "a·b·c", opr="8192"),  # its stream c, not stream b·c of a
        "26|0", entry("s2", "a·b·d", opr="8192"),
        "26|0", entry("s3", "x·y", opr="8192"),  # no such file: the first dot splits
    ))
    assert parser.done
    assert [r.path for r in records] == ["a·b", "a·b/a·b", "a·b/a·b:c", "a·b/a·b:d", "a·b/x:y"]
    with pytest.raises(InvalidArchive, match="extents"):
        _Parser(entries=True, media=100).feed(lines(
            "1", "entry", "1|1", "mid|n|p|opr|be|ls", "26|1", entry("r", "R", "1", be="0"),
            "26|0", "f|x||0|2 0 1 1 1|2"))


def one_file(file: str, *, count: str = "1", after: tuple[str, ...] = ()) -> list[str]:
    """A file list with one entry category holding one file below the root."""
    return lines(count, "entry", "1|1", "mid|n|opr|be|ls|du", "26|1", "r|LogicalEntries|0|0||", "26|0", file, "",
                 *after)


@pytest.mark.parametrize("file, want", [
    ("f|a|67108864|1 5 1|9|-1", (5, 9, True)),  # libewf reads a negative `du` as unset: a fill entry
    ("f|a|67108864|1 5 9|9|", (5, 9, False)),  # sparse, but every byte stored: read as stored
    ("f|a|67108864|1 5 1|9|20", (20, 9, False)),  # sparse, its bytes at `du`
])
def test_parser_sparse_entries(file, want):
    [r] = _Parser(entries=True, media=100).feed(one_file(file))
    assert (r.offset, r.size, r.fill) == want


@pytest.mark.parametrize("text", [
    one_file("f|a|0|1 -5 9|9|"),  # a negative extent
    one_file("f|a|0|1 5 9| 9|"),  # a size with a space
    one_file("f|a|0x10|1 5 9|9|"),  # flags in hex
    one_file("f|a|0|1 5 9|9|", count="2", after=("entry", "1|0", "mid", "")),  # a repeated category
    one_file("f|a|0|1 5 9|9|", count="2", after=("zzz", "1|0", "mid", "")),  # an unknown one
    lines("1", "entry", "1|1", "mid|n|opr|be|ls|du", "26|1", "r|R|0|0||", "26|0", "f|a|0|1 5 9|9|", "26|0"),
])
def test_parser_rejects_what_libewf_rejects(text):
    with pytest.raises(InvalidArchive):
        _Parser(entries=True, media=100).feed(text)


def test_parser_ignores_text_after_the_last_category():
    parser = _Parser(entries=True, media=100)
    assert len(parser.feed(one_file("f|a|0|1 5 9|9|", after=("junk", "\0")))) == 1 and parser.done


def test_names_and_series():
    assert detect_format(b"LVF\x09\x0d\x0a\xff\x00" + bytes(504)) == "l01"
    assert detect_format(b"LEF2\r\n\x81\x00" + bytes(504)) == "l01"
    assert series_keys("b/case.L01", 102, "l01")[98:] == ["b/case.L99", "b/case.LAA", "b/case.LAB", "b/case.LAC"]
    assert series_keys("b/case.lx01", 100, "ewf2")[-2:] == ["b/case.lx99", "b/case.lxaa"]
