"""scan_tar and TarContainer against tars built by stdlib tarfile."""

import io
import random
import tarfile

import pytest

from deepfetch.errors import InvalidArchive, MemberMismatch
from deepfetch.models import Seek, TarLayer
from deepfetch.archives.tar import TarContainer, scan_tar
from deepfetch.times import unix_time
from bytesource import BytesSource as _BytesSource

LARGE = 3 * (1 << 20) + 777
FORMATS = {"ustar": tarfile.USTAR_FORMAT, "gnu": tarfile.GNU_FORMAT, "pax": tarfile.PAX_FORMAT}


def BytesSource(data: bytes, seekable: bool = True) -> _BytesSource:
    """Bodies in 1000-byte pieces, so headers split across them."""
    return _BytesSource(data, seekable, chunk=1000)


def _add(t: tarfile.TarFile, name: str, data: bytes = b"", **attrs) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mtime = 1_700_000_000 + len(name)
    info.mode = 0o640
    for k, v in attrs.items():
        setattr(info, k, v)
    t.addfile(info, io.BytesIO(data) if data else None)


def build(fmt: str) -> bytes:
    """A tar with every kind deepfetch reports. Over 100-byte names and link
    targets for GNU and PAX; ustar gets a long name that splits into prefix/name."""
    rnd = random.Random(fmt)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=FORMATS[fmt]) as t:
        _add(t, "dir", type=tarfile.DIRTYPE, mode=0o755)
        _add(t, "dir/a.txt", b"hello tar\n" * 300)
        _add(t, "empty")
        _add(t, "fifo", type=tarfile.FIFOTYPE)
        _add(t, "big.bin", rnd.randbytes(LARGE))
        _add(t, "sym", type=tarfile.SYMTYPE, linkname="dir/a.txt")
        _add(t, "hard", type=tarfile.LNKTYPE, linkname="dir/a.txt")
        _add(t, "p" * 120 + "/file.txt", b"prefixed")
        if fmt != "ustar":
            _add(t, "n" * 150, b"long name")
            _add(t, "longlink", type=tarfile.SYMTYPE, linkname="t" * 140)
        if fmt == "pax":
            _add(t, "café/über.txt", b"unicode")
        for i in range(200):
            _add(t, f"small/{i:03}", rnd.randbytes(rnd.randrange(0, 1500)))
    return buf.getvalue()


def listing(data: bytes) -> list[tuple]:
    kinds = {tarfile.REGTYPE: "file", tarfile.AREGTYPE: "file", tarfile.DIRTYPE: "dir",
             tarfile.SYMTYPE: "link", tarfile.LNKTYPE: "link"}
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        return [(m.name, m.size if m.isfile() else 0, kinds.get(m.type, "other"),
                 m.linkname if m.issym() or m.islnk() else None, m.mode, unix_time(int(m.mtime)))
                for m in t.getmembers()]


async def scan(src, **kw) -> list:
    return [r async for r in scan_tar(src, **kw)]


async def collect(stream) -> bytes:
    return b"".join([c async for c in stream])


@pytest.mark.parametrize("seekable", [True, False])
@pytest.mark.parametrize("fmt", FORMATS)
async def test_scan_matches_tarfile(fmt, seekable):
    data = build(fmt)
    recs = await scan(BytesSource(data, seekable), chunk_size=64 << 10)
    assert [(r.name, r.size, r.kind, r.link, r.mode, r.mtime) for r in recs] == listing(data)
    assert {r.kind for r in recs} == {"file", "dir", "link", "other"}


@pytest.mark.parametrize("seekable", [True, False])
async def test_members_round_trip(seekable):
    data = build("pax")
    src = BytesSource(data, seekable)
    container = TarContainer(src)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        for rec in await scan(BytesSource(data, seekable)):
            if rec.kind != "file":
                continue
            member = container.open(rec.layer())
            assert member.seekable is seekable
            before = len(src.reads)
            assert await collect(member.read(0, rec.size)) == t.extractfile(rec.name).read()
            assert len(src.reads) == before + 1


async def test_reads_inside_a_member():
    data = build("gnu")
    big = next(r for r in await scan(BytesSource(data)) if r.name == "big.bin")
    src = BytesSource(data)
    member = TarContainer(src).open_stored(big.layer())
    want = data[big.offset : big.offset + big.size]
    # The first read starts at the header so the check runs, then discards to start.
    assert await collect(member.read(100, 5000)) == want[100:5000]
    assert src.reads == [(big.offset - 512, big.offset + 5000)]
    assert await collect(member.read(LARGE - 10, LARGE + 99)) == want[-10:]
    assert src.reads[-1] == (big.offset + LARGE - 10, big.offset + LARGE)


async def test_empty_read_still_checks_the_header():
    data = build("ustar")
    empty = next(r for r in await scan(BytesSource(data)) if r.name == "empty")
    src = BytesSource(data)
    assert await collect(TarContainer(src).open(empty.layer()).read(0, 0)) == b""
    assert src.reads == [(empty.offset - 512, empty.offset)]


async def test_seekable_scan_skips_large_data():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        _add(t, "a", b"a")
        _add(t, "big", bytes(LARGE))
        _add(t, "b", b"b")
    src = BytesSource(buf.getvalue())
    recs = await scan(src, chunk_size=64 << 10)
    assert [r.name for r in recs] == ["a", "big", "b"]
    # One window at 0, one at the header after the large data.
    after = recs[1].offset + -(-LARGE // 512) * 512
    assert src.reads == [(0, 64 << 10), (after, after + (64 << 10))]


async def test_scan_reads_through_small_gaps_and_hops_over_large_ones(monkeypatch):
    """Data up to _SKIP is read through from the windows read ahead, so the next
    header needs no GET of its own. Larger data is hopped over with a GET at the
    next header."""
    from deepfetch.archives.tar import _Window
    monkeypatch.setattr(_Window, "_WINDOW", 64 << 10)
    monkeypatch.setattr(_Window, "_AHEAD", 4)
    monkeypatch.setattr(_Window, "_SKIP", 256 << 10)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        _add(t, "a", b"a")
        _add(t, "mid", bytes(200 << 10))
        _add(t, "big", bytes(1 << 20))
        _add(t, "b", b"b")
    src = BytesSource(buf.getvalue())
    recs = await scan(src, chunk_size=8 << 20)
    assert [r.name for r in recs] == ["a", "mid", "big", "b"]
    after_mid = recs[1].offset + (200 << 10)
    after_big = recs[2].offset + (1 << 20)
    starts = [start for start, _ in src.reads]
    assert after_mid not in starts
    assert after_big in starts
    assert all(end - start <= 64 << 10 for start, end in src.reads)


@pytest.mark.parametrize("chunk_size", [1000, 1024])
async def test_request_past_every_window_in_flight(chunk_size):
    """Review 1.1: a header or PAX payload that runs past the last window read
    ahead is read on, not returned short. 1000-byte windows put a header across the
    end of the 32nd; 1024-byte windows hold less than a 40,000-byte PAX path."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        _add(t, "a", bytes(32256))
        _add(t, "p" * 40000, b"x")
        _add(t, "b", b"b" * 10)
    recs = await scan(BytesSource(buf.getvalue()), chunk_size=chunk_size)
    assert [r.name for r in recs] == ["a", "p" * 40000, "b"]
    buf.seek(0)
    with tarfile.open(fileobj=buf) as t:
        assert [r.offset for r in recs] == [m.offset_data for m in t.getmembers()]


async def test_seek_at_gets_header_offsets():
    data = build("ustar")
    recs = await scan(BytesSource(data), seek_at=lambda at: Seek("b", "k.idx", at, 1, 0, 0, 0))
    assert all(r.seek.at == r.offset - 512 for r in recs)


async def test_hcrc_mismatch():
    data = build("ustar")
    rec = (await scan(BytesSource(data)))[1]
    layer = TarLayer(name=rec.name, offset=rec.offset, size=rec.size, hcrc=rec.hcrc ^ 1)
    with pytest.raises(MemberMismatch, match="dir/a.txt"):
        await collect(TarContainer(BytesSource(data)).open(layer).read(0, rec.size))


async def test_bad_checksum():
    data = bytearray(build("ustar"))
    data[512 + 10] ^= 0xFF  # a name byte of the second header
    with pytest.raises(InvalidArchive, match="checksum"):
        await scan(BytesSource(bytes(data)))


def _gnu_sparse_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as t:
        _add(t, "s", b"x" * 10)
    data = bytearray(buf.getvalue())
    data[156:157] = tarfile.GNUTYPE_SPARSE
    data[148:156] = b"        "
    data[148:156] = b"%06o\0 " % sum(data[:512])
    return bytes(data)


def _pax_sparse_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        info = tarfile.TarInfo("s")
        info.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0"}
        t.addfile(info)
    return buf.getvalue()


@pytest.mark.parametrize("build_sparse", [_gnu_sparse_tar, _pax_sparse_tar])
async def test_gnu_sparse_is_refused(build_sparse):
    with pytest.raises(InvalidArchive, match="sparse"):
        await scan(BytesSource(build_sparse()))


@pytest.mark.parametrize("seekable", [True, False])
async def test_truncated(seekable):
    data = build("gnu")
    recs = await scan(BytesSource(data))
    # A header cut short raises.
    with pytest.raises(InvalidArchive, match="cut short"):
        await scan(BytesSource(data[: recs[2].offset - 100], seekable))
    # Bytes that end inside a Member's data end the scan; fetching it is past their end.
    big = next(r for r in recs if r.name == "big.bin")
    cut = data[: big.offset + 1000]
    assert [r.name for r in await scan(BytesSource(cut, seekable))] == [r.name for r in recs[:5]]
    with pytest.raises(InvalidArchive, match="past the end"):
        await collect(TarContainer(BytesSource(cut, seekable)).open(big.layer()).read(0, big.size))


async def test_names_that_are_not_utf8_fit_in_a_pointer():
    """A Latin-1 name in a GNU header and a PAX path with a stray byte decode with
    backslashreplace, so the record's pointer encodes and fetches."""
    from memory import MemoryReader

    from deepfetch import Client, MemberPointer

    def one(fmt, name, data):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=fmt, encoding="utf-8", errors="surrogateescape") as t:
            _add(t, name, data)
        return buf.getvalue()

    reader = MemoryReader()
    reader.put(one(tarfile.GNU_FORMAT, "caf\udce9.txt", b"latin"), key="gnu.tar")  # Latin-1 byte 0xe9
    reader.put(one(tarfile.PAX_FORMAT, "x" * 120 + "\udcff.bin", b"pax"), key="pax.tar")
    got = {}
    async with Client(reader) as client:
        for key in ("gnu.tar", "pax.tar"):
            scan = await client.scan("b", key)
            got |= {r.name: await client.fetch(MemberPointer.decode(str(scan.pointer(r)))) async for r in scan}
    assert got == {r"caf\xe9.txt": b"latin", "x" * 120 + r"\xff.bin": b"pax"}


def _frombuf(block: bytes):
    """tarfile's reading of one header block, as the fields _header returns, or the
    error class it raises."""
    from deepfetch.archives.tar import _Header
    try:
        i = tarfile.TarInfo.frombuf(block, "utf-8", "backslashreplace")
    except tarfile.HeaderError as e:
        return type(e)
    return _Header(i.name, i.mode, i.uid, i.gid, i.size, i.mtime, i.type, i.linkname, i.uname, i.gname)


def _fast(block: bytes):
    from deepfetch.archives.tar import _header
    try:
        return _header(block)
    except tarfile.HeaderError as e:
        return type(e)


def _rechecksum(block: bytearray) -> None:
    block[148:156] = b" " * 8
    block[148:156] = b"%06o\0 " % sum(block)


def test_header_parser_matches_tarfile():
    """_header reads every block the way tarfile.TarInfo.frombuf does, or raises the
    same error: headers of each format and type, then the same blocks with random
    bytes changed, with and without a fixed checksum."""
    rng = random.Random(7)
    blocks = []
    types = [tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE,
             tarfile.CHRTYPE, tarfile.GNUTYPE_SPARSE, tarfile.CONTTYPE, b"V"]
    for fmt in FORMATS.values():
        for n in range(300):
            info = tarfile.TarInfo(rng.choice(["a.txt", "d/", "x/" * 40 + "deep.bin", "naïve ✓.txt", "p" * 99]))
            info.type = rng.choice(types)
            info.size = rng.choice([0, 1, 511, 8 ** 11 - 1, 8 ** 11, 1 << 40])
            info.mtime = rng.choice([0, 1_700_000_000, 8 ** 11 - 1, -5])
            info.uid = info.gid = rng.choice([0, 501, 8 ** 7, 1 << 30])
            info.uname, info.gname = rng.choice([("", ""), ("mobile", "staff"), ("ü", "g" * 40)])
            info.linkname = rng.choice(["", "target", "l" * 99])
            try:
                blocks.append(info.tobuf(fmt, "utf-8", "surrogateescape")[-512:])
            except ValueError:
                pass  # a value this format cannot store
    blocks.append(bytes(512))
    for block in list(blocks):
        for _ in range(20):
            b = bytearray(block)
            for _ in range(rng.randint(1, 4)):
                b[rng.randrange(512)] = rng.choice([0, 0x20, 0x30, 0x37, 0x38, 0x80, 0xff, rng.randrange(256)])
            if rng.random() < 0.7:
                _rechecksum(b)
            blocks.append(bytes(b))
    agree = sum(_fast(b) == _frombuf(b) for b in blocks)
    assert agree == len(blocks)
    assert sum(isinstance(_frombuf(b), tuple) for b in blocks) > len(blocks) // 3  # most still parse
