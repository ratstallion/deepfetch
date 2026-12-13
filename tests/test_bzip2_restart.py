"""bzip2 restart points: a tar.bz2 scan records each Member's block, and a fetch
decodes from that block (codecs/bzip2.py)."""

import bz2
import io
import random
import tarfile

import msgspec
import pytest

from deepfetch import Client, DiscardLimitExceeded
from deepfetch.codecs.bzip2 import Indexing, RestartDecoder
from deepfetch.errors import CorruptData

from memory import MemoryReader


def members(seed: int = 1) -> dict[str, bytes]:
    """Text and random files: blocks vary in size, so their bits are unaligned."""
    rnd = random.Random(seed)
    out = {}
    for i in range(40):
        if i % 3:
            words = [b"alpha", b"beta", b"gamma", b"delta", b"\n"]
            data = b" ".join(rnd.choice(words) for _ in range(rnd.randrange(10, 12_000)))
        else:
            data = rnd.randbytes(rnd.randrange(0, 40_000))
        out[f"f{i:02}"] = data
    out["big"] = rnd.randbytes(350_000)  # spans several 100 kB blocks
    out["last"] = b"the last Member " * 500
    return out


def tar_of(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_700_000_000
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


FILES = members()
TAR = tar_of(FILES)
ONE = bz2.compress(TAR, 1)  # level 1: 100 kB blocks
HALF = len(TAR) // 2
TWO = bz2.compress(TAR[:HALF], 1) + bz2.compress(TAR[HALF:], 1)  # pbzip2-style streams


async def scan(client, key):
    s = await client.scan("b", key)
    return {r.name: (r, s.pointer(r)) async for r in s}


@pytest.mark.parametrize("stored", [ONE, TWO], ids=["one-stream", "two-streams"])
async def test_every_member_fetches_from_its_block(stored):
    reader = MemoryReader()
    reader.put(stored, key="t.tar.bz2")
    async with Client(reader) as client:
        found = await scan(client, "t.tar.bz2")
        assert {n: r.size for n, (r, _) in found.items()} == {n: len(d) for n, d in FILES.items()}
        restarts = {r.restart for r, _ in found.values() if r.restart is not None}
        assert len(restarts) > 10  # many blocks
        for name, (record, ptr) in found.items():
            assert ptr.layers[-1].restart == record.restart
            assert await client.fetch(ptr) == FILES[name], name
        # A Member spanning blocks starts in an earlier block than it ends in.
        big = found["big"][0]
        assert big.restart is not None and big.restart.uout < big.offset - 512
        assert big.offset + big.size - big.restart.uout > 300_000


async def test_a_fetch_decodes_one_block_not_the_stream():
    reader = MemoryReader()
    reader.put(ONE, key="t.tar.bz2")
    async with Client(reader) as client:
        found = await scan(client, "t.tar.bz2")
        record, ptr = found["last"]
        reader.calls.clear()
        # Reaching the last Member from the start would discard about the whole tar.
        assert record.offset > 1_000_000
        assert await client.fetch(ptr, discard_limit=200_000) == FILES["last"]
        read = sum(end - start for _, _, start, end in reader.gets())
        assert read < len(ONE) // 4


async def test_a_pointer_without_its_restart_fetches_as_before():
    reader = MemoryReader()
    reader.put(ONE, key="t.tar.bz2")
    async with Client(reader) as client:
        found = await scan(client, "t.tar.bz2")
        _, ptr = found["last"]
        old = msgspec.structs.replace(ptr, layers=(*ptr.layers[:-1], msgspec.structs.replace(ptr.layers[-1], restart=None)))
        assert old.key() == ptr.key()
        assert b"restart" not in old.to_json()
        with pytest.raises(DiscardLimitExceeded):
            await client.fetch(old, discard_limit=200_000)
        assert await client.fetch(old, discard_limit=None) == FILES["last"]


async def test_short_fetch_checks_the_rest_of_its_restart_block():
    raw = tar_of({"pad": bytes(512), "small": b"hello", "large": bytes(2 << 20)})
    first = bz2.compress(raw[:1024])
    stored = first + bz2.compress(raw[1024:])
    reader = MemoryReader()
    reader.put(stored, key="t.tar.bz2")
    async with Client(reader) as client:
        found = await scan(client, "t.tar.bz2")
        pointer = found["small"][1]
        large = found["large"][1]
        assert await client.fetch(large) == bytes(2 << 20)
        assert pointer.layers[-1].restart is not None
        assert await client.fetch(pointer) == b"hello"
        bad = bytearray(stored)
        bad[len(first) + 10] ^= 1  # First byte of the second stream's block CRC.
        source = reader.put(bytes(bad), key="bad.tar.bz2")
        pointer = msgspec.structs.replace(pointer, source=(source,))
        with pytest.raises(CorruptData):
            await client.fetch(pointer)
        [(given, error)] = [item async for item in client.fetch_many([pointer])]
        assert given == pointer and isinstance(error, CorruptData)


async def test_a_corrupt_block_fails_the_scan():
    bad = bytearray(ONE)
    bad[len(bad) // 2] ^= 0x40
    reader = MemoryReader()
    reader.put(bytes(bad), key="t.tar.bz2")
    async with Client(reader) as client:
        with pytest.raises(CorruptData):
            await scan(client, "t.tar.bz2")


class _Bytes:
    """A seekable in-memory ByteSource."""

    seekable = True

    def __init__(self, data: bytes):
        self.data, self.size = data, len(data)

    async def read(self, start, end, *, seek=None, discard_limit=None):
        for i in range(start, min(end, self.size), 1 << 16):
            yield self.data[i:min(i + (1 << 16), end)]


class _Decoded:
    def __init__(self, data: bytes):
        self.stored = _Bytes(data)


async def test_closing_scan_closes_the_bzip2_source():
    class Reader(MemoryReader):
        active = 0

        async def read_range(self, obj, start, end):
            self.active += 1
            try:
                async for chunk in super().read_range(obj, start, end):
                    yield chunk
            finally:
                self.active -= 1

    reader = Reader()
    headers = b"".join(bz2.compress(tarfile.TarInfo(str(i)).tobuf()) for i in range(20))
    reader.put(headers + bz2.compress(bytes(1024)), key="t.tar.bz2")
    async with Client(reader) as client:
        async with await client.scan("b", "t.tar.bz2") as scan:
            assert (await anext(aiter(scan))).name == "0"
        assert reader.active == 0


async def blocks(stored: bytes) -> tuple[bytes, list]:
    """The decoded bytes of `stored` and the Restart of every block after the first."""
    indexing = Indexing(_Decoded(stored))
    out = b"".join([c async for c in indexing.read(0, 1 << 62)])
    return out, indexing._restarts[1:]


@pytest.mark.parametrize("stored", [ONE, TWO], ids=["one-stream", "two-streams"])
async def test_restarting_at_any_block_decodes_to_the_end_of_the_streams(stored):
    out, restarts = await blocks(stored)
    assert out == TAR
    assert any(r.bit for r in restarts)
    for r in restarts:
        d = RestartDecoder(r)
        got = bytearray()
        for i in range(r.cin, len(stored), 300_000):
            got += d.decompress(stored[i:i + 300_000], 1 << 20)
            while not d.needs_input:
                piece = d.decompress(b"", 1 << 20)
                assert len(piece) <= 1 << 20
                got += piece
        # The original end-of-stream marker, whose CRC covers blocks before the restart, is passed.
        assert bytes(got) == TAR[r.uout:], r


async def test_a_stream_crc_that_does_not_match_its_blocks_fails():
    stored = bytearray(bz2.compress(b"x" * 1000, 1))
    stored[-2] ^= 1  # inside the stored combined CRC: the last 32 bits before the padding
    with pytest.raises(CorruptData, match="stream CRC"):
        await blocks(bytes(stored))


async def test_a_false_magic_inside_a_block_is_rejected(monkeypatch):
    from deepfetch.codecs import bzip2

    search = bzip2._Walk._search

    def with_false(self):
        # A false candidate 1000 bits before each true one, as random bits can hold.
        before = len(self._cands)
        search(self)
        new = self._cands[before:]
        self._cands[before:] = sorted({c - 1000 for c in new if c - 1000 > self.pos + 80} | set(new))

    monkeypatch.setattr(bzip2._Walk, "_search", with_false)
    out, restarts = await blocks(TWO)
    assert out == TAR
    r = restarts[len(restarts) // 2]
    d = RestartDecoder(r)
    got = d.decompress(TWO[r.cin:], 1 << 30)
    while not d.needs_input:
        got += d.decompress(b"", 1 << 30)
    assert got == TAR[r.uout:]
