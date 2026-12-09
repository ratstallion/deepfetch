"""7z against archives made by 7-Zip 25.01 (tests/fixtures/sevenzip/make_sevenzip.sh
and make_bcj2.sh), compared with 7z's own listing and extracted bytes (expected.json
and expected-bcj2.json)."""

import hashlib
import importlib.util
import io
import json
import struct
import zlib
from pathlib import Path

import msgspec
import pytest

from deepfetch import (
    Client, CRCMismatch, DeepfetchError, DiscardLimitExceeded, EncryptedMember, InvalidArchive, MemberPointer,
    SevenZipLayer, SevenZipRecord, UnsupportedCompressionMethod, WrongPassword, read_manifest,
)
from deepfetch.archives import sevenzip
from deepfetch.models import SevenZipCoder, SevenZipInput

from memory import MemoryReader

FIXTURES = Path(__file__).parent / "fixtures" / "sevenzip"
EXPECTED = {**json.loads((FIXTURES / "expected.json").read_text(encoding="utf-8")),
            **json.loads((FIXTURES / "expected-bcj2.json").read_text(encoding="utf-8"))}
PASSWORD = "secret"

# Archives whose Members need a coder this install cannot decode.
UNSUPPORTED = {} if importlib.util.find_spec("pyppmd") else {"ppmd.7z": "PPMd"}


def load(name: str, reader: MemoryReader | None = None) -> MemoryReader:
    reader = reader or MemoryReader()
    reader.put((FIXTURES / name).read_bytes(), key=name)
    return reader


async def scan_all(client, key, **kw):
    scan = await client.scan("b", key, **kw)
    return scan, [r async for r in scan]


@pytest.mark.parametrize("name", sorted(EXPECTED))
async def test_matches_7z(name):
    """Every Member's name, size and kind match `7z l -slt`, and its bytes match `7z x`."""
    want = EXPECTED[name]["members"]
    async with Client(load(name)) as client:
        scan, records = await scan_all(client, name, password=PASSWORD)
        assert scan.header.container_type == "7z" and scan.header.member_count == len(want)
        assert [r.name for r in records] == [m["Path"] for m in want]
        for r, m in zip(records, want):
            assert r.size == int(m["Size"] or 0)
            if m.get("Anti") == "+":
                assert r.kind == "other"
                continue
            assert r.kind == ("dir" if m["Attributes"].startswith("D") else
                              "link" if " l" in m["Attributes"] else "file"), r.name
            if m.get("CRC"):
                assert r.crc32 == int(m["CRC"], 16)
            if r.kind == "dir":
                continue
            if name in UNSUPPORTED and r.size:
                with pytest.raises(UnsupportedCompressionMethod, match=UNSUPPORTED[name]):
                    await client.fetch(scan.pointer(r), password=PASSWORD)
                continue
            data = await client.fetch(scan.pointer(r), password=PASSWORD)
            assert hashlib.sha256(data).hexdigest() == m["sha256"], r.name


async def test_mtime_attributes_and_pointer_round_trip():
    async with Client(load("lzma2-solid.7z")) as client:
        scan, records = await scan_all(client, "lzma2-solid.7z")
        a = next(r for r in records if r.name == "tree/a.txt")
        assert a.mtime == "2026-01-02T03:04:05Z"
        assert a.attrib & 0x8000 and a.mode == a.attrib >> 16 == 0o100644
        p = scan.pointer(a)
        assert MemberPointer.decode(str(p)) == p
        assert len({scan.pointer(r).key() for r in records}) == len(records)
        out = io.BytesIO()
        await client.write_manifest(await client.scan("b", "lzma2-solid.7z"), out)
        header, lines = await read_manifest(io.BytesIO(out.getvalue()))
        assert header.container_type == "7z" and [r async for r in lines] == records


async def test_fetch_costs_one_get():
    reader = MemoryReader()
    for name in ("lzma2-nonsolid.7z", "lzma2-solid.7z", "copy.7z"):
        load(name, reader)
    async with Client(reader) as client:
        for name in ("lzma2-nonsolid.7z", "lzma2-solid.7z", "copy.7z"):
            scan, records = await scan_all(client, name)
            for r in records:
                reader.calls.clear()
                await client.fetch(scan.pointer(r))
                assert len(reader.gets()) == 1, (name, r.name)
        # A Copy folder is seekable: a fetch reads exactly the Member's bytes.
        scan, records = await scan_all(client, "copy.7z")
        b = next(r for r in records if r.name == "tree/b.bin")
        reader.calls.clear()
        await client.fetch(scan.pointer(b))
        (_, _, start, end), = reader.gets()
        assert (start, end) == (b.pack + b.offset, b.pack + b.offset + b.size)


async def test_scan_reads_the_signature_and_end_header():
    reader = load("lzma2-solid.7z")
    async with Client(reader) as client:
        await scan_all(client, "lzma2-solid.7z")
    # The zip end record search, the format head, the signature header, the end
    # header, and the packed end header.
    assert len(reader.gets()) == 5


async def test_first_bytes_and_stream():
    async with Client(load("lzma2-solid.7z")) as client:
        scan, records = await scan_all(client, "lzma2-solid.7z")
        a = next(r for r in records if r.name == "tree/a.txt")
        whole = await client.fetch(scan.pointer(a))
        assert await client.fetch(scan.pointer(a), first=100) == whole[:100]
        assert b"".join([c async for c in client.stream(scan.pointer(a))]) == whole


async def test_raw_fetch_returns_the_folder_pack_stream():
    data = (FIXTURES / "lzma2-solid.7z").read_bytes()
    async with Client(load("lzma2-solid.7z")) as client:
        scan, records = await scan_all(client, "lzma2-solid.7z")
        r = next(r for r in records if r.kind == "file" and r.size)
        assert await client.fetch(scan.pointer(r), raw=True) == data[r.pack : r.pack + r.psize]


async def test_discard_limit_guards_members_deep_in_a_solid_folder():
    async with Client(load("deep.7z")) as client:
        scan, records = await scan_all(client, "deep.7z")
        last = scan.pointer(next(r for r in records if r.name == "deep/1-last.txt"))
        with pytest.raises(DiscardLimitExceeded):
            await client.fetch(last, discard_limit=100_000)
        assert await client.fetch(last, discard_limit=None) == b"the end\n"
        assert await client.fetch(last) == b"the end\n"


async def test_encrypted_header_needs_the_password():
    async with Client(load("aes-he.7z")) as client:
        with pytest.raises(EncryptedMember, match="pass password= to scan"):
            await client.scan("b", "aes-he.7z")
        with pytest.raises(WrongPassword):
            await client.scan("b", "aes-he.7z", password="nope")
        scan, records = await scan_all(client, "aes-he.7z", password=PASSWORD)
        r = next(r for r in records if r.name == "tree/a.txt")
        assert scan.pointer(r).layers[0].encrypted
        assert PASSWORD.encode() not in str(scan.pointer(r)).encode()


async def test_encrypted_member_raises_before_any_get():
    reader = load("aes.7z")
    async with Client(reader) as client:
        scan, records = await scan_all(client, "aes.7z")
        record = next(r for r in records if r.name == "tree/a.txt")
        assert record.encrypted
        p = scan.pointer(record)
        reader.calls.clear()
        with pytest.raises(EncryptedMember):
            await client.fetch(p)
        assert reader.calls == []
        with pytest.raises(WrongPassword):
            await client.fetch(p, password="nope")
        assert await client.fetch(p, password=PASSWORD.encode())


async def test_unsupported_coder_raises_before_any_get():
    reader = load("lzma.7z")
    async with Client(reader) as client:
        scan, records = await scan_all(client, "lzma.7z")
        p = scan.pointer(next(r for r in records if r.size))
        layer = p.layers[0]
        unknown = msgspec.structs.replace(layer.coders[0], method=0x7F7F7F)
        p = MemberPointer.of(p.source, (msgspec.structs.replace(layer, coders=(unknown,)),))
        reader.calls.clear()
        with pytest.raises(UnsupportedCompressionMethod, match="7f7f7f|8355711"):
            await client.fetch(p)
        assert reader.calls == []
        assert await client.fetch(p, raw=True)


@pytest.mark.parametrize("inner", ["stored.7z", "deflated.7z"])
async def test_7z_inside_a_zip(inner):
    want = {m["Path"]: m.get("sha256") for m in EXPECTED["lzma2-solid.7z"]["members"]}
    async with Client(load("in-zip.zip")) as client:
        _, top = await scan_all(client, "in-zip.zip")
        outer = await client.scan("b", "in-zip.zip")
        p = outer.pointer(next(r for r in top if r.name == inner))
        scan = await client.scan_member(p)
        assert scan.header.container_type == "7z"
        async for r in scan:
            if r.kind == "file":
                assert hashlib.sha256(await client.fetch(scan.pointer(r))).hexdigest() == want[r.name]


async def test_scan_member_inside_a_7z():
    async with Client(load("nested.7z")) as client:
        scan, records = await scan_all(client, "nested.7z")
        by_name = {r.name: scan.pointer(r) for r in records}
        inner_zip = await client.scan_member(by_name["inner.zip"])
        got = {r.name: await client.fetch(inner_zip.pointer(r)) async for r in inner_zip}
        assert got == {"x.txt": b"inner x\n" * 100, "y.bin": bytes(range(256)) * 8}
        inner_7z = await client.scan_member(by_name["inner.7z"])
        want = {m["Path"]: m.get("sha256") for m in EXPECTED["lzma2-solid.7z"]["members"]}
        async for r in inner_7z:
            if r.kind == "file":
                assert hashlib.sha256(await client.fetch(inner_7z.pointer(r))).hexdigest() == want[r.name]


async def test_corrupt_member_fails_its_crc():
    data = bytearray((FIXTURES / "copy.7z").read_bytes())
    reader = MemoryReader()
    reader.put(bytes(data), key="copy.7z")
    async with Client(reader) as client:
        scan, records = await scan_all(client, "copy.7z")
        b = next(r for r in records if r.name == "tree/b.bin")
        data[b.pack + b.offset + 5] ^= 1
        reader.put(bytes(data), key="copy.7z")
        layer = scan.pointer(b).layers[0]
        p = MemberPointer.of((await client._head("b", "copy.7z"),), (layer,))
        with pytest.raises(CRCMismatch):
            await client.fetch(p)


def test_records_are_a_new_format():
    rec = SevenZipRecord(kind="file", name="a", index=3, pack=32, psize=10, size=20,
                         coders=(SevenZipCoder(method=0x21, size=20, props=b"\x10"),))
    assert rec.layer().address() == {"format": "7z", "index": 3}
    assert isinstance(rec.layer(), SevenZipLayer)


# Hostile input: every malformed header raises a DeepfetchError, never a raw
# IndexError, struct.error or ZeroDivisionError, and never hangs or allocates
# without a bound.


def plain_header(name: str) -> tuple[bytes, int]:
    """The end header of a fixture, decoded, and where it starts."""
    data = (FIXTURES / name).read_bytes()
    offset, size, _ = struct.unpack_from("<QQI", data, 12)
    return data[32 + offset : 32 + offset + size], 32 + offset


async def decoded_header(name: str) -> tuple[bytes, int]:
    data = (FIXTURES / name).read_bytes()
    raw, start = plain_header(name)

    class Src:
        size, seekable = len(data), True

        async def read(self, s, e, **kw):
            yield data[s:e]

    return await sevenzip._decode_header(Src(), raw, start, None), start


def parse(raw: bytes, start: int) -> None:
    list(sevenzip.records(sevenzip._parse_header(raw, start)))


@pytest.mark.parametrize("source", ["copy.7z", "lzma2-solid.7z", "aes.7z", "bcj2.7z", "anti.7z"])
async def test_every_byte_changed_or_cut_raises_cleanly(source):
    raw, start = plain_header(source) if source == "copy.7z" else await decoded_header(source)
    parse(raw, start)
    for i in range(len(raw)):
        for value in (0x00, 0x7F, 0xFF, raw[i] ^ 0x01):
            changed = raw[:i] + bytes([value]) + raw[i + 1 :]
            try:
                parse(changed, start)
            except DeepfetchError:
                pass
        with pytest.raises(DeepfetchError):
            parse(raw[:i], start)


def _number(n: int) -> bytes:
    """A 7z number in its 9-byte form."""
    return b"\xff" + n.to_bytes(8, "little")


@pytest.mark.parametrize("raw", [
    b"\x01\x05" + _number(1 << 40) + b"\x00\x00",  # 2^40 files
    b"\x01\x04\x07\x0b" + _number(1 << 40),  # 2^40 folders
    b"\x01\x04\x06\x00" + _number(1 << 40),  # 2^40 pack streams
    b"\x01\x04\x06" + _number(1 << 62) + b"\x01\x09\x01\x00\x00",  # pack stream past the end header
    b"\x01\x04\x07\x0b\x01\x00\x02\x01\x21\x01\x00\x0c\x05\x00\x08\x0d" + _number(1 << 40),  # substreams
], ids=["files", "folders", "packs", "pack-position", "substreams"])
def test_huge_counts_raise_without_allocating(raw):
    with pytest.raises(InvalidArchive):
        parse(raw, 100)


def test_bind_pairs_that_loop_raise():
    # Three Copy coders: 0 and 1 bound to each other, 2 reads the packed stream.
    folder = b"\x03" + b"\x01\x00" * 3 + b"\x00\x01\x01\x00"
    raw = (b"\x01\x04\x06\x00\x01\x09\x05\x00" + b"\x07\x0b\x01\x00" + folder + b"\x0c\x05\x05\x05\x00\x00"
           + b"\x05\x01\x00\x00")
    with pytest.raises(InvalidArchive):
        parse(raw, 100)


def _signed(next_offset: int, next_size: int, next_crc: int = 0) -> bytes:
    tail = struct.pack("<QQI", next_offset, next_size, next_crc)
    return sevenzip.SIGNATURE + b"\x00\x04" + struct.pack("<I", zlib.crc32(tail)) + tail


class Bytes:
    def __init__(self, data: bytes):
        self.data, self.size, self.seekable = data, len(data), True

    async def read(self, s, e, **kw):
        yield self.data[s:e]


@pytest.mark.parametrize("data", [
    _signed(0, 1 << 40) + bytes(64),  # end header over HEADER_LIMIT
    _signed(1 << 50, 10) + bytes(64),  # end header past the end
    _signed(0, 5, 1) + bytes(5),  # end header CRC
    sevenzip.SIGNATURE + b"\x00\x04" + bytes(24),  # signature header CRC
    sevenzip.SIGNATURE + b"\x00",  # cut short
], ids=["header-limit", "past-end", "header-crc", "start-crc", "short"])
async def test_bad_signature_headers_raise(data):
    with pytest.raises(DeepfetchError):
        await sevenzip.read_header(Bytes(data))


async def test_encoded_header_over_the_limit_raises():
    # kEncodedHeader with one LZMA2 folder that claims 2^40 decoded bytes.
    enc = (b"\x17\x06\x00\x01\x09\x01\x00" + b"\x07\x0b\x01\x00\x01\x21\x21\x01\x18\x0c" + _number(1 << 40)
           + b"\x00\x00")
    data = _signed(1, len(enc), zlib.crc32(enc)) + b"\x00" + enc
    with pytest.raises(InvalidArchive, match="HEADER_LIMIT"):
        await sevenzip.read_header(Bytes(data))


def test_lzma_dictionary_is_bounded_by_the_output():
    big = SevenZipCoder(method=sevenzip.LZMA2, size=100, props=bytes([40]))  # a 4 GiB dictionary
    assert sevenzip.chain_factory((big,), 10, None)() is not None
    huge = SevenZipCoder(method=sevenzip.LZMA2, size=1 << 40, props=bytes([40]))
    with pytest.raises(UnsupportedCompressionMethod, match="MAX_WINDOW"):
        sevenzip.chain_factory((huge,), 10, None)


def test_aes_rounds_are_bounded():
    coder = SevenZipCoder(method=sevenzip.AES, size=16, props=bytes([0x3E]))
    pytest.importorskip("cryptography")
    with pytest.raises(UnsupportedCompressionMethod, match="key rounds"):
        sevenzip.chain_factory((coder,), 16, b"pw")


def test_aes_key_matches_the_7zaes_definition():
    salt, pw, power = b"\x01\x02", "pässword", 4
    sha = hashlib.sha256()
    for i in range(1 << power):
        sha.update(salt + pw.encode("utf-16-le") + i.to_bytes(8, "little"))
    assert sevenzip.aes_key(pw.encode(), salt, power) == sha.digest()


async def test_negative_layer_fields_raise_before_any_get():
    from deepfetch import InvalidPointer

    reader = load("copy.7z")
    async with Client(reader) as client:
        scan, records = await scan_all(client, "copy.7z")
        p = scan.pointer(next(r for r in records if r.name == "tree/b.bin"))
        bad = MemberPointer.of(p.source, (SevenZipLayer(**{**{f: getattr(p.layers[0], f) for f in
                                                                p.layers[0].__struct_fields__}, "pack": -5}),))
        reader.calls.clear()
        for raw in (False, True):
            with pytest.raises(InvalidPointer):
                await client.fetch(bad, raw=raw)
        assert reader.calls == []


# BCJ2


async def bcj2_pointers(client, name: str, **kw) -> list[MemberPointer]:
    scan, records = await scan_all(client, name, **kw)
    return [scan.pointer(r) for r in records if r.kind == "file" and r.size]


async def test_bcj2_fetch_reads_each_input_once_and_all_at_once(monkeypatch):
    """One ranged GET per input with bytes, all four started before BCJ2 runs.
    bcj2.7z's call and jump streams decode to nothing, so it needs 2."""
    reader = MemoryReader()
    for name in ("bcj2-x86.7z", "bcj2.7z", "lzma2-solid.7z"):
        load(name, reader)
    async with Client(reader) as client:
        for name, gets in (("bcj2-x86.7z", 4), ("bcj2.7z", 2)):
            for p in await bcj2_pointers(client, name):
                layer = p.layers[0]
                assert [c.method for c in layer.coders] == [sevenzip.BCJ2] and len(layer.inputs) == 4
                reader.calls.clear()
                await client.fetch(p)
                ranges = sorted((s, e) for _, _, s, e in reader.gets())
                assert len(ranges) == gets, name
                assert ranges == sorted((i.pack, i.pack + i.psize) for i in layer.inputs
                                        if i.psize and (not i.coders or i.coders[-1].size))
        # All four GETs are made before BCJ2 decodes its first byte.
        seen = []
        decode = sevenzip.Bcj2Decoder.decode
        monkeypatch.setattr(sevenzip.Bcj2Decoder, "decode",
                            lambda self, n: seen.append(len(reader.gets())) or decode(self, n))
        p = (await bcj2_pointers(client, "bcj2-x86.7z"))[0]
        reader.calls.clear()
        await client.fetch(p)
        assert seen[0] == 4
        for p in await bcj2_pointers(client, "lzma2-solid.7z"):
            reader.calls.clear()
            await client.fetch(p)
            assert len(reader.gets()) == 1


async def test_bcj2_reads_part_of_a_member_and_its_discard_limit():
    async with Client(load("bcj2-x86.7z")) as client:
        a, b = await bcj2_pointers(client, "bcj2-x86.7z")
        whole = await client.fetch(b)
        assert await client.fetch(b, first=1000) == whole[:1000]
        assert b"".join([c async for c in client.stream(b)]) == whole
        assert b.layers[0].offset > 1000
        with pytest.raises(DiscardLimitExceeded):
            await client.fetch(b, discard_limit=1000)


async def test_bcj2_with_7zaes_on_its_inputs():
    reader = load("bcj2-aes.7z")
    async with Client(reader) as client:
        p = (await bcj2_pointers(client, "bcj2-aes.7z"))[0]
        layer = p.layers[0]
        assert layer.encrypted and not any(c.method == sevenzip.AES for c in layer.coders)
        assert all(i.coders[0].method == sevenzip.AES for i in layer.inputs)
        reader.calls.clear()
        with pytest.raises(EncryptedMember):
            await client.fetch(p)
        assert reader.calls == []
        with pytest.raises(WrongPassword):
            await client.fetch(p, password="nope")
        assert await client.fetch(p, password=PASSWORD)


async def test_bcj2_pointer_round_trip_and_others_unchanged():
    async with Client(load("bcj2-x86.7z", load("lzma2-solid.7z"))) as client:
        p = (await bcj2_pointers(client, "bcj2-x86.7z"))[0]
        assert MemberPointer.decode(str(p)) == p
        assert b'"inputs"' in msgspec.json.encode(p.layers[0])
        q = (await bcj2_pointers(client, "lzma2-solid.7z"))[0]
        assert MemberPointer.decode(str(q)) == q
        assert b'"inputs"' not in msgspec.json.encode(q.layers[0])


async def test_bcj2_pointer_from_1_5_says_scan_again():
    """1.5 listed a BCJ2 folder's coders in header order, sizes 0, and no inputs."""
    reader = load("bcj2-x86.7z")
    async with Client(reader) as client:
        p = (await bcj2_pointers(client, "bcj2-x86.7z"))[0]
        layer = p.layers[0]
        old = tuple(SevenZipCoder(method=m, size=0) for m in (sevenzip.LZMA, sevenzip.LZMA, sevenzip.LZMA2,
                                                              sevenzip.BCJ2))
        old_p = MemberPointer.of(p.source, (msgspec.structs.replace(layer, coders=old, inputs=()),))
        assert old_p.key() == p.key()
        reader.calls.clear()
        with pytest.raises(UnsupportedCompressionMethod, match="scan the Archive again"):
            await client.fetch(old_p)
        assert reader.calls == []
        assert await client.fetch(old_p, raw=True) == await client.fetch(p, raw=True)


@pytest.mark.parametrize("change", ["outside", "negative", "three", "not-bcj2"])
async def test_bad_bcj2_inputs_raise_before_any_get(change):
    from deepfetch import InvalidPointer

    reader = load("bcj2-x86.7z")
    async with Client(reader) as client:
        p = (await bcj2_pointers(client, "bcj2-x86.7z"))[0]
        layer = p.layers[0]
        inputs, coders = list(layer.inputs), layer.coders
        if change == "outside":
            inputs[3] = msgspec.structs.replace(inputs[3], pack=layer.pack + layer.psize - 1)
        elif change == "negative":
            inputs[1] = msgspec.structs.replace(inputs[1], psize=-1)
        elif change == "three":
            inputs.pop()
        else:
            coders = (SevenZipCoder(method=sevenzip.LZMA2, size=layer.coders[0].size, props=b"\x10"),)
        bad = MemberPointer.of(p.source, (msgspec.structs.replace(layer, inputs=tuple(inputs), coders=coders),))
        reader.calls.clear()
        with pytest.raises(InvalidPointer):
            await client.fetch(bad)
        assert reader.calls == []


def test_bcj2_of_another_shape_scans_without_inputs():
    """BCJ2 whose output feeds a Copy coder: listed as in 1.5, and its fetch is unsupported."""
    copy, bcj2 = sevenzip._Coder(sevenzip.COPY, b"", 1, 1), sevenzip._Coder(sevenzip.BCJ2, b"", 4, 1)
    folder = sevenzip._Folder([bcj2, copy], [(4, 0)], [0, 1, 2, 3])
    folder.sizes = [10, 10]
    folder.build_chain()
    assert folder.inputs == () and [c.method for c in folder.chain] == [sevenzip.BCJ2, sevenzip.COPY]
    layer = SevenZipLayer(name="x", index=0, pack=32, psize=10, size=10, coders=folder.chain)
    with pytest.raises(UnsupportedCompressionMethod, match="BCJ2"):
        sevenzip.SevenZipContainer(Bytes(b"")).open(layer)


async def test_bcj2_folder_chunks_stay_within_its_step(monkeypatch):
    """A converted branch may run 4 bytes past a BCJ2 call's limit; the folder asks
    for 4 fewer, so no chunk it yields passes STEP (1 MiB in use)."""
    monkeypatch.setattr(sevenzip._Bcj2Folder, "STEP", 64)
    async with Client(load("bcj2-x86.7z")) as client:
        for p in await bcj2_pointers(client, "bcj2-x86.7z"):
            sizes = [len(c) async for c in client.stream(p)]
            assert max(sizes) <= 64 and sum(sizes) == p.layers[0].size
