"""Encrypted zip Members: ZipCrypto and WinZip AES, end to end.

7-Zip fixtures live in tests/fixtures/crypto (see make_crypto.py). 7-Zip writes
AES as AE-2 only, so `as_ae1` patches AE-1 in.
"""

import lzma
import pathlib
import struct
import sys
import zlib

import pytest

from deepfetch import (
    Client, CorruptData, CRCMismatch, DiscardLimitExceeded, EncryptedMember, SyncClient,
    UnsupportedCompressionMethod, WrongPassword,
)
from deepfetch.codecs import decode
from deepfetch.codecs.decode import OUTPUT_WINDOW
from deepfetch.source import read_all
from deepfetch.archives.zip import Parts, ZipContainer

import zipfix
from memory import MemoryReader

FIXTURES = pathlib.Path(__file__).parent / "fixtures" / "crypto"
sys.path.insert(0, str(FIXTURES))
from make_crypto import FIXTURES as MADE, PASSWORD, STORED_NAMES, inner_zip, members  # noqa: E402

MEMBERS = members()
INNER = {n: MEMBERS[n] for n in ("small.txt", "noise.bin")}


def fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


async def scan_ptrs(client, scan):
    return {r.name: scan.pointer(r) async for r in scan}


def reader_with(data: bytes) -> MemoryReader:
    reader = MemoryReader(chunk=4096)
    reader.put(data)
    return reader


async def pointers(data: bytes):
    reader = reader_with(data)
    async with Client(reader) as client:
        ptrs = await scan_ptrs(client, await client.scan("b", "a.zip"))
    reader.calls.clear()
    return reader, ptrs


def _ae_version(extra: bytes, version: int) -> bytes:
    """`extra` with the 0x9901 vendor version set to `version`."""
    out, i = bytearray(extra), 0
    while i + 4 <= len(out):
        hid, hlen = struct.unpack_from("<HH", out, i)
        if hid == 0x9901:
            struct.pack_into("<H", out, i + 4, version)
        i += 4 + hlen
    return bytes(out)


def as_ae1(data: bytes, crc: dict[str, int] | None = None) -> bytes:
    """An AES fixture rewritten as AE-1: vendor version 1 and the real CRC-32 (or
    `crc[name]`) in both headers."""
    body, entries, comment = zipfix.split(data)
    body = bytearray(body)
    for e in entries:
        name = e["name"].decode()
        value = (crc or {}).get(name, zlib.crc32(MEMBERS[name]))
        e["crc"], e["extra"] = value, _ae_version(e["extra"], 1)
        lho = e["lho"]
        struct.pack_into("<I", body, lho + 14, value)
        n, m = struct.unpack_from("<HH", body, lho + 26)
        at = lho + 30 + n
        body[at : at + m] = _ae_version(bytes(body[at : at + m]), 1)
    return zipfix.join(bytes(body), entries, comment)


@pytest.mark.parametrize("name", list(MADE))
async def test_fixtures_round_trip(name):
    reader, ptrs = await pointers(fixture(name))
    names = STORED_NAMES if MADE[name][1] == "Copy" else list(MEMBERS)
    assert sorted(ptrs) == sorted(names)
    async with Client(reader) as client:
        for n, p in ptrs.items():
            assert await client.fetch(p, password=PASSWORD) == MEMBERS[n]
            assert await client.fetch(p, password=PASSWORD.encode(), first=1000) == MEMBERS[n][:1000]


@pytest.mark.parametrize("name", ["aes128-stored.zip", "aes256-deflate.zip", "zc-stored.zip", "zc-deflate.zip"])
async def test_wrong_and_missing_password(name):
    reader, ptrs = await pointers(fixture(name))
    async with Client(reader) as client:
        # "x" fails the AES verifier and the ZipCrypto check byte of these fixtures.
        with pytest.raises(WrongPassword):
            await client.fetch(ptrs["small.txt"], password="x")
        reader.calls.clear()
        with pytest.raises(EncryptedMember) as e:
            await client.fetch(ptrs["small.txt"])
        assert not isinstance(e.value, WrongPassword)
        assert e.value.password_helps
        assert reader.gets() == []
        # Raw fetch returns the encrypted stored bytes and needs no password.
        raw = await client.fetch(ptrs["small.txt"], raw=True)
        assert len(raw) == ptrs["small.txt"].layers[-1].csize and raw in fixture(name)


async def test_zipcrypto_password_that_passes_the_check_byte_fails_the_crc():
    reader, ptrs = await pointers(fixture("zc-stored.zip"))
    async with Client(reader) as client:
        for i in range(4096):
            try:
                await client.fetch(ptrs["small.txt"], password=f"wrong{i}")
            except WrongPassword:
                continue
            except CRCMismatch:
                return
        pytest.fail("no wrong password passed the check byte")


@pytest.mark.parametrize("where", ["ciphertext", "mac"])
async def test_aes_tamper_fails_the_authentication_code(where):
    data = bytearray(fixture("aes256-stored.zip"))
    _, entries, _ = zipfix.split(bytes(data))
    e = next(e for e in entries if e["name"] == b"noise.bin")
    start = e["lho"] + 30 + e["nlen"] + struct.unpack_from("<H", data, e["lho"] + 28)[0]
    data[start + 18 + 30_000 if where == "ciphertext" else start + e["csize"] - 3] ^= 1
    reader, ptrs = await pointers(bytes(data))
    async with Client(reader) as client:
        with pytest.raises(CorruptData, match="authentication code"):
            await client.fetch(ptrs["noise.bin"], password=PASSWORD)
    # A read that stops before the authentication code checks nothing.
    src = ZipContainer(Parts(reader, ptrs["noise.bin"].source)).open(ptrs["noise.bin"].layers[-1], PASSWORD.encode())
    assert await read_all(src, 1, 100) == MEMBERS["noise.bin"][1:100]
    assert await read_all(src, 0, 100) == MEMBERS["noise.bin"][:100]


async def test_ae1_checks_the_crc():
    reader, ptrs = await pointers(as_ae1(fixture("aes128-deflate.zip")))
    async with Client(reader) as client:
        for n, p in ptrs.items():
            assert await client.fetch(p, password=PASSWORD) == MEMBERS[n]
    reader, ptrs = await pointers(as_ae1(fixture("aes128-deflate.zip"), crc={"text.txt": 1}))
    async with Client(reader) as client:
        with pytest.raises(CRCMismatch):
            await client.fetch(ptrs["text.txt"], password=PASSWORD)


@pytest.mark.parametrize("name", ["aes192-stored.zip", "aes256-deflate.zip", "zc-stored.zip", "zc-deflate.zip"])
async def test_reads_from_inside(name):
    reader, ptrs = await pointers(fixture(name))
    layer = ptrs["noise.bin"].layers[-1]
    container = ZipContainer(Parts(reader, ptrs["noise.bin"].source))
    want = MEMBERS["noise.bin"]
    src = container.open(layer, PASSWORD.encode())
    assert await read_all(src, 12_345, 23_456) == want[12_345:23_456]
    assert await read_all(src, 5, 17) == want[5:17]
    if name.startswith("aes") and layer.method == 99 and "stored" in name:
        # AES seeks: the data GET starts at the wanted block, not at the Member's start.
        reader.calls.clear()
        assert await read_all(src, 30_000, 30_100) == want[30_000:30_100]
        assert [g[2] > layer.lho + 30_000 for g in reader.gets()] == [True]
    if name.startswith("zc"):
        # ZipCrypto decrypts from the start, so a far start trips the discard limit.
        fresh = container.open(layer, PASSWORD.encode())
        with pytest.raises(DiscardLimitExceeded):
            await read_all(fresh, 30_000, 30_100, discard_limit=1000)


@pytest.mark.parametrize("name", ["aes256-deflate.zip", "zc-deflate.zip"])
async def test_stream_chunks_are_at_most_one_mib(name):
    reader, ptrs = await pointers(fixture(name))
    async with Client(reader) as client:
        chunks = [c async for c in client.stream(ptrs["text.txt"], password=PASSWORD)]
    assert b"".join(chunks) == MEMBERS["text.txt"]
    assert len(chunks) > 2 and max(map(len, chunks)) <= OUTPUT_WINDOW


@pytest.mark.parametrize("name", ["nested-aes.zip", "nested-zc.zip"])
async def test_encrypted_zip_in_zip_and_the_mount_cache(name):
    reader = reader_with(zipfix.make([("secret.zip", fixture(name)), ("x.txt", b"x")]))
    async with Client(reader) as client:
        top = await scan_ptrs(client, await client.scan("b", "a.zip"))
        secret = await scan_ptrs(client, await client.scan_member(top["secret.zip"]))
        assert list(secret) == ["inner.zip"]
        assert await client.fetch(secret["inner.zip"], password=PASSWORD) == inner_zip()
        ptrs = await scan_ptrs(client, await client.scan_member(secret["inner.zip"], password=PASSWORD))
        assert {n: await client.fetch(p, password=PASSWORD) for n, p in ptrs.items()} == INNER
        # The inner zip is mounted on decrypted bytes. A call without the password, or
        # with another one, must not reuse it.
        reader.calls.clear()
        with pytest.raises(EncryptedMember):
            await client.fetch(ptrs["small.txt"])
        assert reader.gets() == []
        with pytest.raises(WrongPassword):
            await client.fetch(ptrs["small.txt"], password="x")
        with pytest.raises(EncryptedMember):
            await client.scan_member(secret["inner.zip"])


async def test_missing_cryptography_fails_before_any_get(monkeypatch):
    def missing():
        raise ImportError("not installed")

    monkeypatch.setitem(decode._EXTRAS, 99, ("aes", missing))
    monkeypatch.setattr(decode, "_available", {})
    reader, ptrs = await pointers(fixture("aes128-stored.zip"))
    async with Client(reader) as client:
        with pytest.raises(UnsupportedCompressionMethod, match=r"deepfetch\[aes\]") as e:
            await client.fetch(ptrs["small.txt"], password=PASSWORD)
        assert e.value.extra == "aes" and e.value.method == 99
        assert reader.gets() == []
    # ZipCrypto needs no package.
    reader, ptrs = await pointers(fixture("zc-stored.zip"))
    async with Client(reader) as client:
        assert await client.fetch(ptrs["small.txt"], password=PASSWORD) == MEMBERS["small.txt"]


def test_sync_client_takes_a_password():
    reader = reader_with(fixture("aes256-stored.zip"))
    with SyncClient(reader) as client:
        scan = client.scan("b", "a.zip")
        ptrs = {r.name: scan.pointer(r) for r in scan}
        assert client.fetch(ptrs["noise.bin"], password=PASSWORD) == MEMBERS["noise.bin"]
        assert b"".join(client.stream(ptrs["small.txt"], password=PASSWORD)) == MEMBERS["small.txt"]


# Regressions from the review of the encryption build.


def test_cut_short_aes_extra_is_invalid():
    import struct as _struct

    from deepfetch import InvalidArchive
    from deepfetch.codecs.crypto import _aes_extra

    header = bytearray(30) + b"n" + b"\x01\x99\x07\x00AE"
    _struct.pack_into("<HH", header, 26, 1, 6)
    with pytest.raises(InvalidArchive, match="cut short"):
        _aes_extra(bytes(header))


def test_bad_str_password_never_appears_in_the_error():
    from deepfetch.client import _password

    with pytest.raises(ValueError) as e:
        _password("hunter2\udcff")
    assert "hunter2" not in str(e.value) and e.value.__cause__ is None and e.value.__context__ is None


@pytest.mark.parametrize("name", ["nested-zc.zip", "nested-aes.zip"])
async def test_concurrent_reads_of_one_decrypted_parent(name):
    import asyncio

    reader = reader_with(zipfix.make([("secret.zip", fixture(name))]))
    async with Client(reader) as client:
        top = await scan_ptrs(client, await client.scan("b", "a.zip"))
        secret = await scan_ptrs(client, await client.scan_member(top["secret.zip"]))
        ptrs = await scan_ptrs(client, await client.scan_member(secret["inner.zip"], password=PASSWORD))
        jobs = [client.fetch(p, password=PASSWORD) for p in ptrs.values() for _ in range(10)]
        got = await asyncio.gather(*jobs)
        assert got == [INNER[n] for n in ptrs for _ in range(10)]


def test_cli_password_before_or_after_the_command(tmp_path, monkeypatch, capsysbinary):
    from deepfetch.cli import main

    (tmp_path / "b").mkdir()
    (tmp_path / "b" / "a.zip").write_bytes(fixture("zc-deflate.zip"))
    assert main(["ls", "s3://b/a.zip", "--local", str(tmp_path), "--password", PASSWORD]) == 0
    rows = [line.split("\t") for line in capsysbinary.readouterr().out.decode().splitlines()]
    pointer = next(row[3] for row in rows if row[0] == "small.txt")
    images = pathlib.Path(__file__).parent / "fixtures" / "images"
    for n in (1, 2, 3):  # an E01 whose partitions hold no Filesystem
        (tmp_path / "b" / f"d.E0{n}").write_bytes(lzma.decompress((images / f"mbr.E0{n}.xz").read_bytes()))
    assert main(["--local", str(tmp_path), "ls", "s3://b/d.E01"]) == 0
    assert b"not entered: partition1: NotAnArchive" in capsysbinary.readouterr().err
    assert main(["--local", str(tmp_path), "fetch", pointer]) == 1  # no password
    capsysbinary.readouterr()
    monkeypatch.setenv("DEEPFETCH_PASSWORD", PASSWORD)
    assert main(["--local", str(tmp_path), "fetch", pointer]) == 0
    assert capsysbinary.readouterr().out == MEMBERS["small.txt"]


def test_cli_rejects_a_bad_key_spec_without_echoing_it(tmp_path, capsys):
    from deepfetch.cli import main

    assert main(["--local", str(tmp_path), "--key", "111111-222222", "fetch", "dfp1.x"]) == 1
    err = capsys.readouterr().err
    assert "KIND:VALUE" in err and "111111" not in err


def test_cli_keys_before_and_after_the_command_add_up():
    from deepfetch.cli import _parser, _secrets

    args = _parser().parse_args(["--key", "password:a", "ls", "s3://b/k", "--key", "password:b"])
    assert len(_secrets(args)["keys"]) == 2


async def test_pkware_strong_encryption_is_known_before_any_get():
    data = bytearray(zipfix.make([("a.txt", b"secret")]))
    for signature, flags_at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        i = data.index(signature) + flags_at
        struct.pack_into("<H", data, i, struct.unpack_from("<H", data, i)[0] | 0x41)  # encrypted, strong
    reader = reader_with(bytes(data))
    async with Client(reader) as client:
        scan = await client.scan("b", "a.zip")
        (record,) = [r async for r in scan]
        assert record.encrypted and record.strong
        pointer = scan.pointer(record)
        assert type(pointer).decode(str(pointer)).layers[0].strong
        gets = len(reader.gets())
        for password in (None, "pw"):
            with pytest.raises(EncryptedMember) as e:
                await client.fetch(pointer, password=password)
            assert not e.value.password_helps
        assert len(reader.gets()) == gets
        assert await client.fetch(pointer, raw=True) == b"secret"
