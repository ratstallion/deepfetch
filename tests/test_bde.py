"""BitLocker against three volumes Windows made (tests/fixtures/bde/make_bde.py).
bde.json is libbde's reading of them. When libbde-python is installed, synthetic
volumes (bdefix.py) are also read by both and compared byte for byte, which covers
every method, protector, sector size and layout the real volumes lack."""

import asyncio
import hashlib
import io
import json
import lzma
import random
import struct
import sys
import uuid
from pathlib import Path

import pytest

import bdefix
from bytesource import BytesSource
from deepfetch.images.bde import BdeContainer, VolumeKey, is_bde, read_info
from deepfetch.errors import EncryptedMember, InvalidArchive, MemberMismatch, WrongPassword
from deepfetch.filesystems.fat import FatContainer, scan_fat
from deepfetch.models import BdeLayer
from deepfetch.filesystems.ntfs import NtfsContainer, scan_ntfs
from deepfetch.source import read_all

FIXTURE = Path(__file__).parent / "fixtures" / "bde"
TRUTH = json.loads((FIXTURE / "bde.json").read_text())
_volumes: dict[str, bytes] = {}


def volume(name: str) -> bytes:
    if name not in _volumes:
        _volumes[name] = lzma.decompress((FIXTURE / f"{name}.vol.xz").read_bytes())
    return _volumes[name]


def layer(info) -> BdeLayer:
    return BdeLayer(volume=info.volume, size=info.size)


async def read(container: BdeContainer, lay: BdeLayer, start: int = 0, end: int | None = None) -> bytes:
    end = lay.size if end is None else end
    return b"".join([c async for c in container.open(lay).read(start, end)])


@pytest.mark.parametrize("name", list(TRUTH))
async def test_volumes_match_libbde(name):
    want = TRUTH[name]
    data = volume(name)
    assert hashlib.sha256(data).hexdigest() == want["volume_sha256"]
    assert is_bde(data[:512])
    info = await read_info(BytesSource(data))
    assert (info.volume, info.size, info.method) == (want["guid"], want["size"], want["method"])
    container = BdeContainer(BytesSource(data, chunk=1 << 20), (VolumeKey.password(want["password"]),))
    plain = await read(container, layer(info))
    pieces = [hashlib.sha256(plain[p : p + 65536]).hexdigest()[:16] for p in range(0, len(plain), 65536)]
    assert [p for p, (a, b) in enumerate(zip(pieces, want["pieces"])) if a != b] == []
    assert hashlib.sha256(plain).hexdigest() == want["sha256"]

    # The filesystem inside, read through the decrypted media.
    media = container.open(layer(info))
    ntfs = plain[3:11] == b"NTFS    "
    scan, fs = (scan_ntfs, NtfsContainer(media)) if ntfs else (scan_fat, FatContainer(media))
    files = [[r.path, r.size, hashlib.sha256(await read_all(fs.open(r.layer()), 0, r.size)).hexdigest()]
             async for r in scan(media) if r.kind == "file"]
    assert files == want["files"]


async def test_partial_reads():
    want = TRUTH["bdetogo"]
    data = volume("bdetogo")
    info = await read_info(BytesSource(data))
    container = BdeContainer(BytesSource(data), (VolumeKey.password(want["password"]),))
    full = await read(container, layer(info), 0, 6 << 20)  # the relocated header and past it
    rng = random.Random(5)
    for _ in range(100):
        a = rng.randrange(len(full))
        b = min(len(full), a + rng.randrange(1, 20000))
        assert await read(container, layer(info), a, b) == full[a:b]


async def test_locked_wrong_key_and_mismatch():
    data = volume("bde_aes128")
    info = await read_info(BytesSource(data))
    with pytest.raises(EncryptedMember, match="keys=") as e:
        await read(BdeContainer(BytesSource(data)), layer(info), 0, 1)
    assert (e.value.password_helps, e.value.extra) == (True, None)
    with pytest.raises(WrongPassword):
        await read(BdeContainer(BytesSource(data), (VolumeKey.password("nope"),)), layer(info), 0, 1)
    # A recovery password where the volume has no recovery protector, and an FVEK
    # that decrypts no filesystem.
    keys = (VolumeKey.recovery(bdefix.recovery_digits(random.Random(1))), VolumeKey.fvek(bytes(16)))
    with pytest.raises(WrongPassword):
        await read(BdeContainer(BytesSource(data), keys), layer(info), 0, 1)
    for bad in (BdeLayer(volume=str(uuid.UUID(int=1)), size=info.size), BdeLayer(volume=info.volume, size=512)):
        with pytest.raises(MemberMismatch):
            await read(BdeContainer(BytesSource(data)), bad, 0, 1)


def test_volume_keys():
    digits = bdefix.recovery_digits(random.Random(2))
    key = VolumeKey.recovery(digits)
    assert key == VolumeKey.recovery(digits.replace("-", "")) and key.kind == "recovery"
    assert repr(key) == "VolumeKey(recovery)" and digits[:6] not in repr(key)
    assert key.fingerprint() != VolumeKey.recovery(bdefix.recovery_digits(random.Random(3))).fingerprint()
    assert VolumeKey.password("a").fingerprint() != VolumeKey.fvek(b"a\0" * 8).fingerprint()
    groups = digits.split("-")
    for bad in (digits[:-1], digits + "1", "x" + digits[1:],
                "-".join(groups[:3] + [groups[3][:5] + str((int(groups[3][5]) + 1) % 10)] + groups[4:]),
                "-".join(groups[:7] + ["720907"])):  # 65537 * 11
        with pytest.raises(ValueError) as e:
            VolumeKey.recovery(bad)
        assert not any(c.isdigit() for c in str(e.value))
    with pytest.raises(ValueError):
        VolumeKey.startup_key(b"\0" * 100)
    with pytest.raises(ValueError):
        VolumeKey.fvek(bytes(20))


async def _clear(**kw) -> tuple[bdefix.Synth, BdeLayer]:
    s = bdefix.build(**kw)
    return s, layer(await read_info(BytesSource(s.image)))


async def test_raw_fvek():
    for method in (0x8000, 0x8003, 0x8005):
        s, lay = await _clear(method=method, protectors=())
        want_first = s.meta["first"]
        tweak = s.fvek[32:48] if method == 0x8000 else b""
        for key in {s.fvek, s.fvek[:16] + tweak if method == 0x8000 else s.fvek}:
            got = await read(BdeContainer(BytesSource(s.image), (VolumeKey.fvek(key),)), lay, 0, 512)
            assert got == want_first
        wrong = bytes(len(s.fvek))
        with pytest.raises(WrongPassword):
            await read(BdeContainer(BytesSource(s.image), (VolumeKey.fvek(wrong),)), lay, 0, 1)


async def test_without_cryptography(monkeypatch):
    s, lay = await _clear()
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers", None)
    with pytest.raises(EncryptedMember, match=r"deepfetch\[aes\]") as e:
        await read(BdeContainer(BytesSource(s.image)), lay, 0, 1)
    assert e.value.extra == "aes"


def _edit(image: bytes, edits) -> bytes:
    img = bytearray(image)
    for at, raw in edits:
        img[at : at + len(raw)] = raw
    return bytes(img)


async def test_hostile_metadata():
    s = bdefix.build()
    blocks, msize = s.meta["blocks"], struct.unpack_from("<I", s.image, s.meta["blocks"][0] + 64)[0]

    def every_block(at, raw):
        return [(b + at, raw) for b in blocks]

    cases = {
        "sector size": [(11, struct.pack("<H", 520))],
        "metadata offsets": [(176, struct.pack("<3Q", *[len(s.image)] * 3))],
        "entry size": every_block(64 + 48, struct.pack("<H", 4)),
        "entry overrun": every_block(64 + 48, struct.pack("<H", msize)),
        "header": every_block(64 + msize - 8, struct.pack("<Q", 1 << 40)),  # the areas entry's size
        "encrypted size": every_block(16, struct.pack("<Q", len(s.image) + 512)),
        "method": every_block(64 + 36, struct.pack("<I", 0x8006)),
        "boot sector count": [(32, struct.pack("<I", 1 << 31))],
    }
    for name, edits in cases.items():
        with pytest.raises(InvalidArchive):
            await read_info(BytesSource(_edit(s.image, edits)))
    # One bad block is passed over.
    await read_info(BytesSource(_edit(s.image, [(blocks[0], b"X")])))


async def test_hostile_encrypt_on_write():
    s = bdefix.build(used_space=True)
    m, desc = s.meta["maps"], s.meta["desc"]
    cases = {
        "descriptor crc": [(d + 40, b"\1") for d in desc],
        "map crc": [(m[1] + 20, b"\1")],
        "records crc": [(m[0] + r + 36, b"\xff") for r in (512, 1024)],
    }
    for name, edits in cases.items():
        with pytest.raises(InvalidArchive):
            await read_info(BytesSource(_edit(s.image, edits)))
    await read_info(BytesSource(_edit(s.image, [(desc[0] + 40, b"\1")])))  # the second copy stands in


# libbde, byte for byte

def _libbde(image: bytes, setup=None) -> bytes:
    pybde = pytest.importorskip("pybde")
    v = pybde.volume()
    if setup:  # before open: libbde reads a startup key file only then
        setup(v)
    v.open_file_object(io.BytesIO(image))
    assert v.unlock()
    return v.read_buffer_at_offset(v.get_size(), 0)


async def _same_as_libbde(s: bdefix.Synth, keys=(), setup=None) -> None:
    want = _libbde(s.image, setup)
    info = await read_info(BytesSource(s.image))
    assert info.size == len(want)
    got = await read(BdeContainer(BytesSource(s.image, chunk=1 << 20), keys), layer(info))
    assert [p for p in range(0, len(got), 512) if got[p : p + 512] != want[p : p + 512]] == []


@pytest.mark.parametrize("sector", [512, 4096])
@pytest.mark.parametrize("method", [0x8000, 0x8001, 0x8002, 0x8003, 0x8004, 0x8005])
async def test_methods_match_libbde(method, sector):
    await _same_as_libbde(bdefix.build(method, sector))


@pytest.mark.parametrize("kw", [dict(encrypted=3 << 20), dict(encrypted=(1 << 20) + 0x10000 + 4096),
                                dict(togo=True, method=0x8000), dict(areas=0), dict(areas=52),
                                dict(used_space=True), dict(used_space=True, encrypted=3 << 20),
                                dict(used_space=True, method=0x8002, sector=4096, size=8 << 20),
                                dict(used_space=True, method=0x8000, block=0x1000, rec_size=0x1000)],
                         ids=["partial", "partial header", "to go", "no areas entry", "long areas entry",
                              "used space", "used space partial", "used space 4096", "used space 4 KiB blocks"])
async def test_layouts_match_libbde(kw):
    await _same_as_libbde(bdefix.build(**{"method": 0x8004, **kw}))


async def test_protectors_match_libbde(tmp_path):
    s = bdefix.build(0x8003, protectors=("password", "recovery", "startup_key"))
    bek = tmp_path / "key.BEK"
    bek.write_bytes(s.secrets["startup_key"])
    await _same_as_libbde(s, (VolumeKey.password(s.secrets["password"]),),
                          lambda v: v.set_password(s.secrets["password"]))
    await _same_as_libbde(s, (VolumeKey.password("wrong"), VolumeKey.recovery(s.secrets["recovery"])),
                          lambda v: v.set_recovery_password(s.secrets["recovery"]))
    await _same_as_libbde(s, (VolumeKey.startup_key(s.secrets["startup_key"]),),
                          lambda v: v.read_startup_key(str(bek)))


async def test_raw_fvek_matches_libbde():
    s = bdefix.build(0x8001, protectors=())
    fvek, tweak = s.fvek[:32].decode(), s.fvek[32:].decode()
    await _same_as_libbde(s, (VolumeKey.fvek(s.fvek),), lambda v: v.set_keys(fvek, tweak))


# Through the Client: keys= on scan, walk and fetch.


def _disk(vol: bytes) -> bytes:
    """`vol` as partition 1 of an MBR disk, at sector 2048."""
    mbr = bytearray(512)
    mbr[446:462] = struct.pack("<B3sB3sII", 0, bytes(3), 0x07, bytes(3), 2048, len(vol) // 512)
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr) + bytes(2048 * 512 - 512) + vol


@pytest.fixture
def evidence(tmp_path):
    (tmp_path / "ev").mkdir()
    for name in TRUTH:
        (tmp_path / "ev" / f"{name}.vol").write_bytes(volume(name))
    (tmp_path / "ev" / "disk.raw").write_bytes(_disk(volume("bde_aes128")))
    return tmp_path


@pytest.mark.parametrize("name", list(TRUTH))
async def test_client_scans_and_fetches_with_keys(evidence, name):
    from deepfetch import Client
    from deepfetch.storage.local import LocalReader

    keys = [VolumeKey.password(TRUTH[name]["password"])]
    async with Client(LocalReader(evidence)) as c:
        scan = await c.scan("ev", f"{name}.vol", keys=keys)
        got = []
        async for r in scan:
            if r.kind == "file":
                p = scan.pointer(r)
                assert isinstance(p.layers[0], BdeLayer)
                assert TRUTH[name]["password"].encode() not in p.to_json()
                got.append([r.path, r.size, hashlib.sha256(await c.fetch(p, keys=keys)).hexdigest()])
        assert sorted(got) == sorted(TRUTH[name]["files"])


async def test_client_keeps_keys_out_of_reuse(evidence):
    from deepfetch import Client
    from deepfetch.storage.local import LocalReader

    async with Client(LocalReader(evidence)) as c:
        with pytest.raises(EncryptedMember):
            await c.scan("ev", "bde_aes128.vol")
        with pytest.raises(WrongPassword):
            await c.scan("ev", "bde_aes128.vol", keys=[VolumeKey.password("nope")])
        with pytest.raises(TypeError):
            await c.scan("ev", "bde_aes128.vol", keys=["KeRaMiCs"])
        scan = await c.scan("ev", "bde_aes128.vol", keys=[VolumeKey.password("KeRaMiCs")])
        p = [scan.pointer(r) async for r in scan if r.kind == "file" and r.size][0]
        with pytest.raises(EncryptedMember):  # the volume mounted with a key is not reused without it
            await c.fetch(p)


async def test_walk_lists_a_locked_volume_without_entering_it(evidence):
    from deepfetch import Client
    from deepfetch.storage.local import LocalReader

    async with Client(LocalReader(evidence)) as c:
        assert [p async for p, _, _ in c.walk("ev", "disk.raw")] == ["partition1"]
        keyed = [p async for p, _, _ in c.walk("ev", "disk.raw", keys=[VolumeKey.password("KeRaMiCs")])]
        files = {f"partition1/{f[0]}" for f in TRUTH["bde_aes128"]["files"]}
        assert files <= set(keyed)


# Fixes from the 1.3 adversarial review


def test_password_error_holds_no_password():
    with pytest.raises(ValueError) as e:
        VolumeKey.password("pw\ud800")
    assert type(e.value) is ValueError and e.value.__context__ is None


def _with_protectors(s: bdefix.Synth, n: int) -> bytes:
    """`s` with n more password protectors ahead of its own, each with its own salt."""
    junk = b"".join(bdefix.entry(2, 8, i.to_bytes(16, "little") + struct.pack("<QHH", 0, 0, 0x2000)
                                 + bdefix.entry(0, 3, struct.pack("<I", 0x1000) + i.to_bytes(16, "little"))
                                 + bdefix.entry(0, 5, bytes(72))) for i in range(n))
    img = bytearray(s.image)
    b0 = s.meta["blocks"][0]
    msize = struct.unpack_from("<I", img, b0 + 64)[0]
    meta = bytearray(img[b0 + 64 : b0 + 64 + 48] + junk + img[b0 + 112 : b0 + 64 + msize])
    struct.pack_into("<I", meta, 0, len(meta))
    struct.pack_into("<I", meta, 12, len(meta))
    for b in s.meta["blocks"]:
        img[b + 64 : b + 64 + len(meta)] = meta
    return bytes(img)


async def test_too_many_salts_raise_before_any_stretch(monkeypatch):
    from deepfetch.images import bde

    s, lay = await _clear(protectors=("password",))
    monkeypatch.setattr(bde, "_stretch", lambda *a: pytest.fail("stretched"))
    with pytest.raises(InvalidArchive, match="distinct salts"):
        await read(BdeContainer(BytesSource(_with_protectors(s, 8)), (VolumeKey.password("x"),)), lay, 0, 1)


async def test_a_cancelled_mount_leaves_its_stretch_to_the_next(monkeypatch):
    from deepfetch.images import bde

    s, lay = await _clear(protectors=("password",))
    real, runs = bde._stretch, []
    monkeypatch.setattr(bde, "_stretch", lambda *a: runs.append(1) or real(*a))
    monkeypatch.setattr(bde, "_stretches", {}, raising=False)
    c = BdeContainer(BytesSource(s.image), (VolumeKey.password(s.secrets["password"]),))
    first = asyncio.ensure_future(c.mount(lay))
    second = asyncio.ensure_future(c.mount(lay))
    while not runs:
        await asyncio.sleep(0.01)
    first.cancel()
    await second
    assert runs == [1]


async def test_encrypted_size_zero_is_fully_encrypted():
    s, lay = await _clear()
    zero = _edit(s.image, [(b + 16, bytes(8)) for b in s.meta["blocks"]])
    assert await read(BdeContainer(BytesSource(zero)), lay) == await read(BdeContainer(BytesSource(s.image)), lay)


async def test_unknown_parent_size_takes_the_encrypted_size():
    s = bdefix.build(encrypted=3 << 20)
    src = BytesSource(s.image)
    src.size = None
    assert (await read_info(src)).size == 3 << 20


def _newer_record(s: bdefix.Synth, m: int) -> int:
    recs = struct.unpack_from("<2I", s.image, m + 44)
    return max(recs, key=lambda r: struct.unpack_from("<Q", s.image, m + r + 20)[0])


async def test_damaged_newer_record_raises():
    s = bdefix.build(used_space=True)
    m = s.meta["maps"][0]
    with pytest.raises(InvalidArchive, match="damaged"):
        await read_info(BytesSource(_edit(s.image, [(m + _newer_record(s, m) + 32, b"\xff")])))


async def test_encrypt_on_write_area_over_the_boot_sector_raises():
    s = bdefix.build(used_space=True)
    m = s.meta["maps"][0]
    img = bytearray(s.image)
    struct.pack_into("<Q", img, m + 36, 0)  # map 0's log area at offset 0
    bm = bytearray(img[m : m + 512])
    bdefix.crc_at(bm, 56)
    img[m : m + 512] = bm
    with pytest.raises(InvalidArchive, match="overlaps"):
        await read_info(BytesSource(bytes(img)))


async def test_reads_join_plain_and_encrypted_blocks():
    s = bdefix.build(size=8 << 20, used_space=True, block=0x1000, rec_size=0x1000)
    lay = layer(await read_info(BytesSource(s.image)))
    src = BytesSource(s.image)
    c = BdeContainer(src)
    await read(c, lay, 0, 1)
    src.reads.clear()
    await read(c, lay)
    assert len(src.reads) < 20  # one per stretch between zero areas; each 4 KiB block was one


async def test_reads_are_at_most_8_mib():
    s, lay = await _clear(size=64 << 20)
    src = BytesSource(s.image)
    whole = await read(BdeContainer(src), lay)
    assert max(e - a for a, e in src.reads) <= 8 << 20
    assert whole[:512] == s.meta["first"]


def _aes_zip(name: str, data: bytes, password: bytes) -> bytes:
    """A zip of one member, stored and encrypted with WinZip AES-256 (AE-2)."""
    from array import array

    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt = bytes(range(16))
    keys = hashlib.pbkdf2_hmac("sha1", password, salt, 1000, 66)
    n = -(-len(data) // 16)
    counters = array("Q", bytes(16 * n))
    counters[0::2] = array("Q", range(1, n + 1))  # a little-endian counter from 1
    if sys.byteorder == "big":
        counters.byteswap()
    stream = Cipher(algorithms.AES(keys[:32]), modes.ECB()).encryptor().update(counters.tobytes())[: len(data)]
    enc = (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")
    mac = hmac.HMAC(keys[32:64], hashes.SHA1())
    mac.update(enc)
    body = salt + keys[64:] + enc + mac.finalize()[:10]
    fn, extra = name.encode(), struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", 3, 0)
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 51, 1, 99, 0, 0, 0, len(body), len(data), len(fn), len(extra))
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 51, 51, 1, 99, 0, 0, 0, len(body), len(data), len(fn),
                          len(extra), 0, 0, 0, 0, 0)
    head = local + fn + extra
    cd = central + fn + extra
    return head + body + cd + struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd), len(head) + len(body), 0)


async def test_client_needs_the_zip_password_for_a_volume_in_an_encrypted_zip(tmp_path):
    from deepfetch import Client
    from deepfetch.storage.local import LocalReader

    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "enc.zip").write_bytes(_aes_zip("bde.vol", volume("bde_aes128"), b"zip-secret"))
    keys = [VolumeKey.password("KeRaMiCs")]
    async with Client(LocalReader(tmp_path)) as c:
        scan = await c.scan("ev", "enc.zip")
        member = scan.pointer([r async for r in scan][0])
        inner = await c.scan_member(member, password="zip-secret", keys=keys)
        p = [inner.pointer(r) async for r in inner if r.kind == "file" and r.size][0]
        assert await c.fetch(p, password="zip-secret", keys=keys)
        with pytest.raises(EncryptedMember):
            await c.fetch(p, keys=keys)


async def test_client_scans_a_volume_in_gzip(tmp_path):
    import gzip

    from deepfetch import Client
    from deepfetch.storage.local import LocalReader

    (tmp_path / "ev").mkdir()
    (tmp_path / "ev" / "bde.vol.gz").write_bytes(gzip.compress(volume("bde_aes128"), compresslevel=1))
    keys = [VolumeKey.password("KeRaMiCs")]
    async with Client(LocalReader(tmp_path)) as c:
        scan = await c.scan("ev", "bde.vol.gz")
        inner = await c.scan_member(scan.pointer([r async for r in scan][0]), keys=keys)
        got = sorted([[r.path, r.size] async for r in inner if r.kind == "file"])
    assert got == sorted([f[0], f[1]] for f in TRUTH["bde_aes128"]["files"])


async def test_stored_aes_image_reopens_in_a_fresh_worker():
    from deepfetch import Client
    from memory import MemoryReader
    from test_e01_fs import segment, truth

    reader = MemoryReader()
    reader.put(_aes_zip("inner.E01", segment("fat.E01"), b"test"))
    async with Client(reader) as client:
        image, = [e async for e in client.manifest("b", "a.zip", password="test")]
        files = [e async for e in client.manifest(image.pointer, password="test")]
    entry = files[0]
    async with Client(reader) as worker:
        data = await worker.fetch(entry.pointer, password="test")
        assert hashlib.sha256(data).hexdigest() == truth("fat")[entry.path]
