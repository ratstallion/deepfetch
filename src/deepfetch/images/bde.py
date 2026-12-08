"""BitLocker: the decrypted bytes of a BitLocker volume.

Microsoft documents the policy, not the layout. The layout here follows the
libbde format document by Joachim Metz, and the read rules follow libbde's
behaviour, which the tests check against libbde itself.

A volume holds three copies of its FVE metadata. The metadata lists key
protectors: each wraps the volume master key (VMK) with AES-CCM under a key the
caller derives from a recovery password, a password or a startup key file, or
under a clear key stored on a suspended volume. The VMK unwraps the full volume
encryption key (FVEK), which decrypts the sectors. A raw FVEK skips the
protectors.

The plaintext volume is not the partition decrypted sector by sector:
- its first sectors are stored encrypted at the volume header offset, keyed by
  that stored offset;
- the metadata blocks (64 KiB each), that stored header copy and the
  Encrypt-on-Write structures (each rounded up to 4 KiB) read as zeros;
- bytes at or past the encrypted size are plaintext, on a partly converted volume;
- on a volume that encrypts used space only, the Encrypt-on-Write bitmaps mark
  which relocation blocks are encrypted, and the rest are plaintext.

Decryption needs `cryptography` (`deepfetch[aes]`). The Elephant diffuser of the
Windows Vista and 7 methods is pure Python.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import struct
import sys
import threading
import uuid
import zlib
from array import array
from dataclasses import dataclass
from typing import AsyncIterator, NamedTuple

from ..errors import EncryptedMember, InvalidArchive, MemberMismatch, WrongPassword
from ..models import BdeLayer, Seek
from ..source import read_exact
from ..storage.base import ByteSource

SIGNATURE = b"-FVE-FS-"
TOGO_SIGNATURE = b"MSWIN4.1"
BDE_ID = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le
USED_SPACE_ID = uuid.UUID("92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8").bytes_le

METHODS = {0x8000: "AES-128-CBC + Elephant diffuser", 0x8001: "AES-256-CBC + Elephant diffuser",
           0x8002: "AES-128-CBC", 0x8003: "AES-256-CBC", 0x8004: "AES-128-XTS", 0x8005: "AES-256-XTS"}
_AES_BYTES = {0x8000: 16, 0x8001: 32, 0x8002: 16, 0x8003: 32, 0x8004: 32, 0x8005: 64}  # key bytes the cipher uses

# Key protector types, in the VMK entry
_CLEAR, _STARTUP, _RECOVERY, _PASSWORD = 0x0000, 0x0200, 0x0800, 0x2000
_KINDS = {"startup_key": _STARTUP, "recovery": _RECOVERY, "password": _PASSWORD}

# Metadata entry and value types
_ENTRY_VMK, _ENTRY_FVEK, _ENTRY_AREAS = 0x0002, 0x0003, 0x000F
_VALUE_KEY, _VALUE_STRETCH, _VALUE_CCM, _VALUE_VMK, _VALUE_EXTERNAL, _VALUE_AREAS = 1, 3, 5, 8, 9, 0xF

_METADATA_SPAN = 0x10000  # each metadata block reads as this many zeros
_PAGE = 0x1000  # libbde reads each Encrypt-on-Write structure as zeros up to a multiple of this
_MAX_METADATA = _METADATA_SPAN - 64
_MAX_HEADER = 64 << 20  # a stored header copy larger than this is not BitLocker's
_MAX_RECORD = 64 << 10  # an Encrypt-on-Write record this long maps 1 TiB in 2 MiB blocks
_STRETCH_ROUNDS = 0x100000
_MAX_SALTS = 8  # a key kind with more distinct salts than this is hostile: each costs about 0.9 s
_RUN = 8 << 20  # largest parent read
_ZEROS = bytes(1 << 20)
_THREAD_AT = 64 << 10  # decrypt runs this long in a worker thread
_FS_SIGNATURES = ((3, b"NTFS    "), (3, b"EXFAT   "), (3, b"ReFS\0\0\0\0"), (54, b"FAT12   "), (54, b"FAT16   "),
                  (82, b"FAT32   "))


class _Entry(NamedTuple):
    type: int
    value: int
    data: bytes


def _entries(buf: bytes, start: int, end: int, what: str) -> list[_Entry]:
    """The FVE metadata entries in buf[start:end]. Each entry's size counts its
    8-byte header, so a size under 8 or past `end` is refused."""
    out = []
    i = start
    while i + 8 <= end:
        size, etype, vtype = struct.unpack_from("<3H", buf, i)
        if size == 0 and not any(buf[i:end]):
            break  # zero padding after the last entry
        if size < 8 or i + size > end:
            raise InvalidArchive(f"BitLocker {what} has an entry of size {size} at offset {i - start}")
        out.append(_Entry(etype, vtype, bytes(buf[i + 8 : i + size])))
        i += size
    return out


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(raw)))


# Keys


@dataclass(frozen=True, repr=False)
class VolumeKey:
    """A key that unlocks a BitLocker volume. `kind` is "recovery", "startup_key",
    "password" or "fvek". repr() and error messages never show the secret."""

    kind: str
    _secret: bytes

    def __repr__(self) -> str:
        return f"VolumeKey({self.kind})"

    @classmethod
    def recovery(cls, digits: str) -> VolumeKey:
        """A recovery password: 48 digits in 8 groups of 6, dashes optional. Each
        group is 11 times a 16-bit value and ends in a check digit."""
        s = digits.strip().replace("-", "")
        if len(s) != 48 or not s.isascii() or not s.isdigit():
            raise ValueError("a recovery password is eight groups of six digits")
        key = bytearray()
        for g in range(8):
            d = [int(c) for c in s[6 * g : 6 * g + 6]]
            n = int(s[6 * g : 6 * g + 6])
            if n % 11 or n // 11 >= 0x10000 or (d[0] - d[1] + d[2] - d[3] + d[4]) % 11 != d[5]:
                raise ValueError("a recovery password group fails its check; the password is mistyped")
            key += (n // 11).to_bytes(2, "little")
        return cls("recovery", bytes(key))

    @classmethod
    def startup_key(cls, bek: bytes) -> VolumeKey:
        """The contents of a startup key (.BEK) file: a metadata header, then an
        external key entry that holds the 32-byte key."""
        bek = bytes(bek)
        if len(bek) < 48:
            raise ValueError("a startup key file is at least 48 bytes")
        size, version, header = struct.unpack_from("<3I", bek, 0)
        if version != 1 or header != 48 or not 48 <= size <= len(bek):
            raise ValueError("not a BitLocker startup key file")
        try:
            for e in _entries(bek, 48, size, "startup key file"):
                if e.value == _VALUE_EXTERNAL and len(e.data) >= 24:
                    for p in _entries(e.data, 24, len(e.data), "startup key file"):
                        if p.value == _VALUE_KEY and len(p.data) == 36:
                            return cls("startup_key", p.data[4:])
        except InvalidArchive:
            pass
        raise ValueError("the startup key file holds no 256-bit external key")

    @classmethod
    def password(cls, password: str) -> VolumeKey:
        try:
            return cls("password", password.encode("utf-16-le"))
        except UnicodeEncodeError:
            pass  # raised below, outside the handler, so the error holds no reference to the password
        raise ValueError("password is not valid Unicode")

    @classmethod
    def fvek(cls, key: bytes) -> VolumeKey:
        """A raw FVEK. For the diffuser methods the tweak key follows it: 32 bytes
        for AES-128 (or the 64-byte stored layout) and 64 for AES-256."""
        key = bytes(key)
        if len(key) not in (16, 32, 64):
            raise ValueError("an FVEK is 16, 32 or 64 bytes")
        return cls("fvek", key)

    def fingerprint(self) -> bytes:
        """SHA-256 over the kind and the secret, for a mount cache key."""
        return hashlib.sha256(self.kind.encode() + b"\0" + self._secret).digest()


def _stretch(initial: bytes, salt: bytes) -> bytes:
    """BitLocker's key stretch: 1,048,576 SHA-256 rounds over (last digest,
    initial digest, salt, round counter)."""
    buf = bytearray(88)
    buf[32:64] = initial
    buf[64:80] = salt
    view = memoryview(buf)
    sha = hashlib.sha256
    for i in range(_STRETCH_ROUNDS):
        buf[80:88] = i.to_bytes(8, "little")
        buf[:32] = sha(view).digest()
    return bytes(buf[:32])


_stretches: dict[tuple[bytes, bytes], concurrent.futures.Future] = {}
_stretches_lock = threading.Lock()
_stretch_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="deepfetch-bde")


def _stretch_future(initial: bytes, salt: bytes) -> concurrent.futures.Future:
    """_stretch running in a worker thread, cached for the process (the last 32
    inputs), so callers with one input share one run."""
    with _stretches_lock:
        future = _stretches.pop((initial, salt), None)
        if future is None or (future.done() and future.exception() is not None):
            future = _stretch_pool.submit(_stretch, initial, salt)
        _stretches[initial, salt] = future  # most recent last
        while len(_stretches) > 32:
            del _stretches[next(iter(_stretches))]
    return future


async def _stretched(initial: bytes, salt: bytes) -> bytes:
    """The stretch of `initial` and `salt`. A cancelled caller leaves the run going for the next."""
    return await asyncio.shield(asyncio.wrap_future(_stretch_future(initial, salt)))


def _initial(key: VolumeKey) -> bytes:
    """The digest a recovery password or password stretches from."""
    once = hashlib.sha256(key._secret).digest()
    return once if key.kind == "recovery" else hashlib.sha256(once).digest()


def _require_cryptography() -> None:
    try:
        import cryptography.hazmat.primitives.ciphers  # noqa: F401
    except ImportError:
        raise EncryptedMember("decrypting a BitLocker volume needs the cryptography package; "
                              "install deepfetch[aes]", extra="aes") from None


def _unbox(key: bytes, data: bytes) -> bytes | None:
    """The key inside an AES-CCM encrypted key (value type 5), or None when the
    tag does not verify. The plaintext is itself a key entry: size, type, value
    type 1, version, method, then the key."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    if len(data) < 28 + 12 or len(key) != 32:
        return None
    try:
        plain = AESCCM(key, tag_length=16).decrypt(data[:12], data[28:] + data[12:28], None)
    except InvalidTag:
        return None
    size, _, vtype = struct.unpack_from("<3H", plain, 0)
    if vtype != _VALUE_KEY or not 12 <= size <= len(plain):
        raise InvalidArchive("BitLocker AES-CCM key decrypts to something other than a key")
    return plain[12:size]


# Metadata


class BdeInfo(NamedTuple):
    """What the FVE metadata says about a volume, with no key."""

    volume: str  # the volume GUID
    size: int  # the decrypted volume size
    method: int  # 0x8000 to 0x8005, see METHODS


@dataclass
class _Eow:
    """The Encrypt-on-Write state of a used-space-only volume. `maps` holds, per
    region, (offset, size, bitmap): a set bit marks an encrypted relocation block."""

    block: int
    maps: list[tuple[int, int, bytes]]
    zeros: list[tuple[int, int]]


@dataclass
class _Volume:
    info: BdeInfo
    sector: int
    encrypted: int  # bytes below this offset are encrypted
    header_at: int  # stored offset of the first `header` plaintext bytes
    header: int
    entries: list[_Entry]
    zeros: list[tuple[int, int]]  # sorted (start, end) ranges that read as zeros
    eow: _Eow | None


def is_bde(boot: bytes) -> bool:
    """Whether `boot` (the first 512 bytes of a volume) starts a Windows 7 or later,
    To Go or used-space-only BitLocker volume."""
    if len(boot) < 512:
        return False
    if boot[3:11] == SIGNATURE:
        return boot[160:176] in (BDE_ID, USED_SPACE_ID)
    return boot[3:11] == TOGO_SIGNATURE and boot[424:440] == BDE_ID


async def read_info(parent: ByteSource) -> BdeInfo:
    """The volume GUID, decrypted size and method from the FVE metadata."""
    return (await _read_volume(parent)).info


async def _read_volume(parent: ByteSource) -> _Volume:
    boot = await read_exact(parent, 0, 512, "BitLocker boot sector")
    if not is_bde(boot):
        raise InvalidArchive("not a Windows 7 or later BitLocker volume")
    togo = boot[3:11] == TOGO_SIGNATURE
    sector = int.from_bytes(boot[11:13], "little")
    if sector not in (512, 1024, 2048, 4096):
        raise InvalidArchive(f"BitLocker volume has {sector} bytes per sector")
    # libbde takes the size from the boot sector's sector count, else from the NTFS
    # boot sector inside, which needs the key. The partition size stands in for that,
    # or the encrypted size when the partition size is unknown, as in gzip.
    count = int.from_bytes(boot[19:21], "little") or int.from_bytes(boot[32:36], "little")
    size = count * sector if count else None if parent.size is None else parent.size - parent.size % sector
    if size is not None and not _METADATA_SPAN < size <= (parent.size or size):
        raise InvalidArchive(f"BitLocker volume of {size} bytes does not fit its {parent.size}-byte partition")
    offsets = struct.unpack_from("<3Q", boot, 440 if togo else 176)
    errors = []
    for at in offsets:
        try:
            vol = await _read_block(parent, at, sector, offsets, size)
            break
        except InvalidArchive as e:
            errors.append(str(e))
    else:
        raise InvalidArchive("no valid BitLocker metadata block: " + "; ".join(errors))
    if not togo and boot[160:176] == USED_SPACE_ID:
        vol.eow = await _read_eow(parent, boot, vol)
        vol.zeros += vol.eow.zeros
    vol.zeros = _merge(vol.zeros)
    return vol


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Sorted ranges with the ones that overlap or touch joined."""
    out: list[tuple[int, int]] = []
    for s, e in sorted(ranges):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


async def _read_block(parent: ByteSource, at: int, sector: int, offsets: tuple[int, ...], size: int | None) -> _Volume:
    """One FVE metadata block: a 64-byte block header, a 48-byte metadata header,
    then the metadata entries. A `size` of None takes the volume size from the
    encrypted size."""
    if at % sector or not 0 < at <= (size or at + _METADATA_SPAN) - _METADATA_SPAN:
        raise InvalidArchive(f"metadata block offset {at} is outside the volume")
    head = await read_exact(parent, at, at + 112, "BitLocker metadata block")
    if head[:8] != SIGNATURE or int.from_bytes(head[10:12], "little") != 2:
        raise InvalidArchive(f"metadata block at {at} has a bad signature or version")
    encrypted, header_sectors = struct.unpack_from("<Q4xI", head, 16)
    if size is None:
        size = encrypted - encrypted % sector
        if not _METADATA_SPAN < size or at > size - _METADATA_SPAN:
            raise InvalidArchive(f"BitLocker volume of unknown size has an encrypted size of {encrypted} bytes")
    encrypted = encrypted or size  # libbde reads 0 as fully encrypted
    blocks = struct.unpack_from("<3Q", head, 32)
    header_at = int.from_bytes(head[56:64], "little")
    msize, mversion, mheader = struct.unpack_from("<3I", head, 64)
    if mversion != 1 or mheader != 48 or not 48 <= msize <= _MAX_METADATA:
        raise InvalidArchive(f"metadata block at {at} has a bad metadata header")
    if blocks != offsets:
        raise InvalidArchive(f"metadata block at {at} names other block offsets than the boot sector")
    guid = _guid(head[80:96])
    method = int.from_bytes(head[100:104], "little") & 0xFFFF
    if method not in METHODS:
        raise InvalidArchive(f"BitLocker encryption method {method:#x} is not one deepfetch reads")
    meta = await read_exact(parent, at + 64, at + 64 + msize, "BitLocker metadata")
    entries = _entries(meta, 48, msize, "metadata")
    header = header_sectors * sector
    for e in entries:
        if e.type == _ENTRY_AREAS and e.value == _VALUE_AREAS and len(e.data) >= 16:
            header_at, header = struct.unpack_from("<2Q", e.data, 0)
    if encrypted > size or encrypted % sector or not 0 < header <= _MAX_HEADER or header % sector or (
            header_at % sector or header_at + header > size):
        raise InvalidArchive(f"metadata block at {at} has a bad encrypted size or volume header")
    zeros = sorted([(b, b + _METADATA_SPAN) for b in offsets] + [(header_at, header_at + header)])
    return _Volume(BdeInfo(guid, size, method), sector, encrypted, header_at, header, entries, zeros, None)


async def _read_eow(parent: ByteSource, boot: bytes, vol: _Volume) -> _Eow:
    """The Encrypt-on-Write descriptor (either copy that passes its CRC-32), its
    block maps and, per map, the record with the highest sequence number. A
    record with its signature and a bad CRC-32 raises: libbde ignores the CRC, so
    skipping the record would read another bitmap than libbde does."""
    size = vol.info.size
    desc, errors = None, []
    for at in struct.unpack_from("<2Q", boot, 200):
        if at % vol.sector or not 0 < at <= size - vol.sector:
            errors.append(f"descriptor offset {at} is outside the volume")
            continue
        d = await read_exact(parent, at, at + vol.sector, "BitLocker Encrypt-on-Write descriptor")
        total = int.from_bytes(d[10:12], "little")
        if d[:8] != b"FVE-EOW\0" or int.from_bytes(d[8:10], "little") != 56 or not 56 <= total <= vol.sector or (
                _crc(d[:total], 36) != int.from_bytes(d[36:40], "little")):
            errors.append(f"descriptor at {at} is bad")
            continue
        desc = (at, d)
        break
    if desc is None:
        raise InvalidArchive("no valid BitLocker Encrypt-on-Write descriptor: " + "; ".join(errors))
    at, d = desc
    _, _, block, log_size, _, count = struct.unpack_from("<6I", d, 12)
    if block < vol.sector or block & (block - 1) or block > 1 << 30 or 56 + 8 * count > int.from_bytes(
            d[10:12], "little") or not 0 < log_size <= size:
        raise InvalidArchive("BitLocker Encrypt-on-Write descriptor has bad sizes")
    page = -(-int.from_bytes(d[10:12], "little") // _PAGE) * _PAGE
    zeros = [(o, o + page) for o in struct.unpack_from("<2Q", boot, 200)]
    maps = []
    for k in range(count):
        m_at = int.from_bytes(d[56 + 8 * k : 64 + 8 * k], "little")
        if m_at % vol.sector or not 0 < m_at <= size - vol.sector:
            raise InvalidArchive(f"BitLocker block map offset {m_at} is outside the volume")
        m = await read_exact(parent, m_at, m_at + vol.sector, "BitLocker block map")
        if m[:10] != b"FVE-EOWBM\0" or _crc(m, 56) != int.from_bytes(m[56:60], "little"):
            raise InvalidArchive(f"BitLocker block map at {m_at} is bad")
        msize, _, r_off, r_size, log_at, rec1, rec2, rec_size = struct.unpack_from("<IIQQQIII", m, 12)
        if r_off % vol.sector or r_size % vol.sector or r_off + r_size > size or not 36 < rec_size <= _MAX_RECORD or (
                log_at % vol.sector or log_at + log_size > size) or max(rec1, rec2) + rec_size > msize or (
                m_at + msize > size):
            raise InvalidArchive(f"BitLocker block map at {m_at} has bad sizes")
        need = -(-r_size // block)  # bits of the bitmap the region uses
        best = None
        for r in (rec1, rec2):
            rec = await read_exact(parent, m_at + r, m_at + r + rec_size, "BitLocker block map record")
            bits, seq = struct.unpack_from("<IQ", rec, 16)
            if rec[:10] != b"FVE-EOWBR\0":
                continue
            if _crc(rec, 32) != int.from_bytes(rec[32:36], "little") or 36 + -(-bits // 8) > rec_size:
                raise InvalidArchive(f"BitLocker block map record at {m_at + r} is damaged")
            if best is not None and seq == best[0]:
                raise InvalidArchive(f"BitLocker block map at {m_at} has two records with one sequence number")
            if best is None or seq > best[0]:
                best = (seq, bits, rec[36 : 36 + -(-need // 8)])
        if best is None:
            raise InvalidArchive(f"BitLocker block map at {m_at} has no valid record")
        if need > best[1]:
            raise InvalidArchive(f"BitLocker block map at {m_at} covers more than its bitmap")
        maps.append((r_off, r_size, best[2]))
        zeros += [(m_at, m_at + -(-msize // _PAGE) * _PAGE), (log_at, log_at + -(-log_size // _PAGE) * _PAGE)]
    maps.sort()
    for (o1, s1, _), (o2, _, _) in zip(maps, maps[1:]):
        if o2 < o1 + s1:
            raise InvalidArchive("BitLocker block maps overlap")
    keep = [(0, vol.sector), (vol.header_at, vol.header_at + vol.header)] + [
        (b, b + _METADATA_SPAN) for b in struct.unpack_from("<3Q", boot, 176)]
    for s, e in zeros:
        if any(s < ke and ks < e for ks, ke in keep):
            raise InvalidArchive(f"BitLocker Encrypt-on-Write area at {s} overlaps the boot sector, the volume "
                                 "header or a metadata block")
    return _Eow(block, maps, zeros)


def _crc(data: bytes, at: int) -> int:
    """CRC-32 of `data` with its 4-byte checksum at `at` read as zeros."""
    return zlib.crc32(data[at + 4 :], zlib.crc32(bytes(4), zlib.crc32(data[:at])))


# Sector decryption


def _le_blocks(first: int, n: int, step: int, top: int = 0) -> bytes:
    """n 16-byte little-endian blocks: first, first + step, ..., with byte 15 set to `top`."""
    blocks = array("Q", bytes(16 * n))
    blocks[0::2] = array("Q", range(first, first + n * step, step))
    if top:
        blocks[1::2] = array("Q", [top << 56]) * n
    if sys.byteorder == "big":
        blocks.byteswap()
    return blocks.tobytes()


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


_ROT_A = (9, 0, 13, 0)
_ROT_B = (0, 10, 0, 25)


def _undiffuse(data: bytes, sector_keys: bytes, sector: int) -> bytes:
    """Elephant diffuser B then A decrypt, then XOR with each sector's 32-byte key.

    Each diffuser step updates one 32-bit word of a sector from two others, in
    order, so a sector is sequential. Sectors are independent, so word i of every
    sector sits in one big integer, a 64-bit lane per sector, and each step runs
    on all sectors at once. A lane holds a 32-bit word: a sum carries into the
    lane's top half and a rotation spills into the next lane's top half, and the
    mask clears both."""
    n, w = len(data) // sector, sector // 4
    words = array("I", data)
    keys = array("I", sector_keys)
    if sys.byteorder == "big":
        words.byteswap()
        keys.byteswap()

    def lanes(a: array) -> int:
        return int.from_bytes(array("Q", a).tobytes(), sys.byteorder)

    mask = lanes(array("I", [0xFFFFFFFF]) * n)
    c = [lanes(words[i::w]) for i in range(w)]
    for _ in range(3):  # diffuser B
        for i in range(w):
            x, r = c[(i + 5) % w], _ROT_B[i % 4]
            if r:
                x = (x << r | x >> (32 - r)) & mask
            c[i] = (c[i] + (c[(i + 2) % w] ^ x)) & mask
    for _ in range(5):  # diffuser A
        for i in range(w):
            x, r = c[i - 5], _ROT_A[i % 4]
            if r:
                x = (x << r | x >> (32 - r)) & mask
            c[i] = (c[i] + (c[i - 2] ^ x)) & mask
    k = [lanes(keys[j::8]) for j in range(8)]
    out = array("I", bytes(len(data)))
    for i in range(w):
        q = array("Q")
        q.frombytes((c[i] ^ k[i % 8]).to_bytes(8 * n, sys.byteorder))
        out[i::w] = array("I", q)
    if sys.byteorder == "big":
        out.byteswap()
    return out.tobytes()


class _Cipher:
    """Decrypts whole sectors with an FVEK. Each sector's key is its byte offset on
    the stored volume."""

    def __init__(self, method: int, fvek: bytes, tweak: bytes, sector: int):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self.method, self.sector = method, sector
        self._aes = algorithms.AES(fvek)
        self._ecb = None if method >= 0x8004 else Cipher(self._aes, modes.ECB())
        self._tweak = Cipher(algorithms.AES(tweak), modes.ECB()) if tweak else None
        self._modes = modes

    def decrypt(self, data: bytes, offset: int) -> bytes:
        """Plaintext of `data`, whole sectors stored at `offset`."""
        from cryptography.hazmat.primitives.ciphers import Cipher

        n, s = len(data) // self.sector, self.sector
        aes, view = self._aes, memoryview(data)
        if self.method >= 0x8004:  # XTS: the tweak is the sector number
            xts, first = self._modes.XTS, offset // s
            return b"".join(Cipher(aes, xts((first + k).to_bytes(16, "little"))).decryptor().update(
                view[k * s : k * s + s]) for k in range(n))
        ivs = self._ecb.encryptor().update(_le_blocks(offset, n, s))
        if s > 512:  # one CBC decryptor per sector
            cbc = self._modes.CBC
            plain = b"".join(Cipher(aes, cbc(ivs[16 * k : 16 * k + 16])).decryptor().update(view[k * s : k * s + s])
                             for k in range(n))
        else:
            # A decryptor per 512-byte sector costs more than the AES. Instead decrypt
            # every block with ECB in one call, then XOR each with the ciphertext block
            # before it, or with the IV at a sector's first block.
            prev = b"".join(p for k in range(n) for p in (ivs[16 * k : 16 * k + 16], data[k * s : k * s + s - 16]))
            plain = _xor(self._ecb.decryptor().update(data), prev)
        if self._tweak is None:
            return plain
        enc = self._tweak.encryptor()
        low, high = enc.update(_le_blocks(offset, n, s)), enc.update(_le_blocks(offset, n, s, 0x80))
        keys = b"".join(p for k in range(n) for p in (low[16 * k : 16 * k + 16], high[16 * k : 16 * k + 16]))
        return _undiffuse(plain, keys, s)


def _split_fvek(method: int, key: bytes, raw: bool) -> tuple[bytes, bytes] | None:
    """(FVEK, tweak key) for `method`, or None when `key` has the wrong length. A
    stored FVEK of a diffuser method is 64 bytes with the tweak key at byte 32; a
    raw one may also be the two keys back to back."""
    n = _AES_BYTES[method]
    if method <= 0x8001:
        if len(key) == 64:
            return key[:n], key[32 : 32 + n]
        return (key[:n], key[n:]) if raw and len(key) == 2 * n else None
    if raw:
        return (key, b"") if len(key) == n else None
    return (key[:n], b"") if len(key) >= n else None


# Mount


class BdeContainer:
    """A BitLocker volume (ADR 0007). The first read of its media reads the
    metadata and opens the FVEK with `keys`, once."""

    def __init__(self, parent: ByteSource, keys: tuple[VolumeKey, ...] = ()):
        self._parent, self._keys = parent, tuple(keys)
        self._vol: _Volume | None = None
        self._cipher: _Cipher | None = None
        self._lock = asyncio.Lock()
        self.nbytes = 0

    async def mount(self, layer: BdeLayer) -> tuple[_Volume, _Cipher]:
        async with self._lock:
            if self._vol is None:
                vol = await _read_volume(self._parent)
                self._check(vol, layer)
                self._cipher = await self._unlock(vol)
                self._vol = vol
                self.nbytes = 4096 + sum(len(b) for _, _, b in vol.eow.maps) if vol.eow else 4096
            self._check(self._vol, layer)
            return self._vol, self._cipher

    @staticmethod
    def _check(vol: _Volume, layer: BdeLayer) -> None:
        if vol.info.volume != layer.volume or vol.info.size != layer.size:
            raise MemberMismatch(f"BitLocker volume {vol.info.volume} of {vol.info.size} bytes, "
                                 f"the Layer says {layer.volume} of {layer.size}")

    async def _unlock(self, vol: _Volume) -> _Cipher:
        _require_cryptography()
        vmks = [(int.from_bytes(e.data[26:28], "little"), _entries(e.data, 28, len(e.data), "VMK"))
                for e in vol.entries if e.type == _ENTRY_VMK and e.value == _VALUE_VMK and len(e.data) >= 28]
        for prot, props in vmks:
            if prot == _CLEAR:
                key = next((p.data[4:] for p in props if p.value == _VALUE_KEY), b"")
                vmk = self._open(props, key)
                if vmk is not None:
                    return self._fvek(vol, vmk)
        for key in self._keys:
            if key.kind == "fvek":
                cipher = await self._try_raw(vol, key)
                if cipher is not None:
                    return cipher
                continue
            mine = [props for prot, props in vmks if prot == _KINDS[key.kind]]
            if key.kind != "startup_key":
                salts = {p.data[4:20] for props in mine for p in props if p.value == _VALUE_STRETCH and len(p.data) >= 20}
                if len(salts) > _MAX_SALTS:
                    raise InvalidArchive(f"BitLocker volume {vol.info.volume} has {len(salts)} {key.kind} protectors "
                                         f"with distinct salts; deepfetch tries at most {_MAX_SALTS}")
            for props in mine:
                secret = key._secret
                if key.kind != "startup_key":
                    salt = next((p.data[4:20] for p in props if p.value == _VALUE_STRETCH and len(p.data) >= 20), None)
                    if salt is None:
                        continue
                    secret = await _stretched(_initial(key), salt)
                vmk = self._open(props, secret)
                if vmk is not None:
                    return self._fvek(vol, vmk)
        if not self._keys:
            raise EncryptedMember(f"BitLocker volume {vol.info.volume} is locked; pass keys= to unlock it")
        raise WrongPassword(f"none of the {len(self._keys)} keys unlocks BitLocker volume {vol.info.volume}")

    @staticmethod
    def _open(props: list[_Entry], key: bytes) -> bytes | None:
        """The VMK from a protector's AES-CCM entry under `key`, or None."""
        for p in props:
            if p.value == _VALUE_CCM:
                vmk = _unbox(key, p.data)
                if vmk is not None:
                    if len(vmk) != 32:
                        raise InvalidArchive("BitLocker VMK is not 32 bytes")
                    return vmk
        return None

    @staticmethod
    def _fvek(vol: _Volume, vmk: bytes) -> _Cipher:
        for e in vol.entries:
            if e.type == _ENTRY_FVEK and e.value == _VALUE_CCM:
                key = _unbox(vmk, e.data)
                if key is None:
                    raise InvalidArchive("BitLocker FVEK does not verify under the VMK")
                keys = _split_fvek(vol.info.method, key, raw=False)
                if keys is None:
                    raise InvalidArchive(f"BitLocker FVEK of {len(key)} bytes does not fit method {vol.info.method:#x}")
                return _Cipher(vol.info.method, *keys, vol.sector)
        raise InvalidArchive("BitLocker metadata has no FVEK")

    async def _try_raw(self, vol: _Volume, key: VolumeKey) -> _Cipher | None:
        """A raw FVEK has no tag: accept it when the first sector decrypts to a
        filesystem boot sector."""
        keys = _split_fvek(vol.info.method, key._secret, raw=True)
        if keys is None:
            return None
        cipher = _Cipher(vol.info.method, *keys, vol.sector)
        kind, at, _ = _resolve(vol, 0)
        if kind != _CIPHER:
            return None
        first = cipher.decrypt(await read_exact(self._parent, at, at + vol.sector, "BitLocker volume"), at)
        return cipher if any(first[o : o + len(sig)] == sig for o, sig in _FS_SIGNATURES) else None

    def open(self, layer: BdeLayer) -> BdeMedia:
        return BdeMedia(self, layer)

    def open_stored(self, layer: BdeLayer) -> BdeMedia:
        return self.open(layer)


_ZERO, _PLAIN, _CIPHER = 0, 1, 2


def _resolve(vol: _Volume, pos: int) -> tuple[int, int, int]:
    """Where plaintext byte `pos` comes from: (kind, stored offset, run length).
    The run ends where the rule changes. The first `header` bytes are stored at
    `header_at`, and the stored offset decides whether a byte is encrypted."""
    run = vol.info.size - pos
    for s, e in vol.zeros:
        if s <= pos < e:
            return _ZERO, pos, min(e - pos, run)
        if pos < s:
            run = min(run, s - pos)
            break
    at = pos
    if pos < vol.header:
        at, run = vol.header_at + pos, min(run, vol.header - pos)
    if at >= vol.encrypted:
        return _PLAIN, at, run
    run = min(run, vol.encrypted - at)
    if vol.eow is not None:
        for off, size, bitmap in vol.eow.maps:
            if off <= at < off + size:
                b = (at - off) // vol.eow.block
                run = min(run, off + (b + 1) * vol.eow.block - at, off + size - at)
                return (_CIPHER if bitmap[b // 8] >> (b % 8) & 1 else _PLAIN), at, run
            if at < off:
                run = min(run, off - at)
                break
    return _CIPHER, at, run


class BdeMedia:
    """The decrypted bytes of one BitLocker volume (storage.base.ByteSource)."""

    def __init__(self, container: BdeContainer, layer: BdeLayer):
        self._c, self._layer = container, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield [start, min(end, size)). Only the sectors the range touches are
        decrypted. Stored pieces that lie one after another on the volume, plain
        or encrypted, are read together, up to 8 MiB."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        vol, cipher = await self._c.mount(self._layer)
        end = min(end, self.size)
        s = vol.sector
        pos = start - start % s
        limit = -(-end // s) * s
        while pos < end:
            kind, at, n = _resolve(vol, pos)
            n = min(n, limit - pos)
            if kind == _ZERO:
                lo, hi = max(start, pos) - pos, min(end, pos + n) - pos
                for k in range(lo, hi, len(_ZEROS)):
                    yield _ZEROS[: min(len(_ZEROS), hi - k)]
                pos += n
                continue
            n = min(n, _RUN)
            pieces = [(kind, 0, n)]  # (kind, offset in the run, length)
            while n < _RUN and pos + n < limit:
                k2, at2, m = _resolve(vol, pos + n)
                if k2 == _ZERO or at2 != at + n:
                    break
                m = min(m, _RUN - n, limit - pos - n)
                k1, o1, m1 = pieces[-1]
                pieces[-1:] = [(k1, o1, m1 + m)] if k2 == k1 else [pieces[-1], (k2, n, m)]
                n += m
            data = await read_exact(self._c._parent, at, at + n, "BitLocker volume")
            if any(k == _CIPHER for k, _, _ in pieces):
                if n >= _THREAD_AT:
                    data = await asyncio.to_thread(_decrypt_pieces, cipher, data, at, pieces)
                else:
                    data = _decrypt_pieces(cipher, data, at, pieces)
            lo, hi = max(start, pos) - pos, min(end, pos + n) - pos
            yield data[lo:hi] if (lo, hi) != (0, n) else data
            pos += n


def _decrypt_pieces(cipher: _Cipher, data: bytes, at: int, pieces: list[tuple[int, int, int]]) -> bytes:
    """`data`, stored at `at`, with its encrypted pieces decrypted."""
    if len(pieces) == 1:
        return cipher.decrypt(data, at)
    return b"".join(cipher.decrypt(data[o : o + m], at + o) if k == _CIPHER else data[o : o + m]
                    for k, o, m in pieces)
