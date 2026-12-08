"""Zip decryption: ZipCrypto and WinZip AES.

Each source wraps a Member's encrypted stored bytes (a ZipMemberSource) and reads
as its plaintext stored bytes, so a DecodedSource decompresses them as usual. Both
learn what they need from the local header that the first read over-reads: the
flags and time for ZipCrypto, the 0x9901 extra for AES.

ZipCrypto is pure Python. AES needs `cryptography` (`deepfetch[aes]`).
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import sys
from array import array
from typing import AsyncIterator

from ..errors import CorruptData, DiscardLimitExceeded, EncryptedMember, InvalidArchive, WrongPassword
from ..source import read_all

# Plaintext pieces are at most this long, so one large stored chunk never makes a
# large keystream or a large integer.
SLICE = 1 << 20


def _crc_table() -> tuple[int, ...]:
    table = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return tuple(table)


_CRC = _crc_table()
# The ZipCrypto keystream byte depends only on the low 16 bits of key 2.
_STREAM = bytes((((k | 2) * ((k | 2) ^ 1)) >> 8) & 0xFF for k in range(1 << 16))


def zipcrypto_keys(password: bytes) -> tuple[int, int, int]:
    """The three ZipCrypto keys after the password (APPNOTE 6.1.5)."""
    keys = (0x12345678, 0x23456789, 0x34567890)
    for b in password:
        keys = _update(keys, b)
    return keys


def _update(keys: tuple[int, int, int], b: int) -> tuple[int, int, int]:
    k0, k1, k2 = keys
    k0 = (k0 >> 8) ^ _CRC[(k0 ^ b) & 0xFF]
    k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
    k2 = (k2 >> 8) ^ _CRC[(k2 ^ (k1 >> 24)) & 0xFF]
    return k0, k1, k2


def zipcrypto_decrypt(data: bytes, keys: tuple[int, int, int]) -> tuple[bytes, tuple[int, int, int]]:
    """Decrypt `data` from the state `keys`. Returns the plaintext and the next state."""
    k0, k1, k2 = keys
    crc, stream = _CRC, _STREAM
    out = bytearray(data)
    for i, c in enumerate(data):
        p = c ^ stream[k2 & 0xFFFF]
        out[i] = p
        k0 = (k0 >> 8) ^ crc[(k0 ^ p) & 0xFF]
        k1 = ((k1 + (k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        k2 = (k2 >> 8) ^ crc[(k2 ^ (k1 >> 24)) & 0xFF]
    return bytes(out), (k0, k1, k2)


def _local_flags(header: bytes) -> tuple[int, int]:
    """The general purpose flags and DOS time of a local header. Raises
    EncryptedMember for PKWARE strong encryption (bit 6)."""
    flags, dtime = struct.unpack_from("<H2xH", header, 6)
    if flags & 0x40:
        raise EncryptedMember("Member uses PKWARE strong encryption, which deepfetch does not decrypt; raw fetch still works",
                              password_helps=False)
    return flags, dtime


class ZipCryptoSource:
    """The plaintext stored bytes of a ZipCrypto Member: its stored bytes after the
    12-byte encryption header, decrypted. `size` = csize - 12.

    ZipCrypto cannot seek. A read at `start` decrypts from the start, or from where
    the last read on this source stopped when that is not past `start`, and raises
    DiscardLimitExceeded when that discards more than `discard_limit`."""

    seekable = False

    def __init__(self, stored, password: bytes, crc32: int):
        self.stored = stored
        self.size = stored.size - 12
        self._password = password
        self._crc32 = crc32
        self._first: tuple[int, int, int] | None = None  # keys after the encryption header
        self._resume: tuple[int, tuple[int, int, int]] | None = None  # (position, keys) a read stopped at

    def _check(self, head: bytes) -> tuple[int, int, int]:
        """Decrypt the encryption header and compare its last byte with the high byte
        of the CRC-32, or of the DOS time when bit 3 (data descriptor) is set. Runs
        once: concurrent reads that both reach it share the first result."""
        if self._first is not None:
            return self._first
        flags, dtime = _local_flags(self.stored.header)
        plain, keys = zipcrypto_decrypt(head, zipcrypto_keys(self._password))
        want = dtime >> 8 if flags & 0x08 else self._crc32 >> 24
        if plain[11] != want:
            raise WrongPassword(f"wrong password for Member {self.stored.name!r}")
        self._password = None  # the keys are all a read needs from here on
        return keys

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        if self.size < 0:
            raise CorruptData(f"ZipCrypto Member {self.stored.name!r} is shorter than its encryption header")
        end = max(min(end, self.size), start)
        pos, keys = 0, self._first
        if self._resume is not None and self._resume[0] <= start:
            pos, keys = self._resume
        if discard_limit is not None and start - pos > discard_limit:
            raise DiscardLimitExceeded(start - pos, discard_limit)
        head = bytearray()
        async for chunk in self.stored.read(pos + 12 if keys else 0, end + 12, discard_limit=discard_limit):
            if keys is None:
                head += chunk
                if len(head) < 12:
                    continue
                keys = self._first = self._check(bytes(head[:12]))
                chunk = bytes(head[12:])
            for i in range(0, len(chunk), SLICE):
                plain, keys = zipcrypto_decrypt(chunk[i : i + SLICE], keys)
                piece = plain[start - pos :] if pos < start else plain
                pos += len(plain)
                if self._resume is None or pos > self._resume[0]:
                    self._resume = (pos, keys)
                if piece:
                    yield piece


_AES_EXTRA = 0x9901
_SALT = {1: 8, 2: 12, 3: 16}  # salt bytes by key strength; the key is twice as long
_MAC = 10


def _aes_extra(header: bytes) -> tuple[int, int, int]:
    """(AE version, strength, real method) from the local header's 0x9901 extra."""
    n, m = struct.unpack_from("<HH", header, 26)
    extra = header[30 + n : 30 + n + m]
    i = 0
    while i + 4 <= len(extra):
        hid, hlen = struct.unpack_from("<HH", extra, i)
        if hid == _AES_EXTRA and hlen >= 7:
            if i + 4 + 7 > len(extra):
                raise InvalidArchive("AES extra field is cut short in the local header")
            version, vendor, strength, method = struct.unpack_from("<H2sBH", extra, i + 4)
            if vendor != b"AE" or version not in (1, 2) or strength not in _SALT or method == 99:
                raise InvalidArchive(f"AES extra field names AE-{version}, vendor {vendor!r}, strength {strength}")
            return version, strength, method
        i += 4 + hlen
    raise InvalidArchive("AES Member has no 0x9901 extra field in its local header")


class _Keystream:
    """WinZip AES-CTR: AES of a 16-byte little-endian counter that starts at 1,
    made in bulk by AES-ECB over counter blocks."""

    def __init__(self, key: bytes):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self._ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()

    def xor(self, data: bytes, pos: int) -> bytes:
        """`data` XOR the keystream bytes [pos, pos + len(data))."""
        first, skip = divmod(pos, 16)
        n = (skip + len(data) + 15) // 16
        blocks = array("Q", bytes(16 * n))
        blocks[0::2] = array("Q", range(first + 1, first + 1 + n))  # low 8 bytes; the high 8 stay 0
        if sys.byteorder == "big":
            blocks.byteswap()
        stream = self._ecb.update(blocks.tobytes())[skip : skip + len(data)]
        return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")


class AesSource:
    """The plaintext stored bytes of a WinZip AES Member (method 99): the
    ciphertext between the salt and password verifier at the start and the 10-byte
    authentication code at the end, decrypted. `size` = csize - salt - 2 - 10, and
    None until the first read has seen the local header.

    A read from the start that reaches the end checks the HMAC-SHA1 of the
    ciphertext (CorruptData on mismatch). Other reads seek by counter and check
    nothing. `version` (1 or 2) and `method` (the real Compression method) are set
    after the first read."""

    def __init__(self, stored, password: bytes):
        self.stored = stored
        self.seekable = stored.seekable
        self.size: int | None = None
        self.version: int | None = None
        self.method: int | None = None
        self._password = password
        self._salt = 0
        self._keys: tuple[_Keystream, bytes] | None = None  # (keystream, HMAC key)

    def _learn(self, head: bytes) -> None:
        """Derive the keys from the salt and check the verifier in `head`. Runs once."""
        if self._keys is not None:
            return
        salt = self._salt
        key_len = salt * 2
        derived = hashlib.pbkdf2_hmac("sha1", self._password, head[:salt], 1000, 2 * key_len + 2)
        if derived[-2:] != head[salt : salt + 2]:
            raise WrongPassword(f"wrong password for Member {self.stored.name!r}")
        self._keys = (_Keystream(derived[:key_len]), derived[key_len : 2 * key_len])
        self._password = None  # the keys are all a read needs from here on

    def _parse_header(self) -> None:
        _local_flags(self.stored.header)
        self.version, strength, self.method = _aes_extra(self.stored.header)
        self._salt = _SALT[strength]
        self.size = self.stored.size - self._salt - 2 - _MAC
        if self.size < 0:
            raise CorruptData(f"AES Member {self.stored.name!r} is shorter than its salt, verifier and MAC")

    async def prepare(self) -> None:
        """Read the local header, salt and verifier, unless a read already has."""
        if self._keys is None:
            head = await read_all(self.stored, 0, min(self.stored.size, 18))
            if self._keys is None:
                self._parse_header()
                self._learn(head)

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        if start > 0:
            await self.prepare()
        head = None
        if self._keys is None:
            # First read, from the start: one GET for the local header, salt, verifier
            # and data. Up to 28 bytes past `end` covers salt, verifier and MAC, so a read
            # of the whole Member reaches the MAC.
            at, stop, head = 0, min(self.stored.size, end + 28), bytearray()
        else:
            end = max(min(end, self.size), start)
            at = self._salt + 2 + start
            stop = at + end - start + (_MAC if start == 0 and end >= self.size else 0)
        full = mac = None
        tag = b""
        async for chunk in self.stored.read(at, stop, discard_limit=discard_limit):
            if head is not None:
                head += chunk
                if self.size is None:
                    self._parse_header()
                if len(head) < self._salt + 2:
                    continue
                if self._keys is None:
                    self._learn(bytes(head))
                at, chunk, head = self._salt + 2, bytes(head[self._salt + 2 :]), None
                end = min(end, self.size)
            if full is None:
                full = start == 0 and end >= self.size
                if full:
                    mac = hmac.new(self._keys[1], digestmod=hashlib.sha1)
            # [at, at + len(chunk)) in stored offsets; ciphertext ends at data_end.
            off = self._salt + 2
            data = chunk[: max(0, off + self.size - at)]
            if mac is not None:
                mac.update(data)
                tag += chunk[len(data) :]
            plain_pos = at - off
            data = data[: max(0, end - plain_pos)]  # a first read may run past `end`
            at += len(chunk)
            ctr = self._keys[0]
            for i in range(0, len(data), SLICE):
                yield ctr.xor(data[i : i + SLICE], plain_pos + i)
        if head is not None:
            raise CorruptData(f"AES Member {self.stored.name!r} ends inside its salt and verifier")
        if mac is not None and not hmac.compare_digest(mac.digest()[:_MAC], tag):
            raise CorruptData(f"AES authentication code of Member {self.stored.name!r} does not match")
