"""Synthetic BitLocker volumes for test_bde.py: real metadata (AES-CCM wrapped VMK
and FVEK, stretch salts, a startup key file, Encrypt-on-Write maps) over random
sector bytes that stand for ciphertext. Built from the libbde format document, so
libbde can read them. The key stretch is deepfetch's own: it goes through the
reader's cache, so the reader does not pay it again, and libbde checks it."""

from __future__ import annotations

import hashlib
import random
import struct
import uuid
import zlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from deepfetch.images.bde import BDE_ID, SIGNATURE, TOGO_SIGNATURE, USED_SPACE_ID, _stretch_future


def stretch(initial: bytes, salt: bytes) -> bytes:
    return _stretch_future(initial, salt).result()


FVEK_BYTES = {0x8000: 64, 0x8001: 64, 0x8002: 16, 0x8003: 32, 0x8004: 32, 0x8005: 64}
PROTECTION = {"clear": 0x0000, "startup_key": 0x0200, "recovery": 0x0800, "password": 0x2000}
FILETIME = 132643644032230304


def entry(etype: int, vtype: int, data: bytes, version: int = 1) -> bytes:
    return struct.pack("<4H", 8 + len(data), etype, vtype, version) + data


def box(key: bytes, keydata: bytes, method: int, counter: int) -> bytes:
    """An AES-CCM encrypted key: nonce, tag, then the encrypted key entry."""
    nonce = struct.pack("<QI", FILETIME, counter)
    plain = struct.pack("<4HI", 12 + len(keydata), 0, 1, 1, method) + keydata
    sealed = AESCCM(key, tag_length=16).encrypt(nonce, plain, None)
    return nonce + sealed[-16:] + sealed[:-16]


def recovery_digits(rng: random.Random) -> str:
    groups = []
    for _ in range(8):
        while True:
            s = f"{11 * rng.randrange(0x10000):06d}"
            d = [int(c) for c in s]
            if (d[0] - d[1] + d[2] - d[3] + d[4]) % 11 == d[5]:
                groups.append(s)
                break
    return "-".join(groups)


def _rol(x: int, r: int) -> int:
    return (x << r | x >> (32 - r)) & 0xFFFFFFFF


def _diffuse(words: list[int], rots: tuple[int, ...], passes: int, step) -> None:
    n = len(words)
    for _ in range(passes):
        for i in reversed(range(n)):
            a, b = step(i, n)
            words[i] = (words[i] - (words[a] ^ _rol(words[b], rots[i % 4]))) & 0xFFFFFFFF


def encrypt_sector(method: int, fvek: bytes, offset: int, plain: bytes, sector: int) -> bytes:
    """One sector encrypted the way BitLocker does, keyed by its stored offset."""
    if method >= 0x8004:
        tweak = (offset // sector).to_bytes(16, "little")
        return Cipher(algorithms.AES(fvek), modes.XTS(tweak)).encryptor().update(plain)
    n = 16 if method in (0x8000, 0x8002) else 32
    key = fvek[:n]
    data = plain
    if method <= 0x8001:
        ecb = Cipher(algorithms.AES(fvek[32 : 32 + n]), modes.ECB()).encryptor()
        sk = ecb.update(offset.to_bytes(16, "little")) + ecb.update((offset | 0x80 << 120).to_bytes(16, "little"))
        words = list(struct.unpack(f"<{sector // 4}I", bytes(a ^ b for a, b in zip(data, sk * (sector // 32)))))
        _diffuse(words, (9, 0, 13, 0), 5, lambda i, n: (i - 2, i - 5))  # A, inverse
        _diffuse(words, (0, 10, 0, 25), 3, lambda i, n: ((i + 2) % n, (i + 5) % n))  # B, inverse
        data = struct.pack(f"<{sector // 4}I", *words)
    iv = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(offset.to_bytes(16, "little"))
    return Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(data)


def crc_at(data: bytearray, at: int) -> None:
    data[at : at + 4] = bytes(4)
    data[at : at + 4] = zlib.crc32(data).to_bytes(4, "little")


@dataclass
class Synth:
    image: bytes
    guid: str
    method: int
    fvek: bytes  # stored layout
    secrets: dict = field(default_factory=dict)  # kind: password, digits or BEK file bytes
    meta: dict = field(default_factory=dict)  # layout offsets, for tests that edit the image


def build(method: int = 0x8004, sector: int = 512, protectors: tuple[str, ...] = ("clear",), *,
          size: int = 4 << 20, encrypted: int | None = None, header: int = 8192, used_space: bool = False,
          togo: bool = False, areas: int = 16, ntfs_sectors: int | None = None, seed: int = 1, **eow) -> Synth:
    """A volume of `size` random bytes with BitLocker metadata. Protectors are
    "clear", "password", "recovery" or "startup_key"; their secrets are in .secrets."""
    rng = random.Random(seed)
    img = bytearray(rng.randbytes(size))
    guid = uuid.UUID(int=rng.getrandbits(128))
    # ASCII with no zero byte: pybde.set_keys takes the keys as C strings
    fvek = bytes(rng.randrange(1, 128) for _ in range(FVEK_BYTES[method]))
    vmk = rng.randbytes(32)
    blocks = (size // 4, size // 2, 3 * size // 4)
    vh = blocks[0] + 0x10000
    encrypted = size if encrypted is None else encrypted

    entries = b""
    secrets = {}
    counter = 2
    for kind in protectors:
        salt = rng.randbytes(16)
        props = b""
        if kind == "clear":
            key = rng.randbytes(32)
            props += entry(0, 1, struct.pack("<I", 0x2000) + key)
        else:
            props += entry(0, 3, struct.pack("<I", 0x1000) + salt)
            if kind == "password":
                secrets[kind] = f"pw-{rng.randrange(1 << 30)}"
                key = stretch(hashlib.sha256(hashlib.sha256(secrets[kind].encode("utf-16-le")).digest()).digest(), salt)
            elif kind == "recovery":
                secrets[kind] = recovery_digits(rng)
                raw = b"".join((int(g) // 11).to_bytes(2, "little") for g in secrets[kind].split("-"))
                key = stretch(hashlib.sha256(raw).digest(), salt)
            else:
                key = rng.randbytes(32)
                kid = uuid.UUID(int=rng.getrandbits(128)).bytes_le
                ext = entry(6, 9, kid + struct.pack("<Q", FILETIME) + entry(0, 1, struct.pack("<I", 0x2000) + key))
                head = struct.pack("<4I", 48 + len(ext), 1, 48, 48 + len(ext)) + guid.bytes_le + struct.pack(
                    "<IIQ", 1, 0, FILETIME)
                secrets[kind] = head + ext
        props += entry(0, 5, box(key, vmk, 0x2003, counter))
        counter += 1
        kid = kid if kind == "startup_key" else uuid.UUID(int=rng.getrandbits(128)).bytes_le
        entries += entry(2, 8, kid + struct.pack("<QHH", FILETIME, 0, PROTECTION[kind]) + props)
    entries += entry(3, 5, box(vmk, fvek, method, counter))
    if areas:  # the metadata area descriptors entry: 16 bytes, or 52 with the sector sizes
        extra = struct.pack("<HHIQQII", 3, 36, 0, 0, 0, 0, sector) + struct.pack("<I", sector)
        entries += entry(0xF, 0xF, (struct.pack("<2Q", vh, header) + extra)[:areas])
    msize = 48 + len(entries)
    meta = struct.pack("<4I", msize, 1, 48, msize) + guid.bytes_le + struct.pack("<IIQ", counter + 1, method, FILETIME)
    meta += entries
    for b in blocks:
        head = SIGNATURE + struct.pack("<HHHHQII4Q", 0, 2, 4, 4, encrypted, 0, header // sector, *blocks, vh)
        img[b : b + 64 + msize] = head + meta

    boot = bytearray(rng.randbytes(512))
    boot[0:3], boot[11:13], boot[13], boot[510:512] = b"\xeb\x58\x90", sector.to_bytes(2, "little"), 8, b"\x55\xaa"
    if togo:
        boot[3:11], boot[424:440] = TOGO_SIGNATURE, BDE_ID
        boot[440:464] = struct.pack("<3Q", *blocks)
    else:
        boot[3:11], boot[160:176] = SIGNATURE, USED_SPACE_ID if used_space else BDE_ID
        boot[176:200] = struct.pack("<3Q", *blocks)
    boot[14:40] = bytes(26)  # no total sector counts: the size comes from the NTFS header
    if togo:
        boot[32:36] = (size // sector).to_bytes(4, "little")
    img[:512] = boot

    # The first plaintext sector, stored at the header copy, carries an NTFS signature.
    first = bytearray(rng.randbytes(sector))
    first[3:11], first[11:13], first[13], first[510:512] = b"NTFS    ", sector.to_bytes(2, "little"), 8, b"\x55\xaa"
    first[14:40] = bytes(26)
    total = size // sector - 1 if ntfs_sectors is None else ntfs_sectors
    first[40:84] = struct.pack("<3Q4B4BQI", total, 4, 8, 0xF6, 0, 0, 0, 1, 0, 0, 0, rng.getrandbits(64), 0)
    img[vh : vh + sector] = encrypt_sector(method, fvek, vh, bytes(first), sector)
    lay = {"blocks": blocks, "vh": vh, "header": header, "first": bytes(first)}
    if used_space:
        lay.update(_eow(img, boot, rng, sector, size, **eow))
        img[:512] = boot
    return Synth(bytes(img), str(guid), method, fvek, secrets, lay)


def _eow(img: bytearray, boot: bytearray, rng: random.Random, sector: int, size: int, block: int = 0x10000,
         log_size: int = 0x3000, log_entry: int = 512, rec_size: int | None = None) -> dict:
    """An Encrypt-on-Write descriptor (two copies), two block maps over the two
    halves of the volume with random bitmaps, and their relocation log areas."""
    desc_at = (size // 8, 5 * size // 8)
    maps_at = (size // 8 + 0x4000, 5 * size // 8 + 0x4000)
    log_at = (size // 8 + 0x10000, 5 * size // 8 + 0x10000)
    regions = ((0, size // 2), (size // 2, size - size // 2))
    boot[200:216] = struct.pack("<2Q", *desc_at)
    total = 56 + 8 * len(maps_at)
    desc = bytearray(sector)
    d = bytearray(b"FVE-EOW\0" + struct.pack("<HHIIIIIII2Q", 56, total, sector, sector, block, log_size, log_entry,
                                             2, 0, *desc_at) + struct.pack("<2Q", *maps_at))
    crc_at(d, 36)
    desc[:total] = d
    for at in desc_at:
        img[at : at + sector] = desc
    bitmaps = []
    for k, (m_at, (r_off, r_size), l_at) in enumerate(zip(maps_at, regions, log_at)):
        bits = -(-r_size // block)
        rec_size = rec_size or sector
        bm = bytearray(sector)
        bm[:56] = b"FVE-EOWBM\0" + struct.pack("<HIIQQQIII", 60, sector + 2 * rec_size, k, r_off, r_size, l_at,
                                                sector, sector + rec_size, rec_size)
        crc_at(bm, 56)
        recs = b""
        newest = None
        for seq in rng.sample(range(1, 9), 2):
            bitmap = bytearray(rng.randbytes(-(-bits // 8)))
            if k == 0:  # the block of the stored header copy is encrypted, or libbde finds no NTFS header
                hb = (size // 4 + 0x10000) // block
                bitmap[hb // 8] |= 1 << hb % 8
            rec = bytearray(rec_size)
            rec[:36] = b"FVE-EOWBR\0" + struct.pack("<HIIQII", 36, rec_size, bits, seq, 0, 0)
            rec[36 : 36 + len(bitmap)] = bitmap
            crc_at(rec, 32)
            recs += rec
            if newest is None or seq > newest[0]:
                newest = (seq, bitmap)
        img[m_at : m_at + sector + 2 * rec_size] = bm + recs
        bitmaps.append(newest[1])
    return {"desc": desc_at, "maps": maps_at, "logs": log_at, "block": block, "bitmaps": bitmaps}
