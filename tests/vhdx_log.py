"""Write a VHDX log into a clean VHDX, as a writer that crashed before applying it
would leave it (MS-VHDX 2.3). Tests build dirty disks from fixtures/vdisk/blocks.vhdx.

`entry` encodes one log entry; `with_log` writes entries at the start of the log
region and sets LogGuid in the header with the higher sequence number only, so a
reader that picks the other header sees no log."""

from __future__ import annotations

import struct
import uuid

from deepfetch.codecs.crc32c import crc32c

GUID = uuid.UUID("5d1b7a52-3c41-4f4e-9a51-0c0ffee0d15c").bytes_le
_BAT = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")


def layout(vhdx: bytes) -> dict:
    """Where the log and BAT lie, from the active header and the first region table."""
    headers = [vhdx[o : o + 4096] for o in (64 << 10, 128 << 10)]
    active = max(range(2), key=lambda k: struct.unpack_from("<Q", headers[k], 8)[0])
    length, offset = struct.unpack_from("<IQ", headers[active], 68)
    regions = vhdx[192 << 10 : 256 << 10]
    bat = None
    for k in range(struct.unpack_from("<I", regions, 8)[0]):
        e = regions[16 + 32 * k : 48 + 32 * k]
        if uuid.UUID(bytes_le=e[:16]) == _BAT:
            bat = struct.unpack_from("<Q", e, 16)[0]
    return {"active": active, "log": offset, "log_length": length, "bat": bat}


def entry(seq: int, writes: list[tuple[int, bytes | int]], *, tail: int, flushed: int, last: int,
          guid: bytes = GUID, torn: bool = False) -> bytes:
    """One log entry: `writes` are (file offset, 4 KiB of data) or (file offset,
    length to zero). `torn` spoils its checksum."""
    descs, sectors = [], []
    for offset, what in writes:
        if isinstance(what, int):
            descs.append(struct.pack("<4sIQQQ", b"zero", 0, what, offset, seq))
        else:
            assert len(what) == 4096
            descs.append(struct.pack("<4s4s8sQQ", b"desc", what[4092:], what[:8], offset, seq))
            sectors.append(struct.pack("<4sI", b"data", seq >> 32) + what[8:4092] + struct.pack("<I", seq & 0xFFFFFFFF))
    head = -(-(64 + 32 * len(descs)) // 4096) * 4096
    length = head + 4096 * len(sectors)
    raw = bytearray(struct.pack("<4sIIIQII16sQQ", b"loge", 0, length, tail, seq, len(descs), 0, guid, flushed, last))
    raw += b"".join(descs)
    raw += bytes(head - len(raw))
    raw += b"".join(sectors)
    struct.pack_into("<I", raw, 4, crc32c(bytes(raw)) ^ (1 if torn else 0))
    return bytes(raw)


def with_log(vhdx: bytes, entries: list[bytes], guid: bytes = GUID) -> bytes:
    """`vhdx` with `entries` at the start of its log and LogGuid in its active header."""
    out = bytearray(vhdx)
    where = layout(vhdx)
    log = b"".join(entries)
    assert len(log) <= where["log_length"]
    out[where["log"] : where["log"] + len(log)] = log
    at = (64 << 10, 128 << 10)[where["active"]]
    header = bytearray(out[at : at + 4096])
    header[48:64] = guid
    header[4:8] = bytes(4)
    struct.pack_into("<I", header, 4, crc32c(bytes(header)))
    out[at : at + 4096] = header
    return bytes(out)


HELLO = b"hello from a virtual disk\n"
NEW_HELLO = b"HELLO FROM THE VHDX LOG!!\n"


def dirty(clean: bytes, *, torn: bool = False, only_torn: bool = False) -> bytes:
    """`clean` with a log of two entries in one sequence. The first maps the last
    block not stored (zero or absent) to a new block at the end of the file, writes
    its first two pages and its last, and rewrites the page that holds hello.txt.
    The second zeros the first two new pages and writes the second again. The write
    to the last page makes qemu-img grow the file to hold the whole block: qemu 7.2
    grows it to LastFileOffset only when that is not a multiple of 1 MiB. `torn`
    adds a third entry with a bad checksum, which a reader ignores; `only_torn`
    writes just a torn first entry, so no sequence is valid."""
    where = layout(clean)
    size = len(clean)
    bat = where["bat"]
    absent = max(i for i in range(8) if struct.unpack_from("<Q", clean, bat + 8 * i)[0] & 7 in (0, 2))
    page = bat // 4096 * 4096
    table = bytearray(clean[page : page + 4096])
    struct.pack_into("<Q", table, bat - page + 8 * absent, size | 6)  # fully present at the old end of file
    at = clean.index(HELLO) // 4096 * 4096
    hello = clean[at : at + 4096].replace(HELLO, NEW_HELLO)
    first = [(page, bytes(table)), (size, b"\x11" * 4096), (size + 4096, b"\x22" * 4096),
             (size + (1 << 20) - 4096, b"\x44" * 4096), (at, hello)]
    second = [(size, 8192), (size + 4096, b"\x33" * 4096)]
    last = size + (1 << 20)
    if only_torn:
        return with_log(clean, [entry(7, first, tail=0, flushed=size, last=last, torn=True)])
    a = entry(7, first, tail=0, flushed=size, last=last)
    b = entry(8, second, tail=0, flushed=size, last=last)
    c = [entry(9, [(at, bytes(4096))], tail=0, flushed=size, last=last, torn=True)] if torn else []
    return with_log(clean, [a, b, *c])
