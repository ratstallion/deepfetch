"""Tar header scanner and TarContainer.

Tar has no index. `scan_tar` walks the headers of a ustar, GNU or PAX Archive and
yields one TarRecord per Member, skipping data it does not need. `TarContainer.open`
returns a ByteSource over one Member's bytes, checked against the CRC-32 of the
header block right before them.

A header cut short raises InvalidArchive. Data cut short ends the scan cleanly,
since the next header lies past the end of the bytes; a fetch of that Member
raises InvalidArchive when the size of the bytes under the tar is known, and
ShortRead when it is not.
"""

from __future__ import annotations

import asyncio
import collections
import struct
import tarfile
import zlib
from typing import AsyncIterator, Callable, NamedTuple

from ..errors import InvalidArchive, MemberMismatch
from ..models import Restart, Seek, TarLayer, TarRecord
from ..source import aclose as _close
from ..source import short_read
from ..storage.base import ByteSource
from ..times import decimal_time, unix_time

BLOCK = 512
EXT_LIMIT = 1 << 20  # largest GNU long name or PAX block the scan holds in memory

_ZERO = bytes(BLOCK)
_FILE_TYPES = (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.CONTTYPE)
_LINK_TYPES = (tarfile.LNKTYPE, tarfile.SYMTYPE)
_NO_DATA_TYPES = (tarfile.DIRTYPE, *_LINK_TYPES, tarfile.CHRTYPE, tarfile.BLKTYPE, tarfile.FIFOTYPE)
_PAX_TYPES = (tarfile.XHDTYPE, tarfile.SOLARIS_XHDTYPE)


def _padded(n: int) -> int:
    return -(-n // BLOCK) * BLOCK


class _Window:
    """Reads a seekable parent in windows of `chunk_size` bytes, at most _WINDOW. A request
    outside the current window starts a new read there, so data longer than a
    window is skipped. Data inside a window is read with it. Each window is read
    to its end. When headers lie more than _SKIP apart, the next window is a 64 KiB
    probe instead, so skipping a large Member costs one GET.

    While headers follow on, the next _AHEAD windows are read in the background: a
    tar has no index, so the place of the next header is known only once the one
    before it is read. Hopping from header to header costs one round trip each,
    while reading through costs only bandwidth, and many reads in flight give a
    lot of it. So the scan reads through every gap up to _SKIP and hops only over
    larger ones. On a simulated store with 20 ms per GET and 100 MB/s per stream, an
    iOS-like tar of 1 million files (about 740 GB) scans in about 8 minutes this
    way, against 49 with 3 windows ahead and hops over every gap above 1 MiB.
    Windows are at most _WINDOW, so the reads in flight stay near 128 MiB."""

    _PROBE = 64 << 10
    _SKIP = 64 << 20
    _AHEAD = 32
    _WINDOW = 4 << 20

    def __init__(self, parent: ByteSource, chunk_size: int):
        self._parent = parent
        self._chunk = min(chunk_size, self._WINDOW)
        self._last = 0  # the position of the last request
        self._start = 0
        self._buf = b""
        self._short = False  # the last window ended at the end of the bytes
        self._ahead: collections.deque[tuple[int, asyncio.Future]] = collections.deque()  # (start, read)

    async def _read(self, pos: int, want: int) -> bytes:
        parts = []
        stream = self._parent.read(pos, pos + want)
        try:
            async for chunk in stream:
                parts.append(chunk)
        finally:
            await _close(stream)
        return b"".join(parts)

    async def get(self, pos: int, n: int) -> bytes:
        """Up to n bytes at pos. Fewer only at the end of the bytes."""
        wend = self._start + len(self._buf)
        gap, self._last = pos - self._last, pos
        if self._start <= pos and (pos + n <= wend or self._short):
            return self._buf[pos - self._start : pos - self._start + n]
        size = self._parent.size
        if size is not None and pos >= size:
            return b""
        sequential = gap <= self._SKIP
        while self._ahead and (not sequential or self._ahead[0][0] + self._chunk <= pos):
            self._ahead.popleft()[1].cancel()  # passed, or the scan jumped past them
        if self._ahead and self._ahead[0][0] <= pos:
            # Windows read ahead hold pos: join as many as the request spans.
            start, task = self._ahead.popleft()
            data = await task
            # A request can run past every window in flight (a small chunk_size, or a
            # long extended header): read the rest here.
            ended = False
            while pos + n > start + len(data) and len(data) % self._chunk == 0:
                if self._ahead and self._ahead[0][0] == start + len(data):
                    more = await self._ahead.popleft()[1]
                else:
                    more = await self._read(start + len(data), self._chunk)
                ended = not more
                if ended:
                    break
                data += more
            # A short window, or nothing past a full one, ends the bytes.
            want = len(data) if len(data) % self._chunk == 0 and not ended else len(data) + 1
        else:
            want = max(min(self._PROBE, self._chunk) if not sequential else self._chunk, n)
            start, data = pos, await self._read(pos, want)
        self._start, self._buf, self._short = start, data, len(data) < want
        if sequential and not self._short:
            nxt = self._ahead[-1][0] + self._chunk if self._ahead else start + len(data)
            while len(self._ahead) < self._AHEAD and (size is None or nxt < size):
                self._ahead.append((nxt, asyncio.ensure_future(self._read(nxt, self._chunk))))
                nxt += self._chunk
        return self._buf[pos - start : pos - start + n]

    async def finish(self) -> None:
        await self.close()

    async def close(self) -> None:
        tasks = [task for _, task in self._ahead]
        self._ahead.clear()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


class _Stream:
    """Reads a non-seekable parent straight through once. Holds only the bytes from
    the last request onward: skipped data is dropped as it arrives."""

    def __init__(self, parent: ByteSource):
        self._it = parent.read(0, 1 << 62)
        self._start = 0
        self._buf = bytearray()
        self._eof = False

    async def get(self, pos: int, n: int) -> bytes:
        """Up to n bytes at pos, which never moves backward. Fewer only at the end."""
        while True:
            if self._start < pos:
                drop = min(pos - self._start, len(self._buf))
                del self._buf[:drop]
                self._start += drop
            if self._eof or (self._start == pos and len(self._buf) >= n):
                break
            try:
                self._buf += await anext(self._it)
            except StopAsyncIteration:
                self._eof = True
        if self._start != pos:
            return b""
        return bytes(self._buf[:n])

    async def finish(self) -> None:
        """Read the rest of the bytes, so the parent runs its own end checks."""
        async for _ in self._it:
            pass

    async def close(self) -> None:
        await _close(self._it)


# name mode uid gid size mtime chksum type linkname magic version uname gname devmajor devminor prefix
_FIELDS = struct.Struct("100s8s8s8s12s12s8sc100s6s2s32s32s8s8s155s")


class _Header(NamedTuple):
    name: str
    mode: int
    uid: int
    gid: int
    size: int
    mtime: int
    type: bytes
    linkname: str
    uname: str
    gname: str


def _num(field: bytes) -> int:
    """A header number field, as tarfile.nti reads it: base-256 when the first byte
    is 0x80 or 0xff, otherwise octal text up to the first NUL."""
    if field[0] in (0o200, 0o377):
        return tarfile.nti(field)
    try:
        return int(field.split(b"\0", 1)[0].decode("ascii").strip() or "0", 8)
    except ValueError:  # UnicodeDecodeError is a ValueError
        raise tarfile.InvalidHeaderError("invalid header") from None


def _text(field: bytes) -> str:
    return field.split(b"\0", 1)[0].decode("utf-8", "backslashreplace")


def _header(block: bytes) -> _Header:
    """The fields of one 512-byte header block that the scan uses, read the way
    tarfile.TarInfo.frombuf(block, "utf-8", "backslashreplace") reads them, and
    raising the same tarfile.HeaderError for the same blocks. frombuf builds a
    TarInfo and parses every field one call at a time; this unpacks the block once,
    which makes a tar scan several times faster. test_tar checks the two agree."""
    if block.count(0) == BLOCK:
        raise tarfile.EOFHeaderError("end of file header")
    (name, mode, uid, gid, size, mtime, chksum, type, linkname, _magic, _version,
     uname, gname, devmajor, devminor, prefix) = _FIELDS.unpack_from(block)
    chk = _num(chksum)
    # The checksum counts the checksum field as 8 spaces (256). Some old tars
    # summed signed bytes, so tarfile accepts that sum too.
    unsigned = 256 + sum(block) - sum(chksum)
    if chk != unsigned and chk != 256 + sum(_SIGNED.unpack_from(block)):
        raise tarfile.InvalidHeaderError("bad checksum")
    mode, uid, gid, size, mtime = _num(mode), _num(uid), _num(gid), _num(size), _num(mtime)
    _num(devmajor), _num(devminor)  # frombuf rejects a header whose device numbers do not parse
    name = _text(name)
    if type == tarfile.AREGTYPE and name.endswith("/"):
        type = tarfile.DIRTYPE  # a V7 directory is a regular file whose name ends in /
    if type == tarfile.GNUTYPE_SPARSE:
        # frombuf reads the old GNU sparse fields, and raises if one does not parse.
        # The scan rejects sparse Members, so only that error matters here.
        for pos in range(386, 482, 12):
            _num(block[pos : pos + 12])
        _num(block[483:495])
    if type == tarfile.DIRTYPE:
        name = name.rstrip("/")
    prefix = _text(prefix)
    if prefix and type not in tarfile.GNU_TYPES:
        name = prefix + "/" + name
    return _Header(name, mode, uid, gid, size, mtime, type, _text(linkname), _text(uname), _text(gname))


_SIGNED = struct.Struct("148b8x356b")


def _parse_pax(payload: bytes, at: int) -> dict[str, str]:
    """The records of a PAX block: `<len> <key>=<value>\\n` each."""
    out: dict[str, str] = {}
    p = 0
    try:
        while p < len(payload) and payload[p] != 0:
            sp = payload.index(b" ", p)
            length = int(payload[p:sp])
            record = payload[sp + 1 : p + length]
            if length <= 0 or not record.endswith(b"\n") or b"=" not in record:
                raise ValueError
            key, _, value = record[:-1].partition(b"=")
            out[key.decode("utf-8", "backslashreplace")] = value.decode("utf-8", "backslashreplace")
            p += length
    except ValueError:
        raise InvalidArchive(f"bad PAX header at offset {at}") from None
    return out


def _meta(info: _Header, pax: dict[str, str]) -> dict:
    """The FileMeta fields of a Member: the header's, each replaced by its PAX
    record when there is one. PAX times keep their fraction. A PAX value that is
    not a number is ignored."""
    meta = {"mtime": decimal_time(pax["mtime"]) if "mtime" in pax else None, "mode": info.mode}
    meta["mtime"] = meta["mtime"] or unix_time(info.mtime)
    for field in ("atime", "ctime"):
        if field in pax:
            meta[field] = decimal_time(pax[field])
    for field in ("uid", "gid"):
        value = pax.get(field)
        meta[field] = int(value) if value is not None and value.isascii() and value.isdigit() else getattr(info, field)
    for field in ("uname", "gname"):
        meta[field] = pax.get(field, getattr(info, field)) or None
    return meta


def _kind(type: bytes) -> str:
    if type in _FILE_TYPES:
        return "file"
    if type == tarfile.DIRTYPE:
        return "dir"
    if type in _LINK_TYPES:
        return "link"
    return "other"


async def scan_tar(parent: ByteSource, *, chunk_size: int = 8 << 20,
                   seek_at: Callable[[int], Seek | None] | None = None,
                   restart_at: Callable[[int], Restart | None] | None = None) -> AsyncIterator[TarRecord]:
    """Yield one TarRecord per Member of the tar in `parent`, in Archive order.

    A seekable parent is read in windows of `chunk_size` bytes, with a new read at
    each header past the window. A non-seekable parent is read straight through.
    A zero block or the end of the bytes ends the scan. `seek_at(header_offset)`
    gives each record's `seek` when the parent is compressed, and
    `restart_at(header_offset)` its `restart` when the parent is bzip2. Both take the
    header's offset, not the data's: a fetch's first read starts at the header to
    check `hcrc`, and a restart point past it would not serve that read."""
    reader = _Window(parent, chunk_size) if parent.seekable else _Stream(parent)
    try:
        async for rec in _records(reader, seek_at, restart_at):
            yield rec
        await reader.finish()
    finally:
        await reader.close()


async def _records(reader, seek_at, restart_at) -> AsyncIterator[TarRecord]:
    pos = 0
    long_name = long_link = None
    pax: dict[str, str] = {}
    pending = False  # an L, K or x block waits for its Member header
    held = 0  # bytes of L, K and x blocks held for the next Member header
    while True:
        block = await reader.get(pos, BLOCK)
        if not block or block == _ZERO:
            if pending:
                raise InvalidArchive(f"extended header with no Member header before offset {pos}")
            return
        if len(block) < BLOCK:
            raise InvalidArchive(f"tar header at offset {pos} is cut short ({len(block)} of {BLOCK} bytes)")
        try:
            info = _header(block)
        except tarfile.HeaderError as e:
            raise InvalidArchive(f"tar header at offset {pos}: {e}") from None
        data = pos + BLOCK
        t = info.type
        if info.size < 0:
            raise InvalidArchive(f"tar header at offset {pos} has a negative size")
        if t in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, *_PAX_TYPES):
            held += info.size
            if held > EXT_LIMIT:
                raise InvalidArchive(f"extended headers before offset {pos} hold more than {EXT_LIMIT} bytes")
            payload = await reader.get(data, info.size)
            if len(payload) < info.size:
                raise InvalidArchive(f"extended header at offset {pos} is cut short")
            if t in _PAX_TYPES:
                pax.update(_parse_pax(payload, pos))
            else:
                text = tarfile.nts(payload, "utf-8", "backslashreplace")
                if t == tarfile.GNUTYPE_LONGNAME:
                    long_name = text
                else:
                    long_link = text
            pending = True
            pos = data + _padded(info.size)
            continue
        if t == tarfile.XGLTYPE:
            pos = data + _padded(info.size)
            continue
        if t == tarfile.GNUTYPE_SPARSE or any(k.startswith("GNU.sparse.") for k in pax):
            raise InvalidArchive(f"GNU sparse Member at offset {pos} is not supported")

        size = info.size
        try:
            if "size" in pax:
                size = int(pax["size"])
        except ValueError:
            raise InvalidArchive(f"bad PAX size for the Member at offset {pos}") from None
        if size < 0:
            raise InvalidArchive(f"the Member at offset {pos} has a negative size")
        name = pax.get("path", long_name if long_name is not None else info.name)
        if t == tarfile.DIRTYPE:
            name = name.rstrip("/")
        kind = _kind(t)
        link = None
        if kind == "link":
            link = pax.get("linkpath", long_link if long_link is not None else info.linkname)
        if t in _NO_DATA_TYPES:
            size = 0
        yield TarRecord(
            kind=kind, name=name, offset=data, size=size, hcrc=zlib.crc32(block),
            seek=seek_at(pos) if seek_at else None, link=link,
            restart=restart_at(pos) if restart_at else None, **_meta(info, pax))
        pos = data + _padded(size)
        long_name = long_link = None
        pax = {}
        pending = False
        held = 0


_OCTAL_MAX = 0o77777777777  # the largest size an 11-digit octal header field holds


def check_header(block: bytes, layer: TarLayer) -> None:
    """Raise MemberMismatch unless `block`, the Member's 512-byte header, is the one
    the pointer names and declares the pointer's size. The hcrc check covers the
    header bytes. The size check stops an edited pointer reading short or into the
    next header. A PAX `size` lies outside the header and overrides its field, so
    a field of 0, or a size the field cannot hold, is left to the hcrc check."""
    if zlib.crc32(block) != layer.hcrc:
        raise MemberMismatch(f"tar header at offset {layer.offset - BLOCK} belongs to a different Member "
                             f"than {layer.name!r}")
    if block[156:157] in _NO_DATA_TYPES:
        declared = 0
    else:
        try:
            declared = tarfile.nti(block[124:136])
        except tarfile.InvalidHeaderError:
            declared = None
        if declared == 0 or layer.size > _OCTAL_MAX:
            return
    if declared != layer.size:
        raise MemberMismatch(f"tar header at offset {layer.offset - BLOCK} declares {declared} bytes, "
                             f"the pointer to {layer.name!r} declares {layer.size}")


class TarContainer:
    """A mounted tar Archive (ADR 0007). Mounting reads nothing."""

    def __init__(self, parent: ByteSource):
        self._parent = parent

    def open(self, layer: TarLayer) -> TarMemberSource:
        """A ByteSource over the Member's bytes. No I/O until the first read."""
        return TarMemberSource(self._parent, layer)

    def open_stored(self, layer: TarLayer) -> TarMemberSource:
        """The same as `open`: tar stores a Member's bytes as they are."""
        return self.open(layer)


class TarMemberSource:
    """The bytes of one tar Member (storage.base.ByteSource).

    The first read starts at the header block and checks it (`check_header`).
    Later reads go to the data range directly."""

    def __init__(self, parent: ByteSource, layer: TarLayer):
        self._parent = parent
        self._layer = layer
        self.size = layer.size
        self.seekable = parent.seekable
        self._checked = False

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` is ignored: the Layer's
        own checkpoint or restart point is the one for this parent, passed to it as `seek`."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        end = min(end, self.size)
        start = min(start, end)
        layer = self._layer
        head = 0 if self._checked else BLOCK
        lo = layer.offset - head + (start if self._checked else 0)
        want = layer.offset + end - lo
        if self._checked and want == 0:
            return
        skip = head + (0 if self._checked else start)  # bytes before the first one to yield
        got = 0
        buf = bytearray() if head else None
        point = layer.restart if layer.restart is not None else layer.seek
        stream = self._parent.read(lo, lo + want, seek=point, discard_limit=discard_limit)
        try:
            async for chunk in stream:
                cstart = got
                got += len(chunk)
                if buf is not None:
                    buf += chunk[: head - cstart]
                    if len(buf) < head:
                        continue
                    check_header(bytes(buf), layer)
                    self._checked, buf = True, None
                piece = chunk[max(skip - cstart, 0) : want - cstart]
                if piece:
                    yield piece
        finally:
            await _close(stream)
        if got < want:
            raise short_read(self._parent, lo, lo + want, got, f"Member {layer.name!r}")
