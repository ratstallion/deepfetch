"""Tar header scanner and TarContainer.

Tar has no index. `scan_tar` walks the headers of a ustar, GNU or PAX Archive and
yields one TarRecord per Member, skipping data it does not need. `TarContainer.open`
returns a ByteSource over one Member's bytes, checked against the CRC-32 of the
header block right before them.

A header cut short raises InvalidArchive. Data cut short ends the scan cleanly,
since the next header lies past the end of the bytes; a fetch of that Member
raises ShortRead.
"""

from __future__ import annotations

import asyncio
import collections
import tarfile
import zlib
from typing import AsyncIterator, Callable

from .errors import InvalidArchive, MemberMismatch, ShortRead
from .models import Seek, TarLayer, TarRecord
from .source import aclose as _close
from .storage.base import ByteSource
from .times import decimal_time, unix_time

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
    """Reads a seekable parent in windows of up to `chunk_size` bytes. A request
    outside the current window starts a new read there, so data longer than a
    window is skipped. Data inside a window is read with it. Each window is read
    to its end. When headers lie more than _SKIP apart, the next window is a 64 KiB
    probe instead: skipping a large Member costs one GET, about what reading 1 to 2
    MiB costs, so an Archive of large Members is not read 8 MiB per header.

    While headers follow on, the next _AHEAD windows are read in the background: a
    tar has no index, so a scan of one made of small files reads nearly all of it,
    and several reads in flight are several times faster than one."""

    _PROBE = 64 << 10
    _SKIP = 1 << 20
    _AHEAD = 3

    def __init__(self, parent: ByteSource, chunk_size: int):
        self._parent = parent
        self._chunk = chunk_size
        self._last = 0  # the position of the last request
        self._start = 0
        self._buf = b""
        self._short = False  # the last window ended at the end of the bytes
        self._ahead: collections.deque[tuple[int, asyncio.Future]] = collections.deque()  # (start, read)

    async def _read(self, pos: int, want: int) -> bytes:
        buf = bytearray()
        stream = self._parent.read(pos, pos + want)
        try:
            async for chunk in stream:
                buf += chunk
        finally:
            await _close(stream)
        return bytes(buf)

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
            while (pos + n > start + len(data) and len(data) % self._chunk == 0 and self._ahead
                   and self._ahead[0][0] == start + len(data)):
                data += await self._ahead.popleft()[1]
            want = len(data) if len(data) % self._chunk == 0 else len(data) + 1  # a short window ends the bytes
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


def _meta(info: tarfile.TarInfo, pax: dict[str, str]) -> dict:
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
                   seek_at: Callable[[int], Seek | None] | None = None) -> AsyncIterator[TarRecord]:
    """Yield one TarRecord per Member of the tar in `parent`, in Archive order.

    A seekable parent is read in windows of `chunk_size` bytes, with a new read at
    each header past the window. A non-seekable parent is read straight through.
    A zero block or the end of the bytes ends the scan. `seek_at(header_offset)`
    gives each record's `seek` when the parent is compressed."""
    reader = _Window(parent, chunk_size) if parent.seekable else _Stream(parent)
    try:
        async for rec in _records(reader, seek_at):
            yield rec
        await reader.finish()
    finally:
        await reader.close()


async def _records(reader, seek_at) -> AsyncIterator[TarRecord]:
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
            info = tarfile.TarInfo.frombuf(block, "utf-8", "backslashreplace")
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
            seek=seek_at(pos) if seek_at else None, link=link, **_meta(info, pax))
        pos = data + _padded(size)
        long_name = long_link = None
        pax = {}
        pending = False
        held = 0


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

    The first read starts at the header block and checks its CRC-32 against
    `hcrc`. Later reads go to the data range directly."""

    def __init__(self, parent: ByteSource, layer: TarLayer):
        self._parent = parent
        self._layer = layer
        self.size = layer.size
        self.seekable = parent.seekable
        self._checked = False

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` is ignored: the Layer's
        own checkpoint is the one for this parent."""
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
        stream = self._parent.read(lo, lo + want, seek=layer.seek, discard_limit=discard_limit)
        try:
            async for chunk in stream:
                cstart = got
                got += len(chunk)
                if buf is not None:
                    buf += chunk[: head - cstart]
                    if len(buf) < head:
                        continue
                    if zlib.crc32(buf) != layer.hcrc:
                        raise MemberMismatch(
                            f"tar header at offset {layer.offset - BLOCK} belongs to a different Member "
                            f"than {layer.name!r}")
                    self._checked, buf = True, None
                piece = chunk[max(skip - cstart, 0) : want - cstart]
                if piece:
                    yield piece
        finally:
            await _close(stream)
        if got < want:
            raise ShortRead(f"Member {layer.name!r}: wanted {want} bytes at offset {lo}, got {got}")
