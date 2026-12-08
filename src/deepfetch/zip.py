"""Zip end records, central directory parser and ZipContainer (ADR 0002, ADR 0007).

`scan_zip` reads the end records of a zip Archive and streams one ZipRecord per
central directory entry. `ZipContainer.open` returns a ByteSource over one
Member's stored bytes, found by over-reading its local header (ADR 0002).

An Archive may be split across several Parts. `Parts` reads them as one byte
range, and every `lho` is an offset in that range ("Decide how Part offsets map
into a pointer").
"""

from __future__ import annotations

import asyncio
import bisect
import collections
import contextlib
import stat
import struct
import zlib
from typing import AsyncIterator, Awaitable, Callable, Mapping

import msgspec

from .crypto import AesSource, ZipCryptoSource
from .decode import AES, DecoderFactory, require_extra, resolve_decoder
from .errors import EncryptedMember, InvalidArchive, MemberMismatch, NotAnArchive, ObjectChanged, ShortRead
from .models import SourceObject, SourceSeries, ZipLayer, ZipRecord, series_digest, series_keys
from .source import DecodedSource, Restore, read_all
from .source import aclose as _close
from .storage.base import ByteSource, ObjectReader
from .times import dos_time, filetime, unix_time

SLACK = 64  # over-read bytes past the predicted local header (ADR 0002)
# Ranges longer than PARALLEL_MIN are read as PIECE-byte ranges, PARALLEL at a time.
PARALLEL_MIN, PIECE, PARALLEL = 32 << 20, 8 << 20, 4
EOCD_TAIL = 65_557  # 22 + 65535: the end record plus the largest comment
NESTED_TAIL = 4 << 20  # the tail kept from one decode of a non-seekable parent

_EOCD = struct.Struct("<IHHHHIIH")  # 22 bytes
_EOCD_SIG = b"PK\x05\x06"
_LOC64 = struct.Struct("<IIQI")  # 20 bytes
_LOC64_SIG = 0x07064B50
_EOCD64 = struct.Struct("<IQHHIIQQQQ")  # 56 bytes
_EOCD64_SIG = 0x06064B50
_EOCD64_SIG_BYTES = b"PK"
_CDH = struct.Struct("<IHHHHHHIIIHHHHHII")  # 46 bytes
_CDH_SIG = 0x02014B50
_LFH = struct.Struct("<IHHHHHIIIHH")  # 30 bytes
_LFH_SIG = b"PK\x03\x04"
_EXTRA_HDR = struct.Struct("<HH")
_U32 = 0xFFFFFFFF
_U16 = 0xFFFF

class NotZip(NotAnArchive):
    """No end of central directory record: the bytes are not a zip. Format
    detection catches it and tries the next format."""


class ZipFacts(msgspec.Struct, frozen=True):
    """Facts from the end records, known before the first Member."""

    member_count: int | None  # from the end record; None when a 16-bit count may have wrapped
    zip64: bool
    comment: str  # archive comment, UTF-8 when it decodes, else CP437
    source: tuple[SourceObject, ...]  # every Part, in order, with sizes
    delta: int = 0  # bytes in front of the zip (the prefix correction)
    head: bytes = b""  # the first 512 bytes when the tail read already covered them


class Parts:
    """The storage objects of one Archive read as one byte range, Part after Part.

    One object reads straight through and needs no size. Several objects need every
    size: a missing one costs one HEAD the first time a read needs the layout."""

    def __init__(self, reader: ObjectReader, source: tuple[SourceObject, ...], series: SourceSeries | None = None):
        if not source and series is None:
            raise InvalidArchive("a Layer needs at least one source object")
        self.reader = reader
        self.source = tuple(source)
        self.series = series  # resolved into `source` by HEADs on first use (ADR 0010)
        sizes = [obj.size for obj in self.source]
        self.size = None if None in sizes or series is not None else sum(sizes)
        self.seekable = True
        self._starts: list[int] | None = None  # start of each Part, then the total size
        self._layout: asyncio.Future | None = None  # the HEADs in flight, shared by concurrent reads

    async def starts(self) -> list[int]:
        """The offset where each Part starts, followed by the total size. Missing
        sizes are HEADed once, in parallel, however many reads wait for them."""
        if self._starts is None:
            if self._layout is None:
                self._layout = asyncio.ensure_future(self._head_sizes())
            try:
                self._starts = await asyncio.shield(self._layout)
            except BaseException:
                if self._layout.done():
                    self._layout = None  # a failed layout is retried by the next read
                raise
        return self._starts

    async def _resolve_series(self) -> None:
        """HEAD every object of the series, 16 at a time, and check its digest."""
        series = self.series
        limit = asyncio.Semaphore(16)

        async def head(key: str) -> SourceObject:
            async with limit:
                info = await self.reader.head(series.bucket, key)
            return SourceObject(bucket=series.bucket, key=key, etag=info.etag, size=info.size)

        objs = await asyncio.gather(*(head(k) for k in series_keys(series.first, series.count, series.naming)))
        if series_digest([(o.key, o.etag) for o in objs]) != series.digest:
            raise ObjectChanged(series.bucket, series.first, series.digest, "a different series digest")
        self.source = tuple(objs)

    async def _head_sizes(self) -> list[int]:
        if self.series is not None and not self.source:
            await self._resolve_series()
        async def size(obj: SourceObject) -> int:
            if obj.size is not None:
                return obj.size
            info = await self.reader.head(obj.bucket, obj.key, obj.version_id)
            if info.etag != obj.etag:
                raise ObjectChanged(obj.bucket, obj.key, obj.etag, info.etag)
            return info.size

        starts = [0]
        for n in await asyncio.gather(*(size(obj) for obj in self.source)):
            starts.append(starts[-1] + n)
        return starts

    async def part_end(self, pos: int) -> int:
        """The end of the Part that holds byte `pos`, or the total size for one object."""
        if len(self.source) == 1 and self.series is None:
            return self.source[0].size if self.source[0].size is not None else 1 << 62
        starts = await self.starts()
        return starts[min(bisect.bisect_right(starts, pos), len(starts) - 1)]

    def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        """ByteSource.read: the storage objects are seekable, so the hints do nothing."""
        return self.read_range(start, end)

    def read_range(self, start: int, end: int) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, total)), pinned per Part. A range
        longer than PARALLEL_MIN, in objects of known size, is read as PIECE-byte
        ranges with up to PARALLEL of them in flight, yielded in order, because one
        S3 stream is far slower than several. Shorter ranges are one GET per Part."""
        # A pointer's objects carry no size, but a fetch's range has a real end.
        stop = min(end, self.size) if self.size is not None else end if end < 1 << 60 else None
        if stop is not None and stop - start > PARALLEL_MIN:
            return self._read_pieces(start, stop)
        return self._sequential(start, end)

    def _sequential(self, start: int, end: int) -> AsyncIterator[bytes]:
        if len(self.source) == 1 and self.series is None:
            return self.reader.read_range(self.source[0], start, end)
        return self._read_parts(start, end)

    async def _read_pieces(self, start: int, end: int) -> AsyncIterator[bytes]:
        async def piece(s: int, e: int) -> bytes:
            data = b"".join([c async for c in self._sequential(s, e)])
            if len(data) != e - s:
                last = self.source[-1]
                raise ShortRead(f"s3://{last.bucket}/{last.key}: wanted {e - s} bytes at {s}, got {len(data)}")
            return data

        bounds = [(s, min(s + PIECE, end)) for s in range(start, end, PIECE)]
        pending: collections.deque[asyncio.Task] = collections.deque()
        try:
            for k in range(len(bounds)):
                while len(pending) < PARALLEL and k + len(pending) < len(bounds):
                    pending.append(asyncio.ensure_future(piece(*bounds[k + len(pending)])))
                yield await pending.popleft()
        finally:
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def _read_parts(self, start: int, end: int) -> AsyncIterator[bytes]:
        starts = await self.starts()
        end = min(end, starts[-1])
        i = bisect.bisect_right(starts, start) - 1
        while start < end:
            obj = self.source[i]
            s, e = start - starts[i], min(end, starts[i + 1]) - starts[i]
            got = 0
            stream = self.reader.read_range(obj, s, e)
            try:
                async for chunk in stream:
                    got += len(chunk)
                    yield chunk
            finally:
                await _close(stream)
            if got < e - s:
                raise ShortRead(f"s3://{obj.bucket}/{obj.key}: wanted {e - s} bytes at {s}, got {got}")
            start = starts[i + 1]
            i += 1

    async def get(self, start: int, end: int) -> bytes:
        """All bytes in [start, end), or ShortRead."""
        parts = [c async for c in self.read_range(start, end)]
        data = parts[0] if len(parts) == 1 else b"".join(parts)
        if len(data) < end - start:
            last = self.source[-1]
            raise ShortRead(f"s3://{last.bucket}/{last.key}: wanted {end - start} bytes at {start}, got {len(data)}")
        return data[: end - start]


class _View:
    """A ByteSource seen as a one-Part Archive, so scan_zip reads a zip nested in a
    Member the same way it reads one in storage."""

    source: tuple[SourceObject, ...] = ()

    def __init__(self, src: ByteSource):
        self.src = src

    async def starts(self) -> list[int]:
        if self.src.size is None:
            raise NotZip("a zip inside a stream of unknown size cannot be scanned")
        return [0, self.src.size]

    def read_range(self, start: int, end: int) -> AsyncIterator[bytes]:
        return self.src.read(start, end)

    async def get(self, start: int, end: int) -> bytes:
        data = await read_all(self.src, start, end)
        if len(data) < end - start:
            raise ShortRead(f"Member: wanted {end - start} bytes at {start}, got {len(data)}")
        return data[: end - start]


def _find_eocd(tail: bytes) -> int | None:
    """Offset in `tail` of the classic end record whose comment reaches exactly the
    end of `tail`, else of the last one whose comment fits, else None."""
    n = len(tail)
    fallback = None
    i = tail.rfind(_EOCD_SIG, 0, n - 18)
    while i >= 0:
        end = i + 22 + struct.unpack_from("<H", tail, i + 20)[0]
        if end == n:
            return i
        if end < n and fallback is None:
            fallback = i
        i = tail.rfind(_EOCD_SIG, 0, i + 3)
    return fallback


def _decode_comment(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("cp437")


_mtime_cache: dict[int, str | None] = {}


def _mtime(ddate: int, dtime: int) -> str | None:
    # Members of one Archive share few distinct timestamps, so a cache skips most formatting.
    k = ddate << 16 | dtime
    try:
        return _mtime_cache[k]
    except KeyError:
        if len(_mtime_cache) > 100_000:
            _mtime_cache.clear()
        v = _mtime_cache[k] = dos_time(ddate, dtime)
        return v


def _decode_name(raw: bytes, flags: int, unicode_path: str | None = None) -> str:
    """Member name: the 0x7075 Unicode Path when given, else UTF-8 with flag bit 11,
    else CP437. Cut at the first NUL. Never raises."""
    if unicode_path is not None:
        name = unicode_path
    elif raw.isascii():
        name = raw.decode("ascii")
    elif flags & 0x800:
        name = raw.decode("utf-8", "replace")
    else:
        name = raw.decode("cp437")
    i = name.find("\0")
    return name if i < 0 else name[:i]


def _parse_extra(extra: bytes, raw: bytes, usize: int, csize: int, lho: int, disk: int, meta: dict):
    """Walk a central extra field. Returns (usize, csize, lho, disk, unicode_path)
    and puts FileMeta fields in `meta`. The Zip64 extra (0x0001) holds only the
    saturated fields, in that order. Times come from the NTFS extra (0x000a)
    before the extended timestamp (0x5455), and uid and gid from 0x7875."""
    unicode_path = None
    zip64_seen = False
    i, n = 0, len(extra)
    while i + 4 <= n:
        hid, hlen = _EXTRA_HDR.unpack_from(extra, i)
        body = extra[i + 4 : i + 4 + hlen]
        i += 4 + hlen
        if hid == 0x0001:
            zip64_seen = True
            j = 0
            try:
                if usize == _U32:
                    (usize,) = struct.unpack_from("<Q", body, j)
                    j += 8
                if csize == _U32:
                    (csize,) = struct.unpack_from("<Q", body, j)
                    j += 8
                if lho == _U32:
                    (lho,) = struct.unpack_from("<Q", body, j)
                    j += 8
                if disk == _U16:
                    (disk,) = struct.unpack_from("<I", body, j)
            except struct.error:
                raise InvalidArchive(f"Zip64 extra field of {raw!r} is too short") from None
        elif hid == 0x7075 and hlen >= 5 and body[0] == 1:
            if struct.unpack_from("<I", body, 1)[0] == zlib.crc32(raw):
                unicode_path = body[5:].decode("utf-8", "replace")
        elif hid == 0x000A:
            _ntfs_extra(body, meta)
        elif hid == 0x5455 and body:
            # `body` may be shorter than hlen when the field is cut off: check its length.
            j = 1
            for bit, field in ((1, "mtime"), (2, "atime"), (4, "btime")):
                if body[0] & bit and j + 4 <= len(body):
                    meta.setdefault(field, unix_time(struct.unpack_from("<i", body, j)[0]))
                    j += 4
        elif hid == 0x7875 and len(body) >= 3 and body[0] == 1:
            usz = body[1]
            if 3 + usz <= len(body) and 3 + usz + body[2 + usz] <= len(body):
                meta["uid"] = int.from_bytes(body[2 : 2 + usz], "little")
                meta["gid"] = int.from_bytes(body[3 + usz : 3 + usz + body[2 + usz]], "little")
    if not zip64_seen and (usize == _U32 or csize == _U32 or lho == _U32):
        raise InvalidArchive(f"central entry {raw!r} has a Zip64 marker but no Zip64 extra field")
    return usize, csize, lho, disk, unicode_path


def _ntfs_extra(body: bytes, meta: dict) -> None:
    """The NTFS extra field: 4 reserved bytes, then tagged attributes. Tag 1 holds
    the modified, accessed and created FILETIMEs. A zero FILETIME is one the
    writer did not set (7-Zip writes zeros), so it is left out."""
    j = 4
    while j + 4 <= len(body):
        tag, size = struct.unpack_from("<HH", body, j)
        if tag == 1 and size >= 24 and j + 28 <= len(body):
            m, a, c = struct.unpack_from("<QQQ", body, j + 4)
            meta.update({k: filetime(t) for k, t in (("mtime", m), ("atime", a), ("btime", c)) if t})
        j += 4 + size


_NO_META: dict = {}  # shared and never written: an entry with no extra field
_DOS_HOSTS = (0, 10, 14)  # MS-DOS, Windows NTFS and VFAT: external attributes are DOS attributes


def _parse_entries(buf: bytes, delta: int, out: list, disks: tuple[int, ...] | None = None) -> int:
    """Parse every whole central directory entry in `buf` into `out`. Returns the
    bytes consumed. The caller carries the rest into the next chunk. `disks` holds
    the start of each Part of a spanned Archive, else None and every disk must be 0."""
    unpack = _CDH.unpack_from
    crc32 = zlib.crc32
    append = out.append
    is_link = stat.S_ISLNK
    n = len(buf)
    pos = 0
    while pos + 46 <= n:
        (sig, made_by, _, flags, method, dtime, ddate, crc, csize, usize,
         nlen, xlen, clen, disk, _, ext, lho) = unpack(buf, pos)
        if sig != _CDH_SIG:
            raise InvalidArchive(f"bad central directory entry signature {sig:#010x}")
        nstart = pos + 46
        end = nstart + nlen + xlen + clen
        if end > n:
            break
        raw = buf[nstart : nstart + nlen]
        unicode_path = None
        meta = _NO_META
        if xlen:
            meta = {}
            usize, csize, lho, disk, unicode_path = _parse_extra(
                buf[nstart + nlen : nstart + nlen + xlen], raw, usize, csize, lho, disk, meta)
        elif usize == _U32 or csize == _U32 or lho == _U32:
            raise InvalidArchive(f"central entry {raw!r} has a Zip64 marker but no Zip64 extra field")
        if disks is not None and disk < len(disks):
            lho += disks[disk]
        elif disk:
            raise InvalidArchive(f"Member {raw!r} is on disk {disk}, but the Archive has "
                                 f"{len(disks) if disks else 1} Part(s)")
        name = _decode_name(raw, flags, unicode_path)
        host = made_by >> 8
        unix = host == 3
        mode = ext >> 16
        if name.endswith("/") or (ext & 0x10 and usize == 0):
            kind = "dir"
        elif unix and is_link(mode):
            kind = "link"
        else:
            kind = "file"
        mode = mode if unix and mode else None
        attrib = ext & 0xFFFF if host in _DOS_HOSTS else None
        if meta:  # times or owner from extra fields: the rare, slower path
            meta.setdefault("mtime", _mtime(ddate, dtime))
            append(ZipRecord(kind, name, lho + delta, csize, usize, method, crc, nlen + xlen, crc32(raw),
                             bool(flags & 1) or method == 99, mode=mode, attrib=attrib, **meta))
        else:
            append(ZipRecord(kind, name, lho + delta, csize, usize, method, crc, nlen + xlen, crc32(raw),
                             bool(flags & 1) or method == 99, mtime=_mtime(ddate, dtime), mode=mode, attrib=attrib))
        pos = end
    return pos


async def _ranges(parts: Parts, start: int, end: int, chunk_size: int, concurrency: int) -> AsyncIterator[bytes]:
    """Read [start, end) in chunk_size ranges, up to `concurrency` in flight, yielded in order."""
    pending: collections.deque[asyncio.Task] = collections.deque()
    pos = start
    try:
        while pos < end or pending:
            while pos < end and len(pending) < concurrency:
                stop = min(pos + chunk_size, end)
                pending.append(asyncio.ensure_future(parts.get(pos, stop)))
                pos = stop
            yield await pending.popleft()
    finally:
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)


FindParts = Callable[[int], Awaitable[tuple[SourceObject, ...]]]


async def scan_zip(reader: ObjectReader | None, source: tuple[SourceObject, ...], *,
                   find_parts: FindParts | None = None, parent: ByteSource | None = None,
                   chunk_size: int = 8 << 20, concurrency: int = 4) -> tuple[ZipFacts, AsyncIterator[ZipRecord]]:
    """Read the end records of the zip in `source` and return its facts plus an async
    iterator of one ZipRecord per central directory entry, in order.

    `source` holds the Parts in order, each with its size (the caller HEADed). The
    end records are in the last Part. When there is one Part and its end record
    names disk N above 0, `find_parts(N)` returns all N + 1 Parts. An end record on
    disk 0 with several Parts is a byte-split Archive.

    This call makes one GET of the last min(size, EOCD_TAIL) bytes, plus one GET when
    the Zip64 end record or its locator lies before that tail. The iterator reads the
    central directory in chunk_size ranges, `concurrency` in flight, unless it lies
    inside the tail. It checks the local header signature of the first record before
    yielding it, and of the record with the highest lho after the last. Bytes already
    in the tail are never read again.

    `parent` scans a zip nested in a Member instead of one in storage, with source
    (). Each read of a non-seekable parent decodes from the start, so its tail read
    keeps the last NESTED_TAIL bytes (a central directory that fits needs no second
    decode), its central directory is read in one read, and the highest local header
    is not checked: each fetch checks its own."""
    if chunk_size < 1 or concurrency < 1:
        raise ValueError("chunk_size and concurrency must be at least 1")
    if parent is not None:
        parts, label = _View(parent), "the Member"
        if not parent.seekable:
            chunk_size, concurrency = 1 << 62, 1
    else:
        if any(obj.size is None for obj in source):
            raise ValueError("scan_zip needs every size; HEAD the objects first")
        parts, label = Parts(reader, source), f"s3://{source[-1].bucket}/{source[-1].key}"
    starts = await parts.starts()
    # The tail covers the last EOCD_TAIL bytes of every Part together, because a
    # byte-split cut can fall inside the end record or the comment.
    seekable = parent is None or parent.seekable
    tail_start = starts[-1] - min(starts[-1], EOCD_TAIL if seekable else NESTED_TAIL)
    tail = await parts.get(tail_start, starts[-1]) if starts[-1] else b""

    i = _find_eocd(tail)
    if i is None:
        raise NotZip(f"{label} has no end of central directory record")
    _, disk, cd_disk, _, count, cd_size, cd_offset, clen = _EOCD.unpack_from(tail, i)
    if disk == _U16 and i >= 20:
        # Zip64 writers may saturate the classic disk number. The locator holds the disk count.
        sig, _, _, disks = _LOC64.unpack_from(tail, i - 20)
        if sig == _LOC64_SIG:
            disk = max(disks - 1, 0)
    if disk and len(source) == 1:
        if find_parts is None:
            raise InvalidArchive(f"end record is on disk {disk}: pass every Part of the split Archive")
        source = tuple(await find_parts(disk))
        parts = Parts(reader, source)
        starts = await parts.starts()
        tail_start += starts[-2]
    size = starts[-1]
    spanned = disk > 0
    if spanned and disk != len(source) - 1:
        raise InvalidArchive(f"end record is on disk {disk}, but {len(source)} Parts were given")

    def disk_start(d: int, what: str) -> int:
        if d and not spanned or d >= max(len(source), 1):
            raise InvalidArchive(f"{what} names disk {d}, but the Archive has {len(source) if spanned else 1} disk(s)")
        return starts[d] if spanned else 0

    comment = _decode_comment(tail[i + 22 : i + 22 + clen])
    end_pos = tail_start + i

    async def read(start: int, end: int) -> bytes:
        if start >= tail_start:
            return tail[start - tail_start : end - tail_start]
        return await parts.get(start, end)

    # Zip64: the locator sits right before the classic end record, and the Zip64 end
    # record right before the locator. One GET covers both when they lie before the tail.
    zip64 = False
    loc_pos = end_pos - 20
    if loc_pos >= 0:
        rec_pos = loc_pos - 56
        head = await read(max(rec_pos, 0), end_pos) if loc_pos < tail_start else None
        loc = head[-20:] if head is not None else tail[loc_pos - tail_start : i]
        sig, loc_disk, z64_offset, disks = _LOC64.unpack(loc)
        if sig == _LOC64_SIG and rec_pos >= 0:
            # A Zip64 end record may carry an extensible data sector (APPNOTE 4.3.14), so
            # it can start before loc_pos - 56. Its size field says how long it is.
            first56 = head[:56] if head is not None else await read(rec_pos, loc_pos)
            if first56[:4] != _EOCD64_SIG_BYTES:
                rec_pos, head = await _find_eocd64(read, z64_offset, loc_pos), None
        if sig == _LOC64_SIG:
            zip64 = True
            if spanned and disks != len(source) or not spanned and disks > 1:
                raise InvalidArchive(f"Zip64 locator names {disks} disks, but {len(source)} Parts were given")
            # The prefix correction is fixed by where the record must sit, so the record
            # is read at locator offset + correction, and is not searched for.
            z64_pos = disk_start(loc_disk, "Zip64 locator") + z64_offset
            if rec_pos < 0 or rec_pos < z64_pos:
                raise InvalidArchive(f"Zip64 locator offset {z64_offset} lies past the locator")
            rec = head[:56] if head is not None else await read(rec_pos, rec_pos + 56)
            (sig, _, _, _, disk64, cd_disk, _, count, cd_size, cd_offset) = _EOCD64.unpack(rec)
            if sig != _EOCD64_SIG:
                raise InvalidArchive(f"no Zip64 end record at offset {rec_pos}")
            if disk64 != disk:
                raise InvalidArchive(f"Zip64 end record is on disk {disk64}, the end record on disk {disk}")
            end_pos = rec_pos

    cd_abs = disk_start(cd_disk, "end record") + cd_offset
    delta = (end_pos - cd_size) - cd_abs
    if end_pos - cd_size < 0:
        raise InvalidArchive(f"central directory of {cd_size} bytes overruns the object")
    if delta < 0:
        raise InvalidArchive(f"central directory offset {cd_offset} lies past the central directory")
    cd_start = cd_abs + delta
    cd_end = end_pos
    disk_starts = tuple(starts[:-1]) if spanned else None
    # A classic end record holds a 16-bit count, and some writers let it wrap past
    # 65,535 instead of writing Zip64 records. When it may have wrapped, say unknown.
    if not zip64 and cd_size >= 65_536 * 46:
        count = None
    facts = ZipFacts(member_count=count, zip64=zip64, comment=comment, source=source, delta=delta,
                     head=tail[:512] if tail_start == 0 else b"")

    async def check_local(rec: ZipRecord) -> None:
        sig = await read(rec.lho, rec.lho + 4) if rec.lho + 4 <= size else b""
        if sig != _LFH_SIG:
            raise InvalidArchive(f"no local header signature for Member {rec.name!r} at offset {rec.lho}")

    async def records() -> AsyncIterator[ZipRecord]:
        if cd_start >= tail_start:
            chunks = _one(tail[cd_start - tail_start : cd_end - tail_start])
        else:
            chunks = _ranges(parts, cd_start, cd_end, chunk_size, concurrency)
        carry = b""
        first = last = None
        out: list[ZipRecord] = []
        # With several Parts, the first Member found in each Part has its local header
        # checked, so Parts passed out of order fail here and not at fetch.
        checked: set[int] = set()
        multi = len(source) > 1
        async with contextlib.aclosing(chunks):
            async for chunk in chunks:
                buf = carry + chunk if carry else chunk
                used = _parse_entries(buf, delta, out, disk_starts)
                carry = buf[used:]
                if not out:
                    continue
                if first is None:
                    first = last = out[0]
                    await check_local(first)
                for rec in out:
                    if rec.lho > last.lho:
                        last = rec
                    if multi:
                        k = bisect.bisect_right(starts, rec.lho) - 1
                        if k not in checked:
                            checked.add(k)
                            await check_local(rec)
                    yield rec
                out.clear()
        if carry:
            raise InvalidArchive(f"central directory ends inside an entry ({len(carry)} bytes left)")
        if last is not None and last is not first and seekable:
            await check_local(last)

    return facts, records()


async def _find_eocd64(read, z64_offset: int, loc_pos: int) -> int:
    """Position of a Zip64 end record with an extensible data sector: the record whose
    size field makes it end at the locator. Searches the 64 KiB before the locator."""
    start = max(0, loc_pos - 65_536)
    window = await read(start, loc_pos)
    j = len(window)
    while (j := window.rfind(_EOCD64_SIG_BYTES, 0, j)) >= 0:
        if j + 12 <= len(window):
            (rec_size,) = struct.unpack_from("<Q", window, j + 4)
            if start + j + 12 + rec_size == loc_pos:
                return start + j
    raise InvalidArchive(f"no Zip64 end record before the locator (offset {z64_offset})")


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data


class ZipContainer:
    """A mounted zip Archive (ADR 0007) over its parent ByteSource: the Parts in
    storage, or the decoded bytes of an outer Member. Mounting reads nothing.

    `decoders` overrides built-in decoders by method code. `restore` builds a
    decoder at a seek checkpoint for Deflate Members (ADR 0009)."""

    def __init__(self, parent: ByteSource, *, decoders: Mapping[int, DecoderFactory] | None = None,
                 restore: Restore | None = None):
        self.parent = parent
        self._decoders = decoders
        self._restore = restore

    def open(self, layer: ZipLayer, password: bytes | None = None) -> DecodedSource:
        """The Member's decoded bytes, checked. An encrypted Member decrypts with
        `password`. Raises EncryptedMember (no password) or
        UnsupportedCompressionMethod before any I/O."""
        if layer.encrypted or layer.method == AES:
            return self._open_encrypted(layer, password)
        factory = resolve_decoder(layer.method, overrides=self._decoders)
        if factory is None and layer.csize != layer.usize:
            raise InvalidArchive(f"Stored Member {layer.name!r} stores {layer.csize} bytes but says {layer.usize}")
        deflate = layer.method == 8 and factory is not None
        return DecodedSource(ZipMemberSource(self.parent, layer), factory, layer.usize, layer.crc32,
                             kind="deflate" if deflate else None, restore=self._restore if deflate else None)

    def _open_encrypted(self, layer: ZipLayer, password: bytes | None) -> DecodedSource:
        """ZipCrypto, or WinZip AES for method 99. An AES Member's real method and AE
        version are in its local header, so its decoder resolves after the first read."""
        if password is None:
            raise EncryptedMember(f"Member {layer.name!r} is encrypted: pass password=, or raw fetch its stored bytes")
        stored = ZipMemberSource(self.parent, layer)
        if layer.method != AES:
            factory = resolve_decoder(layer.method, overrides=self._decoders)
            if factory is None and layer.csize != layer.usize + 12:  # ZipCrypto adds a 12-byte header
                raise InvalidArchive(f"Stored Member {layer.name!r} stores {layer.csize} bytes but says {layer.usize}")
            return DecodedSource(ZipCryptoSource(stored, password, layer.crc32), factory, layer.usize, layer.crc32)
        require_extra(AES)
        aes = AesSource(stored, password)

        def resolve() -> tuple[DecoderFactory | None, int | None]:
            # AE-2 writes CRC 0 and relies on the authentication code.
            return resolve_decoder(aes.method, overrides=self._decoders), layer.crc32 if aes.version == 1 else None

        return DecodedSource(aes, None, layer.usize, None, resolve=resolve)

    def open_stored(self, layer: ZipLayer) -> ZipMemberSource:
        """The Member's stored bytes, for raw fetch. No I/O until the first read."""
        return ZipMemberSource(self.parent, layer)


class ZipMemberSource:
    """The stored bytes of one zip Member, `size` = csize (storage.base.ByteSource).

    The first read finds the data offset by over-reading the local header (ADR
    0002) and caches it. Later reads GET the data range directly."""

    def __init__(self, parent: ByteSource, layer: ZipLayer):
        self._parts = parent
        self._layer = layer
        self.size = layer.csize
        self.seekable = parent.seekable
        # The whole local header, once a read has seen it. Only an encrypted Member
        # waits for all of it, since decryption reads its flags, time and extra field.
        self.header: bytes | None = None
        self._keep_header = layer.encrypted or layer.method == 99
        self._data: int | None = None  # data offset in the parent once the local header is checked

    @property
    def name(self) -> str:
        return self._layer.name

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield exactly stored bytes [start, end), streamed as they arrive."""
        if not 0 <= start <= end <= self.size:
            raise ValueError(f"range [{start}, {end}) is outside Member of {self.size} bytes")
        self._limit = discard_limit
        if self._data is None:
            if start == 0:
                async for chunk in self._read_with_header(end):
                    yield chunk
                return
            async for _ in self._read_with_header(0):
                pass
        if start == end:
            return
        want = end - start
        got = 0
        stream = self._parts.read(self._data + start, self._data + end, discard_limit=discard_limit)
        try:
            async for chunk in stream:
                if got + len(chunk) > want:
                    chunk = chunk[: want - got]
                got += len(chunk)
                if chunk:
                    yield chunk
        finally:
            await _close(stream)
        if got < want:
            raise self._short(got, want)

    def _short(self, got: int, want: int) -> ShortRead:
        return ShortRead(f"Member {self._layer.name!r}: wanted {want} stored bytes, got {got}")

    def _check_header(self, buf: bytearray) -> int | None:
        """The data offset once `buf` (bytes from lho) holds the local header up to the
        end of its name, else None. Raises on a bad signature or name CRC."""
        layer = self._layer
        if len(buf) >= 4 and buf[:4] != _LFH_SIG:
            raise InvalidArchive(f"no local header signature for Member {layer.name!r} at offset {layer.lho}")
        if len(buf) < 30:
            return None
        n, m = struct.unpack_from("<HH", buf, 26)
        if len(buf) < 30 + n:
            return None
        if zlib.crc32(buf[30 : 30 + n]) != layer.name_crc:
            raise MemberMismatch(
                f"local header at offset {layer.lho} names a different Member than {layer.name!r}")
        return layer.lho + 30 + n + m

    async def _read_with_header(self, end: int) -> AsyncIterator[bytes]:
        """Yield stored bytes [0, end) from one GET that starts at the local header,
        and keep the header in `header`. When the header runs past the prediction,
        make one tail GET for the rest."""
        layer = self._layer
        lho = layer.lho
        buf = bytearray()
        data = None
        pos = lho  # absolute offset of the next byte from storage
        sent = 0
        stop = lho + 30 + layer.hint + SLACK + end
        if len(getattr(self._parts, "source", ())) > 1 or getattr(self._parts, "series", None) is not None:
            # The over-read is slack for a longer local header. Never let it open a GET
            # on the next Part when the predicted bytes end inside this one.
            predicted = stop - SLACK
            part_end = await self._parts.part_end(max(predicted - 1, lho))
            if predicted <= part_end < stop:
                stop = part_end
        for tail_get in (False, True):
            stream = self._parts.read(pos, stop, discard_limit=self._limit)
            try:
                async for chunk in stream:
                    cstart = pos
                    pos += len(chunk)
                    if buf is not None:
                        buf += chunk
                        if data is None:
                            data = self._check_header(buf)
                            if data is None:
                                continue
                        if pos < data and self._keep_header:
                            continue  # the extra field is not all here yet
                        if pos >= data:
                            self.header = bytes(buf[: data - lho])
                        chunk, cstart, buf = bytes(buf), lho, None
                    if pos <= data or sent == end:
                        continue
                    piece = chunk[max(data - cstart, 0) : data - cstart + end]
                    piece = piece[: end - sent]
                    sent += len(piece)
                    yield piece
            finally:
                await _close(stream)
            if buf is None and sent == end:
                self._data = data
                return
            if tail_get or (data is None and len(buf) < 30):
                raise self._short(sent, end)
            # The header ran longer than 30 + hint + SLACK: read what is left in one GET.
            if data is None:
                n, m = struct.unpack_from("<HH", buf, 26)
                stop = lho + 30 + n + m + end
            else:
                stop = data + end
