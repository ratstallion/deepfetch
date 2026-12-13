"""NTFS scanner and NtfsContainer, in pure Python.

`scan_ntfs` reads the boot sector, finds the MFT from record 0, and reads the MFT
twice: the first pass keeps each directory's parent and name, the second yields
one NtfsRecord per in-use file or directory with its full path.
`NtfsContainer.open` returns a ByteSource over one file's unnamed `$DATA`, or
over one named `$DATA` stream (an alternate data stream) when the Layer names it.

Every MFT record has its update sequence fixups applied, and a record whose
fixups do not match raises CorruptData. Compressed (LZNT1) files decode one
compression unit at a time, so a read decodes only the units it covers.
WOF-compressed (CompactOS) files decode from their `WofCompressedData` stream one
chunk at a time (wof.py).
Encrypted (EFS) files raise EncryptedMember from `open`. `open_stored` returns
the stored runs of either, as they are on disk.
"""

from __future__ import annotations

import asyncio
import bisect
import contextlib
import struct
from typing import AsyncIterator, NamedTuple

from .. import readahead
from ..codecs import native
from ..errors import (CorruptData, EncryptedMember, InvalidArchive, MemberMismatch,
                     UnsupportedCompressionMethod)
from ..models import NtfsLayer, NtfsRecord, Seek
from ..times import filetime
from ..source import aclose, read_exact, short_read
from ..storage.base import ByteSource
from .wof import WOF_STREAM, wof_algorithm, wof_read

SIGNATURE = b"NTFS    "  # at offset 3 of the boot sector
ROOT = 5  # the root directory's record number
FIRST_USER = 24  # records below this are system metafiles or reserved

_SI, _ATTR_LIST, _FILE_NAME, _DATA, _REPARSE = 0x10, 0x20, 0x30, 0x80, 0xC0
_END = 0xFFFFFFFF
_IN_USE, _IS_DIR = 0x0001, 0x0002
_COMPRESSED, _ENCRYPTED = 0x0001, 0x4000  # attribute flags
_FIXUP_STRIDE = 512
_ZEROS = bytes(1 << 20)
# $FILE_NAME namespaces in order of preference: Win32 and Win32+DOS, then POSIX, then DOS.
_NS_RANK = {1: 0, 3: 0, 0: 1, 2: 2}


_close = aclose


def _read_all(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "NTFS")


class Run(NamedTuple):
    """`length` clusters starting at virtual cluster `vcn`, stored from logical
    cluster `lcn`, or sparse when `lcn` is None."""

    vcn: int
    length: int
    lcn: int | None


def decode_runs(raw: bytes, vcn: int = 0) -> list[Run]:
    """Decode NTFS mapping pairs starting at `vcn`. A pair with no offset is sparse."""
    runs: list[Run] = []
    lcn = 0
    p = 0
    while p < len(raw) and raw[p] != 0:
        nlen, noff = raw[p] & 0x0F, raw[p] >> 4
        p += 1
        if nlen == 0 or p + nlen + noff > len(raw):
            raise CorruptData("NTFS data run list is malformed")
        length = int.from_bytes(raw[p : p + nlen], "little")
        p += nlen
        if noff:
            lcn += int.from_bytes(raw[p : p + noff], "little", signed=True)
            p += noff
            runs.append(Run(vcn, length, lcn))
        else:
            runs.append(Run(vcn, length, None))
        vcn += length
    return runs


class _Attr(NamedTuple):
    """One attribute record. Resident attributes hold `value`; non-resident ones
    hold `runs` for VCNs from `vcn`, and the sizes when `vcn` is 0."""

    type: int
    name: str
    flags: int
    value: bytes | None
    vcn: int
    runs: list[Run]
    data_size: int
    init_size: int
    cunit: int  # log2 of the compression unit in clusters, 0 when not compressed


class _Record(NamedTuple):
    number: int
    seq: int
    flags: int
    base: int  # the base record's number, 0 for a base record
    attrs: list[_Attr]


def _fixup(buf: bytearray, number: int) -> None:
    """Apply update sequence fixups in place. CorruptData when a sector's last two
    bytes do not hold the update sequence number."""
    usa_off, usa_count = struct.unpack_from("<HH", buf, 4)
    if usa_count < 1 or usa_off + 2 * usa_count > len(buf) or (usa_count - 1) * _FIXUP_STRIDE > len(buf):
        raise CorruptData(f"NTFS MFT record {number} has a bad update sequence array")
    usn = buf[usa_off : usa_off + 2]
    for i in range(1, usa_count):
        end = i * _FIXUP_STRIDE
        if buf[end - 2 : end] != usn:
            raise CorruptData(f"NTFS MFT record {number}: update sequence fixup {i} does not match")
        buf[end - 2 : end] = buf[usa_off + 2 * i : usa_off + 2 * i + 2]


def parse_record(raw: bytes, number: int) -> _Record | None:
    """Parse one MFT record. None for a record never written (no `FILE` magic);
    CorruptData for a bad fixup or attribute."""
    if raw[:4] != b"FILE":
        if raw[:4] == b"BAAD":
            raise CorruptData(f"NTFS MFT record {number} is marked BAAD")
        return None
    buf = bytearray(raw)
    _fixup(buf, number)
    seq, _links, attr_off, flags, used = struct.unpack_from("<HHHHI", buf, 0x10)
    base = int.from_bytes(buf[0x20:0x26], "little")
    attrs: list[_Attr] = []
    p = attr_off
    limit = min(used, len(buf))
    while p + 8 <= limit:
        atype, alen = struct.unpack_from("<II", buf, p)
        if atype == _END:
            break
        if alen < 16 or p + alen > limit:
            raise CorruptData(f"NTFS MFT record {number}: attribute at offset {p} overruns the record")
        nonres, name_len, name_off, aflags = struct.unpack_from("<BBHH", buf, p + 8)
        name = bytes(buf[p + name_off : p + name_off + 2 * name_len]).decode("utf-16-le", "backslashreplace")
        if nonres:
            vcn, _last, runs_off, cunit = struct.unpack_from("<QQHH", buf, p + 0x10)
            _alloc, dsize, isize = struct.unpack_from("<QQQ", buf, p + 0x28)
            runs = decode_runs(bytes(buf[p + runs_off : p + alen]), vcn)
            attrs.append(_Attr(atype, name, aflags, None, vcn, runs, dsize, isize, cunit))
        else:
            vlen, voff = struct.unpack_from("<IH", buf, p + 0x10)
            if voff + vlen > alen:
                raise CorruptData(f"NTFS MFT record {number}: resident value overruns its attribute")
            value = bytes(buf[p + voff : p + voff + vlen])
            attrs.append(_Attr(atype, name, aflags, value, 0, [], vlen, vlen, 0))
        p += alen
    return _Record(number, seq, flags, base, attrs)


def _file_names(attrs: list[_Attr]) -> list[tuple[int, int, int, str, bytes]]:
    """(namespace rank, parent record, parent seq, name, value) of each $FILE_NAME."""
    out = []
    for a in attrs:
        if a.type == _FILE_NAME and a.value is not None and len(a.value) >= 0x42:
            ref = int.from_bytes(a.value[0:8], "little")
            n, ns = a.value[0x40], a.value[0x41]
            name = a.value[0x42 : 0x42 + 2 * n].decode("utf-16-le", "backslashreplace")
            out.append((_NS_RANK.get(ns, 3), ref & 0xFFFFFFFFFFFF, ref >> 48, name, a.value))
    return out


def _preferred_name(attrs: list[_Attr]) -> tuple[int, int, str, bytes] | None:
    """(parent record, parent seq, name, value) of the most preferred $FILE_NAME:
    Win32 or Win32+DOS over POSIX over DOS-only, the first in record order on a tie."""
    names = _file_names(attrs)
    if not names:
        return None
    return min(names, key=lambda n: n[0])[1:]


def _link_names(attrs: list[_Attr], is_dir: bool) -> list[tuple[int, int, str, bytes]]:
    """(parent record, parent seq, name, value) of each name a file is listed under:
    every hard link, without the DOS 8.3 aliases of a long name. A directory, or a
    file with only a DOS name, is listed under its preferred name alone."""
    preferred = _preferred_name(attrs)
    if preferred is None or is_dir:
        return [preferred] if preferred else []
    out = []
    for rank, parent, pseq, name, value in _file_names(attrs):
        if rank < 2 and (parent, name) not in {(p, n) for p, _, n, _ in out}:
            out.append((parent, pseq, name, value))
    return out or [preferred]


class _Stream(NamedTuple):
    """One $DATA stream of a file, its pieces joined."""

    resident: bytes | None
    runs: list[Run]
    size: int
    init_size: int
    flags: int
    cunit: int


def _data(attrs: list[_Attr], name: str = "") -> _Stream | None:
    """The $DATA stream called `name`, the unnamed one by default, or None."""
    pieces = sorted((a for a in attrs if a.type == _DATA and a.name == name), key=lambda a: a.vcn)
    if not pieces:
        return None
    first = pieces[0]
    if first.value is not None:
        return _Stream(first.value, [], len(first.value), len(first.value), first.flags, 0)
    runs = [r for a in pieces for r in a.runs]
    return _Stream(None, runs, first.data_size, first.init_size, first.flags, first.cunit)


def _stream_names(attrs: list[_Attr]) -> list[str]:
    """The names of a file's named $DATA streams, in record order, each once."""
    return list(dict.fromkeys(a.name for a in attrs if a.type == _DATA and a.name))


def _reparse_value(attrs: list[_Attr]) -> bytes | None:
    """The resident $REPARSE_POINT value, b"" for a non-resident one, None for none."""
    for a in attrs:
        if a.type == _REPARSE:
            return a.value if a.value is not None else b""
    return None


def _meta(attrs: list[_Attr], fn_value: bytes) -> dict:
    """The FileMeta fields from $STANDARD_INFORMATION (created, modified, MFT
    changed and accessed times, then the attribute flags) and the fn_ times from
    the $FILE_NAME value, which holds the same four times at offset 8."""
    meta = {}
    for a in attrs:
        if a.type == _SI and a.value is not None and len(a.value) >= 0x24:
            b, m, c, at, flags = struct.unpack_from("<QQQQI", a.value, 0)
            meta.update(btime=filetime(b), mtime=filetime(m), ctime=filetime(c), atime=filetime(at), attrib=flags)
            break
    if len(fn_value) >= 0x28:
        b, m, c, at = struct.unpack_from("<QQQQ", fn_value, 8)
        meta.update(fn_btime=filetime(b), fn_mtime=filetime(m), fn_ctime=filetime(c), fn_atime=filetime(at))
    return meta


def _segments(runs: list[Run], cluster: int, start: int, end: int) -> list[tuple[int | None, int]]:
    """Map [start, end) of a run list, in VCN order, to (disk offset or None for
    sparse, length) pieces, merging pieces that are adjacent on disk. Finds the
    first run by bisection, so mapping a small range of a long list is cheap."""
    out: list[tuple[int | None, int]] = []
    first = max(bisect.bisect_right(runs, start // cluster, key=lambda r: r.vcn) - 1, 0)
    for r in runs[first:] if first else runs:
        lo, hi = r.vcn * cluster, (r.vcn + r.length) * cluster
        if lo >= end:
            break
        s, e = max(lo, start), min(hi, end)
        if s >= e:
            continue
        off = None if r.lcn is None else r.lcn * cluster + (s - lo)
        if out:
            poff, plen = out[-1]
            if (off is None and poff is None) or (off is not None and poff is not None and poff + plen == off):
                out[-1] = (poff, plen + e - s)
                continue
        out.append((off, e - s))
    covered = sum(n for _, n in out)
    if covered < end - start:
        raise CorruptData(f"NTFS data runs cover {covered} of the {end - start} bytes at offset {start}")
    return out


_LZNT1_CHUNK = 4096
# The largest compression unit accepted. Windows writes 16 clusters of at most 4 KiB.
_UNIT_LIMIT = 1 << 20


def _lznt1_split(o: int) -> int:
    """The displacement shift of a back reference made after `o` output bytes: the
    displacement takes more bits, and the length fewer, the further into the chunk."""
    pos, shift = o - 1, 12
    while pos >= 0x10:
        pos >>= 1
        shift -= 1
    return shift


_LZNT1_SHIFT = [_lznt1_split(o) for o in range(_LZNT1_CHUNK + 1)]
_LZNT1_MASK = [(1 << s) - 1 for s in _LZNT1_SHIFT]


def _lznt1_runs(flags: int) -> tuple[int, ...]:
    """A flag byte's 8 tokens, low bit first, as runs: n > 0 is n literals, 0 is
    one back reference."""
    runs, n = [], 0
    for bit in range(8):
        if flags >> bit & 1:
            runs += [n, 0] if n else [0]
            n = 0
        else:
            n += 1
    return tuple(runs + [n] if n else runs)


_LZNT1_RUNS = [_lznt1_runs(f) for f in range(256)]


def _lznt1_chunk(src: bytes) -> bytearray:
    """One compressed LZNT1 chunk: groups of a flag byte and 8 tokens, each a
    literal byte or a 2-byte back reference whose split between displacement
    and length depends on how far into the chunk the output is. Each run of
    literals is copied at once; a reference copies only the bytes it needs."""
    out = bytearray()
    p, n = 0, len(src)
    shifts, masks, runs = _LZNT1_SHIFT, _LZNT1_MASK, _LZNT1_RUNS
    while p < n:
        flags = src[p]
        p += 1
        for run in runs[flags]:
            if run:
                out += src[p : p + run]  # a group cut short by the chunk's end copies what is there
                p += run
                continue
            if p >= n:
                break
            if p + 2 > n:
                raise CorruptData("LZNT1 back reference is cut short")
            token = src[p] | src[p + 1] << 8
            p += 2
            o = len(out)
            if o > _LZNT1_CHUNK:
                raise CorruptData("LZNT1 back reference points outside its chunk")
            disp = (token >> shifts[o]) + 1
            length = (token & masks[o]) + 3
            if disp > o or o + length > _LZNT1_CHUNK:
                raise CorruptData("LZNT1 back reference points outside its chunk")
            start = o - disp
            if disp >= length:
                out += out[start : start + length]
            else:
                out += (out[start:] * (length // disp + 1))[:length]
    return out


def lznt1_decompress(src: bytes, limit: int) -> bytes:
    """Decompress an LZNT1 stream of 4 KiB chunks to at most `limit` bytes. A
    chunk that decodes short is zero-filled to 4 KiB, as Windows does. With
    `deepfetch[ntfs]`, libfwnt decodes each chunk, and this module's decoder
    decides any chunk libfwnt fails on."""
    out = bytearray()
    p = 0
    fast = native.fwnt() is not None
    while p + 2 <= len(src) and len(out) < limit:
        header = src[p] | src[p + 1] << 8
        p += 2
        if header == 0:
            break
        size = (header & 0x0FFF) + 1
        if p + size > len(src):
            raise CorruptData("LZNT1 chunk runs past its compression unit")
        chunk = src[p : p + size]
        p += size
        if header & 0x8000:
            plain = native.lznt1_chunk(src[p - size - 2 : p]) if fast else None
            out += _lznt1_chunk(chunk) if plain is None else plain
            out += bytes(-len(out) % _LZNT1_CHUNK)
        elif size == _LZNT1_CHUNK:
            out += chunk
        else:
            raise CorruptData(f"LZNT1 stored chunk of {size} bytes, not {_LZNT1_CHUNK}")
    if len(out) > limit:
        raise CorruptData(f"LZNT1 compression unit decodes past {limit} bytes")
    return bytes(out)


# The largest $ATTRIBUTE_LIST read into memory. A real one holds a few thousand entries.
_ATTR_LIST_LIMIT = 1 << 20

# Extension records a scan keeps from its first pass, so attribute lists cost no GET
# in the second. Past this many bytes, the rest are read one GET each, as a fetch does.
_EXT_KEEP_LIMIT = 64 << 20
_UNIT_BATCH = 8 << 20  # most bytes one joined read of a fragmented file's nearby pieces takes
_FRAGMENT_LIMIT = 1 << 20  # bytes per concurrent range, including gaps


def _stretch(pieces: list[tuple[int | None, int]], i: int) -> tuple[int, int]:
    """Exclusive piece index and disk end for one forward read."""
    off, size = pieces[i]
    assert off is not None
    j, hi = i + 1, off + size
    while j < len(pieces):
        start, n = pieces[j]
        if start is None or not 0 <= start - hi < _UNIT_GAP or start + n - off > _UNIT_BATCH:
            break
        hi = start + n
        j += 1
    return j, hi


def _small_ranges(pieces: list[tuple[int | None, int]], i: int, j: int, off: int, hi: int) -> list[tuple[int, int, int, int]]:
    """Plan a bounded window without crossing holes or large streaming reads."""
    ranges = [(i, j, off, hi)]
    while j < len(pieces) and len(ranges) < 4 * readahead.DEPTH:
        base = pieces[j][0]
        if base is None:
            break
        stop, top = _stretch(pieces, j)
        if top - base > _FRAGMENT_LIMIT:
            break
        ranges.append((j, stop, base, top))
        j = stop
    return ranges


class _Volume:
    """What mounting learns: the cluster and record sizes and the MFT's runs."""

    def __init__(self, parent: ByteSource, cluster: int, rsize: int, mft_runs: list[Run], mft_size: int):
        self.parent = parent
        self.cluster = cluster
        self.rsize = rsize
        self.mft_runs = mft_runs
        self.count = mft_size // rsize

    async def read_mapped(self, runs: list[Run], start: int, end: int) -> AsyncIterator[bytes]:
        """The bytes in [start, end) of a run list, zeros for sparse runs. Pieces
        that follow each other on disk with gaps under _UNIT_GAP (a fragmented
        file's nearby fragments) are read in one parent read of at most
        _UNIT_BATCH. Drop gap bytes and overlap small scattered reads on
        seekable parents.
        Large ranges and lone pieces stream as they arrive."""
        pieces = _segments(runs, self.cluster, start, end)
        i = 0
        while i < len(pieces):
            off, n = pieces[i]
            if off is None:
                while n:
                    k = min(n, len(_ZEROS))
                    yield _ZEROS[:k]
                    n -= k
                i += 1
                continue
            j, hi = _stretch(pieces, i)
            if len(pieces) >= 4 and j < len(pieces) and hi - off <= _FRAGMENT_LIMIT and self.parent.seekable:
                ranges = _small_ranges(pieces, i, j, off, hi)
                if len(ranges) > 1:
                    def load(item):
                        return _read_all(self.parent, item[2], item[3])

                    async with contextlib.aclosing(readahead.ahead(ranges, load)) as reads:
                        async for (first, last, base, _), buf in reads:
                            for poff, pn in pieces[first:last]:
                                yield buf[poff - base : poff - base + pn]
                    i = ranges[-1][1]
                    continue
            if j == i + 1:
                got = 0
                stream = self.parent.read(off, off + n)
                try:
                    async for chunk in stream:
                        got += len(chunk)
                        yield chunk
                finally:
                    await _close(stream)
                if got != n:
                    raise short_read(self.parent, off, off + n, got, "NTFS")
            else:
                buf = await _read_all(self.parent, off, hi)
                for poff, pn in pieces[i:j]:
                    yield buf[poff - off : poff - off + pn]
            i = j

    async def raw_record(self, number: int) -> bytes:
        if not 0 <= number < self.count:
            raise MemberMismatch(f"NTFS MFT record {number} is past the end of the MFT")
        start = number * self.rsize
        return b"".join([c async for c in self.read_mapped(self.mft_runs, start, start + self.rsize)])

    async def record(self, number: int) -> _Record | None:
        return parse_record(await self.raw_record(number), number)

    async def attrs(self, rec: _Record, kept: dict[int, bytes] | None = None) -> list[_Attr]:
        """Every attribute of a base record, including those an $ATTRIBUTE_LIST
        places in extension records: from `kept` (raw records by number) when it
        holds them, else one read per extension record."""
        alist = next((a for a in rec.attrs if a.type == _ATTR_LIST), None)
        if alist is None:
            return rec.attrs
        if alist.value is not None:
            raw = alist.value
        else:
            if alist.init_size > _ATTR_LIST_LIMIT:
                raise CorruptData(f"NTFS MFT record {rec.number}: attribute list of {alist.init_size} bytes")
            raw = b"".join([c async for c in self.read_mapped(alist.runs, 0, alist.init_size)])
        out = list(rec.attrs)
        seen = {rec.number}
        p = 0
        while p + 0x1A <= len(raw):
            elen = struct.unpack_from("<H", raw, p + 4)[0]
            if elen < 0x1A:
                break
            ref = int.from_bytes(raw[p + 0x10 : p + 0x18], "little")
            num, seq = ref & 0xFFFFFFFFFFFF, ref >> 48
            if num not in seen:
                seen.add(num)
                raw_ext = kept.get(num) if kept else None
                ext = parse_record(raw_ext, num) if raw_ext is not None else await self.record(num)
                if ext is None or ext.seq != seq or ext.base != rec.number:
                    raise CorruptData(f"NTFS MFT record {rec.number}: extension record {num} does not belong to it")
                out += ext.attrs
            p += elen
        return out

    async def records(self, chunk_size: int) -> AsyncIterator[tuple[int, bytes]]:
        """(number, raw bytes) of every MFT record, read in order in `chunk_size`
        windows. The next window is read while this one's records are parsed."""
        rsize = self.rsize
        total = self.count * rsize
        step = max(chunk_size - chunk_size % rsize, rsize)
        starts = list(range(0, total, step))

        async def window(start: int) -> bytes:
            return b"".join([c async for c in self.read_mapped(self.mft_runs, start, min(start + step, total))])

        ahead = asyncio.ensure_future(window(starts[0])) if starts else None
        number = 0
        try:
            for k in range(len(starts)):
                buf = await ahead
                ahead = asyncio.ensure_future(window(starts[k + 1])) if k + 1 < len(starts) else None
                for i in range(len(buf) // rsize):
                    yield number, buf[i * rsize : (i + 1) * rsize]
                    number += 1
        finally:
            if ahead is not None:
                ahead.cancel()
                await asyncio.gather(ahead, return_exceptions=True)


async def mount_ntfs(parent: ByteSource) -> _Volume:
    """Read the boot sector and MFT record 0, and return the volume with the
    whole MFT's runs. Follows record 0's $ATTRIBUTE_LIST when it has one."""
    boot = await _read_all(parent, 0, 512)
    if boot[3:11] != SIGNATURE:
        raise InvalidArchive("not an NTFS Filesystem: no 'NTFS    ' signature at offset 3")
    bps = struct.unpack_from("<H", boot, 0x0B)[0]
    spc = boot[0x0D]
    if spc > 0x80:
        spc = 1 << (256 - spc)
    mft_lcn = struct.unpack_from("<Q", boot, 0x30)[0]
    cpr = struct.unpack_from("<b", boot, 0x40)[0]
    if bps not in (256, 512, 1024, 2048, 4096) or spc == 0:
        raise InvalidArchive(f"NTFS boot sector has a bad geometry: {bps} bytes per sector, {spc} per cluster")
    cluster = bps * spc
    rsize = 1 << -cpr if cpr < 0 else cpr * cluster
    if rsize < 512 or rsize > 65536 or rsize % _FIXUP_STRIDE:
        raise InvalidArchive(f"NTFS MFT record size {rsize} is not valid")
    start = mft_lcn * cluster
    rec0 = parse_record(await _read_all(parent, start, start + rsize), 0)
    if rec0 is None:
        raise InvalidArchive("NTFS MFT record 0 has no FILE signature")
    first = _data(rec0.attrs)
    if first is None or first.resident is not None:
        raise CorruptData("NTFS $MFT has no non-resident $DATA")
    sectors = struct.unpack_from("<Q", boot, 0x28)[0]
    # Total sectors excludes the backup boot sector. When a formatter leaves it 0,
    # the parent's size bounds the volume instead.
    volume_bytes = sectors * bps + bps if sectors else (parent.size or 1 << 62)

    def checked(runs: list[Run], size: int) -> _Volume:
        # A real $MFT is never sparse and never larger than its volume. A hostile one
        # would make a scan walk billions of empty records.
        if any(r.lcn is None for r in runs) or size > volume_bytes:
            raise InvalidArchive(f"NTFS $MFT of {size} bytes is sparse or larger than its volume")
        return _Volume(parent, cluster, rsize, runs, size)

    vol = checked(first.runs, first.init_size)
    if any(a.type == _ATTR_LIST for a in rec0.attrs):
        # Extension records of $MFT lie in the runs record 0 already holds.
        full = _data(await vol.attrs(rec0))
        vol = checked(full.runs, full.init_size)
    return vol


def _is_extension_or_free(rec: _Record | None) -> bool:
    return rec is None or not rec.flags & _IN_USE or rec.base != 0


async def scan_ntfs(parent: ByteSource, *, chunk_size: int = 8 << 20,
                    deleted: bool = False) -> AsyncIterator[NtfsRecord]:
    """Yield one NtfsRecord per in-use file or directory of the NTFS in `parent`,
    in MFT order. With `deleted`, also one per free MFT record that still holds a
    file, marked `deleted` (ADR 0017): under its path when its parent directories,
    live or deleted, still lead to the root, else under `$OrphanFiles/`.

    The MFT is read twice in `chunk_size` reads. Pass one keeps (parent record,
    parent seq, name) per directory; pass two yields records with `/`-joined paths.
    A file with several hard links is yielded once per name, as ext does, each
    with its own $FILE_NAME times; every name gives the same Member key.
    System metafiles, the root and everything under `$Extend` are not yielded, nor
    is a record whose parent chain does not reach the root (an orphan)."""
    vol = await mount_ntfs(parent)
    dirs: dict[int, tuple[int, int, int, str]] = {}  # record -> (seq, parent, parent seq, name)
    gone: dict[int, tuple[int, int, int, str]] = {}  # the same, for deleted directories
    kept: dict[int, bytes] = {}  # in-use extension records, raw, for attribute lists
    kept_bytes = 0
    listed: list[_Record] = []  # directories with an attribute list, named once `kept` is full
    async for number, raw in vol.records(chunk_size):
        # Flags (0x16) and the base reference (0x20) sit before the first fixup slot,
        # so they read right before parse_record applies the fixups.
        flags = raw[0x16]
        if raw[:4] != b"FILE":
            continue
        if not flags & _IN_USE:
            if deleted and flags & _IS_DIR and not any(raw[0x20:0x26]) and number >= FIRST_USER:
                rec = _parse_free(raw, number)
                name = rec and _preferred_name(rec.attrs)
                if name is not None:
                    gone[number] = (rec.seq, *name[:3])
            continue
        if any(raw[0x20:0x26]):
            if kept_bytes < _EXT_KEEP_LIMIT:
                kept[number] = raw
                kept_bytes += len(raw)
            continue
        if not flags & _IS_DIR:
            continue
        rec = parse_record(raw, number)
        if any(a.type == _ATTR_LIST for a in rec.attrs):
            listed.append(rec)
            continue
        name = _preferred_name(rec.attrs)
        if name is not None:
            dirs[number] = (rec.seq, *name[:3])
    for rec in listed:
        name = _preferred_name(await vol.attrs(rec, kept))
        if name is not None:
            dirs[rec.number] = (rec.seq, *name[:3])

    paths: dict[int, str | None] = {ROOT: ""}

    def dir_path(number: int, seq: int) -> str | None:
        """The path of a directory, or None when it is not reachable from the root."""
        chain = []
        while number not in paths:
            entry = dirs.get(number)
            if entry is None or entry[0] != seq or number < FIRST_USER or len(chain) > len(dirs):
                for n in chain:
                    paths[n] = None
                return None
            chain.append(number)
            _, number, seq, _ = entry
        base = paths[number]
        for n in reversed(chain):
            base = None if base is None else (base + "/" if base else "") + dirs[n][3]
            paths[n] = base
        return paths[chain[0]] if chain else base

    gone_paths: dict[tuple[int, int], str | None] = {}

    def deleted_path(number: int, seq: int, depth: int = 0) -> str | None:
        """The path of a deleted file's parent: a live directory, or a deleted one,
        whose sequence number went up by one when it was freed. None if lost."""
        if number == ROOT:
            return ""
        if (number, seq) in gone_paths:
            return gone_paths[number, seq]
        out = None
        live = dirs.get(number)
        if live is not None and live[0] == seq:
            out = dir_path(number, seq)
        else:
            entry = gone.get(number)
            if entry is not None and entry[0] in (seq, (seq + 1) & 0xFFFF) and depth < 256:
                above = deleted_path(entry[1], entry[2], depth + 1)
                out = None if above is None else (above + "/" if above else "") + entry[3]
        gone_paths[number, seq] = out
        return out

    async for number, raw in vol.records(chunk_size):
        if number < FIRST_USER or raw[:4] != b"FILE":
            continue
        free = not raw[0x16] & _IN_USE
        if free:
            # A free record's bytes are stale: one that does not parse is skipped.
            rec = _parse_free(raw, number) if deleted else None
            if rec is None or rec.base != 0:
                continue
            try:
                attrs = await vol.attrs(rec, kept)
            except (CorruptData, MemberMismatch):
                attrs = rec.attrs
            async for found in _file_records(rec, attrs, number, deleted_path, deleted=True):
                yield found
            continue
        rec = parse_record(raw, number)
        if _is_extension_or_free(rec):
            continue
        attrs = await vol.attrs(rec, kept)
        async for found in _file_records(rec, attrs, number, dir_path):
            yield found


def _parse_free(raw: bytes, number: int) -> _Record | None:
    """A free MFT record, or None when its stale bytes do not parse."""
    try:
        return parse_record(raw, number)
    except CorruptData:
        return None


async def _file_records(rec: _Record, attrs: list[_Attr], number: int, parent_path,
                        deleted: bool = False) -> AsyncIterator[NtfsRecord]:
    """The NtfsRecords of one file: one per name, and one per named stream of each.
    `parent_path(record, seq)` gives a parent directory's path, or None. A deleted
    file whose parent is lost is listed under `$OrphanFiles/`; a live one is not listed."""
    names = _link_names(attrs, bool(rec.flags & _IS_DIR))
    if not names:
        return
    reparse = _reparse_value(attrs)
    wof = reparse is not None and wof_algorithm(reparse) is not None
    if rec.flags & _IS_DIR:
        kind = "dir" if reparse is None else "link"
    else:
        kind = "file" if reparse is None or wof else "link"
    data = _data(attrs)
    size = 0 if kind == "dir" or data is None else data.size
    streams = [s for s in _stream_names(attrs) if not (wof and s == WOF_STREAM)]  # WOF: the file's own bytes
    for pnum, pseq, fname, fn_value in names:
        ppath = parent_path(pnum, pseq) if pnum != ROOT else ""
        if ppath is None:
            if not deleted:
                continue
            ppath = "$OrphanFiles"
        path = f"{ppath}/{fname}" if ppath else fname
        meta = _meta(attrs, fn_value)
        yield NtfsRecord(kind=kind, record=number, seq=rec.seq, name=fname, size=size, path=path,
                         deleted=deleted, **meta)
        for stream in streams:
            yield NtfsRecord(kind="file", record=number, seq=rec.seq, name=fname, deleted=deleted,
                             size=_data(attrs, stream).size, path=f"{path}:{stream}", stream=stream, **meta)


class NtfsContainer:
    """A mounted NTFS Filesystem (ADR 0007). The first read through any file reads
    the boot sector and MFT record 0 once; later files reuse the MFT runs."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._vol: _Volume | None = None
        self._lock = asyncio.Lock()

    async def volume(self) -> _Volume:
        async with self._lock:
            if self._vol is None:
                self._vol = await mount_ntfs(self._parent)
            return self._vol

    def open(self, layer: NtfsLayer) -> NtfsFile:
        """A ByteSource over the file's unnamed $DATA, or the named stream the
        Layer names, decompressed (LZNT1 or WOF). An encrypted file raises on the
        first read, before any data is read."""
        return NtfsFile(self, layer, stored=False)

    def open_stored(self, layer: NtfsLayer) -> NtfsFile:
        """The stream's stored runs as they are, compressed or encrypted ones
        included. A WOF file's unnamed $DATA is sparse, so it reads as zeros; its
        compressed bytes are the named stream `WofCompressedData`."""
        return NtfsFile(self, layer, stored=True)


class NtfsFile:
    """The bytes of one NTFS file or named stream (storage.base.ByteSource).

    The first read loads the file's MFT record (one parent read, plus one per
    extension record) and checks its sequence number and name against the Layer.
    Each read then reads only the clusters covering the range, and a WOF file
    only the chunks covering it."""

    def __init__(self, container: NtfsContainer, layer: NtfsLayer, stored: bool):
        self._container = container
        self._layer = layer
        self._stored = stored
        self._stream: _Stream | None = None
        self._wof: tuple[int, _Stream] | None = None  # (algorithm, WofCompressedData) of a WOF file
        self.size = layer.size
        self.seekable = container._parent.seekable

    async def _load(self, vol: _Volume) -> _Stream:
        layer = self._layer
        rec = await vol.record(layer.record)
        # A live file's record must be in use; a deleted file's must still be free.
        if (rec is None or bool(rec.flags & _IN_USE) == layer.deleted or rec.base != 0
                or rec.seq != layer.seq):
            got = ("no record" if rec is None else "a free record" if not rec.flags & _IN_USE
                   else "a record in use" if layer.deleted else f"seq {rec.seq}")
            raise MemberMismatch(f"NTFS MFT record {layer.record} holds {got}, not seq {layer.seq} "
                                 f"({layer.name!r})")
        attrs = await vol.attrs(rec)
        if all(n[3] != layer.name for n in _file_names(attrs)):
            raise MemberMismatch(f"NTFS MFT record {layer.record} has no file name {layer.name!r}")
        data = _data(attrs, layer.stream)
        if data is None:
            if layer.stream:
                raise MemberMismatch(f"NTFS file {layer.name!r} has no stream {layer.stream!r}")
            data = _Stream(b"", [], 0, 0, 0, 0)
        if not self._stored:
            _check_decodable(vol, data, layer.name)
            reparse = None if layer.stream else _reparse_value(attrs)
            algorithm = None if reparse is None else wof_algorithm(reparse)
            if algorithm is not None:
                packed = _data(attrs, WOF_STREAM)
                if packed is None:
                    raise CorruptData(f"NTFS WOF file {layer.name!r} has no {WOF_STREAM} stream")
                _check_decodable(vol, packed, layer.name)
                self._wof = (algorithm, packed)
        if data.size != layer.size:
            raise MemberMismatch(f"NTFS file {layer.name!r} holds {data.size} bytes, the Layer says {layer.size}")
        return data

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). Bytes past the initialized
        size read as zeros. `seek` and `discard_limit` are not used: a file's
        clusters are read directly."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        vol = await self._container.volume()
        if self._stream is None:
            self._stream = await self._load(vol)
        end = min(end, self.size)
        if start >= end:
            return
        if self._wof is not None:
            algorithm, packed = self._wof

            def read_packed(s: int, e: int) -> AsyncIterator[bytes]:
                return _read_stream(vol, packed, s, e, stored=False)

            source = wof_read(algorithm, self.size, packed.size, read_packed, start, end)
        else:
            source = _read_stream(vol, self._stream, start, end, stored=self._stored)
        try:
            async for chunk in source:
                yield chunk
        finally:
            await aclose(source)


def _check_decodable(vol: _Volume, data: _Stream, name: str) -> None:
    """EncryptedMember for an EFS stream, UnsupportedCompressionMethod for an LZNT1
    compression unit deepfetch does not decode. Neither reads data."""
    if data.flags & _ENCRYPTED:
        raise EncryptedMember(f"NTFS file {name!r} is encrypted (EFS)", password_helps=False)
    # Only the flag: ntfs-3g also gives sparse files a compression unit.
    if data.flags & _COMPRESSED and data.resident is None:
        unit = vol.cluster << data.cunit
        if data.cunit == 0 or unit > _UNIT_LIMIT:
            raise UnsupportedCompressionMethod(_COMPRESSED, f"NTFS LZNT1 with a {unit}-byte compression unit")


async def _read_stream(vol: _Volume, data: _Stream, start: int, end: int, stored: bool) -> AsyncIterator[bytes]:
    """The bytes in [start, end) of one $DATA stream, 0 <= start < end <= its size.
    LZNT1 decodes unless `stored`; bytes past the initialized size are zeros."""
    if data.resident is not None:
        yield data.resident[start:end]
        return
    valid = min(end, data.init_size)
    if start < valid:
        compressed = data.flags & _COMPRESSED and not stored
        source = _units(vol, data, start, valid) if compressed else vol.read_mapped(data.runs, start, valid)
        try:
            async for chunk in source:
                yield chunk
        finally:
            await aclose(source)
    n = end - max(start, valid)
    while n > 0:
        k = min(n, len(_ZEROS))
        yield _ZEROS[:k]
        n -= k


# Compressed streams are read in batches of readahead.BATCH logical bytes, up to
# readahead.DEPTH batches in flight: the stored clusters of a batch's units come in
# one GET per stretch with gaps under _UNIT_GAP, up to readahead.DEPTH stretches per batch at once.
_UNIT_GAP = 64 << 10


async def _units(vol: _Volume, data: _Stream, start: int, end: int) -> AsyncIterator[bytes]:
    """[start, end) of a compressed stream, one compression unit at a time. A unit
    with every cluster stored is plain data, one with none is zeros, and one
    with some stored and the rest sparse holds LZNT1 in its stored clusters."""
    unit = vol.cluster << data.cunit
    mapped = (data.runs[-1].vcn + data.runs[-1].length) * vol.cluster if data.runs else 0

    accelerated = native.fwnt() is not None

    def batches():
        """Each batch's units as (logical start, logical end, disk pieces)."""
        lo = start - start % unit
        while lo < end:
            units = []
            top = min(end, lo + readahead.BATCH)
            while lo < top:
                hi = min(lo + unit, mapped)
                if hi <= lo:
                    raise CorruptData(f"NTFS data runs end at {mapped}, before offset {lo}")
                units.append((lo, hi, _segments(data.runs, vol.cluster, lo, hi)))
                lo += unit
            yield units

    def load(units):
        return _read_stretches(vol.parent, [p for _, _, pieces in units for p in pieces if p[0] is not None])

    def plain(units, disk):
        for ulo, uhi, pieces in units:
            s, e = max(start, ulo), min(end, uhi)
            stored = [disk(off, n) for off, n in pieces if off is not None]
            if not stored:
                yield _ZEROS[: e - s]
            elif sum(map(len, stored)) == uhi - ulo:
                yield b"".join(stored)[s - ulo : e - ulo]
            else:
                decoded = lznt1_decompress(b"".join(stored), unit)
                yield (decoded + bytes(unit - len(decoded)))[s - ulo : e - ulo]

    async with contextlib.aclosing(readahead.ahead(batches(), load)) as loaded:
        async for units, disk in loaded:
            for piece in await readahead.decoded(plain(units, disk), len(units) * unit, accelerated):
                yield piece


async def _read_stretches(parent: ByteSource, pieces: list[tuple[int, int]]):
    """Read the (disk offset, length) pieces, merged into stretches whose gaps are
    under _UNIT_GAP and whose length is at most 2 x readahead.BATCH, up to readahead.DEPTH at once.
    Returns a function from a piece to its bytes."""
    stretches: list[list[int]] = []
    for off, n in sorted(pieces):
        if stretches and off - stretches[-1][1] < _UNIT_GAP and off + n - stretches[-1][0] <= 2 * readahead.BATCH:
            stretches[-1][1] = max(stretches[-1][1], off + n)
        else:
            stretches.append([off, off + n])
    starts = [s for s, _ in stretches]
    if len(stretches) == 1:
        bufs = [await _read_all(parent, *stretches[0])]
    else:
        bufs = []
        for i in range(0, len(stretches), readahead.DEPTH):
            tasks = [asyncio.create_task(_read_all(parent, s, e))
                     for s, e in stretches[i : i + readahead.DEPTH]]
            try:
                bufs.extend(await asyncio.gather(*tasks))
            except BaseException:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                raise

    def disk(off: int, n: int) -> bytes:
        k = bisect.bisect_right(starts, off) - 1
        return bufs[k][off - starts[k] : off - starts[k] + n]

    return disk
