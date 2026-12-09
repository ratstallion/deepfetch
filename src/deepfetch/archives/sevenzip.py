"""The 7z format: header parser, coder chains and SevenZipContainer (ADR 0015).

A 7z starts with a 32-byte signature header that points at the end header. The end
header is usually itself packed (an "encoded header"), with LZMA and, with
`-mhe=on`, 7zAES. It lists folders: packed streams with a chain of coders. One
folder holds one Member, or many in a solid archive, back to back.

`read_header` reads and decodes the end header and `records` yields one
SevenZipRecord per file. `SevenZipContainer.open` decodes a Member's folder from
its start and returns [offset, offset + size) of it, checked by CRC-32.

A BCJ2 folder has four inputs, each a pack stream decoded by its own chain. Its
Layer lists them in `inputs`, and a fetch reads all four at once, one ranged read
each, and runs the pure-Python BCJ2 decoder (`codecs.bcj2`) over them.

Coders run through the stdlib: LZMA and LZMA2 through `lzma` raw filters, BZip2
through `bz2`, Deflate through isal, and the branch and Delta filters through
`lzma` as well, by wrapping their input in uncompressed LZMA2 chunks. ARM64 and
RISC-V run in pure Python (`codecs.branch`) until `lzma` exposes them. 7zAES needs
`deepfetch[aes]`, Deflate64 `deepfetch[deflate64]`, PPMd `deepfetch[ppmd]`, and
the 7-Zip zstd fork's Zstandard and LZ4 coders `deepfetch[zstd]` and `deepfetch[lz4]`.
"""

from __future__ import annotations

import asyncio
import bz2
import hashlib
import lzma
import struct
import zlib
from collections import OrderedDict
from typing import AsyncIterator, Iterator

from ..codecs import branch, ppmd
from ..codecs.bcj2 import Bcj2Decoder
from ..codecs.decode import LZ4 as _LZ4_EXTRA, PPMD as _PPMD_EXTRA
from ..codecs.decode import MAX_WINDOW, Decoder, DecoderFactory, _lzma1_filter, deflate64_decoder, deflate_decoder
from ..codecs.decode import lz4_decoder, require_extra, zstd_decoder
from ..errors import CorruptData, CRCMismatch, EncryptedMember, InvalidArchive, SizeMismatch, WrongPassword
from ..errors import DiscardLimitExceeded, InvalidPointer, UnsupportedCompressionMethod
from ..models import SEVENZIP_AES, SevenZipCoder, SevenZipInput, SevenZipLayer, SevenZipRecord
from ..source import DecodedSource, read_all, read_exact, short_read
from ..storage.base import ByteSource
from ..times import filetime

SIGNATURE = b"7z\xbc\xaf\x27\x1c"
HEADER_LIMIT = 256 << 20  # the largest end header, packed or decoded, a scan holds in memory
MAX_CODERS = 32  # coders in one folder; 7-Zip writes at most 4
MAX_AES_POWER = 24  # 7-Zip's own limit on 7zAES key rounds, 2^24

# Property IDs of the 7z header (7zFormat.txt).
_END, _HEADER, _ARCHIVE_PROPS, _ADDITIONAL, _MAIN, _FILES = 0x00, 0x01, 0x02, 0x03, 0x04, 0x05
_PACK_INFO, _UNPACK_INFO, _SUBSTREAMS, _SIZE, _CRC, _FOLDER = 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B
_UNPACK_SIZE, _NUM_UNPACK, _EMPTY_STREAM, _EMPTY_FILE, _ANTI, _NAME = 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11
_CTIME, _ATIME, _MTIME, _ATTRIBUTES, _ENCODED_HEADER, _DUMMY = 0x12, 0x13, 0x14, 0x15, 0x17, 0x19

# 7z method IDs.
COPY, DELTA, LZMA, LZMA2, PPMD, BCJ2 = 0x00, 0x03, 0x030101, 0x21, 0x030401, 0x0303011B
BZIP2, DEFLATE, DEFLATE64, ZSTD, LZ4, AES = 0x040202, 0x040108, 0x040109, 0x04F71101, 0x04F71104, SEVENZIP_AES
X86, PPC, IA64, ARM, ARMT, SPARC, ARM64, RISCV = (0x03030103, 0x03030205, 0x03030401, 0x03030501,
                                                  0x03030701, 0x03030805, 0x0A, 0x0B)

# Branch filters by 7z method ID, also by the short IDs 04 to 09, as lzma filter IDs.
# ARM64 and RISC-V join when Python's lzma exposes them (3.16); before that they
# run in pure Python (_PURE_BRANCH).
_BRANCH = {X86: lzma.FILTER_X86, PPC: lzma.FILTER_POWERPC, IA64: lzma.FILTER_IA64, ARM: lzma.FILTER_ARM,
           ARMT: lzma.FILTER_ARMTHUMB, SPARC: lzma.FILTER_SPARC}
_BRANCH.update({4: lzma.FILTER_X86, 5: lzma.FILTER_POWERPC, 6: lzma.FILTER_IA64, 7: lzma.FILTER_ARM,
                8: lzma.FILTER_ARMTHUMB, 9: lzma.FILTER_SPARC})
for _id, _name in ((ARM64, "FILTER_ARM64"), (RISCV, "FILTER_RISCV")):
    if hasattr(lzma, _name):
        _BRANCH[_id] = getattr(lzma, _name)
_PURE_BRANCH = {m: f for m, f in ((ARM64, branch.Arm64Filter), (RISCV, branch.RiscvFilter)) if m not in _BRANCH}

METHOD_NAMES = {COPY: "Copy", DELTA: "Delta", LZMA: "LZMA", LZMA2: "LZMA2", PPMD: "PPMd", BCJ2: "BCJ2",
                BZIP2: "BZip2", DEFLATE: "Deflate", DEFLATE64: "Deflate64", ZSTD: "Zstandard", LZ4: "LZ4", AES: "7zAES",
                X86: "BCJ", PPC: "PPC", IA64: "IA64", ARM: "ARM", ARMT: "ARMT", SPARC: "SPARC", ARM64: "ARM64",
                RISCV: "RISCV"}

_S_IFLNK, _S_IFMT = 0o120000, 0o170000
_UNIX_EXTENSION = 0x8000
_DIRECTORY = 0x10


# Header parsing


class _Reader:
    """Reads 7z header fields from bytes. Every overrun raises InvalidArchive."""

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None):
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    def _need(self, n: int) -> None:
        if n < 0 or self.pos + n > self.end:
            raise InvalidArchive(f"7z header ends inside a field at byte {self.pos}")

    def byte(self) -> int:
        self._need(1)
        self.pos += 1
        return self.data[self.pos - 1]

    def take(self, n: int) -> bytes:
        self._need(n)
        self.pos += n
        return self.data[self.pos - n : self.pos]

    def sub(self, n: int) -> _Reader:
        """A reader over the next n bytes, which this reader skips."""
        self._need(n)
        self.pos += n
        return _Reader(self.data, self.pos - n, self.pos)

    def num(self) -> int:
        """A 7z number: the first byte's leading 1 bits count the bytes that follow."""
        first = self.byte()
        mask, value = 0x80, 0
        for i in range(8):
            if not first & mask:
                return value | (first & (mask - 1)) << (8 * i)
            value |= self.byte() << (8 * i)
            mask >>= 1
        return value

    def count(self, what: str, each: int = 1) -> int:
        """A number of items that each take at least `each` bytes, bounded by what is left."""
        n = self.num()
        if n * each > self.end - self.pos + 8:
            raise InvalidArchive(f"7z header names {n} {what}, more than its bytes can hold")
        return n

    def u32s(self, n: int) -> list[int]:
        return list(struct.unpack(f"<{n}I", self.take(4 * n)))

    def bits(self, n: int) -> list[bool]:
        """A bit vector of n items, most significant bit first."""
        raw = self.take((n + 7) // 8)
        return [bool(raw[i >> 3] & (0x80 >> (i & 7))) for i in range(n)]

    def defined(self, n: int) -> list[bool]:
        """An "all defined" byte, then a bit vector when it is 0."""
        return [True] * n if self.byte() else self.bits(n)

    def digests(self, n: int) -> list[int | None]:
        """CRC-32s of n items, None for those the archive leaves undefined."""
        defined = self.defined(n)
        values = iter(self.u32s(sum(defined)))
        return [next(values) if d else None for d in defined]

    def skip_data(self) -> None:
        self.take(self.num())


class _Coder:
    __slots__ = ("method", "props", "ins", "outs")

    def __init__(self, method: int, props: bytes, ins: int, outs: int):
        self.method, self.props, self.ins, self.outs = method, props, ins, outs


class _Folder:
    """A folder as the header lists it, before it becomes a chain."""

    def __init__(self, coders: list[_Coder], pairs: list[tuple[int, int]], packed: list[int]):
        self.coders = coders
        self.pairs = pairs  # (in stream, out stream): the out stream feeds the in stream
        self.packed = packed  # in streams that read packed streams, in pack stream order
        self.sizes: list[int] = []  # one per out stream
        self.crc: int | None = None
        self.chain: tuple[SevenZipCoder, ...] = ()
        # For BCJ2: per input, in BCJ2's order, its pack stream's place in the
        # folder and its coders in decode order.
        self.inputs: tuple[tuple[int, tuple[SevenZipCoder, ...]], ...] = ()

    @property
    def outs(self) -> int:
        return sum(c.outs for c in self.coders)

    def size(self) -> int:
        """The folder's unpacked size: the out stream no bind pair consumes."""
        bound = {o for _, o in self.pairs}
        for i in range(self.outs):
            if i not in bound:
                return self.sizes[i]
        raise InvalidArchive("7z folder has no unbound output stream")

    def build_chain(self) -> None:
        """The coders in decode order, first coder on the packed bytes. A BCJ2 folder
        gets `inputs` and the one coder BCJ2 (_bcj2). A BCJ2 folder of another shape
        keeps the header's order; its fetch raises UnsupportedCompressionMethod."""
        coders = self.coders
        if any(c.ins != 1 or c.outs != 1 for c in coders):
            for c in coders:
                if (c.ins != 1 or c.outs != 1) and c.method != BCJ2:
                    raise InvalidArchive(f"7z coder {c.method:#x} with {c.ins} inputs and {c.outs} outputs")
            self.chain = tuple(SevenZipCoder(method=c.method, props=c.props, size=0) for c in coders)
            self._bcj2()
            return
        # One stream per coder: in stream i and out stream i both belong to coder i.
        feeds = {}
        for i, o in self.pairs:
            if not (0 <= i < len(coders) and 0 <= o < len(coders)) or o in feeds:
                raise InvalidArchive("7z folder has a bind pair outside its coders")
            feeds[o] = i
        if len(self.packed) != 1:
            raise InvalidArchive("7z folder of single-stream coders has more than one packed stream")
        order, at = [], self.packed[0]
        while True:
            if at in order or not 0 <= at < len(coders):
                raise InvalidArchive("7z folder's bind pairs do not form one chain")
            order.append(at)
            if at not in feeds:
                break
            at = feeds[at]
        if len(order) != len(coders):
            raise InvalidArchive("7z folder has coders outside its chain")
        self.chain = tuple(SevenZipCoder(method=coders[i].method, props=coders[i].props, size=self.sizes[i])
                           for i in order)

    def _bcj2(self) -> None:
        """Set `chain` and `inputs` when the folder is one BCJ2 coder, 4 in and 1 out,
        whose output is the folder's, each of its inputs fed by a chain of
        single-stream coders from its own pack stream. Any other shape leaves both."""
        coders = self.coders
        multi = [k for k, c in enumerate(coders) if c.ins != 1 or c.outs != 1]
        if len(multi) != 1 or len(self.packed) != 4 or len(set(self.packed)) != 4:
            return
        j = multi[0]
        bcj2 = coders[j]
        if bcj2.method != BCJ2 or bcj2.ins != 4 or bcj2.outs != 1:
            return
        in_first, out_first, ni, no = [], [], 0, 0
        for c in coders:
            in_first.append(ni)
            out_first.append(no)
            ni, no = ni + c.ins, no + c.outs
        feeds = dict(self.pairs)  # in stream: the out stream that feeds it
        if len(feeds) != len(self.pairs) or out_first[j] in feeds.values():
            return
        by_out = {out_first[k]: k for k in range(len(coders))}
        inputs, used = [], {j}
        for s in range(in_first[j], in_first[j] + 4):
            chain = []
            while s not in self.packed:
                k = by_out.get(feeds.get(s))
                if k is None or k in used:
                    return
                used.add(k)
                chain.append(k)
                s = in_first[k]
            inputs.append((self.packed.index(s), tuple(
                SevenZipCoder(method=coders[k].method, props=coders[k].props, size=self.sizes[out_first[k]])
                for k in reversed(chain))))
        if len(used) != len(coders):
            return
        self.chain = (SevenZipCoder(method=BCJ2, props=bcj2.props, size=self.sizes[out_first[j]]),)
        self.inputs = tuple(inputs)

    def input_layers(self, offsets: list[int], sizes: list[int]) -> tuple[SevenZipInput, ...]:
        """`inputs` as SevenZipInput, given the offsets and sizes of the folder's pack
        streams in order."""
        return tuple(SevenZipInput(pack=offsets[k], psize=sizes[k], coders=coders) for k, coders in self.inputs)


def _folder(r: _Reader) -> _Folder:
    n = r.count("coders", 2)
    if not 1 <= n <= MAX_CODERS:
        raise InvalidArchive(f"7z folder with {n} coders")
    coders = []
    for _ in range(n):
        flags = r.byte()
        if flags & 0xC0:
            raise InvalidArchive("7z coder uses alternative methods, which no writer produces")
        method = int.from_bytes(r.take(flags & 0x0F), "big")
        ins, outs = (r.num(), r.num()) if flags & 0x10 else (1, 1)
        if not (1 <= ins <= MAX_CODERS and 1 <= outs <= MAX_CODERS):
            raise InvalidArchive(f"7z coder with {ins} inputs and {outs} outputs")
        props = r.take(r.num()) if flags & 0x20 else b""
        coders.append(_Coder(method, props, ins, outs))
    total_in = sum(c.ins for c in coders)
    total_out = sum(c.outs for c in coders)
    pairs = [(r.num(), r.num()) for _ in range(total_out - 1)]
    npacked = total_in - len(pairs)
    if npacked < 1:
        raise InvalidArchive("7z folder has no packed stream")
    if npacked == 1:
        bound = {i for i, _ in pairs}
        packed = [i for i in range(total_in) if i not in bound][:1]
        if not packed:
            raise InvalidArchive("7z folder binds every input")
    else:
        packed = [r.num() for _ in range(npacked)]
    return _Folder(coders, pairs, packed)


class _Streams:
    """StreamsInfo: pack streams, folders, and each folder's substreams."""

    def __init__(self) -> None:
        self.pack_pos = 0
        self.pack_sizes: list[int] = []
        self.folders: list[_Folder] = []
        self.sub_sizes: list[list[int]] = []  # per folder
        self.sub_crcs: list[list[int | None]] = []  # per folder


def _streams(r: _Reader) -> _Streams:
    s = _Streams()
    t = r.byte()
    if t == _PACK_INFO:
        s.pack_pos = r.num()
        n = r.count("pack streams")
        t = r.byte()
        while t != _END:
            if t == _SIZE:
                s.pack_sizes = [r.num() for _ in range(n)]
            elif t == _CRC:
                r.digests(n)
            else:
                r.skip_data()
            t = r.byte()
        if len(s.pack_sizes) != n:
            raise InvalidArchive("7z pack info has no sizes")
        t = r.byte()
    if t == _UNPACK_INFO:
        if r.byte() != _FOLDER:
            raise InvalidArchive("7z unpack info does not list folders")
        nf = r.count("folders", 2)
        if r.byte() != 0:
            raise InvalidArchive("7z folders stored outside the header are not supported")
        s.folders = [_folder(r) for _ in range(nf)]
        if r.byte() != _UNPACK_SIZE:
            raise InvalidArchive("7z unpack info has no unpacked sizes")
        for f in s.folders:
            f.sizes = [r.num() for _ in range(f.outs)]
        t = r.byte()
        while t != _END:
            if t == _CRC:
                for f, crc in zip(s.folders, r.digests(nf)):
                    f.crc = crc
            else:
                r.skip_data()
            t = r.byte()
        t = r.byte()
    for f in s.folders:
        f.build_chain()
    sizes = [f.size() for f in s.folders]
    counts = [1] * len(s.folders)
    s.sub_sizes = [[n] for n in sizes]
    s.sub_crcs = [[f.crc] for f in s.folders]
    if t == _SUBSTREAMS:
        t = r.byte()
        if t == _NUM_UNPACK:
            counts = [r.count("substreams") for _ in s.folders]
            t = r.byte()
        if sum(counts) > r.end + len(counts):
            raise InvalidArchive("7z header names more substreams than it can hold")
        s.sub_sizes = []
        for n, total in zip(counts, sizes):
            if n > 1 and t != _SIZE:
                raise InvalidArchive("7z substreams have no sizes")
            part = [r.num() for _ in range(n - 1)] if n else []
            if n:
                rest = total - sum(part)
                if rest < 0:
                    raise InvalidArchive("7z substreams are larger than their folder")
                part.append(rest)
            s.sub_sizes.append(part)
        if t == _SIZE:
            t = r.byte()
        unknown = [n != 1 or f.crc is None for n, f in zip(counts, s.folders)]
        s.sub_crcs = [[None] * n if u else [f.crc] for n, u, f in zip(counts, unknown, s.folders)]
        while t != _END:
            if t == _CRC:
                values = iter(r.digests(sum(n for n, u in zip(counts, unknown) if u)))
                s.sub_crcs = [[next(values) for _ in range(n)] if u else [f.crc]
                              for n, u, f in zip(counts, unknown, s.folders)]
            else:
                r.skip_data()
            t = r.byte()
        t = r.byte()
    if t != _END:
        raise InvalidArchive(f"7z streams info has unexpected property {t:#x}")
    if len(s.folders) and sum(len(f.packed) for f in s.folders) > len(s.pack_sizes):
        raise InvalidArchive("7z folders need more pack streams than the header lists")
    return s


class _Files:
    def __init__(self, n: int):
        self.n = n
        self.empty_stream = [False] * n
        self.empty_file: list[bool] = []
        self.anti: list[bool] = []
        self.names: list[str] = [""] * n
        self.mtimes: list[int | None] = [None] * n
        self.ctimes: list[int | None] = [None] * n  # creation, which 7z calls CTime
        self.atimes: list[int | None] = [None] * n
        self.attribs: list[int | None] = [None] * n


def _times(r: _Reader, n: int) -> list[int | None]:
    defined = r.defined(n)
    if r.byte() != 0:
        raise InvalidArchive("7z times stored outside the header are not supported")
    values = iter(struct.unpack(f"<{sum(defined)}Q", r.take(8 * sum(defined))))
    return [next(values) if d else None for d in defined]


def _names(r: _Reader, n: int) -> list[str]:
    if r.byte() != 0:
        raise InvalidArchive("7z names stored outside the header are not supported")
    raw = r.take(r.end - r.pos)
    if len(raw) % 2:
        raise InvalidArchive("7z names are not whole UTF-16 code units")
    names = raw.decode("utf-16-le", "surrogatepass").split("\x00")
    if len(names) != n + 1 or names[-1]:
        raise InvalidArchive(f"7z header holds {len(names) - 1} names for {n} files")
    names.pop()
    for i, name in enumerate(names):
        if any("\ud800" <= ch <= "\udfff" for ch in name):
            names[i] = name.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
    return names


def _files(r: _Reader) -> _Files:
    f = _Files(r.count("files"))
    while True:
        t = r.byte()
        if t == _END:
            return f
        p = r.sub(r.num())
        if t == _EMPTY_STREAM:
            f.empty_stream = p.bits(f.n)
        elif t == _EMPTY_FILE:
            f.empty_file = p.bits(sum(f.empty_stream))
        elif t == _ANTI:
            f.anti = p.bits(sum(f.empty_stream))
        elif t == _NAME:
            f.names = _names(p, f.n)
        elif t == _MTIME:
            f.mtimes = _times(p, f.n)
        elif t == _CTIME:
            f.ctimes = _times(p, f.n)
        elif t == _ATIME:
            f.atimes = _times(p, f.n)
        elif t == _ATTRIBUTES:
            defined = p.defined(f.n)
            if p.byte() != 0:
                raise InvalidArchive("7z attributes stored outside the header are not supported")
            values = iter(p.u32s(sum(defined)))
            f.attribs = [next(values) if d else None for d in defined]
        # kStartPos, kDummy and unknown properties are skipped.


class Header:
    """A decoded 7z end header: what `records` needs to list every Member."""

    def __init__(self, streams: _Streams, files: _Files):
        self.streams = streams
        self.files = files

    @property
    def member_count(self) -> int:
        return self.files.n


def _parse_header(raw: bytes, data_end: int) -> Header:
    """Parse a plain end header. Pack streams must end by `data_end`, where the end
    header starts."""
    r = _Reader(raw)
    if r.byte() != _HEADER:
        raise InvalidArchive("7z end header does not start with kHeader")
    t = r.byte()
    if t == _ARCHIVE_PROPS:
        while r.byte() != _END:
            r.skip_data()
        t = r.byte()
    if t == _ADDITIONAL:
        _streams(r)
        t = r.byte()
    streams = _Streams()
    if t == _MAIN:
        streams = _streams(r)
        t = r.byte()
    files = _Files(0)
    if t == _FILES:
        files = _files(r)
        t = r.byte()
    if t != _END:
        raise InvalidArchive(f"7z end header has unexpected property {t:#x}")
    _check_packs(streams, data_end)
    nstreams = sum(len(s) for s in streams.sub_sizes)
    if files.n - sum(files.empty_stream) != nstreams:
        raise InvalidArchive(f"7z header lists {files.n - sum(files.empty_stream)} files with data "
                             f"for {nstreams} streams")
    return Header(streams, files)


def _check_packs(s: _Streams, data_end: int) -> None:
    if 32 + s.pack_pos + sum(s.pack_sizes) > data_end:
        raise InvalidArchive("7z pack streams run past the end header")


def _pack_offsets(s: _Streams) -> list[int]:
    out, at = [], 32 + s.pack_pos
    for n in s.pack_sizes:
        out.append(at)
        at += n
    return out


def _meta(f: _Files, i: int) -> dict:
    """The FileMeta fields of file i: its times, its attribute word, and the Unix
    mode that the word's high 16 bits hold when bit 15 is set."""
    meta = {}
    for field, values in (("mtime", f.mtimes), ("btime", f.ctimes), ("atime", f.atimes)):
        if values[i] is not None:
            meta[field] = filetime(values[i])
    attrib = f.attribs[i]
    if attrib is not None:
        meta["attrib"] = attrib
        if attrib & _UNIX_EXTENSION:
            meta["mode"] = attrib >> 16
    return meta


def records(header: Header) -> Iterator[SevenZipRecord]:
    """One SevenZipRecord per file, in the 7z file list's order."""
    s, f = header.streams, header.files
    offsets = _pack_offsets(s)
    # Each folder's first pack stream, its packed size over all of its pack streams,
    # and its BCJ2 inputs.
    folder_pack, at = [], 0
    for folder in s.folders:
        n = len(folder.packed)
        folder_pack.append((offsets[at], sum(s.pack_sizes[at : at + n]),
                            folder.input_layers(offsets[at : at + n], s.pack_sizes[at : at + n])))
        at += n
    folder, sub, pos = 0, 0, 0
    empty = 0
    for i in range(f.n):
        attrib = f.attribs[i]
        meta = _meta(f, i)
        if f.empty_stream[i]:
            is_file = empty < len(f.empty_file) and f.empty_file[empty]
            anti = empty < len(f.anti) and f.anti[empty]
            empty += 1
            kind = "other" if anti else "file" if is_file else "dir"
            if attrib is not None and attrib & _DIRECTORY and not anti:
                kind = "dir"
            yield SevenZipRecord(kind=kind, name=f.names[i], index=i, pack=0, psize=0, size=0, **meta)
            continue
        while sub >= len(s.sub_sizes[folder]):
            folder, sub, pos = folder + 1, 0, 0
        size = s.sub_sizes[folder][sub]
        kind = "file"
        if attrib is not None and attrib & _UNIX_EXTENSION and (attrib >> 16) & _S_IFMT == _S_IFLNK:
            kind = "link"
        pack, psize, inputs = folder_pack[folder]
        yield SevenZipRecord(kind=kind, name=f.names[i], index=i, pack=pack, psize=psize, size=size,
                             coders=s.folders[folder].chain, offset=pos, crc32=s.sub_crcs[folder][sub],
                             inputs=inputs, **meta)
        pos += size
        sub += 1


def _read_exact(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "7z")


async def read_header(parent: ByteSource, password: bytes | None = None) -> Header:
    """Read the signature header and the end header, decoding an encoded end header
    with its coders. `password` decrypts an end header packed with 7zAES."""
    sig = await _read_exact(parent, 0, 32)
    if sig[:6] != SIGNATURE:
        raise InvalidArchive("no 7z signature at offset 0")
    if sig[6] != 0:
        raise InvalidArchive(f"7z format version {sig[6]}.{sig[7]} is newer than this deepfetch reads")
    if zlib.crc32(sig[12:32]) != struct.unpack_from("<I", sig, 8)[0]:
        raise InvalidArchive("7z signature header CRC does not match")
    offset, size, crc = struct.unpack_from("<QQI", sig, 12)
    start = 32 + offset
    if size == 0:
        return Header(_Streams(), _Files(0))  # an archive with no files
    if size > HEADER_LIMIT:
        raise InvalidArchive(f"7z end header of {size} bytes is over HEADER_LIMIT ({HEADER_LIMIT})")
    if parent.size is not None and start + size > parent.size:
        raise InvalidArchive(f"7z end header at {start} runs past the end of the {parent.size} bytes")
    raw = await _read_exact(parent, start, start + size)
    if zlib.crc32(raw) != crc:
        raise InvalidArchive("7z end header CRC does not match")
    for _ in range(4):
        if raw[:1] != bytes([_ENCODED_HEADER]):
            return _parse_header(raw, start)
        raw = await _decode_header(parent, raw, start, password)
    raise InvalidArchive("7z end header is encoded more than 4 times")


async def _decode_header(parent: ByteSource, raw: bytes, data_end: int, password: bytes | None) -> bytes:
    """The bytes of an encoded end header: the first folder its StreamsInfo lists."""
    r = _Reader(raw, 1)
    s = _streams(r)
    _check_packs(s, data_end)
    if not s.folders:
        raise InvalidArchive("7z encoded header lists no folder")
    folder = s.folders[0]
    size = folder.size()
    if size > HEADER_LIMIT:
        raise InvalidArchive(f"7z end header of {size} bytes is over HEADER_LIMIT ({HEADER_LIMIT})")
    n = len(folder.packed)
    offsets = _pack_offsets(s)[:n]
    layer = SevenZipLayer(name="7z end header", index=0, pack=offsets[0], psize=sum(s.pack_sizes[:n]),
                          size=size, coders=folder.chain, crc32=folder.crc,
                          inputs=folder.input_layers(offsets, s.pack_sizes[:n]))
    if layer.encrypted and password is None:
        raise EncryptedMember("7z end header is encrypted: pass password= to scan")
    return await read_all(SevenZipContainer(parent).open(layer, password), 0, size)


# Decoders


class _Limited:
    """At most `size` bytes of `inner`'s output, then eof."""

    def __init__(self, inner: Decoder, size: int):
        self._d = inner
        self._left = size

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._left <= 0 or self._d.eof:
            return b""
        out = self._d.decompress(data, min(max_length, self._left))
        self._left -= len(out)
        return out

    @property
    def needs_input(self) -> bool:
        return self._left > 0 and self._d.needs_input

    @property
    def eof(self) -> bool:
        return self._left <= 0 or self._d.eof


class _Pipe:
    """Two decoders in series: `inner` decodes the input, `outer` decodes what
    `inner` outputs. `inner` hands on at most STEP bytes per call."""

    STEP = 1 << 18

    def __init__(self, inner: Decoder, outer: Decoder):
        self._inner, self._outer = inner, outer

    def decompress(self, data: bytes, max_length: int) -> bytes:
        inner, outer = self._inner, self._outer
        if outer.eof:
            return b""
        mid = inner.decompress(data, self.STEP) if data and not inner.eof else b""
        out = outer.decompress(mid, max_length)
        while not out and not outer.eof:
            if not outer.needs_input:
                out = outer.decompress(b"", max_length)
                if not out and not outer.needs_input:
                    break  # no progress without input
                continue
            if inner.eof or inner.needs_input:
                break
            mid = inner.decompress(b"", self.STEP)
            if not mid and not inner.needs_input and not inner.eof:
                break
            out = outer.decompress(mid, max_length)
        return out

    @property
    def needs_input(self) -> bool:
        return self._outer.needs_input and (self._inner.needs_input or self._inner.eof)

    @property
    def eof(self) -> bool:
        return self._outer.eof


class _Filters:
    """Branch and Delta filters through liblzma. liblzma runs filters only in front
    of LZMA2, so the input goes in as uncompressed LZMA2 chunks, and the end marker
    follows the last of `insize` input bytes, which makes the filters flush the
    bytes they hold back."""

    CHUNK = 1 << 16

    def __init__(self, filters: list[dict], insize: int):
        chain = [*filters, {"id": lzma.FILTER_LZMA2, "dict_size": self.CHUNK}]
        self._d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=chain)
        self._left = insize
        self._first = True
        if insize == 0:
            self._d.decompress(b"\x00", 0)

    def decompress(self, data: bytes, max_length: int) -> bytes:
        data = data[: self._left]
        self._left -= len(data)
        pieces = []
        for i in range(0, len(data), self.CHUNK):
            piece = data[i : i + self.CHUNK]
            pieces += (b"\x01" if self._first else b"\x02", (len(piece) - 1).to_bytes(2, "big"), piece)
            self._first = False
        if data and self._left == 0:
            pieces.append(b"\x00")
        return self._d.decompress(b"".join(pieces), max_length)

    @property
    def needs_input(self) -> bool:
        return self._d.needs_input

    @property
    def eof(self) -> bool:
        return self._d.eof


class _AesCbc:
    """7zAES: AES-256-CBC with no padding. Holds whole blocks of output that do not
    fit max_length."""

    def __init__(self, key: bytes, iv: bytes):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self._d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        self._in = bytearray()
        self._out = bytearray()

    def decompress(self, data: bytes, max_length: int) -> bytes:
        self._in += data
        want = max_length - len(self._out)
        if want > 0:
            n = min(len(self._in) // 16, (want + 15) // 16) * 16
            if n:
                self._out += self._d.update(bytes(self._in[:n]))
                del self._in[:n]
        out = bytes(self._out[:max_length])
        del self._out[:max_length]
        return out

    @property
    def needs_input(self) -> bool:
        return not self._out and len(self._in) < 16

    eof = False


# Derived 7zAES keys by SHA-256 of (password, salt, rounds), so a worker derives
# each one once. The cache holds keys, never passwords.
_KEYS: OrderedDict[bytes, bytes] = OrderedDict()
_KEYS_MAX = 64


def _aes_params(props: bytes) -> tuple[int, bytes, bytes]:
    """(rounds power, salt, IV padded to 16 bytes) from 7zAES properties."""
    if not props:
        raise InvalidArchive("7zAES coder has no properties")
    b0 = props[0]
    power = b0 & 0x3F
    if not b0 & 0xC0:
        return power, b"", bytes(16)
    if len(props) < 2:
        raise InvalidArchive("7zAES properties are cut short")
    b1 = props[1]
    nsalt = (b0 >> 7 & 1) + (b1 >> 4)
    niv = (b0 >> 6 & 1) + (b1 & 0x0F)
    if len(props) < 2 + nsalt + niv:
        raise InvalidArchive("7zAES properties are cut short")
    return power, props[2 : 2 + nsalt], props[2 + nsalt : 2 + nsalt + niv].ljust(16, b"\0")


def aes_key(password: bytes, salt: bytes, power: int) -> bytes:
    """The 7zAES key: SHA-256 over 2^power copies of salt + UTF-16LE password + an
    8-byte little-endian counter, or salt + password itself when power is 63."""
    try:
        text = password.decode("utf-8").encode("utf-16-le")
    except UnicodeDecodeError:
        raise WrongPassword("a 7z password is text: pass a str or UTF-8 bytes") from None
    cache = hashlib.sha256(bytes([power]) + len(salt).to_bytes(4, "little") + salt + text).digest()
    key = _KEYS.get(cache)
    if key is not None:
        _KEYS.move_to_end(cache)
        return key
    if power == 0x3F:
        key = (salt + text)[:32].ljust(32, b"\0")
    else:
        prefix = salt + text
        unit = len(prefix) + 8
        rounds = 1 << power
        batch = min(rounds, 1 << 14)
        buf = bytearray(unit * batch)
        for j, b in enumerate(prefix):
            buf[j::unit] = bytes([b]) * batch
        sha = hashlib.sha256()
        for first in range(0, rounds, batch):
            raw = struct.pack(f"<{batch}Q", *range(first, first + batch))
            for k in range(8):
                buf[len(prefix) + k :: unit] = raw[k::8]
            sha.update(buf)
        key = sha.digest()
    _KEYS[cache] = key
    if len(_KEYS) > _KEYS_MAX:
        _KEYS.popitem(last=False)
    return key


def _lzma_dict(method: int, declared: int, size: int) -> int:
    """The dictionary a raw LZMA decoder allocates: never larger than the output,
    since no match reaches further back than that. Over MAX_WINDOW raises."""
    n = max(4096, min(declared, size))
    if n > MAX_WINDOW:
        raise UnsupportedCompressionMethod(
            method, f"{METHOD_NAMES[method]} with a {n}-byte dictionary, over MAX_WINDOW ({MAX_WINDOW})")
    return n


def _lzma_stage(c: SevenZipCoder) -> DecoderFactory:
    if c.method == LZMA:
        if len(c.props) != 5:
            raise InvalidArchive(f"7z LZMA properties are {len(c.props)} bytes, expected 5")
        try:
            filt = _lzma1_filter(c.props)
        except (lzma.LZMAError, ValueError):
            raise InvalidArchive("7z LZMA properties are not valid") from None
        filt["dict_size"] = _lzma_dict(LZMA, filt["dict_size"], c.size)
    else:
        if len(c.props) != 1 or c.props[0] > 40:
            raise InvalidArchive("7z LZMA2 property is not one byte from 0 to 40")
        d = c.props[0]
        declared = 0xFFFFFFFF if d == 40 else (2 | d & 1) << (d // 2 + 11)
        filt = {"id": lzma.FILTER_LZMA2, "dict_size": _lzma_dict(LZMA2, declared, c.size)}
    return lambda: lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt])


def _start_offset(c: SevenZipCoder) -> int:
    """A branch filter's start offset: its 4 property bytes, or 0 without them."""
    if len(c.props) == 4:
        return int.from_bytes(c.props, "little")
    if c.props:
        raise InvalidArchive(f"7z {METHOD_NAMES.get(c.method, 'branch')} filter properties are not 4 bytes")
    return 0


def _filter_spec(c: SevenZipCoder) -> dict:
    if c.method == DELTA:
        if len(c.props) != 1:
            raise InvalidArchive("7z Delta property is not one byte")
        return {"id": lzma.FILTER_DELTA, "dist": c.props[0] + 1}
    spec = {"id": _BRANCH[c.method]}
    start = _start_offset(c)
    if start:
        spec["start_offset"] = start
    return spec


def chain_factory(coders: tuple[SevenZipCoder, ...], psize: int, password: bytes | None) -> DecoderFactory | None:
    """The decoder for a folder's coders, first coder on the packed bytes, or None
    when every coder is Copy. Raises UnsupportedCompressionMethod or EncryptedMember
    before any I/O. Each coder stops at its declared size: an LZMA stream without
    an end marker decodes past its end, and a 7zAES stream ends in padding."""
    stages: list[tuple[DecoderFactory, int]] = []  # (factory, output size)
    insize = psize
    i = 0
    while i < len(coders):
        c = coders[i]
        m = c.method
        if m == COPY:
            pass
        elif m in (LZMA, LZMA2):
            stages.append((_lzma_stage(c), c.size))
        elif m == DELTA or m in _BRANCH:
            # Consecutive filters share one liblzma chain, last decoded first, at most 3.
            run = [c]
            while (i + 1 < len(coders) and len(run) < 3
                   and (coders[i + 1].method == DELTA or coders[i + 1].method in _BRANCH)):
                i += 1
                run.append(coders[i])
            specs = [_filter_spec(x) for x in reversed(run)]
            stages.append(((lambda specs=specs, n=insize: _Filters(specs, n)), run[-1].size))
            c = run[-1]
        elif m in _PURE_BRANCH:
            stages.append(((lambda f=_PURE_BRANCH[m], s=_start_offset(c), n=insize: f(s, n)), c.size))
        elif m == PPMD:
            require_extra(_PPMD_EXTRA)
            stages.append((ppmd.ppmd7_factory(c.props), c.size))
        elif m == LZ4:
            require_extra(_LZ4_EXTRA)
            stages.append((lz4_decoder, c.size))
        elif m == BZIP2:
            stages.append((bz2.BZ2Decompressor, c.size))
        elif m == DEFLATE:
            stages.append((deflate_decoder, c.size))
        elif m == DEFLATE64:
            require_extra(9)
            stages.append((deflate64_decoder, c.size))
        elif m == ZSTD:
            require_extra(93)
            stages.append((zstd_decoder, c.size))
        elif m == AES:
            if password is None:
                raise EncryptedMember("7z Member is encrypted: pass password=, or raw fetch its packed bytes")
            require_extra(99)
            power, salt, iv = _aes_params(c.props)
            if power > MAX_AES_POWER and power != 0x3F:
                raise UnsupportedCompressionMethod(m, f"7zAES with 2^{power} key rounds, over 2^{MAX_AES_POWER}")
            key = aes_key(password, salt, power)
            stages.append(((lambda key=key, iv=iv: _AesCbc(key, iv)), c.size))
        else:
            raise UnsupportedCompressionMethod(m, METHOD_NAMES.get(m, "7z method"))
        insize = c.size
        i += 1
    if not stages:
        return None

    def sevenzip_decoder() -> Decoder:
        d = None
        for factory, size in stages:
            stage = _Limited(factory(), size)
            d = stage if d is None else _Pipe(d, stage)
        return d

    return sevenzip_decoder


# Container


class _Slice:
    """Bytes [start, start + size) of a parent (storage.base.ByteSource)."""

    def __init__(self, parent: ByteSource, start: int, size: int):
        self._parent, self._start = parent, start
        self.size = size
        self.seekable = parent.seekable

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        end = min(end, self.size)
        if start >= end:
            return
        got = 0
        stream = self._parent.read(self._start + start, self._start + end, discard_limit=discard_limit)
        try:
            async for chunk in stream:
                chunk = chunk[: end - start - got]
                got += len(chunk)
                if chunk:
                    yield chunk
        finally:
            aclose = getattr(stream, "aclose", None)
            if aclose is not None:
                await aclose()
        if got < end - start:
            raise short_read(self._parent, self._start + start, self._start + end, got, "7z pack stream")


def _check_layer(layer: SevenZipLayer) -> None:
    """A decoded pointer's numbers are not range-checked by msgspec: refuse negatives.
    BCJ2 inputs must be four, inside the folder's packed bytes."""
    sizes = [c.size for c in layer.coders]
    for i in layer.inputs:
        sizes += [i.pack, i.psize, *(c.size for c in i.coders)]
    if min(layer.pack, layer.psize, layer.offset, layer.size, *sizes) < 0:
        raise InvalidPointer(f"7z Layer of {layer.name!r} has a negative offset or size")
    if not layer.inputs:
        return
    if len(layer.coders) != 1 or layer.coders[0].method != BCJ2 or len(layer.inputs) != 4:
        raise InvalidPointer(f"7z Layer of {layer.name!r} has inputs but is not BCJ2 over 4 of them")
    if any(i.pack < layer.pack or i.pack + i.psize > layer.pack + layer.psize for i in layer.inputs):
        raise InvalidPointer(f"7z Layer of {layer.name!r} has an input outside its folder's packed bytes")


class SevenZipContainer:
    """A mounted 7z Archive (ADR 0007). Mounting reads nothing: every Layer holds
    its folder's pack stream and coders."""

    def __init__(self, parent: ByteSource):
        self.parent = parent

    def open(self, layer: SevenZipLayer, password: bytes | None = None) -> SevenZipMemberSource:
        """The Member's bytes, decoded and checked. Raises EncryptedMember (no
        password) or UnsupportedCompressionMethod before any I/O."""
        _check_layer(layer)
        if layer.inputs:
            return SevenZipMemberSource(self.parent, layer, None, _Bcj2Folder(self.parent, layer, password))
        if any(c.method == BCJ2 for c in layer.coders):
            raise UnsupportedCompressionMethod(
                BCJ2, "BCJ2 with no inputs in the pointer: scan the Archive again with deepfetch 1.6 or later. "
                "A folder that still scans this way binds BCJ2 in a shape deepfetch does not decode")
        factory = chain_factory(layer.coders, layer.psize, password) if layer.coders else None
        return SevenZipMemberSource(self.parent, layer, factory)

    def open_stored(self, layer: SevenZipLayer) -> ByteSource:
        """The packed bytes of the Member's folder, for raw fetch: every Member of a
        solid folder shares them. A Member with no data reads the signature header."""
        _check_layer(layer)
        if not layer.coders:
            return SevenZipMemberSource(self.parent, layer, None)
        return _Slice(self.parent, layer.pack, layer.psize)


class _Bcj2Folder:
    """The output of a BCJ2 folder (storage.base.ByteSource). A read runs each of the
    four inputs through its own chain from its own ranged read of the parent, all
    four in flight at once, and BCJ2 over them, from the folder's start."""

    STEP = 1 << 20  # most output one BCJ2 call makes

    def __init__(self, parent: ByteSource, layer: SevenZipLayer, password: bytes | None):
        self.size = layer.coders[0].size
        self.seekable = False
        self._inputs = []
        for i in layer.inputs:
            factory = chain_factory(i.coders, i.psize, password) if i.coders else None
            usize = i.coders[-1].size if i.coders else i.psize
            self._inputs.append(DecodedSource(_Slice(parent, i.pack, i.psize), factory, usize, None))

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        end = max(min(end, self.size), start)
        if discard_limit is not None and start > discard_limit:
            raise DiscardLimitExceeded(start, discard_limit)
        # Main gives at most one byte per output byte, so it reads only to `end`.
        # The other three read to their end, each in one ranged read.
        main = self._inputs[0]
        streams = [main.read(0, min(end, main.size), discard_limit=discard_limit)]
        streams += [s.read(0, s.size, discard_limit=discard_limit) for s in self._inputs[1:]]
        dec = Bcj2Decoder(self.size)
        try:
            # Start all four reads together. return_exceptions lets every one settle
            # before the first error is raised and the others are closed.
            firsts = await asyncio.gather(*(anext(s, None) for s in streams), return_exceptions=True)
            for k, first in enumerate(firsts):
                if isinstance(first, BaseException):
                    raise first
                _give(dec, k, first)
            pos = 0
            while pos < end:
                # decode may write a converted branch's 4 bytes past its limit.
                out = await asyncio.to_thread(dec.decode, min(self.STEP - 4, end - pos))
                if out and pos + len(out) > start:
                    yield out[max(start - pos, 0) : end - pos]
                pos += len(out)
                if dec.wants is not None:
                    chunk = await anext(streams[dec.wants], None)
                    _give(dec, dec.wants, chunk)
                elif not out:
                    break
        finally:
            for s in streams:
                await s.aclose()


def _give(dec: Bcj2Decoder, stream: int, chunk: bytes | None) -> None:
    """Feed a stream's next chunk to BCJ2, or tell it the stream ended (None)."""
    if chunk is None:
        dec.end(stream)
    else:
        dec.feed(stream, chunk)


class SevenZipMemberSource:
    """The decoded bytes of one 7z Member (storage.base.ByteSource): its folder,
    decoded from the start, from `offset` for `size` bytes. A read of the whole
    Member checks its CRC-32. Seekable only when every coder is Copy. `folder`,
    when given, is the folder's output in place of one decoded pack stream, as
    for BCJ2."""

    def __init__(self, parent: ByteSource, layer: SevenZipLayer, factory: DecoderFactory | None,
                 folder: ByteSource | None = None):
        self._parent = parent
        self._layer = layer
        self.size = layer.size
        self.seekable = folder is None and factory is None and parent.seekable
        folder_size = layer.coders[-1].size if layer.coders else 0
        self._folder = folder or DecodedSource(_Slice(parent, layer.pack, layer.psize), factory, folder_size, None)

    async def read(self, start: int, end: int, *, seek=None, discard_limit: int | None = None) -> AsyncIterator[bytes]:
        layer = self._layer
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        end = max(min(end, self.size), start)
        if not layer.coders:
            # No data, but every fetch makes a GET: the signature still names a 7z.
            if (await read_all(self._parent, 0, 6)) != SIGNATURE:
                raise InvalidArchive(f"no 7z signature in front of Member {layer.name!r}")
            if self.size:
                raise InvalidArchive(f"7z Member {layer.name!r} has {self.size} bytes and no folder")
            return
        if layer.offset + layer.size > self._folder.size:
            raise InvalidArchive(f"7z Member {layer.name!r} ends past its folder")
        whole = start == 0 and end == self.size and layer.crc32 is not None
        crc, got = 0, 0
        try:
            async for chunk in self._folder.read(layer.offset + start, layer.offset + end, discard_limit=discard_limit):
                got += len(chunk)
                if whole:
                    crc = zlib.crc32(chunk, crc)
                yield chunk
        except (CorruptData, CRCMismatch, SizeMismatch) as e:
            if layer.encrypted:
                raise WrongPassword(f"7z Member {layer.name!r} does not decrypt: wrong password, or corrupt") from e
            raise
        if got != end - start:
            raise short_read(self._folder, layer.offset + start, layer.offset + end, got, f"7z Member {layer.name!r}")
        if whole and crc != layer.crc32:
            if layer.encrypted:
                raise WrongPassword(f"7z Member {layer.name!r} does not decrypt: wrong password, or corrupt")
            raise CRCMismatch(f"7z Member {layer.name!r} CRC-32 is {crc:08x}, pointer declares {layer.crc32:08x}")
