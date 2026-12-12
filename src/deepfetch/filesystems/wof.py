"""Windows Overlay Filter (WOF) compression, also called CompactOS or System
Compression.

A WOF file has the reparse tag IO_REPARSE_TAG_WOF, a sparse unnamed $DATA of its
decoded size, and its bytes in the named stream `WofCompressedData`: a chunk
offset table, then chunks that each decode on their own. The algorithm, in the
reparse data, fixes the chunk size. A chunk stored at its full decoded size is
plain bytes.

`wof_read` reads only the table entries and chunks a range covers. The decoders
are pure Python: XPRESS Huffman ([MS-XCA] 2.2) for the XPRESS algorithms and the
WIM variant of LZX. With `deepfetch[ntfs]`, libfwnt decodes XPRESS Huffman and
the pure decoder decides any chunk it fails on. LZX stays pure: libfwnt decodes
some valid LZX chunks wrongly.
"""

from __future__ import annotations

import contextlib
import struct
from array import array
from typing import AsyncIterator, Awaitable, Callable

from .. import readahead
from ..codecs import native
from ..errors import CorruptData, InvalidArchive, UnsupportedCompressionMethod

WOF_TAG = 0x80000017
WOF_STREAM = "WofCompressedData"
_FILE_PROVIDER = 2  # WOF_PROVIDER_FILE; provider 1 (WIMBoot) keeps the data in a WIM file outside the volume
XPRESS4K, LZX, XPRESS8K, XPRESS16K = 0, 1, 2, 3
CHUNK = {XPRESS4K: 4096, LZX: 32768, XPRESS8K: 8192, XPRESS16K: 16384}
NAMES = {XPRESS4K: "XPRESS4K", LZX: "LZX", XPRESS8K: "XPRESS8K", XPRESS16K: "XPRESS16K"}
_TABLE_SPAN = 1 << 18  # most chunks whose table entries one read takes: 1 or 2 MiB of entries


def wof_algorithm(reparse: bytes) -> int | None:
    """The algorithm of a WOF file-provider reparse point (0 XPRESS4K, 1 LZX,
    2 XPRESS8K, 3 XPRESS16K, or an unknown number), or None for any other one.
    The value is the 8-byte reparse header, WOF_EXTERNAL_INFO (version, provider),
    then the file provider's version and algorithm: 24 bytes from Windows 10."""
    if len(reparse) < 24 or struct.unpack_from("<I", reparse)[0] != WOF_TAG:
        return None
    _version, provider, _fversion, algorithm = struct.unpack_from("<IIII", reparse, 8)
    return algorithm if provider == _FILE_PROVIDER else None


async def _gather(read: Callable[[int, int], AsyncIterator[bytes]], start: int, end: int) -> bytes:
    buf = bytearray()
    async for chunk in read(start, end):
        buf += chunk
    if len(buf) != end - start:
        raise InvalidArchive(f"WOF: {WOF_STREAM} ends at {start + len(buf)}, before the {end} its chunk table names")
    return bytes(buf)


async def wof_read(algorithm: int, size: int, packed_size: int, read: Callable[[int, int], AsyncIterator[bytes]],
                   start: int, end: int) -> AsyncIterator[bytes]:
    """Yield [start, end) of a WOF file of `size` decoded bytes, 0 <= start < end
    <= size. `read(s, e)` yields bytes [s, e) of its WofCompressedData stream,
    which holds `packed_size` bytes. The table entries of up to _TABLE_SPAN
    chunks come in one read, then their chunks in batches of up to
    readahead.BATCH decoded bytes, readahead.DEPTH batches in flight."""
    chunk = CHUNK.get(algorithm)
    decode = _DECODERS.get(algorithm)
    if chunk is None or decode is None:
        raise UnsupportedCompressionMethod(algorithm, f"WOF {NAMES.get(algorithm, f'algorithm {algorithm}')}")
    count = -(-size // chunk)
    entry, fmt = (8, "Q") if size > 0xFFFFFFFF else (4, "I")
    table = (count - 1) * entry
    if table > packed_size:
        raise CorruptData(f"WOF chunk table of {table} bytes is larger than its {packed_size}-byte stream")
    body = packed_size - table
    accelerated = algorithm != LZX and native.fwnt() is not None
    per = max(1, readahead.BATCH // chunk)

    def plain(offs: list[int], i: int, j: int, data: bytes):
        for k in range(i, j):
            usize = min(chunk, size - k * chunk)
            packed = data[offs[k - i] - offs[0] : offs[k - i + 1] - offs[0]]
            yield packed if len(packed) == usize else decode(packed, usize)

    i, last = start // chunk, (end - 1) // chunk
    while i <= last:
        t = min(last + 1, i + _TABLE_SPAN)  # this table read covers chunks [i, t)
        # Table entry k holds where chunk k + 1 starts; chunk 0 starts at 0, and the
        # end of the stream ends the last chunk.
        lo, hi = max(i - 1, 0), min(t, count - 1)
        raw = await _gather(read, lo * entry, hi * entry) if hi > lo else b""
        entries = struct.unpack(f"<{hi - lo}{fmt}", raw)
        offs = [0 if k == 0 else body if k == count else entries[k - 1 - lo] for k in range(i, t + 1)]
        for k in range(i, t):
            n = offs[k - i + 1] - offs[k - i]
            if n < 0 or n > min(chunk, size - k * chunk) or offs[k - i + 1] > body:
                raise CorruptData(f"WOF chunk {k} spans [{offs[k - i]}, {offs[k - i + 1]}) of a {body}-byte body")
        batches = [(b, min(t, b + per)) for b in range(i, t, per)]

        def load(batch: tuple[int, int], offs=offs, i=i) -> Awaitable[bytes]:  # the stored bytes of a batch
            return _gather(read, table + offs[batch[0] - i], table + offs[batch[1] - i])

        async with contextlib.aclosing(readahead.ahead(batches, load)) as loaded:
            async for (b, e), data in loaded:
                sub = offs[b - i : e - i + 1]
                chunks = await readahead.decoded(plain(sub, b, e, data), (e - b) * chunk, accelerated)
                for k, out in enumerate(chunks, b):
                    base = k * chunk
                    yield out[max(start, base) - base : min(end, base + len(out)) - base]
        i = t


# XPRESS Huffman ([MS-XCA] 2.2)

_MASKS = [(1 << n) - 1 for n in range(33)]


_ENTRY = struct.Struct("<H")


def _xpress_table(lengths: bytes) -> array:
    """The 2^15-entry decode table of one block's canonical Huffman code: entry
    `next 15 bits` holds symbol << 4 | code length. `lengths` is the block's 256
    bytes of 4-bit lengths, symbol 2i in the low nibble of byte i. CorruptData
    for a code that is over-subscribed, incomplete or empty. Built as packed bytes,
    which is twice as fast as a list: XPRESS4K files build one per 4 KiB."""
    by_len: list[list[int]] = [[] for _ in range(16)]
    for i, b in enumerate(lengths):
        if b & 15:
            by_len[b & 15].append(2 * i)
        if b >> 4:
            by_len[b >> 4].append(2 * i + 1)
    parts: list[bytes] = []
    code = 0
    for n in range(1, 16):
        span = 1 << (15 - n)
        code += len(by_len[n]) * span
        if code > 1 << 15:
            raise CorruptData("XPRESS Huffman code is over-subscribed")
        parts += [_ENTRY.pack(sym << 4 | n) * span for sym in by_len[n]]
    if code != 1 << 15:
        raise CorruptData("XPRESS Huffman code is incomplete")
    return array("H", b"".join(parts))


def xpress_huffman_decompress(src: bytes, size: int) -> bytes:
    """Decode one XPRESS Huffman stream to exactly `size` bytes. Each 64 KiB block
    is a 256-byte table of code lengths, then a bit stream of 16-bit little-endian
    words read most significant bit first, with the bytes that extend long match
    lengths in line between them. CorruptData for a match before the start of the
    output or past `size`, or input that runs out."""
    n = len(src)
    data = bytes(src) + bytes(4)  # the decoder loads up to two words past the last bit it uses
    out = bytearray()
    olen = pos = 0
    masks = _MASKS
    try:
        while olen < size:
            if pos + 260 > n:
                raise CorruptData("XPRESS Huffman block is cut short")
            table = _xpress_table(data[pos : pos + 256])
            pos += 256
            # `acc` holds `nb` bits not yet used, 16 <= nb <= 32 between symbols.
            acc = (data[pos] | data[pos + 1] << 8) << 16 | data[pos + 2] | data[pos + 3] << 8
            pos += 4
            nb = 32
            block_end = min(olen + 65536, size)
            while olen < block_end:
                e = table[acc >> (nb - 15) & 0x7FFF]
                nb -= e & 15
                if nb < 16:
                    acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                    pos += 2
                    nb += 16
                sym = e >> 4
                if sym < 256:
                    out.append(sym)
                    olen += 1
                    continue
                length = sym & 15
                obits = (sym >> 4) - 16
                if length == 15:
                    length = data[pos] + 15
                    pos += 1
                    if length == 270:
                        length = data[pos] | data[pos + 1] << 8
                        pos += 2
                        if length < 15:
                            raise CorruptData("XPRESS Huffman match length is invalid")
                length += 3
                if obits:
                    nb -= obits
                    off = (acc >> nb & masks[obits]) | 1 << obits
                    if nb < 16:
                        acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                        pos += 2
                        nb += 16
                else:
                    off = 1
                if off > olen or olen + length > size:
                    raise CorruptData(f"XPRESS Huffman match of {length} bytes at distance {off} "
                                      f"does not fit at offset {olen} of {size}")
                if off >= length:
                    out += out[olen - off : olen - off + length]
                else:
                    out += (out[olen - off :] * (length // off + 1))[:length]
                olen += length
    except IndexError:
        raise CorruptData("XPRESS Huffman stream runs past its input") from None
    return bytes(out)


# LZX, the WIM variant: a 32 KiB window, a 1-bit flag for the default block size,
# and E8 call translation always on with a file size of 12000000.

_LZX_SLOTS = 30  # offset slots of a 32 KiB window
_LZX_MAIN = 256 + 8 * _LZX_SLOTS
_LZX_LENS = 249
_LZX_BASE = [0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536,
             2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576]
_LZX_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13]
_LZX_E8_SIZE = 12000000
_UNUSED = 1023 << 5  # a decode table entry no codeword reaches: symbol 1023, length 0


def _lzx_table(lengths: list[int]) -> tuple[list[int], int]:
    """(decode table, bits) of a canonical Huffman code. `bits` is the longest
    length used; entry `next bits` holds symbol << 5 | length. Entries no
    codeword reaches hold _UNUSED, whose symbol every caller rejects.
    CorruptData for an over-subscribed code."""
    bits = max(lengths, default=0) or 1
    by_len: list[list[int]] = [[] for _ in range(bits + 1)]
    for sym, n in enumerate(lengths):
        if n:
            by_len[n].append(sym)
    table: list[int] = []
    for n in range(1, bits + 1):
        span = 1 << (bits - n)
        if len(table) + len(by_len[n]) * span > 1 << bits:
            raise CorruptData("LZX Huffman code is over-subscribed")
        for sym in by_len[n]:
            table += [sym << 5 | n] * span
    table += [_UNUSED] * ((1 << bits) - len(table))
    return table, bits


class _Bits:
    """The LZX bit stream: 16-bit little-endian words, most significant bit first,
    loaded only when a read needs them, as wimlib and libmspack do. That matters:
    an uncompressed block's header starts after the words already loaded."""

    __slots__ = ("data", "n", "pos", "acc", "nb")

    def __init__(self, src: bytes):
        self.n = len(src)
        self.data = bytes(src) + bytes(4)  # a final symbol may load one word past the end
        self.pos = self.acc = self.nb = 0

    def read(self, k: int) -> int:
        if self.nb < k:
            self.acc = (self.acc & _MASKS[self.nb]) << 16 | self.data[self.pos] | self.data[self.pos + 1] << 8
            self.pos += 2
            self.nb += 16
        self.nb -= k
        return self.acc >> self.nb & _MASKS[k]

    def symbol(self, table: list[int], bits: int, ensure: int) -> int:
        if self.nb < ensure:
            self.acc = (self.acc & _MASKS[self.nb]) << 16 | self.data[self.pos] | self.data[self.pos + 1] << 8
            self.pos += 2
            self.nb += 16
        e = table[self.acc >> (self.nb - bits) & _MASKS[bits]]
        self.nb -= e & 31
        return e >> 5


def _lzx_lengths(bs: _Bits, lens: list[int], start: int, count: int) -> None:
    """Read `count` code lengths into lens[start:], each coded as a change from the
    previous block's length through a 20-symbol pretree, with runs of zeros or of
    one length."""
    pre, pbits = _lzx_table([bs.read(4) for _ in range(20)])
    i, end = start, start + count
    while i < end:
        sym = bs.symbol(pre, pbits, 15)
        if sym < 17:
            lens[i] = (lens[i] - sym) % 17
            i += 1
            continue
        if sym == 17:
            run, value = 4 + bs.read(4), 0
        elif sym == 18:
            run, value = 20 + bs.read(5), 0
        elif sym == 19:
            run = 4 + bs.read(1)
            sym = bs.symbol(pre, pbits, 15)
            if sym > 17:
                raise CorruptData("LZX pretree run holds an invalid length")
            value = (lens[i] - sym) % 17
        else:
            raise CorruptData("LZX pretree symbol is invalid")
        run = min(run, end - i)  # a run past the last length is cut off, as wimlib does
        lens[i : i + run] = [value] * run
        i += run


def lzx_decompress(src: bytes, size: int) -> bytes:
    """Decode one LZX chunk (WIM variant, at most 32 KiB) to exactly `size` bytes.
    Blocks are verbatim, aligned offset or uncompressed; code lengths carry over
    between blocks of the chunk. CorruptData for a block or match that does not
    fit the output, an invalid symbol, or input that runs out."""
    if size > 32768:
        raise CorruptData(f"LZX chunk of {size} bytes is larger than its 32 KiB window")
    bs = _Bits(src)
    out = bytearray()
    olen = 0
    main_lens = [0] * _LZX_MAIN
    len_lens = [0] * _LZX_LENS
    r0 = r1 = r2 = 1
    masks = _MASKS
    base, extra_bits = _LZX_BASE, _LZX_EXTRA
    try:
        while olen < size:
            btype = bs.read(3)
            bsize = 32768 if bs.read(1) else bs.read(16)
            if bsize < 1 or bsize > size - olen:
                raise CorruptData(f"LZX block of {bsize} bytes at offset {olen} of {size}")
            if btype == 3:
                # Align to the next word, skipping a whole word when already aligned.
                if bs.nb == 0:
                    bs.pos += 2
                bs.acc = bs.nb = 0
                if bs.pos + 12 + bsize > bs.n:
                    raise CorruptData("LZX uncompressed block is cut short")
                r0, r1, r2 = struct.unpack_from("<III", bs.data, bs.pos)
                if not (r0 and r1 and r2):
                    raise CorruptData("LZX uncompressed block has a zero recent offset")
                bs.pos += 12
                out += bs.data[bs.pos : bs.pos + bsize]
                bs.pos += bsize + (bsize & 1)
                olen += bsize
                continue
            if btype not in (1, 2):
                raise CorruptData(f"LZX block type {btype} is invalid")
            aligned = btype == 2
            if aligned:
                atable, abits = _lzx_table([bs.read(3) for _ in range(8)])
            _lzx_lengths(bs, main_lens, 0, 256)
            _lzx_lengths(bs, main_lens, 256, _LZX_MAIN - 256)
            _lzx_lengths(bs, len_lens, 0, _LZX_LENS)
            mtable, mbits = _lzx_table(main_lens)
            ltable, lbits = _lzx_table(len_lens)
            data = bs.data
            acc, nb, pos = bs.acc, bs.nb, bs.pos
            block_end = olen + bsize
            while olen < block_end:
                if nb < 16:
                    acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                    pos += 2
                    nb += 16
                e = mtable[acc >> (nb - mbits) & masks[mbits]]
                nb -= e & 31
                sym = e >> 5
                if sym < 256:
                    out.append(sym)
                    olen += 1
                    continue
                sym -= 256
                if sym >= _LZX_MAIN - 256:
                    raise CorruptData("LZX main symbol is invalid")
                length = sym & 7
                slot = sym >> 3
                if length == 7:
                    if nb < 16:
                        acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                        pos += 2
                        nb += 16
                    e = ltable[acc >> (nb - lbits) & masks[lbits]]
                    nb -= e & 31
                    if e >> 5 >= _LZX_LENS:
                        raise CorruptData("LZX length symbol is invalid")
                    length += e >> 5
                length += 2
                if slot < 3:
                    if slot == 0:
                        off = r0
                    elif slot == 1:
                        off, r1 = r1, r0
                    else:
                        off, r2 = r2, r0
                else:
                    k = extra_bits[slot]
                    off = base[slot] - 2
                    if aligned and k >= 3:
                        k -= 3
                        if k:
                            if nb < k:
                                acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                                pos += 2
                                nb += 16
                            nb -= k
                            off += (acc >> nb & masks[k]) << 3
                        if nb < 7:
                            acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                            pos += 2
                            nb += 16
                        e = atable[acc >> (nb - abits) & masks[abits]]
                        nb -= e & 31
                        if e >> 5 >= 8:
                            raise CorruptData("LZX aligned offset symbol is invalid")
                        off += e >> 5
                    elif k:
                        if nb < k:
                            acc = (acc & masks[nb]) << 16 | data[pos] | data[pos + 1] << 8
                            pos += 2
                            nb += 16
                        nb -= k
                        off += acc >> nb & masks[k]
                    r2, r1 = r1, r0
                r0 = off
                if off > olen or length > block_end - olen:
                    raise CorruptData(f"LZX match of {length} bytes at distance {off} "
                                      f"does not fit at offset {olen} of block end {block_end}")
                if off >= length:
                    out += out[olen - off : olen - off + length]
                else:
                    out += (out[olen - off :] * (length // off + 1))[:length]
                olen += length
            bs.acc, bs.nb, bs.pos = acc, nb, pos
    except IndexError:
        raise CorruptData("LZX stream runs past its input") from None
    _lzx_undo_e8(out)
    return bytes(out)


def _lzx_undo_e8(out: bytearray) -> None:
    """Undo E8 call translation in place: the 4 bytes after each 0xE8 byte in the
    first size - 10 bytes hold an absolute target, turned back into a relative one."""
    end = len(out) - 10
    i = out.find(0xE8, 0, max(end, 0))
    while i >= 0:
        target = int.from_bytes(out[i + 1 : i + 5], "little", signed=True)
        if 0 <= target < _LZX_E8_SIZE:
            out[i + 1 : i + 5] = (target - i).to_bytes(4, "little", signed=True)
        elif target < 0 and target >= -i:
            out[i + 1 : i + 5] = (target + _LZX_E8_SIZE).to_bytes(4, "little", signed=True)
        i = out.find(0xE8, i + 5, end)


def _xpress(src: bytes, size: int) -> bytes:
    """One XPRESS Huffman chunk: libfwnt when installed, else or on its failure the pure decoder."""
    out = native.xpress_huffman(src, size)
    return xpress_huffman_decompress(src, size) if out is None else out


_DECODERS: dict[int, Callable[[bytes, int], bytes]] = {
    LZX: lzx_decompress,
    XPRESS4K: _xpress,
    XPRESS8K: _xpress,
    XPRESS16K: _xpress,
}
