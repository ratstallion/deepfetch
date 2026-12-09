"""Apple's LZ codecs for decmpfs: LZVN, LZFSE and LZBITMAP, in pure Python.
With `deepfetch[lzfse]`, Apple's C decoder takes LZVN and LZFSE where it loads
(codecs/native.py), and these decoders are the fallback.

Each decoder takes one whole stream and the most bytes it may produce, and
returns the decoded bytes. decmpfs hands them one chunk at a time, at most
64 KiB of output, so they decode in one call rather than stream. Any malformed
stream raises CorruptData: an unknown opcode or block, a match before the start
of the output, output past `size`, or input that runs out.

LZVN is a byte-oriented LZ77: each opcode holds a literal length, a match
length and a match distance, or reuses the previous distance. LZFSE is a
sequence of blocks: `bvx2` and `bvx1` hold literals and (L, M, D) triples coded
with finite state entropy (tANS), `bvxn` holds an LZVN stream, `bvx-` holds
stored bytes and `bvx$` ends the stream. LZBITMAP is a sequence of chunks of at
most 32 KiB: each group of 8 output bytes takes a bitmap, whose set bits are
literal bytes and clear bits copy the byte one period back.

LZVN and LZFSE are ported from Apple's reference implementation,
https://github.com/lzfse/lzfse (commit e634ca5), under this licence:

    Copyright (c) 2015-2016, Apple Inc. All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1.  Redistributions of source code must retain the above copyright notice,
        this list of conditions and the following disclaimer.

    2.  Redistributions in binary form must reproduce the above copyright
        notice, this list of conditions and the following disclaimer in the
        documentation and/or other materials provided with the distribution.

    3.  Neither the name of the copyright holder(s) nor the names of any
        contributors may be used to endorse or promote products derived from
        this software without specific prior written permission.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
    LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.

LZBITMAP is ported from libzbitmap, https://github.com/eafer/libzbitmap
(commit 2fcb080), whose author worked the format out by testing Apple's
encoder, under this licence:

    Copyright (c) 2022 Corellium LLC

    Permission is hereby granted, free of charge, to any person obtaining a
    copy of this software and associated documentation files (the "Software"),
    to deal in the Software without restriction, including without limitation
    the rights to use, copy, modify, merge, publish, distribute, sublicense,
    and/or sell copies of the Software, and to permit persons to whom the
    Software is furnished to do so, subject to the following conditions:

    The above copyright notice and this permission notice shall be included in
    all copies or substantial portions of the Software.

    THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
    IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
    FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
    AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
    LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
    FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
    DEALINGS IN THE SOFTWARE.
"""

from __future__ import annotations

import struct
from operator import itemgetter

from ..errors import CorruptData
from . import native

_MASKS = [(1 << n) - 1 for n in range(65)]


def _copy_match(out: bytearray, olen: int, dist: int, length: int) -> None:
    """Append `length` bytes copied from `dist` back, byte by byte in effect, so
    a match that overlaps its own output repeats the last `dist` bytes."""
    if dist >= length:
        out += out[olen - dist : olen - dist + length]
    else:
        out += (out[olen - dist :] * (length // dist + 1))[:length]


# LZVN

# Opcode kinds by first byte. The four kinds up to _PRE_D carry a literal of 0 to
# 3 bytes and a match; _PRE_D and the _M kinds reuse the previous distance.
_SML_D, _MED_D, _LRG_D, _PRE_D, _SML_L, _LRG_L, _SML_M, _LRG_M, _NOP, _EOS, _UDEF = range(11)


def _lzvn_kind(op: int) -> int:
    if op >= 0xF0:
        return _LRG_M if op == 0xF0 else _SML_M
    if op >= 0xE0:
        return _LRG_L if op == 0xE0 else _SML_L
    if 0xA0 <= op < 0xC0:
        return _MED_D
    if 0x70 <= op < 0x80 or 0xD0 <= op < 0xE0:
        return _UDEF
    if op & 7 == 7:
        return _LRG_D
    if op & 7 == 6:
        if op >= 0x40:
            return _PRE_D
        return _EOS if op == 6 else _NOP if op in (14, 22) else _UDEF
    return _SML_D


_LZVN_KINDS = bytes(_lzvn_kind(op) for op in range(256))


def _lzvn(data: bytes, out: bytearray, cap: int) -> int:
    """Decode the LZVN stream `data` onto the end of `out`, whose earlier bytes
    matches may reach, until its end-of-stream opcode (0x06 and 7 bytes of
    padding). Returns where that opcode's 8 bytes end, or -1 when `data` ran out
    with `out` at `cap` bytes, as the reference decoder allows. CorruptData for
    anything else, or for output past `cap` bytes."""
    kinds = _LZVN_KINDS
    n = len(data)
    olen = len(out)
    pos = dist = 0
    try:
        while True:
            op = data[pos]
            kind = kinds[op]
            if kind <= _PRE_D:
                # LLMMMDDD DDDDDDDD, 101LLMMM DDDDDDMM DDDDDDDD, LLMMM111 DDDDDDDD DDDDDDDD
                # or LLMMM110, then the literal.
                if kind == _SML_D:
                    lit = op >> 6
                    length = (op >> 3 & 7) + 3
                    dist = (op & 7) << 8 | data[pos + 1]
                    pos += 2
                elif kind == _MED_D:
                    lit = op >> 3 & 3
                    w = data[pos + 1] | data[pos + 2] << 8
                    length = ((op & 7) << 2 | w & 3) + 3
                    dist = w >> 2
                    pos += 3
                elif kind == _LRG_D:
                    lit = op >> 6
                    length = (op >> 3 & 7) + 3
                    dist = data[pos + 1] | data[pos + 2] << 8
                    pos += 3
                else:
                    lit = op >> 6
                    length = (op >> 3 & 7) + 3
                    pos += 1
                if lit:
                    if pos + lit > n or olen + lit > cap:
                        raise CorruptData(f"LZVN literal of {lit} bytes runs past the input or the output at {olen}")
                    out += data[pos : pos + lit]
                    pos += lit
                    olen += lit
            elif kind == _SML_M:  # 1111MMMM
                length = op & 15
                pos += 1
            elif kind == _SML_L or kind == _LRG_L:  # 1110LLLL or 11100000 LLLLLLLL, then the literal
                if kind == _SML_L:
                    lit = op & 15
                    pos += 1
                else:
                    lit = data[pos + 1] + 16
                    pos += 2
                if pos + lit > n or olen + lit > cap:
                    raise CorruptData(f"LZVN literal of {lit} bytes runs past the input or the output at {olen}")
                out += data[pos : pos + lit]
                pos += lit
                olen += lit
                continue
            elif kind == _LRG_M:  # 11110000 MMMMMMMM
                length = data[pos + 1] + 16
                pos += 2
            elif kind == _NOP:
                pos += 1
                continue
            elif kind == _EOS:
                if pos + 8 <= n:
                    return pos + 8
                if olen == cap:
                    return -1
                raise CorruptData("LZVN end-of-stream opcode is cut short")
            else:
                raise CorruptData(f"LZVN opcode {op:#04x} is undefined")
            if dist == 0 or dist > olen or olen + length > cap:
                raise CorruptData(f"LZVN match of {length} bytes at distance {dist} "
                                  f"does not fit at offset {olen} of {cap}")
            if dist >= length:
                out += out[olen - dist : olen - dist + length]
            else:
                out += (out[olen - dist :] * (length // dist + 1))[:length]
            olen += length
    except IndexError:
        if pos == n and olen == cap:
            return -1
        raise CorruptData("LZVN stream runs past its input") from None


def lzvn_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZVN stream, decoded to at most `size` bytes. With
    `deepfetch[lzfse]` on Linux or macOS, Apple's C decoder tries first, and this
    decoder decides when it fails or decodes fewer than `size` bytes."""
    fast = native.lzvn(src, size)
    if fast is not None:
        return fast
    out = bytearray()
    _lzvn(bytes(src), out, size)
    return bytes(out)


# LZFSE

_BVX_END, _BVX_RAW, _BVX_V1, _BVX_V2, _BVX_LZVN = b"bvx$", b"bvx-", b"bvx1", b"bvx2", b"bvxn"
_LITERALS_PER_BLOCK = 40000
_MATCHES_PER_BLOCK = 10000
_LITERAL_STATES, _L_STATES, _M_STATES, _D_STATES = 1024, 64, 64, 256
_V1_HEADER = 772  # sizeof(lzfse_compressed_block_header_v1), with 2 bytes of tail padding
_L_BITS = [0] * 16 + [2, 3, 5, 8]
_L_BASE = list(range(16)) + [16, 20, 28, 60]
_M_BITS = [0] * 16 + [3, 5, 8, 11]
_M_BASE = list(range(16)) + [16, 24, 56, 312]
_D_BITS = [0, 0, 0, 0] + [k for k in range(1, 16) for _ in range(4)]
_D_BASE = [0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220, 252,
           316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092, 5116, 6140,
           7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148, 57340, 65532, 81916,
           98300, 114684, 131068, 163836, 196604, 229372]
_V1 = struct.Struct("<4xIIIIIIiHHHHiHHH")
_V2 = struct.Struct("<4xIQQQ")
_U64 = struct.Struct("<Q")

# A v2 header's frequencies: a variable-length code read from the low 5 bits,
# least significant bit first. Bit counts 8 and 14 hold a further 4 or 10 bits.
_FREQ_BITS = [2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14] * 2
_FREQ_VALUE = [0, 2, 1, 4, 0, 3, 1, -1, 0, 2, 1, 5, 0, 3, 1, -1, 0, 2, 1, 6, 0, 3, 1, -1, 0, 2, 1, 7, 0, 3, 1, -1]


def _v2_freqs(header: bytes) -> list[int]:
    """The 360 frequencies (L, M, D, then literals) packed after a v2 header's
    fixed 32 bytes. CorruptData unless the code ends in the header's last byte."""
    if len(header) == 32:
        return [0] * 360  # no frequency tables
    bits = int.from_bytes(header[32:], "little")
    avail = 8 * (len(header) - 32)
    used = 0
    freqs = []
    for _ in range(360):
        b = bits & 31
        k = _FREQ_BITS[b]
        if k == 8:
            v = 8 + (bits >> 4 & 0xF)
        elif k == 14:
            v = 24 + (bits >> 4 & 0x3FF)
        else:
            v = _FREQ_VALUE[b]
        used += k
        if used > avail:
            raise CorruptData("LZFSE block header ends inside its frequency tables")
        bits >>= k
        freqs.append(v)
    if avail - used >= 8:
        raise CorruptData("LZFSE block header is longer than its frequency tables")
    return freqs


def _fse_table(freqs: list[int], nstates: int, vbits: list[int] | None = None,
               vbase: list[int] | None = None) -> list[tuple]:
    """The decode table of one FSE code. For a symbol code, entry `state` holds
    (bits to read, their mask, symbol, next-state base); for a value code, (bits
    to read, their mask, value bits, their mask, next-state base, value base),
    where the value bits are the low bits read. A table whose frequencies sum
    below `nstates` is short; a state past its end raises IndexError, which the
    caller turns into CorruptData."""
    masks = _MASKS
    table: list[tuple] = []
    top = nstates.bit_length()
    for sym, f in enumerate(freqs):
        if not f:
            continue
        k = top - f.bit_length()  # N <= f << k < 2N
        j0 = ((2 * nstates) >> k) - f
        if vbits is None:
            table += [(k, masks[k], sym, ((f + j) << k) - nstates) if j < j0
                      else (k - 1, masks[k - 1], sym, (j - j0) << (k - 1)) for j in range(f)]
        else:
            vb, vm, base = vbits[sym], masks[vbits[sym]], vbase[sym]
            table += [(k + vb, masks[k + vb], vb, vm, ((f + j) << k) - nstates, base) if j < j0
                      else (k - 1 + vb, masks[k - 1 + vb], vb, vm, (j - j0) << (k - 1), base) for j in range(f)]
    return table


def _fse_start(data: bytes, end: int, start: int, extra: int) -> tuple[int, int, int]:
    """(accumulator, its bit count, read position) of an FSE bit stream read
    backwards from `end` to no earlier than `start`. `extra`, -7 to 0, is the
    encoder's final bit count: the first 8 bytes hold 64 + extra bits, or the
    first 7 hold 56 when extra is 0."""
    if extra:
        pos = end - 8
        nb = 64 + extra
        if pos < start or not 56 <= nb < 64:
            raise CorruptData("LZFSE bit stream is too short")
        acc = _U64.unpack_from(data, pos)[0]
    else:
        pos = end - 7
        nb = 56
        if pos < start:
            raise CorruptData("LZFSE bit stream is too short")
        acc = _U64.unpack_from(data, pos)[0] & _MASKS[56]
    if acc >> nb:
        raise CorruptData("LZFSE bit stream has bits set above its start")
    return acc, nb, pos


def _lzfse_block(data: bytes, pos: int, n: int, out: bytearray, cap: int, magic: bytes) -> int:
    """Decode the bvx1 or bvx2 block at `pos` onto `out`, which may hold at most
    `cap` bytes. Returns where the next block starts."""
    if magic == _BVX_V2:
        if pos + 32 > n:
            raise CorruptData("LZFSE block header is cut short")
        raw, v0, v1, v2 = _V2.unpack_from(data, pos)
        hsize = v2 & 0xFFFFFFFF
        if hsize < 32 or pos + hsize > n:
            raise CorruptData(f"LZFSE block header of {hsize} bytes does not fit")
        n_lits, lit_bytes, n_matches = v0 & 0xFFFFF, v0 >> 20 & 0xFFFFF, v0 >> 40 & 0xFFFFF
        lit_extra = (v0 >> 60 & 7) - 7
        lit_states = (v1 & 0x3FF, v1 >> 10 & 0x3FF, v1 >> 20 & 0x3FF, v1 >> 30 & 0x3FF)
        lmd_bytes, lmd_extra = v1 >> 40 & 0xFFFFF, (v1 >> 60 & 7) - 7
        ls, ms, ds = v2 >> 32 & 0x3FF, v2 >> 42 & 0x3FF, v2 >> 52 & 0x3FF
        freqs = _v2_freqs(data[pos : pos + hsize])
    else:
        hsize = _V1_HEADER
        if pos + hsize > n:
            raise CorruptData("LZFSE block header is cut short")
        (raw, _payload, n_lits, n_matches, lit_bytes, lmd_bytes, lit_extra, s0, s1, s2, s3,
         lmd_extra, ls, ms, ds) = _V1.unpack_from(data, pos)
        lit_states = (s0, s1, s2, s3)
        freqs = list(struct.unpack_from("<360H", data, pos + 50))
    l_freq, m_freq, d_freq, lit_freq = freqs[:20], freqs[20:40], freqs[40:104], freqs[104:]
    if (n_lits > _LITERALS_PER_BLOCK or n_matches > _MATCHES_PER_BLOCK or max(lit_states) >= _LITERAL_STATES
            or ls >= _L_STATES or ms >= _M_STATES or ds >= _D_STATES or sum(l_freq) > _L_STATES
            or sum(m_freq) > _M_STATES or sum(d_freq) > _D_STATES or sum(lit_freq) > _LITERAL_STATES):
        raise CorruptData("LZFSE block header has a count, state or frequency out of range")
    lit_start = pos + hsize
    lmd_start = lit_start + lit_bytes
    lmd_end = lmd_start + lmd_bytes
    if lmd_end > n:
        raise CorruptData("LZFSE block payload runs past its input")
    if len(out) + raw > cap:
        raise CorruptData(f"LZFSE block of {raw} bytes runs past the output at {len(out)} of {cap}")
    masks = _MASKS
    u64 = _U64.unpack_from
    try:
        # Four interleaved literal streams, read backwards from the end of the
        # literal payload. The reference lets the reads run back into the header.
        table = _fse_table(lit_freq, _LITERAL_STATES)
        acc, nb, p = _fse_start(data, lmd_start, 0, lit_extra)
        s0, s1, s2, s3 = lit_states
        lits = bytearray(n_lits)
        for i in range(0, n_lits, 4):
            k = (63 - nb) >> 3
            if k:
                p -= k
                if p < 0:
                    raise CorruptData("LZFSE literal stream runs past its input")
                k <<= 3
                acc = (acc & masks[nb]) << k | (u64(data, p)[0] & masks[k])
                nb += k
            k, m, lits[i], base = table[s0]
            nb -= k
            s0 = base + (acc >> nb & m)
            k, m, lits[i + 1], base = table[s1]
            nb -= k
            s1 = base + (acc >> nb & m)
            k, m, lits[i + 2], base = table[s2]
            nb -= k
            s2 = base + (acc >> nb & m)
            k, m, lits[i + 3], base = table[s3]
            nb -= k
            s3 = base + (acc >> nb & m)

        # The (L, M, D) triples, read backwards from the end of their payload. A D
        # of 0 repeats the previous distance; -1 marks that there is none yet.
        lt = _fse_table(l_freq, _L_STATES, _L_BITS, _L_BASE)
        mt = _fse_table(m_freq, _M_STATES, _M_BITS, _M_BASE)
        dt = _fse_table(d_freq, _D_STATES, _D_BITS, _D_BASE)
        acc, nb, p = _fse_start(data, lmd_end, lmd_start, lmd_extra)
        olen = len(out)
        block_end = olen + raw
        lp = 0
        dist = -1
        for _ in range(n_matches):
            k = (63 - nb) >> 3
            if k:
                p -= k
                if p < lmd_start:
                    raise CorruptData("LZFSE match stream runs past its input")
                k <<= 3
                acc = (acc & masks[nb]) << k | (u64(data, p)[0] & masks[k])
                nb += k
            k, m, vb, vm, base, value = lt[ls]
            nb -= k
            bits = acc >> nb & m
            ls = base + (bits >> vb)
            lit = value + (bits & vm)
            k, m, vb, vm, base, value = mt[ms]
            nb -= k
            bits = acc >> nb & m
            ms = base + (bits >> vb)
            length = value + (bits & vm)
            k, m, vb, vm, base, value = dt[ds]
            nb -= k
            bits = acc >> nb & m
            ds = base + (bits >> vb)
            d = value + (bits & vm)
            if d:
                dist = d
            if lp + lit > n_lits or olen + lit + length > block_end or dist < 0 or dist > olen + lit:
                raise CorruptData(f"LZFSE literal of {lit} and match of {length} at distance {dist} "
                                  f"do not fit at offset {olen} of block end {block_end}")
            if lit:
                out += lits[lp : lp + lit]
                lp += lit
                olen += lit
            if length:
                if dist >= length:
                    out += out[olen - dist : olen - dist + length]
                else:
                    out += (out[olen - dist :] * (length // dist + 1))[:length]
                olen += length
    except IndexError:
        raise CorruptData("LZFSE block reaches an FSE state with no symbol") from None
    if olen != block_end:
        raise CorruptData(f"LZFSE block decoded {olen - block_end + raw} bytes, its header says {raw}")
    return lmd_end


def _lzfse_declared(src: bytes) -> int:
    """The decoded bytes an LZFSE stream's block headers declare, walking only the
    headers, or -1 when they do not chain to the end block. Apple's C decoder does
    not check a bvx1 or bvx2 block's declared size against what it decodes, and
    the pure decoder does, so a C result counts only when the two agree."""
    pos, n, total = 0, len(src), 0
    while pos + 4 <= n:
        magic = src[pos : pos + 4]
        if magic == _BVX_END:
            return total
        if magic == _BVX_V2 and pos + 32 <= n:
            raw, v0, v1, v2 = _V2.unpack_from(src, pos)
            pos += (v2 & 0xFFFFFFFF) + (v0 >> 20 & 0xFFFFF) + (v1 >> 40 & 0xFFFFF)
        elif magic == _BVX_V1 and pos + _V1_HEADER <= n:
            fields = _V1.unpack_from(src, pos)
            raw = fields[0]
            pos += _V1_HEADER + fields[4] + fields[5]
        elif magic == _BVX_LZVN and pos + 12 <= n:
            raw, payload = struct.unpack_from("<II", src, pos + 4)
            pos += 12 + payload
        elif magic == _BVX_RAW and pos + 8 <= n:
            raw = struct.unpack_from("<I", src, pos + 4)[0]
            pos += 8 + raw
        else:
            return -1
        total += raw
    return -1


def lzfse_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZFSE stream, decoded to at most `size` bytes. With
    `deepfetch[lzfse]` on Linux or macOS, Apple's C decoder tries first, and this
    decoder decides when it fails or decodes fewer than `size` bytes."""
    fast = native.lzfse(src, size)
    if fast is not None and _lzfse_declared(src) == size:
        return fast
    n = len(src)
    data = bytes(src) + bytes(8)  # an FSE refill loads 8 bytes at its read position
    out = bytearray()
    pos = 0
    while True:
        if pos + 4 > n:
            raise CorruptData("LZFSE stream ends without its end-of-stream block")
        magic = data[pos : pos + 4]
        if magic == _BVX_END:
            return bytes(out)
        if magic == _BVX_V2 or magic == _BVX_V1:
            pos = _lzfse_block(data, pos, n, out, size, magic)
        elif magic == _BVX_LZVN:
            if pos + 12 > n:
                raise CorruptData("LZFSE LZVN block header is cut short")
            raw, payload = struct.unpack_from("<II", data, pos + 4)
            pos += 12
            target = len(out) + raw
            if pos + payload > n or target > size:
                raise CorruptData(f"LZFSE LZVN block of {payload} bytes to {raw} does not fit")
            # Matches may reach back into earlier blocks. The block must end at its
            # end-of-stream opcode with exactly its raw bytes decoded.
            if _lzvn(data[pos : pos + payload], out, target) != payload or len(out) != target:
                raise CorruptData("LZFSE LZVN block ends without its end-of-stream opcode")
            pos += payload
        elif magic == _BVX_RAW:
            if pos + 8 > n:
                raise CorruptData("LZFSE stored block header is cut short")
            raw = struct.unpack_from("<I", data, pos + 4)[0]
            pos += 8
            if pos + raw > n or len(out) + raw > size:
                raise CorruptData(f"LZFSE stored block of {raw} bytes does not fit")
            out += data[pos : pos + raw]
            pos += raw
        else:
            raise CorruptData(f"LZFSE block magic {bytes(magic)!r} is unknown")


# LZBITMAP

_ZBM_MAGIC = b"ZBM\x09"
_ZBM_CHUNK = 0x8000  # decoded bytes per chunk, at most
_U24 = struct.Struct("<HB")


def _u24(data: bytes, pos: int) -> int:
    lo, hi = _U24.unpack_from(data, pos)
    return hi << 16 | lo


def _zbm_merge_getters() -> list[tuple[int, itemgetter]]:
    """For each bitmap, (literal count, getter): applied to the 8 bytes one period
    back followed by the literals, the getter picks the 8 output bytes."""
    result = []
    for bmp in range(256):
        idx, lit = [], 0
        for i in range(8):
            if bmp >> i & 1:
                idx.append(8 + lit)
                lit += 1
            else:
                idx.append(i)
        result.append((lit, itemgetter(*idx)))
    return result


_ZBM_MERGE = _zbm_merge_getters()


def _zbm_chunk(data: bytes, pos: int, end: int, dlen: int, out: bytearray) -> None:
    """Decode the compressed chunk data[pos:end] to `dlen` more bytes of `out`.

    After the 15-byte header (two 24-bit lengths, then three 24-bit offsets into
    the chunk) come the literal bytes; the offsets mark the periods (1 or 2 bytes
    each), the inline bitmaps, and a nibble stream of bitmap numbers. The last 17
    bytes hold 12 bitmaps of 10 bits: 8 bits of bitmap, then how many period
    bytes to read when it applies. Numbers 3 to 14 name those; 0 to 2 take the
    next inline bitmap with that many period bytes. A number followed by 0xF
    nibbles repeats: 4 plus the nibbles up to and including the first that is
    not 0xF."""
    if end - pos < 17:
        raise CorruptData("LZBITMAP chunk is too short for its bitmaps")
    m1, m2, m3 = _u24(data, pos + 6), _u24(data, pos + 9), _u24(data, pos + 12)
    if max(m1, m2, m3) >= end - pos:
        raise CorruptData("LZBITMAP chunk metadata offset is past the chunk")
    m1 += pos
    m2 += pos
    q = 2 * (pos + m3)  # the nibble stream, as a count of nibbles: low nibble first
    qend = 2 * end
    dp = pos + 15
    packed = int.from_bytes(data[end - 17 : end], "little")
    bitmaps = []
    for i in range(12):
        v = packed >> (10 * i) & 0x3FF
        if v >> 8 > 2:
            raise CorruptData("LZBITMAP bitmap reads more than 2 period bytes")
        bitmaps.append((v & 0xFF, v >> 8))
    merge = _ZBM_MERGE
    period = 8
    olen = len(out)
    stop = olen + dlen
    while olen < stop:
        if q >= qend:
            raise CorruptData("LZBITMAP bitmap numbers run past the chunk")
        num = data[q >> 1] >> 4 if q & 1 else data[q >> 1] & 15
        q += 1
        repeat = 1
        if stop - olen > 8:  # the last group of 8 or fewer bytes has no repeat count
            if q >= qend:
                raise CorruptData("LZBITMAP bitmap numbers run past the chunk")
            nib = data[q >> 1] >> 4 if q & 1 else data[q >> 1] & 15
            if nib == 15:
                q += 1
                repeat = 4
                while nib == 15:
                    if q >= qend:
                        raise CorruptData("LZBITMAP repeat count runs past the chunk")
                    nib = data[q >> 1] >> 4 if q & 1 else data[q >> 1] & 15
                    q += 1
                    repeat += nib
                    if repeat > 0xFFFF:
                        raise CorruptData("LZBITMAP repeat count overflows")
        if num == 15:
            raise CorruptData("LZBITMAP bitmap number 15 is invalid")
        if num > 2:
            bmp, nper = bitmaps[num - 3]
            if not nper and repeat > 1 and (bmp == 0xFF or bmp == 0):
                # A run of literals, or of bytes one period back: one copy.
                total = min(8 * repeat, stop - olen)
                if bmp:
                    if dp + total > end:
                        raise CorruptData("LZBITMAP literals run past the chunk")
                    out += data[dp : dp + total]
                    dp += total
                else:
                    if period > olen:
                        raise CorruptData(f"LZBITMAP period {period} reaches before the output at {olen}")
                    _copy_match(out, olen, period, total)
                olen += total
                continue
        for _ in range(repeat):
            if num <= 2:
                if m2 >= end:
                    raise CorruptData("LZBITMAP inline bitmaps run past the chunk")
                bmp, nper = data[m2], num
                m2 += 1
            if nper:
                if m1 + nper > end:
                    raise CorruptData("LZBITMAP periods run past the chunk")
                period = data[m1] if nper == 1 else data[m1] | data[m1 + 1] << 8
                m1 += nper
            if period == 0:
                raise CorruptData("LZBITMAP period is 0")
            k = stop - olen
            if k >= 8:
                if bmp == 0xFF:
                    if dp + 8 > end:
                        raise CorruptData("LZBITMAP literals run past the chunk")
                    out += data[dp : dp + 8]
                    dp += 8
                    olen += 8
                    continue
                if period >= 8:
                    if period > olen:
                        raise CorruptData(f"LZBITMAP period {period} reaches before the output at {olen}")
                    lit, pick = merge[bmp]
                    if dp + lit > end:
                        raise CorruptData("LZBITMAP literals run past the chunk")
                    out += bytes(pick(out[olen - period : olen - period + 8] + data[dp : dp + lit]))
                    dp += lit
                    olen += 8
                    continue
            # Byte by byte: the end of the chunk, or a period shorter than 8.
            for i in range(min(k, 8)):
                if bmp >> i & 1:
                    if dp >= end:
                        raise CorruptData("LZBITMAP literals run past the chunk")
                    out.append(data[dp])
                    dp += 1
                else:
                    if period > olen:
                        raise CorruptData(f"LZBITMAP period {period} reaches before the output at {olen}")
                    out.append(out[olen - period])
                olen += 1


def lzbitmap_decompress(src: bytes, size: int) -> bytes:
    """`src`, one LZBITMAP stream, decoded to at most `size` bytes: the magic
    `ZBM\\x09`, then chunks that each start with their 24-bit length and decoded
    length. A chunk 6 bytes longer than its decoded length is stored; a chunk
    that decodes to 0 bytes ends the stream."""
    data = bytes(src)
    n = len(data)
    if data[:4] != _ZBM_MAGIC:
        raise CorruptData("LZBITMAP stream does not start with ZBM\\x09")
    out = bytearray()
    pos = 4
    while True:
        if pos + 6 > n:
            raise CorruptData("LZBITMAP stream ends without its end chunk")
        clen, dlen = _u24(data, pos), _u24(data, pos + 3)
        if clen < 6 or pos + clen > n:
            raise CorruptData(f"LZBITMAP chunk of {clen} bytes at {pos} does not fit its {n}-byte input")
        if dlen > _ZBM_CHUNK or len(out) + dlen > size:
            raise CorruptData(f"LZBITMAP chunk of {dlen} decoded bytes does not fit at {len(out)} of {size}")
        if clen == dlen + 6:
            out += data[pos + 6 : pos + clen]
        else:
            _zbm_chunk(data, pos, pos + clen, dlen, out)
        pos += clen
        if dlen == 0:
            return bytes(out)
