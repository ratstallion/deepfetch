"""The BCJ2 x86 branch decoder in pure Python, for 7z folders that use it.

Ported from Bcj2Dec.c in the LZMA SDK 9.20 (public domain). BCJ2 rebuilds x86
code from four streams: main holds every byte but the targets of converted
CALL (E8), JMP (E9) and Jcc (0F 8x) instructions, call and jump hold those
targets as 4-byte big-endian absolute addresses, and the range coder stream says
which candidates were converted.

Main is copied with a regex search for the next candidate, so Python steps only
at candidates. A 0F that ends one step's output is a candidate prefix for the
next byte.
"""

from __future__ import annotations

import re

from ..errors import CorruptData

MAIN, CALL, JUMP, RC = range(4)

# A candidate is E8, E9, or 8x after 0F; the match ends on the candidate byte.
_CANDIDATE = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]")
_TOP = 1 << 24
_HALF = 1024  # 2^11 / 2, the start probability


class Bcj2Decoder:
    """Decodes one BCJ2 folder of `size` output bytes, driven incrementally.

    The caller hands each stream's bytes to `feed` and calls `end` when a stream has
    no more. `decode` returns the next output and sets `wants` to the stream it
    stopped on, or None when it stopped at its length or at `size`. It holds at most
    the last chunk fed to each stream, plus under 4 bytes of call or jump."""

    def __init__(self, size: int) -> None:
        self.size = size
        self.pos = 0  # output bytes written
        self.wants: int | None = None
        self._bufs = [b"", b"", b"", b""]
        self._at = [0, 0, 0, 0]
        self._ended = [False] * 4
        self._prob = [_HALF] * 258  # E8 by previous byte, then E9, then Jcc
        self._prev = 0
        self._range = 0xFFFFFFFF
        self._code: int | None = None  # None until the range coder's 5 bytes arrive

    @property
    def eof(self) -> bool:
        return self.pos >= self.size

    def feed(self, stream: int, data: bytes) -> None:
        at = self._at[stream]
        rest = self._bufs[stream]
        self._bufs[stream] = rest[at:] + data if at < len(rest) else data
        self._at[stream] = 0

    def end(self, stream: int) -> None:
        self._ended[stream] = True

    def _short(self, stream: int, n: int) -> bool:
        """Whether stream holds under n bytes and more may come."""
        return len(self._bufs[stream]) - self._at[stream] < n and not self._ended[stream]

    def decode(self, max_length: int) -> bytes:
        """Up to about max_length more output bytes; a converted branch at the limit
        may add up to 4 past it. Raises CorruptData when a stream ends too soon."""
        self.wants = None
        if self.eof:
            return b""
        if self._code is None:
            if self._short(RC, 5):
                self.wants = RC
                return b""
            rc = self._take(RC, 5, "range coder")
            self._code = int.from_bytes(rc[1:], "big")
        size = self.size
        pos = self.pos
        limit = min(size, pos + max_length)
        out = bytearray()
        main, mi = self._bufs[MAIN], self._at[MAIN]
        prob, prev, rng, code = self._prob, self._prev, self._range, self._code
        search = _CANDIDATE.search
        try:
            while pos < limit:
                n = len(main)
                if mi >= n:
                    if self._ended[MAIN]:
                        raise CorruptData(f"BCJ2 main stream ends at output byte {pos} of {size}")
                    self.wants = MAIN
                    break
                if prev == 0x0F and main[mi] & 0xF0 == 0x80:
                    c = mi
                else:
                    stop = min(n, mi + limit - pos)
                    m = search(main, mi, stop)
                    if m is None:
                        out += main[mi:stop]
                        pos += stop - mi
                        prev = main[stop - 1]
                        mi = stop
                        continue
                    c = m.end() - 1
                    if c > mi:
                        out += main[mi:c]
                        pos += c - mi
                        prev = main[c - 1]
                        mi = c
                b = main[mi]
                if pos + 1 == size:  # the last output byte: no bit to decode
                    out.append(b)
                    pos += 1
                    mi += 1
                    prev = b
                    break
                side = CALL if b == 0xE8 else JUMP
                if self._short(RC, 1):
                    self.wants = RC
                    break
                if self._short(side, 4):
                    self.wants = side
                    break
                out.append(b)
                pos += 1
                mi += 1
                k = prev if b == 0xE8 else 256 if b == 0xE9 else 257
                ttt = prob[k]
                bound = (rng >> 11) * ttt
                if code < bound:
                    rng = bound
                    prob[k] = ttt + ((2048 - ttt) >> 5)
                    prev = b
                else:
                    rng -= bound
                    code -= bound
                    prob[k] = ttt - (ttt >> 5)
                    v = self._take(side, 4, "call" if side == CALL else "jump")
                    dest = ((int.from_bytes(v, "big") - (pos + 4)) & 0xFFFFFFFF).to_bytes(4, "little")
                    n = min(4, size - pos)
                    out += dest[:n]
                    pos += n
                    prev = dest[3]
                if rng < _TOP:
                    rng <<= 8
                    code = (code << 8 | self._take(RC, 1, "range coder")[0]) & 0xFFFFFFFF
        finally:
            self._bufs[MAIN], self._at[MAIN] = main, mi
            self.pos, self._prev, self._range, self._code = pos, prev, rng, code
        return bytes(out)

    def _take(self, stream: int, n: int, what: str) -> bytes:
        at, buf = self._at[stream], self._bufs[stream]
        if len(buf) - at < n:
            raise CorruptData(f"BCJ2 {what} stream ends early, at output byte {self.pos} of {self.size}")
        self._at[stream] = at + n
        return buf[at : at + n]
