"""The BCJ2 decoder (codecs/bcj2.py) on streams made by a small reference encoder,
for cases the 7z fixtures cannot reach: stream boundaries anywhere, a 0F at the
end of one step, E8 as the last byte, and streams cut short."""

import random

import pytest

from deepfetch.codecs.bcj2 import CALL, JUMP, MAIN, RC, Bcj2Decoder
from deepfetch.errors import CorruptData


class RangeEncoder:
    """The LZMA range encoder, which BCJ2's range coder stream uses."""

    def __init__(self):
        self.low, self.range, self.cache, self.cache_size = 0, 0xFFFFFFFF, 0, 1
        self.out = bytearray()

    def bit(self, probs, k, bit):
        p = probs[k]
        bound = (self.range >> 11) * p
        if bit:
            self.low += bound
            self.range -= bound
            probs[k] = p - (p >> 5)
        else:
            self.range = bound
            probs[k] = p + ((2048 - p) >> 5)
        while self.range < 1 << 24:
            self.range <<= 8
            self._shift()

    def _shift(self):
        if self.low < 0xFF000000 or self.low >= 1 << 32:
            carry, temp = self.low >> 32, self.cache
            while True:
                self.out.append((temp + carry) & 0xFF)
                temp = 0xFF
                self.cache_size -= 1
                if not self.cache_size:
                    break
            self.cache = (self.low >> 24) & 0xFF
        self.cache_size += 1
        self.low = (self.low & 0x00FFFFFF) << 8

    def finish(self) -> bytes:
        for _ in range(5):
            self._shift()
        return bytes(self.out)


def encode(code: bytes, convert) -> list[bytes]:
    """BCJ2 streams (main, call, jump, range coder) for `code`, converting the
    candidate at i when convert(i) is true and 4 bytes follow it."""
    main, call, jump = bytearray(), bytearray(), bytearray()
    rc, probs, prev, i = RangeEncoder(), [1024] * 258, 0, 0
    while i < len(code):
        b = code[i]
        main.append(b)
        i += 1
        if not ((b & 0xFE) == 0xE8 or (prev == 0x0F and b & 0xF0 == 0x80)) or i == len(code):
            prev = b
            continue
        k = prev if b == 0xE8 else 256 if b == 0xE9 else 257
        if i + 4 <= len(code) and convert(i - 1):
            rc.bit(probs, k, 1)
            dest = (int.from_bytes(code[i : i + 4], "little") + i + 4) & 0xFFFFFFFF
            (call if b == 0xE8 else jump).extend(dest.to_bytes(4, "big"))
            prev = code[i + 3]
            i += 4
        else:
            rc.bit(probs, k, 0)
            prev = b
    return [bytes(main), bytes(call), bytes(jump), rc.finish()]


def decode(streams: list[bytes], size: int, pieces=(1 << 20,) * 4, step: int = 1 << 20) -> bytes:
    """Drive the decoder as the 7z fetch does, each stream fed in pieces of its size."""
    dec = Bcj2Decoder(size)
    at = [0, 0, 0, 0]
    out = bytearray()
    while not dec.eof:
        out += dec.decode(step)
        if dec.wants is not None:
            k = dec.wants
            if at[k] >= len(streams[k]):
                dec.end(k)
            else:
                dec.feed(k, streams[k][at[k] : at[k] + pieces[k]])
                at[k] += pieces[k]
    return bytes(out)


def x86_like(r: random.Random, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        out += r.randbytes(r.randrange(0, 6))
        out += r.choice([b"\xe8", b"\xe9", b"\x0f\x84", b"\x0f", b"\x0f\x0f\x8f"]) + r.randbytes(4)
    return bytes(out[:n])


@pytest.mark.parametrize("seed", range(6))
def test_round_trip_in_odd_pieces(seed):
    r = random.Random(seed)
    code = x86_like(r, 5000)
    streams = encode(code, lambda i: r.random() < 0.7)
    assert streams[CALL] and streams[JUMP]
    pieces = tuple(r.choice([1, 2, 3, 5, 7, 64]) for _ in range(4))
    assert decode(streams, len(code), pieces, step=r.choice([1, 9, 1000])) == code


def test_0f_at_the_end_of_a_step_prefixes_the_next_byte():
    code = b"abc\x0f\x85" + (1000).to_bytes(4, "little") + b"xyz"
    streams = encode(code, lambda i: True)
    assert streams[JUMP] and streams[MAIN].startswith(b"abc\x0f\x85xyz")
    assert decode(streams, len(code), pieces=(4, 4, 4, 64)) == code  # main splits after the 0F
    assert decode(streams, len(code), step=4) == code  # a step stops after the 0F


def test_e8_as_the_last_byte_decodes_no_bit():
    code = b"\x90" * 10 + b"\xe8"
    streams = encode(code, lambda i: True)
    assert decode(streams, len(code)) == code


@pytest.mark.parametrize("stream", [MAIN, CALL, JUMP, RC])
def test_a_stream_cut_short_raises(stream):
    code = x86_like(random.Random(99), 3000)
    streams = encode(code, lambda i: True)
    streams[stream] = streams[stream][: len(streams[stream]) // 2 if stream != RC else 3]
    with pytest.raises(CorruptData, match="BCJ2"):
        decode(streams, len(code), pieces=(5, 5, 5, 5))
