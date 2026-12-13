"""Compression decoders and the checking wrapper (ADR 0006).

A decoder has the stdlib bz2 and lzma decompressor protocol. Every decoded read
runs through CheckedDecoder, which caps each call at OUTPUT_WINDOW bytes, counts
output and checks the declared size and CRC-32. Decoders stay pure transforms.

Built-ins: Deflate (isal), Deflate64 (`deepfetch[deflate64]`), BZIP2, LZMA, XZ,
Zstandard (`deepfetch[zstd]` below Python 3.14), Brotli (`deepfetch[brotli]`),
PPMd (`deepfetch[ppmd]`) and lz4 frames (`deepfetch[lz4]`).
"""

from __future__ import annotations

import bz2
import lzma
import struct
import zlib
from typing import Callable, Iterator, Mapping, Protocol

from ..errors import CorruptData, CRCMismatch, EncryptedMember, SizeMismatch, UnsupportedCompressionMethod

try:
    from isal import igzip_lib as _igzip
    from isal.isal_zlib import crc32 as _crc32
except ImportError:  # pragma: no cover - isal is a required dependency
    _igzip = None
    from zlib import crc32 as _crc32

# The most output one decompress call may return.
OUTPUT_WINDOW = 1 << 20

# The largest LZMA or XZ dictionary a decoder accepts: Zstandard's default window
# limit. A larger one raises CorruptData, so a tiny hostile Member cannot make a
# decoder commit gigabytes. Callers who need more pass their own factory.
MAX_WINDOW = 128 << 20

STORED = 0
PPMD = 98
AES = 99
# lz4 frames have no zip method. This is the 7-Zip zstd fork's 7z method ID, which
# also keys bare lz4 streams in the tables below.
LZ4 = 0x04F71104

METHOD_NAMES: dict[int, str] = {
    0: "Stored",
    1: "Shrunk",
    2: "Reduced (factor 1)",
    3: "Reduced (factor 2)",
    4: "Reduced (factor 3)",
    5: "Reduced (factor 4)",
    6: "Imploded",
    8: "Deflate",
    9: "Deflate64",
    10: "PKWARE DCL Imploded",
    12: "BZIP2",
    14: "LZMA",
    20: "Zstandard (deprecated code)",
    34: "Brotli (not in APPNOTE; written by Microsoft Store apps)",
    93: "Zstandard",
    95: "XZ",
    98: "PPMd",
    99: "AES encryption",
    LZ4: "LZ4",
}


class Decoder(Protocol):
    def decompress(self, data: bytes, max_length: int) -> bytes: ...

    @property
    def needs_input(self) -> bool:
        """False: call decompress(b"", n) again for more output."""
        ...

    @property
    def eof(self) -> bool:
        """True once the end of the stream is seen."""
        ...


DecoderFactory = Callable[[], Decoder]


class ZlibDeflate:
    """Raw Deflate over zlib.decompressobj, adapted to the Decoder protocol.

    zlib keeps input it could not consume under max_length in unconsumed_tail,
    so the adapter feeds that tail back in on the next call. `wbits` 31 reads one
    gzip member instead, and `module` may be isal_zlib, which has the same API.
    """

    def __init__(self, wbits: int = -15, module=zlib) -> None:
        self._d = module.decompressobj(wbits)
        self._tail = b""
        self._full = False

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if max_length <= 0:
            raise ValueError("max_length must be positive")  # zlib reads 0 as unlimited
        buf = self._tail + data if self._tail else data
        out = self._d.decompress(buf, max_length)
        self._tail = self._d.unconsumed_tail
        # A full output buffer may leave output pending inside zlib with no tail.
        self._full = len(out) == max_length
        return out

    @property
    def needs_input(self) -> bool:
        return not self._d.eof and not self._tail and not self._full

    @property
    def eof(self) -> bool:
        return self._d.eof

    @property
    def unused_data(self) -> bytes:
        return self._d.unused_data


def deflate_decoder() -> Decoder:
    """A raw Deflate decoder: isal when it imports, else the zlib adapter."""
    if _igzip is not None:
        return _igzip.IgzipDecompressor(flag=_igzip.DECOMP_DEFLATE)
    return ZlibDeflate()


class Deflate64:
    """Deflate64 over inflate64.Inflater, which has no max_length.

    The adapter feeds the inflater SLICE input bytes at a time and holds output
    that does not fit max_length. One Deflate64 code can expand 18 bits to 65,538
    bytes, so one slice produces at most about 7.5 MiB ("Decide how Deflate64
    bounds its output").
    """

    SLICE = 256

    def __init__(self) -> None:
        import inflate64

        self._d = inflate64.Inflater()
        self._input = b""
        self._at = 0  # next unread byte of _input
        self._out = bytearray()  # output past the last max_length

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if data:
            self._input = self._input[self._at:] + data if self._at < len(self._input) else data
            self._at = 0
        while len(self._out) < max_length and self._at < len(self._input) and not self._d.eof:
            piece = self._input[self._at:self._at + self.SLICE]
            self._at += len(piece)
            self._out += self._d.inflate(piece)
        out = bytes(self._out[:max_length])
        del self._out[:max_length]
        return out

    @property
    def needs_input(self) -> bool:
        return not self._out and (self._at >= len(self._input) or self._d.eof)

    @property
    def eof(self) -> bool:
        return self._d.eof and not self._out


class Brotli:
    """Brotli (zip method 34, outside APPNOTE) over brotli.Decompressor.

    `output_buffer_limit` stops the output buffer growing once it reaches the
    limit, but one call can pass it, so output past max_length waits here. A call
    that reached the limit may leave more output inside the decompressor, so the
    next call drains it with empty input before feeding more.
    """

    SLICE = 4096

    def __init__(self) -> None:
        import brotli

        self._d = brotli.Decompressor()
        self._input = b""
        self._at = 0  # next unread byte of _input, so feeding a slice copies nothing else
        self._out = b""
        self._more = False  # the last process() call reached its limit

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if data:
            self._input = self._input[self._at:] + data if self._at < len(self._input) else data
            self._at = 0
        while not self._out and not self._d.is_finished():
            drain = self._more or not self._d.can_accept_more_data()
            if drain:
                got = self._d.process(b"", output_buffer_limit=max_length)
            elif self._at < len(self._input):
                piece = self._input[self._at : self._at + self.SLICE]
                self._at += len(piece)
                got = self._d.process(piece, output_buffer_limit=max_length)
            else:
                break
            self._more = len(got) >= max_length
            self._out = got
            if not got and (drain or self._at >= len(self._input)):
                break
        out, self._out = self._out[:max_length], self._out[max_length:]
        return out

    @property
    def needs_input(self) -> bool:
        return (not self._out and self._at >= len(self._input) and not self._more and not self._d.is_finished()
                and self._d.can_accept_more_data())

    @property
    def eof(self) -> bool:
        return self._d.is_finished() and not self._out


class Concatenated:
    """One or more streams back to back, such as multi-frame Zstandard or parallel
    bzip2 output. When one stream ends, a new decoder from `factory` takes the input
    after it, past any streams that decode to nothing (pzstd's skippable frames).
    `eof` is never true: the declared size decides the end ("Decide how decoders
    read concatenated streams").

    Input goes to the inner decoder in slices, because each stream end copies the
    input fed after it into `unused_data`. Feeding a whole chunk would make a chunk
    of tiny frames cost time quadratic in its size. A slice starts at SLICE bytes,
    doubles up to MAX_SLICE while no stream ends, and starts again at each end, so
    one long stream is fed in large slices and tiny frames in small ones.
    """

    SLICE = 4096
    MAX_SLICE = 1 << 20
    eof = False

    def __init__(self, factory: Callable[[], object]) -> None:
        self._factory = factory
        self._d = factory()
        self._buf = b""
        self._at = 0  # next byte of _buf the inner decoder has not been fed
        self._slice = self.SLICE

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if data:
            self._buf = self._buf[self._at:] + data if self._at < len(self._buf) else data
            self._at = 0
        while True:
            d = self._d
            if d.eof:
                # Input fed after the stream end goes back to the next decoder.
                self._at -= len(d.unused_data)
                self._slice = self.SLICE
                if self._at >= len(self._buf):
                    return b""
                self._d = d = self._factory()
            elif not d.needs_input:
                out = d.decompress(b"", max_length)
                if out:
                    return out
                if d.eof:
                    continue
            if self._at >= len(self._buf):
                return b""
            piece = self._buf[self._at:self._at + self._slice]
            self._at += len(piece)
            self._slice = min(self._slice * 2, self.MAX_SLICE)
            out = d.decompress(piece, max_length)
            if out:
                return out

    @property
    def needs_input(self) -> bool:
        if self._at < len(self._buf):
            return False
        if self._d.eof:
            return not self._d.unused_data
        return self._d.needs_input

    @property
    def complete(self) -> bool:
        """True when all input fed so far ends exactly at the end of a stream."""
        return self._d.eof and self._at - len(self._d.unused_data) >= len(self._buf)


class ZipLZMA:
    """Zip LZMA (method 14): 2 version bytes, a 2-byte properties length and the
    properties, then raw LZMA1 data, with or without an end marker (APPNOTE 5.8.8,
    "Decide how the zip LZMA header is decoded")."""

    def __init__(self) -> None:
        self._head = b""
        self._d: lzma.LZMADecompressor | None = None

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._d is None:
            self._head += data
            if len(self._head) < 4:
                return b""
            (plen,) = struct.unpack_from("<H", self._head, 2)
            if plen != 5:
                raise CorruptData(f"zip LZMA properties are {plen} bytes, expected 5")
            if len(self._head) < 9:
                return b""
            filt = _lzma1_filter(self._head[4:9])
            if filt["dict_size"] > MAX_WINDOW:
                raise CorruptData(f"zip LZMA dictionary of {filt['dict_size']} bytes is over MAX_WINDOW ({MAX_WINDOW})")
            self._d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[filt])
            data, self._head = self._head[9:], b""
        return self._d.decompress(data, max_length)

    @property
    def needs_input(self) -> bool:
        return self._d is None or self._d.needs_input

    @property
    def eof(self) -> bool:
        return self._d is not None and self._d.eof


def _lzma1_filter(props: bytes) -> dict:
    """The LZMA1 filter for 5 property bytes, through lzma's private decoder when it
    exists, else decoded here: lc, lp and pb from byte 0, then the dictionary size."""
    decode = getattr(lzma, "_decode_filter_properties", None)
    if decode is not None:
        return decode(lzma.FILTER_LZMA1, props)
    d, dict_size = props[0], struct.unpack_from("<I", props, 1)[0]
    if d >= 9 * 5 * 5:
        raise CorruptData(f"zip LZMA properties byte {d} is out of range")
    return {"id": lzma.FILTER_LZMA1, "lc": d % 9, "lp": d // 9 % 5, "pb": d // 45, "dict_size": dict_size}


def _zstd_module():
    try:
        from compression import zstd  # Python 3.14
    except ImportError:
        from backports import zstd
    return zstd


def gzip_decoder() -> Decoder:
    """A gzip stream of one or more gzip members. Each member's CRC-32 and size are
    checked when its trailer is reached ("Decide the gzip Layer")."""
    try:
        from isal import isal_zlib as module
    except ImportError:  # pragma: no cover - isal is a required dependency
        module = zlib
    return Concatenated(lambda: ZlibDeflate(31, module))


def deflate64_decoder() -> Decoder:
    return Deflate64()


def bzip2_decoder() -> Decoder:
    return Concatenated(bz2.BZ2Decompressor)


def lzma_decoder() -> Decoder:
    return ZipLZMA()


def xz_decoder() -> Decoder:
    # liblzma's memory use is about the dictionary size, so the limit bounds it.
    return Concatenated(lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=MAX_WINDOW + (8 << 20)))


def zstd_decoder() -> Decoder:
    return Concatenated(_zstd_module().ZstdDecompressor)


def _brotli_module():
    import brotli

    # 1.2 added the output limit the adapter relies on.
    if not hasattr(brotli.Decompressor(), "can_accept_more_data"):
        raise ImportError("brotli is older than 1.2")
    return brotli


def brotli_decoder() -> Decoder:
    return Brotli()


def ppmd_decoder() -> Decoder:
    """Zip PPMd (method 98), variant I revision 1, behind its 2-byte header."""
    from .ppmd import ZipPpmd

    return ZipPpmd()


class _Lz4Frame:
    """One lz4 frame over lz4.frame.LZ4FrameDecompressor, whose `unused_data` is
    None until a frame ends with input after it; Concatenated needs bytes."""

    def __init__(self) -> None:
        import lz4.frame

        self._d = lz4.frame.LZ4FrameDecompressor()

    def decompress(self, data: bytes, max_length: int) -> bytes:
        return self._d.decompress(data, max_length)

    @property
    def needs_input(self) -> bool:
        return self._d.needs_input

    @property
    def eof(self) -> bool:
        return self._d.eof

    @property
    def unused_data(self) -> bytes:
        return self._d.unused_data or b""


def lz4_decoder() -> Decoder:
    """lz4 frames back to back, skippable frames skipped."""
    return Concatenated(_Lz4Frame)


BUILTIN_DECODERS: dict[int, DecoderFactory] = {
    8: deflate_decoder,
    9: deflate64_decoder,
    12: bzip2_decoder,
    14: lzma_decoder,
    20: zstd_decoder,  # Zstandard's code in APPNOTE 6.3.7, moved to 93 in 6.3.8
    34: brotli_decoder,
    93: zstd_decoder,
    95: xz_decoder,
    PPMD: ppmd_decoder,
}

# Methods whose decoder needs an optional package: the extra and an import check.
_EXTRAS: dict[int, tuple[str, Callable[[], object]]] = {
    9: ("deflate64", lambda: __import__("inflate64")),
    20: ("zstd", _zstd_module),
    93: ("zstd", _zstd_module),
    34: ("brotli", _brotli_module),
    PPMD: ("ppmd", lambda: __import__("pyppmd")),
    LZ4: ("lz4", lambda: __import__("lz4.frame")),
    AES: ("aes", lambda: __import__("cryptography.hazmat.primitives.ciphers")),  # WinZip AES (deepfetch.codecs.crypto)
}
_available: dict[int, bool] = {}


def crc32(data: bytes, value: int = 0) -> int:
    return _crc32(data, value)


def resolve_decoder(
    method: int, *, encrypted: bool = False, overrides: Mapping[int, DecoderFactory] | None = None
) -> DecoderFactory | None:
    """The factory for a Compression method, or None for Stored (0).

    Raises EncryptedMember when encrypted or method 99, and
    UnsupportedCompressionMethod for a method with no decoder or whose optional
    package is not installed. overrides win over the built-ins.
    """
    if encrypted or method == AES:
        raise EncryptedMember(f"Member is encrypted (method {method}); raw fetch still works")
    if overrides and method in overrides:
        return overrides[method]
    if method == STORED:
        return None
    factory = BUILTIN_DECODERS.get(method)
    if factory is None:
        raise UnsupportedCompressionMethod(method, METHOD_NAMES.get(method))
    require_extra(method)
    return factory


def extra_probes() -> dict[str, Callable[[], object]]:
    """One import check per optional codec, including both Zstandard method IDs."""
    return dict(_EXTRAS.values())


def require_extra(method: int) -> None:
    """Raise UnsupportedCompressionMethod naming the extra when `method` needs an
    optional package that does not import."""
    if method in _EXTRAS and not _has_extra(method):
        raise UnsupportedCompressionMethod(method, METHOD_NAMES.get(method), extra=_EXTRAS[method][0])


def _has_extra(method: int) -> bool:
    """Whether the optional package for `method` imports. Checked once per process."""
    ok = _available.get(method)
    if ok is None:
        try:
            _EXTRAS[method][1]()
            ok = True
        except ImportError:
            ok = False
        _available[method] = ok
    return ok


class CheckedDecoder:
    """Decodes one Member's stored bytes and checks size and CRC-32.

    A full read (limit None or >= usize) checks the size as output arrives and
    the size and CRC at finish(). crc32 None skips the CRC, as for an AE-2 Member. A partial read (limit < usize) stops at limit
    bytes and checks only the size. factory None means Stored. Any exception the
    decoder raises becomes CorruptData, with the original as its cause.

    usize None means the size is unknown, as for a gzip stream: the read stops at
    limit bytes or at the end of input, and checks no size or CRC of its own. A
    full read then checks that the decoder ended on a stream boundary.

    Usage: for each input chunk, `for piece in checked.feed(chunk)`, then
    `checked.finish()` once input ends.
    """

    def __init__(self, factory: DecoderFactory | None, usize: int | None, crc32: int | None, *,
                 limit: int | None = None):
        self.usize = usize
        self.crc32 = crc32
        self.unsized = usize is None
        if self.unsized:
            self.partial = True
            self.target = limit if limit is not None else 1 << 62
            self._full = limit is None
        else:
            self.partial = limit is not None and limit < usize
            self.target = limit if self.partial else usize
        self.produced = 0
        self._crc = 0
        self._decoder = factory() if factory is not None else None
        self._name = getattr(factory, "__name__", "decoder")  # such as "bzip2_decoder"

    @property
    def done(self) -> bool:
        return self.produced >= self.target or (self._decoder is not None and self._decoder.eof)

    def _decompress(self, data: bytes, max_length: int) -> bytes:
        try:
            return self._decoder.decompress(data, max_length)
        except CorruptData:
            raise
        except Exception as e:
            raise CorruptData(f"{self._name} stream does not decode after {self.produced} bytes: {e}") from e

    def feed(self, data: bytes) -> Iterator[bytes]:
        """Decode one input chunk. Yields pieces of at most OUTPUT_WINDOW bytes."""
        if self._decoder is None:
            yield from self._feed_stored(data)
            return
        d = self._decoder
        if self.done:
            if not self.partial and not d.eof:
                # Full read at its declared size: any further output is an overrun.
                self._account(self._decompress(data, 1))
            return
        out = self._decompress(data, self._max_length())
        while True:
            if out:
                self._account(out)
                yield out
            if d.eof or self.done or d.needs_input:
                return
            out = self._decompress(b"", self._max_length())
            if not out and not d.needs_input and not d.eof:
                return  # no progress without input; avoid a busy loop on an odd decoder

    def _feed_stored(self, data: bytes) -> Iterator[bytes]:
        room = self.target - self.produced
        if len(data) > room:
            if not self.partial:
                self.produced += len(data)
                raise SizeMismatch(f"stored Member overruns its declared size {self.usize}: got at least {self.produced} bytes")
            data = data[:room]
        if len(data) <= OUTPUT_WINDOW:
            pieces = (data,) if data else ()
        else:
            pieces = (data[i:i + OUTPUT_WINDOW] for i in range(0, len(data), OUTPUT_WINDOW))
        for piece in pieces:
            self._account(piece)
            yield piece

    def _max_length(self) -> int:
        remaining = self.target - self.produced
        return min(OUTPUT_WINDOW, remaining if self.partial else remaining + 1)

    def _account(self, piece: bytes) -> None:
        self.produced += len(piece)
        if self.produced > self.target:
            raise SizeMismatch(f"Member decodes past its declared size {self.usize}: got at least {self.produced} bytes")
        if not self.partial:
            self._crc = _crc32(piece, self._crc)

    def finish(self) -> None:
        """Check the final size, and the CRC-32 for a full read."""
        d = self._decoder
        if d is not None and not self.partial and self.produced == self.target and not d.eof:
            # The last call may have filled exactly the declared size with output still
            # held inside the decoder. Ask for one more byte: any output is an overrun.
            self._account(self._decompress(b"", 1))
        if self.unsized:
            if self._full and d is not None and getattr(d, "complete", True) is False:
                raise CorruptData(f"{self._name} stream ends inside a stream, after {self.produced} bytes")
            return
        if self.produced != self.target:
            what = f"first {self.target} bytes" if self.partial else f"declared size {self.usize}"
            raise SizeMismatch(f"Member ended after {self.produced} bytes, short of its {what}")
        if not self.partial and self.crc32 is not None and self._crc != self.crc32:
            raise CRCMismatch(f"Member CRC-32 is {self._crc:08x}, pointer declares {self.crc32:08x}")
