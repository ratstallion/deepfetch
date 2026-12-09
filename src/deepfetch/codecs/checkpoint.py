"""Seek checkpoints inside Deflate and gzip streams (ADR 0009).

A scan builds checkpoints with CheckpointDecoder, which decodes through a zlib
library (`libz`: the system libz, or on Windows the zlib1.dll that python.org
CPython 3.12+ ships) with Z_BLOCK and keeps byte-aligned block boundaries. Each window goes to the
sidecar index through IndexWriter. A fetch reads an entry back with read_window
and decodes from the checkpoint with restore_decoder, which uses isal's inflate
with the window as its dictionary.
"""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
import zlib
from typing import Awaitable, Callable, NamedTuple

from isal.igzip_lib import DECOMP_DEFLATE, IgzipDecompressor

from .decode import Decoder, gzip_decoder
from ..errors import CorruptData

# Deflate's largest back-reference distance: the output a restore needs as zdict.
WINDOW = 32 << 10

# Default decoded bytes between checkpoints. A fetch decodes on average half of
# it before its file starts, so 1 MiB keeps a tar.gz fetch near 1 MB read, at an
# index about 2.6% of the tar's size. Indexes built at 4 MiB before 1.4.2 still
# work: a pointer names its own checkpoint.
SPACING = 1 << 20

Z_OK, Z_STREAM_END, Z_BUF_ERROR, Z_BLOCK = 0, 1, -5, 5

# The most input one inflate call takes: avail_in is a 32-bit uInt.
_MAX_IN = 1 << 30


class _ZStream(ctypes.Structure):
    _fields_ = [
        ("next_in", ctypes.c_void_p), ("avail_in", ctypes.c_uint), ("total_in", ctypes.c_ulong),
        ("next_out", ctypes.c_void_p), ("avail_out", ctypes.c_uint), ("total_out", ctypes.c_ulong),
        ("msg", ctypes.c_char_p), ("state", ctypes.c_void_p),
        ("zalloc", ctypes.c_void_p), ("zfree", ctypes.c_void_p), ("opaque", ctypes.c_void_p),
        ("data_type", ctypes.c_int), ("adler", ctypes.c_ulong), ("reserved", ctypes.c_ulong),
    ]


_lib: list = []  # [libz or None] once loaded

# Names a zlib library to load in place of the search below, on any platform.
ENV = "DEEPFETCH_ZLIB"


def libz():
    """A zlib library through ctypes with signatures declared, or None when none
    loads. Loaded once per process: see `candidates` for where it looks."""
    if not _lib:
        _lib.append(_load())
    return _lib[0]


def candidates() -> list[str]:
    """Where libz() looks, in order. The path in DEEPFETCH_ZLIB, when set, and
    nothing else. Otherwise the system libz, then on Windows the zlib1.dll that
    python.org CPython 3.12 and later install with Tcl/Tk, by full path so the DLL
    search order plays no part."""
    override = os.environ.get(ENV)
    if override:
        return [override]
    names = [ctypes.util.find_library("z"), "libz.so.1", "libz.dylib"]
    if sys.platform == "win32":
        names.append(os.path.join(sys.base_prefix, "DLLs", "zlib1.dll"))
    return [n for n in names if n]


def _load():
    for name in candidates():
        try:
            lib = ctypes.CDLL(name)
            lib.zlibVersion.restype = ctypes.c_char_p
            lib.zlibVersion.argtypes = []
            lib.zlibCompileFlags.restype = ctypes.c_ulong
            lib.zlibCompileFlags.argtypes = []
            # Bits 2 and 3 give sizeof(uLong) as 2 << n: _ZStream assumes c_ulong.
            if 2 << (lib.zlibCompileFlags() >> 2 & 3) != ctypes.sizeof(ctypes.c_ulong):
                continue
            stream = ctypes.POINTER(_ZStream)
            lib.inflateInit2_.argtypes = [stream, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
            lib.inflate.argtypes = [stream, ctypes.c_int]
            lib.inflateReset.argtypes = [stream]
            lib.inflateEnd.argtypes = [stream]
            for f in (lib.inflateInit2_, lib.inflate, lib.inflateReset, lib.inflateEnd):
                f.restype = ctypes.c_int
            return lib
        except (OSError, AttributeError):
            continue
    return None


class Checkpoint(NamedTuple):
    """A byte-aligned Deflate block boundary. Decoding restarts at stored offset
    `cin`, which decodes to offset `uout`, with `window` (the up to 32 KiB of output
    before uout) as the zdict."""

    cin: int
    uout: int
    window: bytes


class CheckpointDecoder:
    """A Decoder over libz that records a Checkpoint in `found` at the first
    byte-aligned block boundary after every `spacing` decoded bytes.

    gzip False reads one raw Deflate stream, with a checkpoint at uout 0 and `eof`
    at its end. gzip True reads one or more gzip members, each checked by libz
    against its CRC-32 and ISIZE; `eof` stays False, as in decode.Concatenated, so
    the caller's size decides the end, and `cin` counts from the start of the gzip
    stream. A libz error raises CorruptData. Raises RuntimeError when libz() is None.
    """

    def __init__(self, *, gzip: bool, spacing: int = SPACING) -> None:
        lib = libz()
        if lib is None:
            raise RuntimeError("building checkpoints needs a loadable libz")
        self._lib = lib
        self._gzip = gzip
        self._spacing = spacing
        self._s = _ZStream()
        ret = lib.inflateInit2_(ctypes.byref(self._s), 31 if gzip else -15, lib.zlibVersion(), ctypes.sizeof(self._s))
        if ret != Z_OK:
            raise RuntimeError(f"inflateInit2 failed with {ret}")
        self._open = True
        self.found: list[Checkpoint] = [] if gzip else [Checkpoint(0, 0, b"")]
        self._last = 0  # uout of the last checkpoint
        self._cin = 0  # stored offset of the next input byte
        self._uout = 0  # decoded bytes so far
        self._win = bytearray()  # the last WINDOW bytes of output
        self._in = b""
        self._inp = None  # c_char_p pinning _in for libz
        self._at = 0  # next byte of _in libz has not consumed
        self._out = ctypes.create_string_buffer(0)
        self._full = False
        self._eof = False
        self._between = False  # gzip: the input so far ends exactly after a gzip member

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if max_length <= 0:
            raise ValueError("max_length must be positive")
        if data:
            self._set_input(data)
        if self._eof:
            return b""
        if len(self._out) < max_length:
            self._out = ctypes.create_string_buffer(max_length)
        lib, s = self._lib, self._s
        base = ctypes.addressof(self._out)
        inbase = ctypes.cast(self._inp, ctypes.c_void_p).value if self._inp is not None else 0
        view = memoryview(self._out).cast("B")
        produced = 0
        while produced < max_length:
            avail_in = min(len(self._in) - self._at, _MAX_IN)
            s.next_in = inbase + self._at if avail_in else None
            s.avail_in = avail_in
            s.next_out = base + produced
            s.avail_out = max_length - produced
            ret = lib.inflate(ctypes.byref(s), Z_BLOCK)
            used = avail_in - s.avail_in
            n = max_length - produced - s.avail_out
            self._at += used
            self._cin += used
            self._uout += n
            if used:
                self._between = False
            if n:
                self._keep(view[produced:produced + n])
                produced += n
            if ret == Z_STREAM_END:
                self._between = True
                if not self._gzip:
                    self._eof = True
                    break
                if lib.inflateReset(ctypes.byref(s)) != Z_OK:
                    raise CorruptData("libz could not reset after a gzip member")
                continue
            if ret not in (Z_OK, Z_BUF_ERROR):
                msg = s.msg.decode(errors="replace") if s.msg else f"error {ret}"
                kind = "gzip" if self._gzip else "Deflate"
                raise CorruptData(f"{kind} stream does not decode at stored offset {self._cin}: {msg}")
            dt = s.data_type
            # 128: at a block boundary; 64: in the last block; low 3 bits: unused bits.
            if dt & 128 and not dt & 64 and dt & 7 == 0 and self._uout - self._last >= self._spacing:
                self.found.append(Checkpoint(self._cin, self._uout, bytes(self._win)))
                self._last = self._uout
            if not used and not n:
                break  # no progress: libz needs input
        self._full = produced == max_length
        view.release()
        return ctypes.string_at(base, produced)

    def _set_input(self, data: bytes) -> None:
        if self._at < len(self._in):
            data = self._in[self._at:] + data
        self._in = data
        self._inp = ctypes.c_char_p(data)  # points into data's own buffer, no copy
        self._at = 0

    def _keep(self, piece: memoryview) -> None:
        if len(piece) >= WINDOW:
            self._win = bytearray(piece[-WINDOW:])
        else:
            self._win += piece
            if len(self._win) > WINDOW:
                del self._win[:-WINDOW]

    @property
    def needs_input(self) -> bool:
        return not self._eof and self._at >= len(self._in) and not self._full

    @property
    def eof(self) -> bool:
        return self._eof

    @property
    def complete(self) -> bool:
        """True when all input fed so far ends exactly at the end of a stream, so a
        full read can tell a truncated gzip stream from a whole one."""
        return self._between and self._at >= len(self._in)

    def __del__(self) -> None:
        if getattr(self, "_open", False):
            self._open = False
            self._lib.inflateEnd(ctypes.byref(self._s))


def _raw(window: bytes) -> Decoder:
    """A raw Deflate decoder primed with `window` as zdict: isal, which inflates
    about 2.5 times as fast as zlib."""
    if window:
        return IgzipDecompressor(flag=DECOMP_DEFLATE, zdict=window)
    return IgzipDecompressor(flag=DECOMP_DEFLATE)


class _GzipRestore:
    """Raw Deflate from a checkpoint to the end of its gzip member, then the 8-byte
    trailer skipped unchecked, then decode.gzip_decoder() on any later members."""

    eof = False

    def __init__(self, window: bytes) -> None:
        self._d = _raw(window)
        self._held = b""  # input after the raw stream's end, not yet skipped or passed on
        self._skip = 8
        self._rest: Decoder | None = None

    def decompress(self, data: bytes, max_length: int) -> bytes:
        if self._rest is None:
            if not self._d.eof:
                out = self._d.decompress(data, max_length)
                if not self._d.eof:
                    return out
                data = self._d.unused_data
                if out:
                    self._held = data
                    return out
            else:
                data, self._held = self._held + data, b""
            skip = min(self._skip, len(data))
            self._skip -= skip
            data = data[skip:]
            if self._skip:
                return b""
            self._rest = gzip_decoder()
        return self._rest.decompress(data, max_length)

    @property
    def needs_input(self) -> bool:
        if self._rest is not None:
            return self._rest.needs_input
        if not self._d.eof:
            return self._d.needs_input
        return not self._held


def restore_decoder(window: bytes, *, gzip: bool) -> Decoder:
    """A Decoder for the stored bytes from a checkpoint's `cin` on, with its
    `window` as zdict (empty means none). With gzip, the decode continues through
    later gzip members and `eof` stays False. The current member's CRC-32 is not
    checked, because the decode did not see its start."""
    return _GzipRestore(window) if gzip else _raw(window)


class IndexWriter:
    """Appends checkpoint windows to a sidecar index through `write`, each one
    raw-Deflate compressed."""

    def __init__(self, write: Callable[[bytes], Awaitable[None]]) -> None:
        self._write = write
        self._at = 0

    async def add(self, window: bytes) -> tuple[int, int, int]:
        """Write one window. Returns its entry's (at, n, crc): offset in the index,
        byte length and CRC-32 of the written bytes."""
        c = zlib.compressobj(6, zlib.DEFLATED, -15)
        entry = c.compress(window) + c.flush()
        at = self._at
        await self._write(entry)
        self._at += len(entry)
        return at, len(entry), zlib.crc32(entry)

    async def close(self) -> None:
        """Nothing to flush: add writes each entry whole."""


def read_window(entry: bytes, crc: int) -> bytes:
    """The window in one index entry. Raises CorruptData when the entry's CRC-32 is
    not `crc` or it does not decode to at most 32 KiB."""
    got = zlib.crc32(entry)
    if got != crc:
        raise CorruptData(f"checkpoint index entry changed: CRC-32 is {got:08x}, pointer declares {crc:08x}")
    d = zlib.decompressobj(-15)
    try:
        window = d.decompress(entry, WINDOW + 1)
    except zlib.error as e:
        raise CorruptData(f"checkpoint index entry does not decode: {e}") from e
    if len(window) > WINDOW or not d.eof:
        raise CorruptData("checkpoint index entry is not one window of at most 32 KiB")
    return window
