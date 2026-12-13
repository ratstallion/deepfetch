"""Optional compiled decoders, used in place of the pure-Python ones when installed.

- `deepfetch[ntfs]`: libfwnt-python (LGPL-3.0-or-later) for LZNT1 chunks and
  XPRESS Huffman. Not for LZX, which it decodes wrongly on some valid chunks.
- `deepfetch[lzfse]`: the lzfse package (MIT) for LZFSE and LZVN, through the C
  library's own `lzfse_decode_buffer`, whose output size is fixed by the caller.
  The package's `decompress` is never called: it grows its output buffer with no
  limit. Its extension module exports the C function on Linux and macOS only.

Each function returns None when its package is missing or the compiled decoder
fails, and the caller then runs its pure decoder, whose result or CorruptData
stands. Packages load on first use. A package that is installed but cannot be
used (a broken install, or an lzfse build without the C function, as on Windows)
emits one ExtraUnavailableWarning per process; one that is not installed is
silent. Tests set `_fwnt` or `_lzfse` to False to force the pure path.
"""

from __future__ import annotations

import ctypes
import importlib
import warnings

from ..errors import ExtraUnavailableWarning

# The largest output the C LZFSE decoder is given: a UDIF chunk's limit (dmg._MAX_CHUNK);
# decmpfs chunks are 64 KiB. The buffer is allocated before decoding, so a larger
# size, which only a hostile header gives, goes to the pure decoder, bounded by its output.
_LZFSE_MAX = 64 << 20

_fwnt = None  # the pyfwnt module, False when it is not installed, None before the first try
_lzfse = None  # (lzfse_decode_buffer, scratch size), False when unavailable


def _unavailable(extra: str, reason: str, decoders: str) -> None:
    warnings.warn(
        f"deepfetch[{extra}] is installed but {reason}; {decoders} decode in pure Python",
        ExtraUnavailableWarning,
        stacklevel=3,
    )


def _import(name: str, extra: str, decoders: str):
    """The module, or None: silently when it is not installed, with a warning when
    it is installed and fails to import."""
    try:
        return importlib.import_module(name)
    except ModuleNotFoundError as e:
        if e.name != name:
            _unavailable(extra, f"{name} cannot be imported ({e})", decoders)
    except ImportError as e:
        _unavailable(extra, f"{name} cannot be imported ({e})", decoders)
    return None


def fwnt():
    """The pyfwnt module, or None."""
    global _fwnt
    if _fwnt is None:
        _fwnt = False  # set first, so a warning raised as an error is not repeated
        _fwnt = _import("pyfwnt", "ntfs", "LZNT1 and XPRESS Huffman") or False
    return _fwnt or None


def lznt1_chunk(chunk: bytes) -> bytes | None:
    """One compressed LZNT1 chunk, its 2-byte header included, decoded to at most
    4 KiB and not zero-filled; None when libfwnt is missing or fails."""
    m = fwnt()
    if m is None:
        return None
    try:
        return m.lznt1_decompress(chunk, 4096)
    except (OSError, ValueError):
        return None


def xpress_huffman(src: bytes, size: int) -> bytes | None:
    """One XPRESS Huffman stream decoded to `size` bytes; None when libfwnt is
    missing, fails or decodes another size."""
    m = fwnt()
    if m is None:
        return None
    try:
        out = m.lzxpress_huffman_decompress(src, size)
    except (OSError, ValueError):
        return None
    return out if len(out) == size else None


def _load_lzfse():
    global _lzfse
    if _lzfse is None:
        _lzfse = False
        decoders = "LZFSE and LZVN"
        module = _import("lzfse", "lzfse", decoders)
        if module is None:
            return None
        try:
            lib = ctypes.CDLL(module.__file__)
            decode = lib.lzfse_decode_buffer  # AttributeError where the module exports nothing (Windows)
            lib.lzfse_decode_scratch_size.restype = ctypes.c_size_t
            lib.lzfse_decode_scratch_size.argtypes = []
            decode.restype = ctypes.c_size_t
            decode.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
            _lzfse = (decode, lib.lzfse_decode_scratch_size())
        except (OSError, AttributeError, TypeError) as e:  # TypeError: a module with no __file__
            _unavailable("lzfse", f"its C decoder cannot be loaded ({e})", decoders)
    return _lzfse or None


def has_lzfse() -> bool:
    """Whether this platform can use the compiled LZFSE and LZVN decoder."""
    return _load_lzfse() is not None


def lzfse(src: bytes, size: int) -> bytes | None:
    """One LZFSE stream decoded to exactly `size` bytes; None when the C decoder is
    unavailable, fails, or decodes any other size. Its output buffer holds
    size + 1 bytes, so a stream that decodes past `size` stops there. Size 0 is
    left to the pure decoder, since the C decoder returns 0 for an error too, and
    so is a size over _LZFSE_MAX."""
    f = _load_lzfse() if 0 < size <= _LZFSE_MAX else None
    if f is None:
        return None
    decode, scratch_size = f
    dst = ctypes.create_string_buffer(size + 1)
    scratch = ctypes.create_string_buffer(scratch_size)
    n = decode(dst, size + 1, bytes(src), len(src), scratch)
    return dst.raw[:size] if n == size else None


def lzvn(src: bytes, size: int) -> bytes | None:
    """One raw LZVN stream (decmpfs types 7 and 8) decoded to exactly `size` bytes,
    as `lzfse` does, framed as one LZFSE `bvxn` block and the end block."""
    if not 0 < size <= _LZFSE_MAX or len(src) > 0xFFFFFFFF:
        return None
    framed = b"bvxn" + size.to_bytes(4, "little") + len(src).to_bytes(4, "little") + bytes(src) + b"bvx$"
    return lzfse(framed, size)
