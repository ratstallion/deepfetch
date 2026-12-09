"""The compiled decoders of `deepfetch[ntfs]` and `deepfetch[lzfse]` against the
pure ones. Oracles: tests/fixtures/rtl, LZNT1 and XPRESS Huffman that Windows'
RtlCompressBuffer wrote (make_rtl.py), and the LZFSE and LZVN vectors from
Apple's reference encoder in tests/fixtures/applelz. Each path must give the same
bytes, and when the compiled decoder fails the pure one decides."""

import base64
import gzip
import hashlib
import json
import types
import warnings
from pathlib import Path

import pytest

from deepfetch.codecs import applelz, native
from deepfetch.errors import CorruptData, ExtraUnavailableWarning
from deepfetch.filesystems import wof
from deepfetch.filesystems.ntfs import lznt1_decompress

FIXTURES = Path(__file__).parent / "fixtures"
RTL = json.loads(gzip.decompress((FIXTURES / "rtl" / "rtl.json.gz").read_bytes()))
VECTORS = json.loads((FIXTURES / "applelz" / "vectors.json").read_text())

has_fwnt = pytest.mark.skipif(native.fwnt() is None, reason="libfwnt-python is not installed")
has_lzfse = pytest.mark.skipif(native._load_lzfse() is None,
                               reason="lzfse is not installed or exports no C decoder (Windows)")


@pytest.fixture(params=["compiled", "pure"])
def path(request, monkeypatch):
    """Runs a test once with the compiled decoders, when installed, and once with them off."""
    if request.param == "pure":
        monkeypatch.setattr(native, "_fwnt", False)
        monkeypatch.setattr(native, "_lzfse", False)
    return request.param


def units(entry):
    return [(base64.b64decode(c), n) for c, n in entry["units"]]


@pytest.mark.parametrize("entry", RTL, ids=lambda e: f"{e['codec']}-{e['unit']}-{e['input']}")
def test_windows_streams_decode_byte_for_byte(entry, path):
    decode = lznt1_decompress if entry["codec"] == "lznt1" else wof._DECODERS[wof.XPRESS4K]
    out = b"".join(decode(c, n) for c, n in units(entry))
    assert hashlib.sha256(out).hexdigest() == entry["sha256"]


@has_fwnt
def test_lznt1_chunk_that_decodes_short_is_zero_filled():
    """libfwnt leaves a short chunk short; NTFS, like Windows, zero-fills it to 4 KiB."""
    first = b"\x00abcdefgh" * 2  # twice a flag byte of 0, then 8 literals
    short = (0x8000 | len(first) - 1).to_bytes(2, "little") + first
    stored = (0x3000 | 4095).to_bytes(2, "little") + b"z" * 4096
    assert native.lznt1_chunk(short) == b"abcdefgh" * 2
    assert lznt1_decompress(short + stored, 8192) == b"abcdefgh" * 2 + bytes(4080) + b"z" * 4096


@has_fwnt
def test_the_pure_decoder_decides_where_libfwnt_fails(monkeypatch):
    lz = next(e for e in RTL if e["codec"] == "lznt1")
    xp = next(e for e in RTL if e["codec"] == "xpress")
    (c1, n1), (c2, n2) = units(lz)[0], units(xp)[0]
    bad1 = c1[:2] + b"\xff" * 40 + c1[42:]  # references before the chunk's start
    bad2 = bytes([0x11]) * 256 + c2[256:]  # every symbol 1 bit long: an over-subscribed code
    calls = []
    for name in ("_lznt1_chunk", "xpress_huffman_decompress"):
        mod = wof if name.startswith("xpress") else __import__("deepfetch.filesystems.ntfs", fromlist=["x"])
        real = getattr(mod, name)
        monkeypatch.setattr(mod, name, lambda *a, real=real: calls.append(real) or real(*a))
    assert native.lznt1_chunk(bad1) is None and native.xpress_huffman(bad2, n2) is None
    with pytest.raises(CorruptData):
        lznt1_decompress(bad1, n1)
    with pytest.raises(CorruptData):
        wof._DECODERS[wof.XPRESS4K](bad2, n2)
    assert len(calls) >= 2  # both fell back
    calls.clear()
    lznt1_decompress(c1, n1)
    assert not calls  # valid chunks never reach the pure decoder


@has_fwnt
def test_lzx_stays_pure(monkeypatch):
    """libfwnt decodes some valid LZX chunks wrongly, so WOF LZX never calls it."""
    monkeypatch.setattr(native, "fwnt", lambda: pytest.fail("LZX reached libfwnt"))
    assert wof._DECODERS[wof.LZX] is wof.lzx_decompress


@pytest.mark.parametrize("name", [n for n in VECTORS if n.endswith((".lzfse", ".lzvn"))])
def test_apple_vectors_decode_byte_for_byte(name, path):
    src = (FIXTURES / "applelz" / name).read_bytes()
    v = VECTORS[name]
    fn = applelz.lzfse_decompress if name.endswith(".lzfse") else applelz.lzvn_decompress
    assert hashlib.sha256(fn(src, v["size"])).hexdigest() == v["sha256"]


@has_lzfse
@pytest.mark.parametrize("name", ["text-64k.lzfse", "records-256k.lzfse", "text-64k.lzvn", "binary-64k.lzvn"])
def test_lzfse_c_decoder_takes_the_vectors(name):
    src = (FIXTURES / "applelz" / name).read_bytes()
    fn = native.lzfse if name.endswith(".lzfse") else native.lzvn
    out = fn(src, VECTORS[name]["size"])
    assert out is not None and hashlib.sha256(out).hexdigest() == VECTORS[name]["sha256"]


@has_lzfse
@pytest.mark.parametrize("name", ["records-256k.lzfse", "binary-64k.lzvn"])
def test_lzfse_c_decoder_stops_at_the_size_and_the_pure_decoder_raises(name):
    """A stream that decodes past the caller's size never grows a buffer past
    size + 1: the C decoder stops, and the pure decoder raises."""
    src = (FIXTURES / "applelz" / name).read_bytes()
    small = VECTORS[name]["size"] // 3
    fn = native.lzfse if name.endswith(".lzfse") else native.lzvn
    assert fn(src, small) is None
    with pytest.raises(CorruptData):
        (applelz.lzfse_decompress if name.endswith(".lzfse") else applelz.lzvn_decompress)(src, small)


@has_lzfse
def test_lzfse_short_output_and_errors_fall_back():
    src = (FIXTURES / "applelz" / "text-64k.lzfse").read_bytes()
    size = VECTORS["text-64k.lzfse"]["size"]
    assert native.lzfse(src, size + 10) is None  # short of the size: the pure decoder decides
    assert native.lzfse(src[:40], size) is None
    assert native.lzfse(b"", size) is None
    assert native.lzfse(src, 0) is None
    with pytest.raises(CorruptData):
        applelz.lzfse_decompress(src[:40], size)


@pytest.mark.parametrize("kind, name, size", [(11, "text-64k.lzfse", 1 << 40), (7, "text-64k.lzvn", (1 << 32) - 2),
                                              (11, "text-64k.lzfse", (1 << 64) - 1)])
def test_a_hostile_inline_size_raises_without_allocating_it(kind, name, size):
    """Review finding 1: the C path allocated a decmpfs header's size before decoding.
    A size past 64 MiB now goes to the pure decoder, which stops at the real output."""
    from deepfetch.filesystems.decmpfs import Decmpfs, read_inline

    src = (FIXTURES / "applelz" / name).read_bytes()
    assert native.lzfse(src, size) is None and native.lzvn(src, size) is None
    with pytest.raises(CorruptData):
        read_inline(Decmpfs(kind, size, src))


@has_fwnt
def test_libfwnt_value_errors_fall_back():
    """Review finding 3: pyfwnt raises ValueError, not OSError, for some arguments."""
    lz = units(next(e for e in RTL if e["codec"] == "lznt1"))[0][0]
    chunk = lz[: 2 + ((lz[0] | lz[1] << 8) & 0xFFF) + 1]
    native.lznt1_chunk(bytearray(chunk))  # bytes or None, never an exception
    assert native.xpress_huffman(b"\0" * 300, -1) is None


def test_an_extra_that_is_not_installed_is_silent(monkeypatch):
    monkeypatch.setitem(__import__("sys").modules, "pyfwnt", None)  # import raises ModuleNotFoundError
    monkeypatch.setattr(native, "_fwnt", None)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert native.fwnt() is None


def test_an_installed_extra_without_its_decoder_warns_once(monkeypatch):
    """An lzfse build that exports no C decoder (Windows, or a future release) falls
    back to pure Python and says so, once per process."""
    monkeypatch.setitem(__import__("sys").modules, "lzfse", types.ModuleType("lzfse"))
    monkeypatch.setattr(native.ctypes, "CDLL", lambda path: types.SimpleNamespace())
    monkeypatch.setattr(native, "_lzfse", None)
    src = (FIXTURES / "applelz" / "text-64k.lzvn").read_bytes()
    size = VECTORS["text-64k.lzvn"]["size"]
    with pytest.warns(ExtraUnavailableWarning, match=r"deepfetch\[lzfse\].*pure Python"):
        out = applelz.lzvn_decompress(src, size)
    assert len(out) == size
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert applelz.lzvn_decompress(src, size) == out


def test_a_broken_extra_can_be_made_an_error(monkeypatch):
    def broken(name):
        raise ImportError("undefined symbol")

    monkeypatch.setattr(native.importlib, "import_module", broken)
    monkeypatch.setattr(native, "_fwnt", None)
    with warnings.catch_warnings():
        warnings.simplefilter("error", ExtraUnavailableWarning)
        with pytest.raises(ExtraUnavailableWarning, match=r"deepfetch\[ntfs\].*undefined symbol"):
            native.fwnt()
    assert native.fwnt() is None  # raised once; the pure decoders run after
