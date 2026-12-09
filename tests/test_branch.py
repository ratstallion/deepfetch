"""The pure-Python ARM64 and RISC-V branch filters against XZ Utils 5.8.4 output.

The vectors in fixtures/branch are raw LZMA2 with the branch filter in front (see
make_branch.py). stdlib lzma decodes the LZMA2 stage; deepfetch undoes the filter.
"""

import lzma
import pathlib
import sys

import pytest

from deepfetch.codecs.branch import Arm64Filter, RiscvFilter

BRANCH = pathlib.Path(__file__).parent / "fixtures" / "branch"
sys.path.insert(0, str(BRANCH))
from make_branch import VECTORS, inputs  # noqa: E402

INPUTS = inputs()
FILTERS = {"arm64": Arm64Filter, "riscv": RiscvFilter}


def _filtered(name: str) -> bytes:
    return lzma.decompress((BRANCH / name).read_bytes(), lzma.FORMAT_RAW,
                           filters=[{"id": lzma.FILTER_LZMA2, "preset": 0}])


def _decode(f, data: bytes, piece: int, max_length: int = 1 << 20) -> bytes:
    out = bytearray()
    for i in range(0, len(data), piece):
        out += f.decompress(data[i:i + piece], max_length)
        while not f.needs_input and not f.eof:
            out += f.decompress(b"", max_length)
    return bytes(out)


@pytest.mark.parametrize("piece", [1, 3, 7, 4095, 1 << 20])
@pytest.mark.parametrize("name", list(VECTORS))
def test_undoes_xz_output_in_any_pieces(name, piece):
    source, _, start = VECTORS[name]
    filtered = _filtered(name)
    assert filtered != INPUTS[source]  # the filter converted something
    f = FILTERS[source](start, len(filtered))
    assert _decode(f, filtered, piece) == INPUTS[source]
    assert f.eof and not f.needs_input


@pytest.mark.parametrize("source, hold", [("arm64", 4), ("riscv", 8)])
def test_holds_under_its_window_until_the_last_input_byte(source, hold):
    filtered = _filtered(f"{source}.xz")
    f = FILTERS[source](0, len(filtered))
    head = f.decompress(filtered[:-1], 1 << 20)
    assert len(filtered) - 1 - len(head) < hold and f.needs_input and not f.eof
    assert head + f.decompress(filtered[-1:], 1 << 20) == INPUTS[source] and f.eof


@pytest.mark.parametrize("source", list(FILTERS))
def test_output_waits_for_max_length_and_input_past_insize_is_dropped(source):
    filtered = _filtered(f"{source}.xz")
    f = FILTERS[source](0, len(filtered))
    out = f.decompress(filtered + b"extra", 1000)
    assert len(out) == 1000 and not f.needs_input and not f.eof
    while not f.eof:
        out += f.decompress(b"", 1000)
    assert out == INPUTS[source]


@pytest.mark.parametrize("cls", [Arm64Filter, RiscvFilter])
def test_empty_input_is_at_its_end(cls):
    f = cls(0, 0)
    assert f.eof and f.decompress(b"", 10) == b""
