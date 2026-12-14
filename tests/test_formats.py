"""The format table and the module paths from before 1.4.2."""

import importlib
import struct
import subprocess
import sys
import tarfile
import typing

import pytest

import deepfetch
from deepfetch import formats
from deepfetch._moved import MOVED
from deepfetch.models import ApfsLayer, Layer


def test_every_layer_has_one_container_in_the_table():
    # ApfsLayer is the one exception: a volume's files resolve through its container's mount.
    layers = set(typing.get_args(Layer)) - {ApfsLayer}
    rows = [f.layer for f in formats.FORMATS]
    assert sorted(rows, key=str) == sorted(layers, key=str)


@pytest.mark.parametrize("old", sorted(MOVED))
def test_old_module_paths_load_the_moved_module(old, monkeypatch):
    monkeypatch.delitem(sys.modules, f"deepfetch.{old}", raising=False)  # so the finder runs
    module = importlib.import_module(f"deepfetch.{old}")
    assert module is importlib.import_module(f"deepfetch.{MOVED[old]}.{old}")
    assert getattr(deepfetch, old) is module  # what `from deepfetch import ewf` reads
    # The module keeps its own spec: relative imports inside it resolve from its new package.
    assert module.__spec__.name == f"deepfetch.{MOVED[old]}.{old}"


def test_old_module_names_are_attributes_after_a_plain_import():
    # A fresh interpreter: in this one, other tests have imported the old paths already.
    code = "import deepfetch; print(deepfetch.zip.Parts.__module__, deepfetch.decode.Decoder.__module__)"
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.split() == ["deepfetch.parts", "deepfetch.codecs.decode"]
    with pytest.raises(AttributeError):
        deepfetch.no_such_module


def test_a_zip_head_that_also_reads_as_a_partition_table_names_another_format():
    head = bytearray(512)
    head[:4] = b"PK\x03\x04"
    head[446:462] = struct.pack("<B3sB3sII", 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, 1000)
    head[510:512] = b"\x55\xaa"
    assert formats.detect_format(bytes(head)) == "zip"
    assert formats.other_format(bytes(head))  # as in 1.4.1: zip is not trusted alone
    assert not formats.other_format(b"PK\x03\x04" + bytes(508))


@pytest.mark.parametrize("fmt", [tarfile.USTAR_FORMAT, tarfile.GNU_FORMAT, tarfile.PAX_FORMAT])
def test_is_tar_accepts_each_writer_and_rejects_a_bad_checksum_field(fmt):
    from deepfetch.formats import is_tar

    info = tarfile.TarInfo("a.txt")
    info.size = 3
    head = info.tobuf(fmt)[:512]
    assert is_tar(head)
    v7 = bytearray(head)
    v7[257:265] = bytes(8)  # no ustar magic: a v7 header
    v7[148:156] = b"        "
    v7[148:154] = b"%06o" % sum(v7)
    v7[154:156] = b"\0 "
    assert is_tar(bytes(v7))
    bad = bytearray(head)
    bad[148:156] = b"12345+7\0"
    assert not is_tar(bytes(bad))
