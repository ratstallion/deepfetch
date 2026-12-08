"""The format table and the module paths from before 1.4.2."""

import importlib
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
def test_old_module_paths_load_the_moved_module(old):
    module = importlib.import_module(f"deepfetch.{old}")
    assert module is importlib.import_module(f"deepfetch.{MOVED[old]}.{old}")
    assert getattr(deepfetch, old) is module  # what `from deepfetch import ewf` reads
