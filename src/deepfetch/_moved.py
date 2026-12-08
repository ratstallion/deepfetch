"""The import paths of the format modules before 1.4.2, when they moved into subpackages.

`import deepfetch.ewf` and `from deepfetch import ewf` give the module now at
`deepfetch.images.ewf`. It is the same module object, so a patch through the old
name reaches the code that runs. The one exception: `PARALLEL_MIN`, `PIECE` and
`PARALLEL` moved from `deepfetch.zip` to `deepfetch.parts`, and only a patch
there takes effect. `deepfetch/__init__.py` installs the finder.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import sys

# Old module name -> the subpackage that holds it now.
MOVED = {
    **dict.fromkeys(("zip", "tar", "gzip", "sevenzip", "stream", "l01"), "archives"),
    **dict.fromkeys(("ewf", "vdisk", "part", "bde", "vss"), "images"),
    **dict.fromkeys(("ntfs", "fat", "ext", "apfs", "hfs", "decmpfs", "wof"), "filesystems"),
    **dict.fromkeys(("decode", "applelz", "crypto", "checkpoint"), "codecs"),
}


class _Alias(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Finds `deepfetch.<old name>` and loads it as the module at its new path."""

    def find_spec(self, name, path=None, target=None):
        package, _, leaf = name.partition(".")
        if package == "deepfetch" and leaf in MOVED:
            return importlib.util.spec_from_loader(name, self)
        return None

    def create_module(self, spec):
        leaf = spec.name.partition(".")[2]
        module = importlib.import_module(f"deepfetch.{MOVED[leaf]}.{leaf}")
        spec.loader_state = module.__spec__  # the import system sets the alias's spec on it next
        return module

    def exec_module(self, module) -> None:
        # The module ran when it was imported at its new path. Give it back its own
        # spec, which its relative imports resolve from.
        module.__spec__ = module.__spec__.loader_state


def package_getattr(name: str):
    """`deepfetch.<old name>` as an attribute, as 1.4.1 gave it once client.py had
    imported the module."""
    if name in MOVED:
        return importlib.import_module(f"deepfetch.{name}")
    raise AttributeError(f"module 'deepfetch' has no attribute {name!r}")


def install() -> None:
    if not any(isinstance(f, _Alias) for f in sys.meta_path):
        sys.meta_path.append(_Alias())
