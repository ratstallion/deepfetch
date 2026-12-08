"""Builds apfs.raw.xz and apfs.json for test_apfs.py.

apfs.raw is Apache-2.0 test data from dfVFS
(https://github.com/log2timeline/dfvfs, test_data/), downloaded at a pinned
commit: a 4 MB container with one volume, a symbolic link, a hard link, an
extended attribute and a resource fork. It is kept whole: its .xz is small.

apfs.json is libfsapfs's reading of it (pip install libfsapfs-python): the
container's volumes, and each entry's path, kind, inode, size, creation time in
nanoseconds, symbolic link target and the SHA-256 of a file's bytes. libfsapfs
is LGPL; it is used here only to write the listing.

Run from this directory: python make_apfs.py
"""

import hashlib
import json
import lzma
import os
import tempfile
import urllib.request
from pathlib import Path

import pyfsapfs

DFVFS = "4699b0cb7b5804e4176530b88b66af2e12b5f07f"
SOURCE = f"https://raw.githubusercontent.com/log2timeline/dfvfs/{DFVFS}/test_data/apfs.raw"
KINDS = {0x8000: "file", 0x4000: "dir", 0xA000: "link"}


def listing(path: str) -> list[dict]:
    """libfsapfs's entries of every volume, depth first from each root."""
    container = pyfsapfs.container()
    container.open(path)
    volumes = []
    for v in range(container.number_of_volumes):
        vol = container.get_volume(v)
        entries = []
        stack = [(vol.get_root_directory(), "")]
        while stack:
            entry, parent = stack.pop()
            for i in range(entry.number_of_sub_file_entries):
                sub = entry.get_sub_file_entry(i)
                p = f"{parent}/{sub.name}" if parent else sub.name
                kind = KINDS.get(sub.file_mode & 0xF000, "other")
                row = {"path": p, "kind": kind, "inode": sub.identifier, "size": 0 if kind == "dir" else sub.size,
                       "created": sub.get_creation_time_as_integer()}
                if kind == "link":
                    row["link"] = sub.symbolic_link_target
                if kind == "file":
                    row["sha256"] = hashlib.sha256(sub.read()).hexdigest()
                entries.append(row)
                if kind == "dir":
                    stack.append((sub, p))
        volumes.append({"uuid": vol.identifier, "name": vol.name, "entries": sorted(entries, key=lambda r: r["path"])})
    return volumes


def main() -> None:
    raw = urllib.request.urlopen(SOURCE).read()
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "apfs.raw")
        Path(path).write_bytes(raw)
        volumes = listing(path)
    Path("apfs.raw.xz").write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
    truth = {"source": SOURCE, "source_sha256": hashlib.sha256(raw).hexdigest(), "volumes": volumes}
    Path("apfs.json").write_text(json.dumps(truth, indent=1) + "\n", newline="\n")


if __name__ == "__main__":
    main()
