"""Builds hfsplus.raw.xz and hfsplus.json for test_hfs.py.

hfsplus.raw is Apache-2.0 test data from dfVFS
(https://github.com/log2timeline/dfvfs, test_data/), downloaded at a pinned
commit: a 4 MB HFS+ volume with folders, a symbolic link, a resource fork and an
extended attribute. hfsplus.json is libfshfs's listing of it (pip install
libfshfs-python): each entry's path, kind, size, the SHA-256 of a file's bytes and
a symbolic link's target. libfshfs is LGPL; it is used here only to write the
listing.

Run from this directory: python make_hfs.py
"""

import hashlib
import json
import lzma
import os
import tempfile
import urllib.request
from pathlib import Path

import pyfshfs

DFVFS = "4699b0cb7b5804e4176530b88b66af2e12b5f07f"
URL = f"https://raw.githubusercontent.com/log2timeline/dfvfs/{DFVFS}/test_data/hfsplus.raw"
KINDS = {0o040000: "dir", 0o120000: "link", 0o100000: "file"}


def listing(path: str) -> list[dict]:
    """libfshfs's entries of the volume at `path`, depth first in its order."""
    volume = pyfshfs.volume()
    volume.open(path)
    out = []

    def walk(entry, prefix: str) -> None:
        for i in range(entry.number_of_sub_file_entries):
            sub = entry.get_sub_file_entry(i)
            p = f"{prefix}/{sub.name}" if prefix else sub.name
            kind = KINDS.get(sub.file_mode & 0o170000, "other")
            e = {"path": p, "kind": kind, "size": sub.size}
            if kind == "file":
                e["sha256"] = hashlib.sha256(sub.read_buffer(sub.size) if sub.size else b"").hexdigest()
            elif kind == "link":
                e["link"] = sub.symbolic_link_target
            out.append(e)
            if kind == "dir":
                walk(sub, p)

    walk(volume.get_root_directory(), "")
    volume.close()
    return out


def main() -> None:
    raw = urllib.request.urlopen(URL).read()
    Path("hfsplus.raw.xz").write_bytes(lzma.compress(raw, preset=9 | lzma.PRESET_EXTREME))
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "hfsplus.raw")
        Path(path).write_bytes(raw)
        entries = listing(path)
    truth = {"source": URL, "source_sha256": hashlib.sha256(raw).hexdigest(), "entries": entries}
    Path("hfsplus.json").write_text(json.dumps(truth, indent=1, ensure_ascii=False) + "\n", encoding="utf-8",
                                    newline="\n")


if __name__ == "__main__":
    main()
