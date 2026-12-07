"""Builds ntfs.L01.xz, ntfs.Lx01.xz and l01.json for test_l01.py.

ntfs.L01 and ntfs.Lx01 are test_data/ewf/ from keramics
(https://github.com/keramics/keramics), Apache-2.0: the files of a small NTFS
volume, collected by EnCase 7 as a logical evidence file. l01.json is libewf's
reading of each (pip install libewf-python): the media size, then per entry in
the file list's order its name, size, stored MD5, modification and creation
times, and the SHA-256 of its bytes (None for a directory, which libewf will not read). libewf is LGPL; it is used here only to
write the listing.

Run from this directory: python make_l01.py
"""

import hashlib
import io
import json
import lzma
import urllib.request

import pyewf

BASE = "https://raw.githubusercontent.com/keramics/keramics/b920ff315359d30a539ab8b92be4006a05d1ba79/test_data/ewf/"


def entries(entry, out):
    for sub in entry.sub_file_entries:
        try:
            sub.seek(0)
            data = sub.read(sub.size) if sub.size else b""
        except OSError:  # a directory: its size is the index EnCase did not keep
            data = None
        md5 = sub.get_hash_value_md5()
        out.append({
            "name": sub.name or "",
            "size": sub.size,
            "md5": None if not md5 or set(md5) <= {"0"} else md5.lower(),
            "mtime": sub.get_modification_time_as_integer() or None,
            "btime": sub.get_creation_time_as_integer() or None,
            "sha256": None if data is None else hashlib.sha256(data).hexdigest(),
        })
        entries(sub, out)
    return out


truth = {}
for name in ("ntfs.L01", "ntfs.Lx01"):
    data = urllib.request.urlopen(BASE + name).read()
    with open(name + ".xz", "wb") as f:
        f.write(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME))
    h = pyewf.handle()
    h.open_file_objects([io.BytesIO(data)])
    truth[name] = {"sha256": hashlib.sha256(data).hexdigest(), "media": h.get_media_size(),
                   "entries": entries(h.get_root_file_entry(), [])}
    h.close()
with open("l01.json", "w") as f:
    json.dump(truth, f, indent=1)
