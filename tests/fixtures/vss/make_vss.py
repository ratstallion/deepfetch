"""Builds vss.raw.xz and vss.json for test_vss.py.

vss.raw is test_data/vss.raw from dfVFS (https://github.com/log2timeline/dfvfs),
Apache-2.0: an NTFS volume with two Volume Shadow Copy snapshots, made by Windows.
vss.json is libvshadow's reading of it (pip install libvshadow-python): each
snapshot's store GUID, shadow copy ID, creation time and size, the SHA-256 of all
its bytes, and the SHA-256 of each 64 KiB piece, so a test can name the piece
that differs. libvshadow is LGPL; it is used here only to write the listing.

Run from this directory: python make_vss.py
"""

import hashlib
import io
import json
import lzma
import urllib.request

import pyvshadow

URL = "https://raw.githubusercontent.com/log2timeline/dfvfs/main/test_data/vss.raw"

data = urllib.request.urlopen(URL).read()
with open("vss.raw.xz", "wb") as f:
    f.write(lzma.compress(data, preset=9))

v = pyvshadow.volume()
v.open_file_object(io.BytesIO(data))
snapshots = []
for i in range(v.number_of_stores):
    s = v.get_store(i)
    raw = s.read_buffer_at_offset(s.volume_size, 0)
    snapshots.append({
        "store": s.identifier,
        "copy": s.copy_identifier,
        "created": s.get_creation_time_as_integer(),
        "size": s.volume_size,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "pieces": [hashlib.sha256(raw[p : p + 65536]).hexdigest()[:16] for p in range(0, len(raw), 65536)],
    })
with open("vss.json", "w") as f:
    json.dump({"source": URL, "volume_sha256": hashlib.sha256(data).hexdigest(), "snapshots": snapshots}, f, indent=1)
