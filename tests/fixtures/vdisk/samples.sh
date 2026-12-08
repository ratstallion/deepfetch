#!/bin/sh
# Run with: docker run --rm -v "$PWD":/out debian:bookworm-slim sh /out/samples.sh
# The differencing disks from dfVFS test_data (Apache-2.0,
# https://github.com/log2timeline/dfvfs/tree/main/test_data), read with their
# parents by libvhdi and libvmdk; samples.sha256 holds the raw disk each reads.
# qemu-img reads none of the VHD or VHDX ones: it ignores a VHD's parent and
# refuses a differencing VHDX. It reads the VMDK the same as libvmdk.
set -e
apt-get -qq update >/dev/null && apt-get -qq install -y python3-libvhdi python3-libvmdk xz-utils >/dev/null
mkdir -p /tmp/s && cd /tmp/s
for f in /out/*-differential.* /out/fat-parent.vhd.xz /out/image.vhd.xz /out/ntfs-parent.vhdx.xz /out/ext2.vmdk.xz; do
  xz -dc "$f" > "$(basename "$f" .xz)"
done
python3 - > /out/samples.sha256 <<'PY'
import hashlib, pyvhdi, pyvmdk
keep = []
def opened(cls, name, parent=None):
    f = cls(); f.open(name); keep.append(f)
    if cls is pyvmdk.handle:
        f.open_extent_data_files()
    if parent is not None:
        f.set_parent(parent)
    return f
for child, parent, cls in [("fat-differential.vhd", "fat-parent.vhd", pyvhdi.file),
                           ("image-differential.vhd", "image.vhd", pyvhdi.file),
                           ("ntfs-differential.vhdx", "ntfs-parent.vhdx", pyvhdi.file),
                           ("ext2-differential.vmdk", "ext2.vmdk", pyvmdk.handle)]:
    f = opened(cls, child, opened(cls, parent))
    print(hashlib.sha256(f.read_buffer(f.get_media_size())).hexdigest() + "  " + child)
PY
cat /out/samples.sha256
