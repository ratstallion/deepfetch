#!/bin/sh
# Run with: docker run --rm -v "$PWD":/out debian:bookworm-slim sh /out/make_chains.sh
# From make.sh's disk.raw and sparse.vmdk, build the disks that need other objects:
# - blocks.vhdx: disk.raw as a VHDX of 1 MiB blocks, so its BAT has absent blocks
#   (tests/vhdx_log.py writes a log into it).
# - flat.vmdk: a monolithicFlat descriptor. Its extent flat-flat.vmdk is disk.raw
#   byte for byte (checked below), so only the descriptor is kept.
# - split.vmdk, split-s001.vmdk: a twoGbMaxExtentSparse descriptor and its one
#   SPARSE extent (an 8 MiB disk fits one 2 GB extent).
# - snap.vmdk on sparse.vmdk, snap2.vmdk on snap.vmdk: a snapshot chain of
#   monolithic sparse disks, each with a write into the FAT's free space.
# - dchild.vmdk, dchild-s001.vmdk on flat.vmdk: a chain of descriptor files.
# media.sha256 holds the raw disk `qemu-img convert` reads from each top disk.
set -e
apt-get -qq update >/dev/null && apt-get -qq install -y qemu-utils xz-utils >/dev/null
cd /out
xz -dkf disk.raw.xz sparse.vmdk.xz
qemu-img convert -f raw -O vhdx -o block_size=1M disk.raw blocks.vhdx
qemu-img convert -f raw -O vmdk -o subformat=monolithicFlat disk.raw flat.vmdk
cmp flat-flat.vmdk disk.raw
qemu-img convert -f raw -O vmdk -o subformat=twoGbMaxExtentSparse disk.raw split.vmdk
qemu-img create -q -f vmdk -b sparse.vmdk -F vmdk snap.vmdk
qemu-io -c "write -P 0x5a 7M 4k" snap.vmdk >/dev/null
qemu-img create -q -f vmdk -b snap.vmdk -F vmdk snap2.vmdk
qemu-io -c "write -P 0xa5 7340544 1024" snap2.vmdk >/dev/null
qemu-img create -q -f vmdk -o subformat=twoGbMaxExtentSparse -b flat.vmdk -F vmdk dchild.vmdk
qemu-io -c "write -P 0x3c 6M 64k" dchild.vmdk >/dev/null
: > media.sha256
for f in flat.vmdk split.vmdk snap2.vmdk dchild.vmdk; do
  qemu-img convert -O raw $f out.raw
  echo "$(sha256sum < out.raw | cut -d' ' -f1)  $f" >> media.sha256
done
xz -9e -f blocks.vhdx split-s001.vmdk snap.vmdk snap2.vmdk dchild-s001.vmdk
rm -f disk.raw sparse.vmdk flat-flat.vmdk out.raw
cat media.sha256
ls -la
