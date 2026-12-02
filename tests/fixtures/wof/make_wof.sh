#!/bin/sh
# Builds wof.img.gz and wof.json, the WOF (CompactOS) fixture for tests/test_wof.py.
#
# Run from the repo root (Git Bash on Windows needs MSYS_NO_PATHCONV=1 and a
# `cygpath -w` path for the mount):
#   docker run --rm --privileged -v "$PWD/tests/fixtures/wof:/out" python:3.11-slim sh /out/make_wof.sh
#
# wimlib applies --compact only on Windows, so make_wof.py calls wimlib's own
# XPRESS and LZX compressors (libwim, through ctypes) one chunk at a time, and
# writes each WOF file through an ntfs-3g mount the way Windows lays it out: a
# sparse unnamed $DATA of the decoded size, the named stream WofCompressedData
# (ntfs-3g maps user.* xattrs to named streams), then the WOF reparse point.
# wimlib's encoder, not Windows', wrote these chunks.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq ntfs-3g libwim15 >/dev/null 2>&1

IMG=/tmp/wof.img
M=/mnt/n
rm -f "$IMG"
truncate -s 8M "$IMG"
mkntfs -F -Q -c 4096 -L wof "$IMG" >/dev/null 2>&1
mkdir -p "$M"
ntfs-3g -o streams_interface=windows "$IMG" "$M"
python3 /out/make_wof.py "$M" > /out/wof.json
umount "$M"
gzip -9 -n -c "$IMG" > /out/wof.img.gz
