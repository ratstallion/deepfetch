#!/bin/sh
# Rebuild the Ex01 (EWF2) fixtures in this directory. From the repo root (Git Bash
# on Windows needs MSYS_NO_PATHCONV=1 and a `cygpath -w` path for the mounts):
#
#   docker run --rm -v "$PWD/tests/fixtures/ex01:/work" -v "$PWD/tests/fixtures/ntfs:/ntfs:ro" \
#     -w /work python:3.11-slim sh make_ex01.sh
#
# The Debian ewf-tools package (libewf 20140816) ignores `-f encase7-v2` and writes
# E01, so this script builds libewf from source at a pinned commit. Its configure
# never defines HAVE_BZIP2_SUPPORT, so ewfacquire refuses `-c bzip2` unless the
# flag is passed by hand. synclibs.sh fetches the libyal libraries at their HEAD.
#
# disk.raw  17 MiB: an MBR with one NTFS partition (type 07) at sector 2048 that
#           holds ../ntfs/ntfs.img.gz, the same disk tests/test_images.py builds.
# deflate.Ex01..Ex02  ewfacquire -f encase7-v2 -c deflate:fast -S 1MiB -d sha1
# bzip2.Ex01..Ex02    the same with -c bzip2:best
# none.Ex01..Ex03     the same with -c none: chunks stored with an Adler-32, and
#                     zero chunks as pattern fill
# faketime pins the acquisition times in the case data section.
#
# The NTFS volume holds about 1.4 MB of random file data, which no chunk
# compresses, so ewfacquire stores those chunks as they are. To keep the checked-in
# size small, each stored copy of a media chunk is zeroed in the segment and its
# place recorded in ex01.json ("holes": [segment offset, media chunk number]).
# tests/test_ex01.py rebuilds the disk and copies the chunks back. The segments
# are stored xz-compressed. ex01.json also records the disk's MD5 and SHA-1 and
# what ewfverify says of each Image.
set -eu
LIBEWF=c55616c1506fe7f5ea648954154276b334ab6153
apt-get update -qq >/dev/null
apt-get install -y -qq build-essential autoconf automake autopoint libtool pkg-config git zlib1g-dev \
  libbz2-dev gettext flex bison faketime >/dev/null 2>&1
git clone -q https://github.com/libyal/libewf.git /tmp/libewf
cd /tmp/libewf
git checkout -q "$LIBEWF"
./synclibs.sh >/dev/null 2>&1
./autogen.sh >/dev/null 2>&1
./configure -q --enable-static --disable-shared --with-zlib --with-bzip2 CPPFLAGS=-DHAVE_BZIP2_SUPPORT >/dev/null
make -j8 >/dev/null 2>&1
make install >/dev/null
cd /work
rm -f ./*.Ex0? ./*.xz disk.raw ex01.json

python3 - <<'EOF'
import gzip, struct
vol = gzip.decompress(open("/ntfs/ntfs.img.gz", "rb").read())
mbr = bytearray(512)
struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, len(vol) // 512)
mbr[510:512] = b"\x55\xaa"
open("disk.raw", "wb").write(bytes(mbr) + bytes(2047 * 512) + vol)
EOF

COMMON="-u -f encase7-v2 -d sha1 -b 64 -S 1MiB -C case -D deepfetch-fixture -e deepfetch -E 1 -N fixture"
for c in deflate:fast bzip2:best none; do
  n=${c%%:*}
  faketime '2026-01-02 03:04:05' ewfacquire $COMMON -c "$c" -t "$n" disk.raw >/dev/null
  # libewf cannot read back the bzip2-compressed metadata sections it writes, so
  # ewfverify fails on bzip2.Ex01; the tests check that Image against disk.raw.
  ewfverify -q -d sha1 "$n.Ex01" > "verify-$n.txt" 2>&1 || true
done

python3 - <<'EOF'
import glob, hashlib, json, lzma
disk = open("disk.raw", "rb").read()
chunk = 32768
out = {"md5": hashlib.md5(disk).hexdigest(), "sha1": hashlib.sha1(disk).hexdigest(), "holes": {}, "ewfverify": {}}
for name in sorted(glob.glob("*.Ex0?")):
    seg = bytearray(open(name, "rb").read())
    holes = []
    for k in range(len(disk) // chunk):
        data = disk[k * chunk:(k + 1) * chunk]
        if data.count(0) == chunk:
            continue
        p = seg.find(data)
        if p >= 0:
            seg[p:p + chunk] = bytes(chunk)
            holes.append([p, k])
    out["holes"][name] = holes
    open(name + ".xz", "wb").write(lzma.compress(bytes(seg), preset=9 | lzma.PRESET_EXTREME))
    print(name, len(seg), len(holes), "chunks punched")
for name in sorted(glob.glob("verify-*.txt")):
    out["ewfverify"][name[7:-4]] = [l.strip() for l in open(name) if l.strip() and not l.startswith("ewfverify 2")]
json.dump(out, open("ex01.json", "w"), indent=1)
EOF
rm -f ./*.Ex0? disk.raw verify-*.txt
ls -l
