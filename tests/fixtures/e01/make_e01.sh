#!/bin/sh
# Rebuild the E01 fixtures that hold a Filesystem. From the repo root (Git Bash on
# Windows needs MSYS_NO_PATHCONV=1 and a `cygpath -w` path for the mounts):
#
#   docker run --rm -v "$PWD/tests/fixtures/e01:/work" -v "$PWD/tests/fixtures/ntfs:/ntfs:ro" \
#     -v "$PWD/tests/fixtures/fat:/fat:ro" -w /work python:3.11-slim sh make_e01.sh
#
# Made with the Debian ewf-tools package (libewf 20140816), as ../images is.
#
# disk.E01..  ewfacquire -c deflate:fast -S 1MiB of a 17 MiB disk: an MBR with
#             one NTFS partition (type 07) at sector 2048 that holds
#             ../ntfs/ntfs.img.gz, the disk tests/test_ex01.py acquires as Ex01.
# fat.E01     the same flags, of ../fat/fat16.img.xz alone: a FAT16 volume with
#             no partition table. Its files are text, so the segment is small and
#             reads as it is, with no holes.
# ../ntfs/ntfs.json and ../fat/fat.json list every file with its SHA-256.
#
# The NTFS volume holds about 1.4 MB of random file data, which no chunk
# compresses, so ewfacquire stores those chunks as they are. To keep the
# checked-in size small, each stored copy of a media chunk in disk.E0? is zeroed
# and its place recorded in e01.json ("holes": [segment offset, media chunk
# number]), as ../ex01 does. tests/test_e01_fs.py rebuilds the disk and copies
# the chunks back. e01.json also records each medium's MD5 and what ewfverify says.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq ewf-tools >/dev/null 2>&1
rm -f ./*.E0? ./*.xz ./*.raw e01.json verify-*.txt

python3 - <<'EOF'
import gzip, lzma, struct
vol = gzip.decompress(open("/ntfs/ntfs.img.gz", "rb").read())
mbr = bytearray(512)
struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\0\0\0", 0x07, b"\0\0\0", 2048, len(vol) // 512)
mbr[510:512] = b"\x55\xaa"
open("disk.raw", "wb").write(bytes(mbr) + bytes(2047 * 512) + vol)
open("fat.raw", "wb").write(lzma.decompress(open("/fat/fat16.img.xz", "rb").read()))
EOF

COMMON="-u -b 64 -S 1MiB -c deflate:fast -C case -D deepfetch-fixture -e deepfetch -E 1 -N fixture"
for n in disk fat; do
  ewfacquire $COMMON -t "$n" "$n.raw" >/dev/null
  ewfverify -q "$n.E01" > "verify-$n.txt" 2>&1
done

python3 - <<'EOF'
import glob, hashlib, json, lzma
chunk = 32768
out = {"md5": {}, "holes": {}, "ewfverify": {}}
for media in ("disk", "fat"):
    raw = open(f"{media}.raw", "rb").read()
    out["md5"][media] = hashlib.md5(raw).hexdigest()
    for name in sorted(glob.glob(f"{media}.E0?")):
        seg = bytearray(open(name, "rb").read())
        holes = []
        for k in range(len(raw) // chunk if media == "disk" else 0):
            data = raw[k * chunk:(k + 1) * chunk]
            if data.count(0) == chunk:
                continue
            p = seg.find(data)
            if p >= 0:
                seg[p:p + chunk] = bytes(chunk)
                holes.append([p, k])
        out["holes"][name] = holes
        open(name + ".xz", "wb").write(lzma.compress(bytes(seg), preset=9 | lzma.PRESET_EXTREME))
        print(name, len(seg), len(holes), "chunks punched")
    out["ewfverify"][media] = [l.strip() for l in open(f"verify-{media}.txt")
                               if l.strip() and not l.startswith("ewfverify 2")]
json.dump(out, open("e01.json", "w"), indent=1)
EOF
rm -f ./*.E0? ./*.raw verify-*.txt
ls -l
