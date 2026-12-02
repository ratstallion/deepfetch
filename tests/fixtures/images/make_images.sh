#!/bin/sh
# Rebuild the disk Image fixtures in this directory. From the repo root:
#
#   docker run --rm -v "$PWD/tests/fixtures/images:/work" -w /work python:3.11-slim sh make_images.sh
#
# Made in python:3.11-slim (Debian) with ewf-tools (libewf 20140816), fdisk
# (sfdisk) and gdisk (sgdisk). Each output is stored xz-compressed (*.xz) so the
# checked-in size stays small; the tests decompress them in memory.
#
# mbr.raw  4 MiB, DOS label: primary 1, extended 2 holding logicals 5 and 6.
# gpt.raw  4 MiB + 17 sectors (so the last EWF chunk is short), GPT with 3
#          partitions, partition 1 named "deepfetch data".
# mbr.E01.. ewfacquire -c deflate:fast -S 1MiB. Logicals 5 and 6 hold a repeated
#          64 KiB random block, which deflate cannot shrink inside one 32 KiB
#          chunk, so those chunks are stored uncompressed; text and zero chunks
#          are compressed. 2.5 MiB of stored random bytes make 3 segments.
#          (ewfacquire's minimum segment size is 1 MiB.)
# gpt.E01.. ewfacquire -c none -S 1MiB: every chunk stored uncompressed.
# *.sfdisk.json  `sfdisk --json` of each raw disk, the tests' expected tables.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq ewf-tools fdisk gdisk >/dev/null 2>&1
rm -f ./*.raw ./*.E0? ./*.xz ./*.json

truncate -s 4M mbr.raw
sfdisk -q mbr.raw <<'EOF'
label: dos
label-id: 0x0deadbee
start=2048, size=1024, type=83
start=3072, size=5120, type=5
start=3080, size=3000, type=83
start=6144, size=2048, type=7
EOF

truncate -s $((8192 * 512 + 17 * 512)) gpt.raw
sgdisk -o -U 0E6A5C1C-6C2F-4C55-9B6A-1A2B3C4D5E6F \
  -n 1:2048:+512K -t 1:8300 -c 1:"deepfetch data" -u 1:11111111-2222-4333-8444-555555555555 \
  -n 2:0:+1M -t 2:0700 -u 2:66666666-7777-4888-9999-AAAAAAAAAAAA \
  -n 3:0:0 -t 3:8200 -u 3:BBBBBBBB-CCCC-4DDD-8EEE-FFFFFFFFFFFF gpt.raw

sfdisk --json mbr.raw > mbr.sfdisk.json
sfdisk --json gpt.raw > gpt.sfdisk.json

# Fill every partition with recognizable bytes: text lines in most, the repeated
# random block in the MBR logicals.
python3 - <<'EOF'
import json, random
block = random.Random(7).randbytes(64 << 10)
for disk in ("mbr", "gpt"):
    table = json.load(open(f"{disk}.sfdisk.json"))["partitiontable"]
    with open(f"{disk}.raw", "r+b") as f:
        for p in table["partitions"]:
            if p["type"] == "5":
                continue
            node = p["node"]
            start, size = p["start"] * 512, p["size"] * 512
            if disk == "mbr" and node[-1] in "56":
                data = (block * (size // len(block) + 1))[:size]
            else:
                text = "".join(f"{node} line {i:06d}\n" for i in range(size // 16 + 1))
                data = text.encode()[:size]
            f.seek(start)
            f.write(data)
EOF

COMMON="-u -b 64 -S 1MiB -C case -D deepfetch-fixture -e deepfetch -E 1 -N fixture"
ewfacquire $COMMON -c deflate:fast -t mbr mbr.raw
ewfacquire $COMMON -c none -t gpt gpt.raw
ewfverify -q mbr.E01
ewfverify -q gpt.E01

python3 - <<'EOF'
import glob, lzma
for name in sorted(glob.glob("*.raw") + glob.glob("*.E0?")):
    data = open(name, "rb").read()
    open(name + ".xz", "wb").write(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME))
    print(name, len(data))
EOF
rm -f ./*.raw ./*.E0?
ls -l
