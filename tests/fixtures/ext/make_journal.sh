#!/bin/sh
# Rebuild the dirty-journal ext fixtures in this directory for tests/test_ext.py. From the repo root:
#
#   docker run --rm -v "$PWD/tests/fixtures/ext:/out" python:3.11-slim sh /out/make_journal.sh
#
# (Git Bash on Windows needs MSYS_NO_PATHCONV=1 and a `cygpath -w` path.)
#
# Each image gets three committed transactions that are not checkpointed, written
# with debugfs journal_open, journal_write and journal_close (e2fsprogs 1.43+):
#   1. the blocks that change when debugfs makes newdir/ and writes newdir/new.bin
#      into a copy, new.bin's first block starting with the jbd2 magic (escaped);
#   2. keep.bin's first block rewritten in place, and a wrong copy of gone.bin's
#      first block;
#   3. a revoke of gone.bin's first block, so replay keeps the block on disk.
# The superblock then says needs_recovery.
#
# ext3j.img      4 KiB blocks, no journal checksums: 8-byte tags.
# ext4j.img      1 KiB blocks, 32-bit, metadata_csum, journal csum v3: 16-byte tags.
# ext4j-64.img   4 KiB blocks, 64bit, metadata_csum, journal csum v2: 14-byte tags.
# ext4j-gdt.img  1 KiB blocks, 64bit, gdt_csum without metadata_csum, no journal
#                checksums: 12-byte tags.
# journal.json.gz  per image, the listing after `e2fsck -fy` replays a copy, and
#                  under "<image> unreplayed" the listing debugfs gives of the dirty
#                  image, which it reads without replay. Fields as in ext.json.gz.
set -eu
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq e2fsprogs xz-utils >/dev/null
export E2FSPROGS_FAKE_TIME=1700000000
W=/tmp/jnl
rm -rf "$W"
mkdir -p "$W"
cd "$W"

python3 - <<'EOF'
import os

def pat(tag, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += (f"{tag} {i:08d} " * 400).encode()[:4096]
        i += 1
    return bytes(out[:n])

os.makedirs("src/docs")
for name, data in {"docs/readme.txt": b"read me\n", "keep.bin": pat("keep", 9000),
                   "gone.bin": pat("gone", 9000), "other.bin": pat("other", 20000)}.items():
    with open(f"src/{name}", "wb") as f:
        f.write(data)
with open("new.bin", "wb") as f:
    f.write(bytes.fromhex("c03b3998") + pat("new", 12000)[4:])
for dp, dns, fns in os.walk("src"):
    for n in dns + fns:
        os.utime(os.path.join(dp, n), (1700000000, 1700000000))
EOF

# diff.py <old> <new> <bs> <out>: the blocks that differ, comma-separated, and
# their new bytes in <out>.
cat > diff.py <<'EOF'
import sys
old, new, bs, out = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read(), int(sys.argv[3]), sys.argv[4]
blocks = [b for b in range(len(new) // bs) if old[b * bs : (b + 1) * bs] != new[b * bs : (b + 1) * bs]]
with open(out, "wb") as f:
    for b in blocks:
        f.write(new[b * bs : (b + 1) * bs])
print(",".join(map(str, blocks)))
EOF

UUID=0e6a5c1c-6c2f-4c55-9b6a-1a2b3c4d5e6f
SEED=11111111-2222-4333-8444-555555555555

first_block() {  # first_block <image> <path>: the physical block of logical block 0
  debugfs -R "bmap $2 0" "$1" 2>/dev/null
}

dirty() {  # dirty <image> <block size> <journal_open options>
  img=$1 bs=$2 jo=$3
  cp "$img" m1.img
  debugfs -w -R "mkdir newdir" m1.img >/dev/null 2>&1
  debugfs -w -R "write $W/new.bin newdir/new.bin" m1.img >/dev/null 2>&1
  b1=$(python3 diff.py "$img" m1.img "$bs" d1.bin)
  cp m1.img m2.img
  keep=$(first_block m1.img /keep.bin)
  python3 -c "
import sys
f = open('m2.img', 'r+b'); f.seek($keep * $bs); f.write(b'KEPT' * ($bs // 4))"
  b2=$(python3 diff.py m1.img m2.img "$bs" d2.bin)
  gone=$(first_block m1.img /gone.bin)
  python3 -c "open('d2.bin', 'ab').write(b'WRONG!!!' * ($bs // 8))"
  printf 'jo %s\njw -b %s %s/d1.bin\njw -b %s,%s %s/d2.bin\njw -r %s\njc\n' \
    "$jo" "$b1" "$W" "$b2" "$gone" "$W" "$gone" > j.cmd
  debugfs -w -f j.cmd "$img" >/dev/null
  dumpe2fs -h "$img" 2>/dev/null | grep -E "features|Journal (features|start)"
  debugfs -R "logdump" "$img" 2>/dev/null | grep -c "logged at" || true
}

mkfs() {  # mkfs <image> <size> <mke2fs options...>
  img=$1 size=$2
  shift 2
  mke2fs -q -F -U $UUID -E hash_seed=$SEED -d src "$@" "$img" "$size"
}

mkfs ext3j.img 8M -t ext3 -b 4096
dirty ext3j.img 4096 ""
mkfs ext4j.img 8M -t ext4 -O ^64bit -b 1024 -I 256
dirty ext4j.img 1024 "-c"
mkfs ext4j-64.img 16M -t ext4 -O 64bit -b 4096
dirty ext4j-64.img 4096 "-c -v 2"
mkfs ext4j-gdt.img 8M -t ext4 -O 64bit,^metadata_csum,uninit_bg -b 1024
dirty ext4j-gdt.img 1024 ""

for img in ext3j.img ext4j.img ext4j-64.img ext4j-gdt.img; do
  cp "$img" "r-$img"
  e2fsck -fy "r-$img" || true
  e2fsck -fn "r-$img" >/dev/null
done

# The listings, from debugfs: `ls -p` per directory and `rdump` for the bytes.
python3 - <<'EOF' | gzip -9 -n > /out/journal.json.gz
import hashlib, json, os, subprocess

def dbg(img, cmd):
    return subprocess.run(["debugfs", "-R", cmd, img], capture_output=True, text=True, check=True).stdout

def listing(img):
    rd = f"/tmp/rd-{img}"
    os.makedirs(rd)
    dbg(img, f"rdump / {rd}")
    entries = []

    def walk(d, rel):
        for line in dbg(img, f"ls -p {d}").splitlines():
            parts = line.split("/")
            if len(parts) < 7:
                continue
            ino, mode, name, size = int(parts[1]), int(parts[2], 8), parts[5], parts[6]
            if name in (".", "..") or ino == 0:
                continue
            path = f"{rel}/{name}" if rel else name
            e = {"path": path, "inode": ino, "mode": mode}
            if mode & 0o170000 == 0o040000:
                e.update(kind="dir", size=0)
                entries.append(e)
                walk(f"{d.rstrip('/')}/{name}", path)
                continue
            data = open(os.path.join(rd, path), "rb").read()
            assert len(data) == int(size), path
            e.update(kind="file", size=len(data), sha256=hashlib.sha256(data).hexdigest()[:16])
            entries.append(e)

    walk("/", "")
    return sorted(entries, key=lambda e: e["path"])

out = {}
for img in ("ext3j.img", "ext4j.img", "ext4j-64.img", "ext4j-gdt.img"):
    out[img] = listing(f"r-{img}")
    out[f"{img} unreplayed"] = listing(img)
print(json.dumps(out, separators=(",", ":")))
EOF

for img in ext3j.img ext4j.img ext4j-64.img ext4j-gdt.img; do
  xz -9e -T1 -c "$img" > "/out/$img.xz"
done
ls -l /out
