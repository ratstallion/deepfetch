#!/bin/sh
# Rebuild the ext fixtures in this directory for tests/test_ext.py. From the repo root:
#
#   docker run --rm -v "$PWD/tests/fixtures/ext:/out" python:3.11-slim sh /out/make_ext.sh
#
# (Git Bash on Windows needs MSYS_NO_PATHCONV=1 and a `cygpath -w` path.)
#
# mke2fs -d (e2fsprogs 1.47) populates each image from a directory without a mount;
# debugfs -w then fragments files, adds uninitialized extents and sets a generation.
# UUIDs, hash seeds and times are pinned so a rebuild gives the same images.
#
# ext2.img     1 KiB blocks: block maps, a double-indirect file, a sparse file
#              reaching triple-indirect blocks, a fragmented file, a 3000-entry htree directory.
# ext3.img     4 KiB blocks and a journal: block maps.
# ext4.img     1 KiB blocks, 32-bit group descriptors, flex_bg over 8 groups: a file
#              of 400 one-block extents (an extent tree of depth 2), uninitialized
#              extents, a sparse file, a 3000-entry htree directory, generation 4242.
# ext4-64.img  4 KiB blocks, 64-bit group descriptors, inline_data: inline files
#              and an inline directory beside files in extents.
# ext.json.gz  per image, every path with its inode, kind, size, the first 16 hex
#              digits of its SHA-256 or its link target, as debugfs (libext2fs) reports them.
# Each image is stored xz-compressed (*.img.xz).
set -eu
apt-get update -qq >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq e2fsprogs xz-utils >/dev/null
export E2FSPROGS_FAKE_TIME=1700000000
W=/tmp/ext
rm -rf "$W"
mkdir -p "$W"
cd "$W"

# The source trees. Every block of a file differs from the others, so a wrong
# block mapping changes the SHA-256, and xz still shrinks the images to a few KB.
python3 - <<'EOF'
import os

def pat(tag, n):
    out = bytearray()
    i = 0
    while len(out) < n:
        out += (f"{tag} {i:08d} " * 80).encode()[:1024]
        i += 1
    return bytes(out[:n])

def put(root, path, data):
    p = os.path.join(root, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)

def sparse(root, path, size, pieces):
    p = os.path.join(root, path)
    with open(p, "wb") as f:
        f.truncate(size)
        for off, n in pieces:
            f.seek(off)
            f.write(pat(path + str(off), n))

def common(root, big=True):
    put(root, "a/b/c/d/e/f/g/h/deep.txt", b"deep file\n")
    put(root, "docs/readme.txt", b"read me\n")
    for n in (0, 1, 1000, 4096, 70001, 300000):
        put(root, f"sizes/s{n}", pat(f"s{n}", n))
    put(root, "h1.bin", pat("hard", 9000))
    os.link(os.path.join(root, "h1.bin"), os.path.join(root, "a/h2.bin"))
    os.symlink("docs/readme.txt", os.path.join(root, "link"))
    os.symlink("a/b/c/d/e/f/g/h/" + "x" * 80, os.path.join(root, "longlink"))
    sparse(root, "sparse.bin", 5 << 20, [(1 << 20, 3000), ((5 << 20) - 1000, 1000)])
    if big:
        for i in range(3000):
            put(root, f"big/n{i:04d}", f"entry {i}\n".encode())

common("src2")
put("src2", "dbl.bin", pat("dbl", 400000))
sparse("src2", "tri.bin", 70 << 20, [(64 << 20, 5000), (69 << 20, 3000)])
common("src3", big=False)
common("src4")
common("src64", big=False)
for n in (1, 20, 59, 60, 100, 150):
    put("src64", f"inline/i{n}", pat(f"in{n}", n))
put("src64", "tiny/x", b"x\n")
put("src64", "tiny/y", b"y\n")
with open("frag400", "wb") as f:
    f.write(pat("frag", 400 * 1024))
with open("frag30", "wb") as f:
    f.write(pat("frag", 30 * 1024))
with open("one", "wb") as f:
    f.write(pat("filler", 1024))
for root in ("src2", "src3", "src4", "src64"):
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            os.utime(os.path.join(dp, n), (1700000000, 1700000000), follow_symlinks=False)
EOF

UUID=0e6a5c1c-6c2f-4c55-9b6a-1a2b3c4d5e6f
SEED=11111111-2222-4333-8444-555555555555
mkfs() {  # mkfs <image> <size> <source> <mke2fs options...>
  img=$1 size=$2 src=$3
  shift 3
  mke2fs -q -F -U $UUID -E hash_seed=$SEED -d "$src" "$@" "$img" "$size"
}

# frag <image> <fillers> <file>: write one-block fillers, free every other one,
# then write <file> into the holes, one block per hole.
frag() {
  i=0; : > w.cmd
  while [ $i -lt "$2" ]; do echo "write one fill$i" >> w.cmd; i=$((i+1)); done
  debugfs -w -f w.cmd "$1" >/dev/null 2>&1
  i=0; : > r.cmd
  while [ $i -lt "$2" ]; do echo "rm fill$i" >> r.cmd; i=$((i+2)); done
  debugfs -w -f r.cmd "$1" >/dev/null 2>&1
  debugfs -w -R "write $3 frag.bin" "$1" >/dev/null 2>&1
}

mkfs ext2.img 16M src2 -t ext2 -b 1024 -N 4096
frag ext2.img 60 frag30
mkfs ext3.img 16M src3 -t ext3 -b 4096
mkfs ext4.img 64M src4 -t ext4 -O ^64bit -b 1024 -I 256 -N 8192
frag ext4.img 800 frag400
debugfs -w -R "fallocate /sparse.bin 100 700" ext4.img >/dev/null 2>&1
debugfs -w -R "sif /docs/readme.txt generation 4242" ext4.img >/dev/null 2>&1
mkfs ext4-64.img 16M src64 -t ext4 -O 64bit,inline_data -b 4096 -I 256
# e2fsck -D builds htree indexes for the large directories.
for img in ext2.img ext3.img ext4.img ext4-64.img; do
  e2fsck -fyD "$img" >/dev/null 2>&1 || true
  e2fsck -fn "$img" >/dev/null
done
debugfs -R "ex /frag.bin" ext4.img | head -4
debugfs -R "ex /sparse.bin" ext4.img
debugfs -R "htree /big" ext4.img | head -3
debugfs -R "stat /tiny" ext4-64.img | grep -i "inline\|Flags"

# The listing, from debugfs: `ls -p` per directory and `rdump` for the bytes.
python3 - <<'EOF' | gzip -9 -n > /out/ext.json.gz
import hashlib, json, os, subprocess

def dbg(img, cmd):
    return subprocess.run(["debugfs", "-R", cmd, img], capture_output=True, text=True, check=True).stdout

out = {}
for img in ("ext2.img", "ext3.img", "ext4.img", "ext4-64.img"):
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
            fmt = mode & 0o170000
            local = os.path.join(rd, path)
            if fmt == 0o040000:
                e.update(kind="dir", size=0)
                entries.append(e)
                walk(f"{d.rstrip('/')}/{name}", path)
                continue
            if fmt == 0o120000:
                target = os.readlink(local)
                e.update(kind="link", size=len(target.encode()), link=target)
            else:
                # debugfs 1.47 dumps all 60 bytes of i_block for a short inline file,
                # so the data is cut to the inode's size. 16 hex digits keep the file small.
                data = open(local, "rb").read()[: int(size)]
                assert len(data) == int(size), path
                e.update(kind="file", size=len(data), sha256=hashlib.sha256(data).hexdigest()[:16])
            entries.append(e)

    walk("/", "")
    out[img] = sorted(entries, key=lambda e: e["path"])
print(json.dumps(out, separators=(",", ":")))
EOF

for img in ext2.img ext3.img ext4.img ext4-64.img; do
  xz -9e -T1 -c "$img" > "/out/$img.xz"
done
ls -l /out
