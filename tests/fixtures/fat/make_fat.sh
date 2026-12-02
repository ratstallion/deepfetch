#!/bin/sh
# Builds fat12.img.xz, fat16.img.xz, fat32.img.xz, exfat.img.xz and fat.json, the
# FAT and exFAT fixtures for tests/test_fat.py. From the repo root (Git Bash on
# Windows needs MSYS_NO_PATHCONV=1 and a `cygpath -w` path for the mount):
#
#   docker run --rm --privileged -v "$PWD/tests/fixtures/fat:/out" python:3.11-slim sh /out/make_fat.sh
#
# FAT12, FAT16 and FAT32: mkfs.fat (dosfstools 4.2) formats each image and mtools
# (mmd, mcopy, mdel) fills it, so no mount is needed.
# exFAT: mkfs.exfat (exfatprogs) formats it and the Linux kernel exfat driver
# fills it through a loop mount, which is why the container is privileged.
#
# Each image holds the same tree: directories 4 deep, an empty directory, long
# names, names that differ only in case, Unicode names (accents and CJK, and in
# exFAT only an emoji outside the BMP, which mtools 4.0.48 cuts to its low 16
# bits), an empty file, a file of exactly two clusters, a 150 KB file,
# a directory of 120 long-named files that spans many clusters, and frag.bin,
# which is fragmented. FAT gets the fragmentation by deleting every other
# one-cluster filler before copying frag.bin; mtools allocates first fit, once
# the FAT32 FSInfo next-free hint is reset. exFAT gets it by appending to fa.bin
# and fb.bin in turns. exFAT also holds vdl.bin, extended by truncate, so its
# valid data length is below its size. deleted.txt is written and deleted.
#
# fat.json records, per image, the true listing: path, kind, size, mtime (files
# only, as the Filesystem stores it, which in this container is UTC) and SHA-256.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq dosfstools mtools exfatprogs mount >/dev/null 2>&1
export LANG=C.UTF-8 MTOOLS_SKIP_CHECK=1 TZ=UTC
W=/tmp/w
rm -rf "$W" && mkdir -p "$W"
cd "$W"

# tree.py <dir> <cluster size> <fat|exfat>: writes tree/ (copied in one go) and
# pre/ (fillers and frag.bin, copied first) with fixed contents and mtimes.
cat > tree.py <<'EOF'
import os, sys
root, cl, family = sys.argv[1], int(sys.argv[2]), sys.argv[3]
MTIME = 1614834368  # 2021-03-04 05:06:08 UTC, an even second for FAT

def text(tag, n):
    out = "".join(f"{tag} line {i:06d}\n" for i in range(n // 15 + 1)).encode()
    return out[:n]

files = {
    "tree/a/b/c/d/deep.txt": b"deep file\n",
    "tree/A long file name with spaces.txt": text("long", 3000),
    "tree/lower.txt": b"lower\n",
    "tree/UPPER.TXT": b"upper\n",
    "tree/MiXeD.Txt": b"mixed\n",
    "tree/résumé.txt": b"accents\n",
    "tree/日本語のファイル名.txt": b"cjk\n",
    "tree/empty.txt": b"",
    "tree/exact.bin": text("exact", 2 * cl),
    "tree/big.txt": text("big", 150000),
    "pre/frag.bin": text("frag", 6 * cl + 100),
}
if family == "exfat":
    files["tree/emoji \U0001F600 name.txt"] = b"emoji\n"
for i in range(120):
    files[f"tree/many/file number {i:03d}.txt"] = text(f"many {i}", 100 + i)
for i in range(8):
    files[f"pre/filler{i}"] = text(f"filler {i}", cl)
os.makedirs(os.path.join(root, "tree/emptydir"), exist_ok=True)
for path, data in files.items():
    p = os.path.join(root, path)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    os.utime(p, (MTIME, MTIME))
EOF

# truth.py <name> <dir>: the listing of a tree, as JSON on stdout.
cat > truth.py <<'EOF'
import hashlib, json, os, stat, sys
name, root = sys.argv[1], sys.argv[2]
out = []
for dp, dns, fns in os.walk(root):
    for n in dns + fns:
        p = os.path.join(dp, n)
        st = os.lstat(p)
        e = {"path": os.path.relpath(p, root)}
        if stat.S_ISDIR(st.st_mode):
            e.update(kind="dir")
        else:
            data = open(p, "rb").read()
            e.update(kind="file", size=len(data), mtime=int(st.st_mtime), sha256=hashlib.sha256(data).hexdigest())
        out.append(e)
out.sort(key=lambda e: e["path"])
json.dump({"image": name, "entries": out}, sys.stdout)
EOF

# FAT12, FAT16, FAT32 with mtools.
for t in 12 16 32; do
  case $t in
    12) cl=512;  mkfs="mkfs.fat -C -F 12 -s 1 -n FAT12FIX -i 0c0c0c0c --invariant fat12.img 1440" ;;
    16) cl=2048; mkfs="mkfs.fat -C -F 16 -s 4 -n FAT16FIX -i 16161616 --invariant fat16.img 16384" ;;
    32) cl=512;  mkfs="mkfs.fat -C -F 32 -s 1 -n FAT32FIX -i 32323232 --invariant fat32.img 40960" ;;
  esac
  img=fat$t.img
  rm -rf src && mkdir src && python3 tree.py src $cl fat
  $mkfs >/dev/null
  for i in 0 1 2 3 4 5 6 7; do mcopy -m -i $img src/pre/filler$i ::/filler$i; done
  mdel -i $img ::/filler1 ::/filler3 ::/filler5 ::/filler7
  rm src/pre/filler1 src/pre/filler3 src/pre/filler5 src/pre/filler7
  if [ $t = 32 ]; then
    # Reset the FSInfo next-free hint so mtools allocates first fit and fills the gaps.
    python3 - $img <<'EOF'
import struct, sys
with open(sys.argv[1], "r+b") as f:
    boot = f.read(512)
    f.seek(struct.unpack_from("<H", boot, 48)[0] * 512 + 492)
    f.write(b"\xff\xff\xff\xff")
EOF
  fi
  mcopy -m -i $img src/pre/frag.bin ::/frag.bin
  mcopy -s -m -i $img src/tree/* ::/
  printf 'gone\n' > deleted.txt
  mcopy -i $img deleted.txt ::/deleted.txt
  mdel -i $img ::/deleted.txt
  mshowfat -i $img ::/frag.bin
  fsck.fat -n $img | tail -1
  mv src/pre/* src/tree/
  python3 truth.py $img src/tree > fat$t.json
done

# exFAT with the kernel driver.
cl=4096
rm -rf src && mkdir src && python3 tree.py src $cl exfat
truncate -s 8M exfat.img
mkfs.exfat -c $cl -L EXFATFIX exfat.img >/dev/null
M=/mnt/x
mkdir -p $M
mount -t exfat -o loop,iocharset=utf8 exfat.img $M
cp -a src/tree/. $M/
i=0
while [ $i -lt 6 ]; do
  python3 -c "import sys; sys.stdout.buffer.write(b'fa %d ' % $i * 900)" >> $M/fa.bin; sync
  python3 -c "import sys; sys.stdout.buffer.write(b'fb %d ' % $i * 900)" >> $M/fb.bin; sync
  i=$((i+1))
done
python3 -c "import sys; sys.stdout.buffer.write(b'v' * 5000)" > $M/vdl.bin
truncate -s 20000 $M/vdl.bin
touch -d @1614834368 $M/fa.bin $M/fb.bin $M/vdl.bin
printf 'gone\n' > $M/deleted.txt
sync
rm $M/deleted.txt
python3 truth.py exfat.img $M > exfat.json
umount $M
fsck.exfat -n exfat.img | tail -1

python3 - <<'EOF'
import json, lzma
images = [json.load(open(f"{n}.json")) for n in ("fat12", "fat16", "fat32", "exfat")]
json.dump({"images": images, "deleted": ["deleted.txt", "filler1", "filler3"]}, open("/out/fat.json", "w"), indent=0)
for n in ("fat12", "fat16", "fat32", "exfat"):
    data = open(f"{n}.img", "rb").read()
    open(f"/out/{n}.img.xz", "wb").write(lzma.compress(data, preset=9 | lzma.PRESET_EXTREME))
    print(n, len(data))
EOF
ls -l /out
