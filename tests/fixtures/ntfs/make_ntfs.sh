#!/bin/sh
# Builds ntfs.img.gz and ntfs.json, the NTFS fixture for tests/test_ntfs.py.
#
# Run from the repo root (Git Bash on Windows needs MSYS_NO_PATHCONV=1 and a
# `cygpath -m` path for the mount):
#   docker run --rm --privileged -v "$PWD/tests/fixtures/ntfs:/out" python:3.11-slim sh /out/make_ntfs.sh
#
# mkntfs formats a 16 MiB file; ntfs-3g (FUSE) mounts it and the script writes
# the tree below. ntfs.json records the true listing from the mount: path, kind,
# size, mtime, MFT record number (the ntfs-3g inode) and SHA-256 of each file.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq ntfs-3g attr >/dev/null

IMG=/tmp/ntfs.img
M=/mnt/n
rm -f "$IMG"
truncate -s 16M "$IMG"
mkntfs -F -Q -c 4096 -L deepfetch "$IMG" >/dev/null
mkdir -p "$M"
ntfs-3g "$IMG" "$M"
cd "$M"

rnd() { head -c "$1" /dev/urandom; }

# Nested directories, four deep.
mkdir -p a/b/c/d docs
printf 'resident hello\n' > a/b/c/d/deep.txt
printf 'tiny resident file\n' > small.txt
printf 'readme for the link\n' > docs/readme.txt

# Non-resident files of several sizes.
rnd 1000 > sizes_1000.bin
rnd 4096 > sizes_4096.bin
rnd 70001 > a/b/sizes_70001.bin
rnd 300000 > a/sizes_300000.bin
: > empty.txt

# Sparse: a hole, then data, then a hole, then data at the tail.
truncate -s 2000000 sparse.bin
rnd 5000 | dd of=sparse.bin bs=1 seek=600000 conv=notrunc status=none
rnd 3000 | dd of=sparse.bin bs=1 seek=1997000 conv=notrunc status=none

# Hard link: two names, one record.
rnd 9000 > hard1.bin
ln hard1.bin a/hard2.bin

# Alternate data stream: ntfs-3g maps user.* xattrs to named $DATA streams.
printf 'main stream\n' > ads.txt
setfattr -n user.secret -v "named stream bytes" ads.txt

# Symlink as a real reparse point (IO_REPARSE_TAG_SYMLINK, relative). ntfs-3g's
# own `ln -s` makes an Interix file instead, so the reparse data is set directly.
: > link
python3 - > /tmp/reparse.hex <<'EOF'
import struct
t = "docs\\readme.txt".encode("utf-16-le")
body = struct.pack("<HHHHI", 0, len(t), len(t), len(t), 1) + t + t
print("0x" + (struct.pack("<IHH", 0xA000000C, len(body), 0) + body).hex())
EOF
setfattr -n system.ntfs_reparse_data -v "$(cat /tmp/reparse.hex)" link

# Compressed: files created in a directory with FILE_ATTRIBUTE_COMPRESSED.
mkdir comp
setfattr -n system.ntfs_attrib_be -v 0x00000810 comp
yes 'compress me please ' | head -c 200000 > comp/packed.txt

# Many small files, so the MFT holds hundreds of records.
mkdir many
i=0
while [ $i -lt 300 ]; do printf 'file %d\n' $i > many/f$i.txt; i=$((i+1)); done

# Fragmented: frag.bin and a/other.bin grow by turns, so their clusters interleave.
i=0
while [ $i -lt 25 ]; do
  rnd 16000 >> frag.bin
  rnd 16384 >> a/other.bin
  i=$((i+1))
done

# A known mtime.
touch -d '2021-03-04 05:06:07Z' small.txt

# Fill the volume, then free every other filler: the MFT grows into the gaps
# for the next records, so $MFT has several data runs.
mkdir fill
i=0
while head -c 65536 /dev/zero > fill/x$i 2>/dev/null; do i=$((i+1)); done
rm -f fill/x$i
j=0
while [ $j -lt $i ]; do rm fill/x$j; j=$((j+2)); done
i=0
while [ $i -lt 200 ]; do printf 'late %d\n' $i > many/g$i.txt 2>/dev/null || break; i=$((i+1)); done

# A deleted file: its record stays behind, not in use.
printf 'gone\n' > deleted.txt
rm deleted.txt

python3 - > /out/ntfs.json <<'EOF'
import hashlib, json, os, stat
root = "/mnt/n"
out = []
for dp, dns, fns in os.walk(root):
    for n in dns + fns:
        p = os.path.join(dp, n)
        st = os.lstat(p)
        rel = os.path.relpath(p, root)
        e = {"path": rel, "record": st.st_ino, "mtime": int(st.st_mtime)}
        if stat.S_ISDIR(st.st_mode):
            e.update(kind="dir", size=0)
        elif rel == "link":
            e.update(kind="link", size=0)
        else:
            data = open(p, "rb").read()
            e.update(kind="file", size=len(data), sha256=hashlib.sha256(data).hexdigest())
        out.append(e)
out.sort(key=lambda e: e["path"])
print(json.dumps({"entries": out, "deleted": ["deleted.txt", "fill/x0"]}, indent=1))
EOF

cd /
umount "$M"
ntfsinfo -m "$IMG" | head -5 || true
ntfsinfo -v -i 0 "$IMG" | grep -iE "runlist|lcn" || true
ntfsinfo -v -F /frag.bin "$IMG" | grep -iE "runlist|lcn" || true
gzip -9 -n -c "$IMG" > /out/ntfs.img.gz
