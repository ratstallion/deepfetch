#!/bin/sh
# Rebuild the 7z fixtures in this directory. From the repo root:
#
#   docker run --rm -v "$PWD/tests/fixtures/sevenzip:/work" -w /work python:3.11-slim sh make_sevenzip.sh
#
# Made in python:3.11-slim (Debian 13) with the `7zip` package (7-Zip 25.01, `7z`).
# The Member bytes come from a seeded generator, so they are the same on every run.
# Every mtime is pinned. AES salts and IVs are random, so encrypted archives differ
# byte for byte between runs; their listings and Member bytes do not.
#
# expected.json holds, per archive, what `7z l -slt` lists and the SHA-256 of every
# Member as `7z x` extracts it (a symbolic link's target text, as 7z stores it).
# The tests compare deepfetch with it.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq 7zip >/dev/null 2>&1
rm -rf src ./*.7z ./*.zip expected.json
mkdir src

python3 - <<'EOF'
import os, random
r = random.Random(7)
def put(path, data):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
text = "".join(f"line {i:05d} of the deepfetch 7z fixture\n" for i in range(600)).encode()
put("src/tree/a.txt", text)
put("src/tree/b.bin", r.randbytes(9000))
put("src/tree/empty.txt", b"")
put("src/tree/sub/deeper/c.txt", b"deep " * 700)
put("src/tree/café/naïve.txt", "unicode name é\n".encode() * 50)
put("src/tree/日本語.txt", "日本語\n".encode() * 80)
put("src/tree/\U0001f389.txt", b"party\n" * 40)
os.makedirs("src/tree/emptydir", exist_ok=True)
# Code-like bytes for the branch filters: random words with call and branch opcodes
# of each architecture mixed in, so every filter rewrites something.
code = bytearray()
for i in range(2000):
    code += r.choice([b"\xe8", b"\xe9", b"\x94", b"\xeb", b"\x48\x89"]) + r.randbytes(3)
    code += bytes([0x48, 0x00, 0x00, 0x01 + i % 4])
put("src/prog/prog.exe", bytes(code))
# For the discard limit test: 2 MiB of text, then a small Member, in one solid block.
put("src/deep/0-big.txt", (text * 100)[: 2 << 20])
put("src/deep/1-last.txt", b"the end\n")
EOF
mkdir -p src/links && echo target > src/links/target.txt && ln -s target.txt src/links/link.txt
find src -exec touch -h -d "2026-01-02 03:04:05" {} +

cd src
Z="7z a -bd -bso0 -mmt=1"
$Z ../lzma2-solid.7z -m0=LZMA2 -ms=on tree
$Z ../lzma2-nonsolid.7z -m0=LZMA2 -ms=off tree
$Z ../lzma.7z -m0=LZMA -ms=on tree
$Z ../multi.7z -m0=LZMA2 -ms=2f tree
$Z ../copy.7z -m0=Copy -mhc=off tree
$Z ../bzip2.7z -m0=BZip2 tree
$Z ../deflate.7z -m0=Deflate tree
$Z ../deflate64.7z -m0=Deflate64 tree
$Z ../delta-lzma2.7z -m0=Delta:4 -m1=LZMA2 tree
$Z ../delta-bzip2.7z -m0=Delta:2 -m1=BZip2 tree
$Z ../ppmd.7z -m0=PPMd tree
$Z ../times.7z -mtc=on -mta=on -mtm=on tree/a.txt
for f in BCJ ARM ARMT ARM64 PPC SPARC IA64 RISCV; do
  $Z ../filter-$f.7z -m0=$f -m1=LZMA2 prog
done
$Z ../bcj-deflate.7z -m0=BCJ -m1=Deflate prog
$Z ../bcj2.7z -m0=BCJ2 -m1=LZMA -m2=LZMA -m3=LZMA -mb0s0:1 -mb0s1:2 -mb0s2:3 prog
$Z ../aes.7z -psecret -mhe=off tree
$Z ../aes-he.7z -psecret -mhe=on tree
$Z ../aes-copy.7z -m0=Copy -psecret -mhe=off tree/a.txt
$Z ../links.7z -snl links
$Z ../deep.7z -m0=LZMA2 -ms=on deep
# Empty files and directories only: no packed streams at all.
$Z ../empties.7z tree/empty.txt tree/emptydir
# Anti-items: an update archive that records tree/b.bin as deleted.
cp -a tree tree2 && rm tree2/b.bin && mv tree tree.keep && mv tree2 tree
7z u -bd -bso0 ../lzma2-solid.7z -u- -up0q3r2x2y2z0w2!../anti.7z tree
rm -rf tree && mv tree.keep tree
cd ..

# nested.7z holds a zip and lzma2-solid.7z, for scan_member on 7z Members.
python3 - <<'EOF'
import zipfile
with zipfile.ZipFile("src/inner.zip", "w") as z:
    for name, data in (("x.txt", b"inner x\n" * 100), ("y.bin", bytes(range(256)) * 8)):
        info = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 3, 4, 5))
        info.compress_type, info.create_system = zipfile.ZIP_DEFLATED, 3
        z.writestr(info, data)
EOF
cp lzma2-solid.7z src/inner.7z
touch -d "2026-01-02 03:04:05" src/inner.zip src/inner.7z
(cd src && $Z ../nested.7z -ms=on inner.zip inner.7z)

python3 - <<'EOF'
import zipfile
# A 7z inside a zip, Stored and Deflated: the deflated one makes the 7z's parent
# not seekable.
with zipfile.ZipFile("in-zip.zip", "w") as z:
    for name, method in (("stored.7z", zipfile.ZIP_STORED), ("deflated.7z", zipfile.ZIP_DEFLATED)):
        info = zipfile.ZipInfo(name, date_time=(2026, 1, 2, 3, 4, 5))
        info.compress_type = method
        info.create_system = 3
        z.writestr(info, open("lzma2-solid.7z", "rb").read())
EOF

# The reference: 7z's listing and the SHA-256 of every Member it extracts.
python3 - <<'EOF'
import glob, hashlib, json, os, shutil, subprocess
out = {}
for path in sorted(glob.glob("*.7z")):
    pw = ["-psecret"] if path.startswith("aes") else []
    listing = subprocess.run(["7z", "l", "-slt", *pw, path], capture_output=True, text=True).stdout
    members, cur = [], None
    for line in listing.split("----------\n", 1)[-1].splitlines():
        if not line.strip():
            if cur:
                members.append(cur)
            cur = None
            continue
        k, _, v = line.partition(" = ")
        if k == "Path":
            cur = {}
        if cur is not None:
            cur[k] = v
    if cur:
        members.append(cur)
    shutil.rmtree("x", ignore_errors=True)
    ok = subprocess.run(["7z", "x", "-bd", "-bso0", "-bse0", "-snl", *pw, "-ox", path]).returncode == 0
    for m in members:
        p = os.path.join("x", m["Path"])
        if os.path.islink(p):
            m["sha256"] = hashlib.sha256(os.readlink(p).encode()).hexdigest()
        elif os.path.isfile(p):
            m["sha256"] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    out[path] = {"extracts": ok, "members": members}
shutil.rmtree("x", ignore_errors=True)
json.dump(out, open("expected.json", "w"), indent=1, sort_keys=True, ensure_ascii=False)
EOF
rm -rf src
ls -l
