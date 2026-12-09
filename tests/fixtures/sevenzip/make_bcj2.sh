#!/bin/sh
# Build the BCJ2 fixtures with converted branches. From the repo root:
#
#   docker run --rm -v "$PWD/tests/fixtures/sevenzip:/work" -w /work python:3.11-slim sh make_bcj2.sh
#
# Made in python:3.11-slim (Debian 13) with the `7zip` package (7-Zip 25.01, `7z`),
# like make_sevenzip.sh, which this script leaves alone. bcj2.7z from that script
# has empty call and jump streams; these archives fill all four BCJ2 inputs.
#
# bcj2-x86.7z: 7-Zip's default BCJ2 graph (-mf=BCJ2): LZMA2 on main, LZMA on call
# and jump, the range coder stream stored. Two Members in one solid folder.
# bcj2-aes.7z: the same with 7zAES on every pack stream. Its salt and IV are
# random, so it differs byte for byte between runs; its Members do not.
#
# expected-bcj2.json has the same shape as expected.json.
set -eu
apt-get update -qq >/dev/null
apt-get install -y -qq 7zip >/dev/null 2>&1
rm -rf src bcj2-x86.7z bcj2-aes.7z expected-bcj2.json
mkdir -p src/x86

python3 - <<'EOF'
import random
r = random.Random(16)
# x86-like bytes: CALL, JMP and Jcc with near rel32 targets that BCJ2 converts,
# between runs of random bytes and of 0F bytes.
def code(n):
    out = bytearray()
    while len(out) < n:
        out += r.randbytes(r.randrange(0, 12))
        op = r.choice([b"\xe8", b"\xe9", b"\x0f\x84", b"\x0f\x85", b"\x0f", b"\x0f\x0f\x8c"])
        out += op + (r.randrange(-0x4000, 0x4000) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out[:n])
open("src/x86/a.bin", "wb").write(code(48000))
open("src/x86/b.bin", "wb").write(code(30001) + b"\x0f")
EOF
find src -exec touch -h -d "2026-01-02 03:04:05" {} +

cd src
7z a -bd -bso0 -mmt=1 ../bcj2-x86.7z -mf=BCJ2 x86
7z a -bd -bso0 -mmt=1 ../bcj2-aes.7z -mf=BCJ2 -psecret -mhe=off x86
cd ..

python3 - <<'EOF'
import glob, hashlib, json, os, shutil, subprocess
out = {}
for path in ("bcj2-x86.7z", "bcj2-aes.7z"):
    pw = ["-psecret"] if "aes" in path else []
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
    ok = subprocess.run(["7z", "x", "-bd", "-bso0", "-bse0", *pw, "-ox", path]).returncode == 0
    for m in members:
        p = os.path.join("x", m["Path"])
        if os.path.isfile(p):
            m["sha256"] = hashlib.sha256(open(p, "rb").read()).hexdigest()
    out[path] = {"extracts": ok, "members": members}
shutil.rmtree("x", ignore_errors=True)
json.dump(out, open("expected-bcj2.json", "w"), indent=1, sort_keys=True, ensure_ascii=False)
EOF
rm -rf src
ls -l bcj2-x86.7z bcj2-aes.7z
