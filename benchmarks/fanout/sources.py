"""Build the fan-out benchmark's sources: one generated file tree, written out as
every format the benchmark fetches from.

    python sources.py /data --files 24000

The tree follows a full file system extraction: 1.2 million files and about
175 GB at full scale, so `--files 24000` is a 2% sample with the same size mix.
Each step is skipped when its output exists. Run it in the benchmark's Docker
image with `--device /dev/fuse --cap-add SYS_ADMIN`: the NTFS volume is filled
through ntfs-3g.

Sources, under `<root>/src/`:
  fs.zip            Info-ZIP, Deflate level 6
  fs.tar            GNU tar
  fs.tar.gz         gzip -6 of fs.tar; the scan builds its seek checkpoints
  fs.tar.xz         xz -6 in one block (single-threaded, as `tar cJf` writes)
  fs.7z             7-Zip LZMA2, solid
  disk.E01 ...      EnCase 6 E01, deflate fast, 32 KiB chunks, of an MBR disk
                    holding one NTFS partition
  fs.apfs           an APFS container with one volume, from tests/apfsfix.py
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

FULL_FILES = 1_200_000
# (share of files, smallest, largest): sizes are log-uniform inside each band.
SIZE_MIX = (
    (0.870, 512, 64 << 10),
    (0.110, 64 << 10, 1 << 20),
    (0.019, 1 << 20, 8 << 20),
    (0.001, 8 << 20, 64 << 20),
)
FILES_PER_DIR = 30
DIRS_PER_TOP = 25
SEED = 20261208


def plan(files: int) -> list[tuple[str, int, bool]]:
    """(relative path, size, text) for every file: a seeded draw, so every run
    of one `files` count builds the same tree. A text file compresses about 3:1,
    the rest is random bytes, as media and already compressed files are."""
    rng = random.Random(SEED)
    out = []
    for n in range(files):
        r, band = rng.random(), SIZE_MIX[-1]
        for share, lo, hi in SIZE_MIX:
            if r < share:
                band = (share, lo, hi)
                break
            r -= share
        _, lo, hi = band
        size = int(math.exp(rng.uniform(math.log(lo), math.log(hi))))
        text = rng.random() < (0.5 if size < 1 << 20 else 0.2)
        d = n // FILES_PER_DIR
        path = f"d{d // DIRS_PER_TOP:03d}/s{d % DIRS_PER_TOP:02d}/f{n:07d}_{rng.getrandbits(32):08x}.dat"
        out.append((path, size, text))
    return out


def _text_pool() -> bytes:
    """4 MiB of word salad from a 2,000-word vocabulary: Deflate packs it about 3:1."""
    rng = random.Random(SEED + 1)
    letters = "abcdefghijklmnopqrstuvwxyz"
    words = ["".join(rng.choice(letters) for _ in range(rng.randint(2, 10))) for _ in range(2000)]
    parts, size = [], 0
    while size < 4 << 20:
        w = rng.choice(words) + (" " if rng.random() < 0.9 else "\n")
        parts.append(w)
        size += len(w)
    return "".join(parts).encode()[: 4 << 20]


def build_tree(root: Path, files: int) -> None:
    tree = root / "tree"
    if (root / "tree.json").exists():
        return
    shutil.rmtree(tree, ignore_errors=True)
    pool = _text_pool()
    rng = random.Random(SEED + 2)
    entries = plan(files)
    total = 0
    for path, size, text in entries:
        p = tree / path
        p.parent.mkdir(parents=True, exist_ok=True)
        if text:
            at = rng.randrange(len(pool))
            data = (pool[at:] + pool) * (size // len(pool) + 1)
            data = data[:size]
        else:
            data = rng.randbytes(size)
        p.write_bytes(data)
        total += size
    (root / "tree.json").write_text(json.dumps({"files": files, "bytes": total, "scale": files / FULL_FILES}))
    print(f"tree: {files} files, {total / 1e9:.2f} GB", flush=True)


def sh(cmd: str) -> None:
    print("+", cmd, flush=True)
    subprocess.run(cmd, shell=True, check=True)


def build_archives(root: Path) -> None:
    src, tree = root / "src", root / "tree"
    src.mkdir(exist_ok=True)
    steps = [
        ("fs.zip", f"cd {tree} && zip -q -r -6 {src}/fs.zip ."),
        ("fs.tar", f"tar -C {tree} -cf {src}/fs.tar ."),
        ("fs.tar.gz", f"gzip -6 -c {src}/fs.tar > {src}/fs.tar.gz.part && mv {src}/fs.tar.gz.part {src}/fs.tar.gz"),
        ("fs.tar.xz", f"xz -6 -T1 -c {src}/fs.tar > {src}/fs.tar.xz.part && mv {src}/fs.tar.xz.part {src}/fs.tar.xz"),
        ("fs.7z", f"cd {tree} && 7z a -bd -bso0 -t7z -mx=5 -ms=on {src}/fs.7z.part . && mv {src}/fs.7z.part {src}/fs.7z"),
    ]
    for name, cmd in steps:
        if not (src / name).exists():
            sh(cmd)


def build_e01(root: Path) -> None:
    """An MBR disk with one NTFS partition at 1 MiB, filled through ntfs-3g, then
    acquired with ewfacquire as EnCase 6 with fast deflate."""
    src, tree = root / "src", root / "tree"
    if (src / "disk.E01").exists():
        return
    total = json.loads((root / "tree.json").read_text())["bytes"]
    vol_size = (int(total * 1.15) + (512 << 20)) // (1 << 20) * (1 << 20)
    work = root / "ntfs-work"
    shutil.rmtree(work, ignore_errors=True)
    work.mkdir()
    disk, mnt = work / "disk.raw", work / "mnt"
    mnt.mkdir()
    # The volume starts at sector 2048 of the disk; mkntfs writes it in place.
    sh(f"truncate -s {vol_size + (1 << 20)} {disk}")
    sh(f"echo 'start=2048, type=7' | sfdisk -q {disk}")
    sh(f"losetup -o {1 << 20} --sizelimit {vol_size} -f --show {disk} > {work}/loop || true")
    loop = (work / "loop").read_text().strip()
    if loop:
        device = loop
    else:  # no loop devices: mkntfs and ntfs-3g read a volume file, so build it alone and splice it in
        device = str(work / "vol.img")
        sh(f"truncate -s {vol_size} {device}")
    sh(f"mkntfs -q -F -Q -c 4096 -s 512 -p 2048 -H 255 -S 63 -L bench {device}")
    sh(f"ntfs-3g {device} {mnt}")
    try:
        sh(f"cp -r {tree}/. {mnt}/")
    finally:
        sh(f"umount {mnt}")
    if loop:
        sh(f"losetup -d {loop}")
    else:
        sh(f"dd if={device} of={disk} bs=4M seek=1M oflag=seek_bytes conv=notrunc status=none")
        os.remove(device)
    sh(f"ewfacquire -u -q -t {src}/disk -c deflate:fast -f encase6 -S 1.4GiB -b 64 "
       f"-C bench -D fanout -E 1 -e bench -N none {disk}")
    shutil.rmtree(work)


def build_apfs(root: Path) -> None:
    """One APFS volume holding the tree, written by tests/apfsfix.py: one extent a file."""
    src, tree = root / "src", root / "tree"
    if (src / "fs.apfs").exists():
        return
    from apfsfix import ApfsImage

    img = ApfsImage()
    vol = img.volume("Data", role=0x40)
    made = set()
    for p in sorted(tree.rglob("*")):
        rel = p.relative_to(tree).as_posix()
        if p.is_dir():
            vol.mkdir(rel)
            made.add(rel)
        else:
            vol.file(rel, p.read_bytes())
    (src / "fs.apfs.part").write_bytes(img.build())
    os.replace(src / "fs.apfs.part", src / "fs.apfs")
    print(f"apfs: {(src / 'fs.apfs').stat().st_size / 1e9:.2f} GB", flush=True)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", type=Path)
    ap.add_argument("--files", type=int, default=24_000)
    ap.add_argument("--only", nargs="*", choices=("archives", "e01", "apfs"), default=("archives", "e01", "apfs"))
    args = ap.parse_args()
    args.root.mkdir(parents=True, exist_ok=True)
    build_tree(args.root, args.files)
    if "archives" in args.only:
        build_archives(args.root)
    if "e01" in args.only:
        build_e01(args.root)
    if "apfs" in args.only:
        build_apfs(args.root)
    for p in sorted((args.root / "src").iterdir()):
        print(f"{p.name}\t{p.stat().st_size}", file=sys.stderr)


if __name__ == "__main__":
    main()
