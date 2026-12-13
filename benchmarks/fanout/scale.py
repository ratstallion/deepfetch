"""Verify shuffled fetches from a full-size tar or a mix of E01 images.

Run inside the fan-out Linux container. Only the tar, reference hashes and a
pointer file are stored. The source tree is never expanded on disk.
"""

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import tempfile
import statistics
import tarfile
import time
from pathlib import Path

from sources import FULL_FILES, SEED, _text_pool, plan


def build(root, count):
    entries = plan(count)
    total = sum(size for _, size, _ in entries)
    if shutil.disk_usage(root).free < total + count * 2048:
        raise SystemExit("Not enough space for archive and pointers")
    print(json.dumps(dict(files=count, payload=total)), flush=True)
    rng = random.Random(SEED + 2)
    pool = _text_pool()
    start = time.monotonic()
    with (root / "src/fs.tar").open("xb") as tar, (root / "expected").open("x") as hashes:
        for n, (name, size, text) in enumerate(entries, 1):
            info = tarfile.TarInfo(name)
            info.size = size
            tar.write(info.tobuf(format=tarfile.USTAR_FORMAT))
            if text:
                at = rng.randrange(len(pool))
                data = pool[at:at + size]
                if len(data) < size:
                    need = size - len(data)
                    data += (pool * (1 + need // len(pool)))[:need]
            else:
                data = rng.randbytes(size)
            hashes.write(f"{name}\t{size}\t{hashlib.sha256(data).hexdigest()}\n")
            tar.write(data)
            tar.write(bytes(-size % 512))
            if n % 100000 == 0:
                print("built", n, tar.tell(), flush=True)
        tar.write(bytes(1024))
    print(json.dumps(dict(archive=(root / "src/fs.tar").stat().st_size,
                          build_s=round(time.monotonic() - start, 2))), flush=True)


def scan(root, count):
    import deepfetch
    from simstore import SimReader

    reader = SimReader(root, latency=0.020, stream_bps=100e6)
    rng = random.Random(SEED)
    start = time.monotonic()
    total = 0
    with deepfetch.SyncClient(reader) as client, (root / "expected").open() as hashes, (root / "jobs").open("x") as jobs:
        with client.scan("src", "fs.tar") as records:
            for rec, line in zip(records, hashes, strict=True):
                name, size, digest = line.rstrip().split("\t")
                if (rec.path, rec.size) != (name, int(size)):
                    raise ValueError(f"Incorrect record for {name}")
                jobs.write(f"{rng.randrange(1 << 32):08x}\t{digest}\t{records.pointer(rec)}\n")
                total += 1
    if total != count:
        raise ValueError(f"Expected {count} records, got {total}")
    print(json.dumps(dict(records=total, scan_s=round(time.monotonic() - start, 2),
                          gets=reader.gets, bytes=reader.bytes)), flush=True)
    shuffle(root)


def shuffle(root):
    subprocess.run(["sort", "-S", "512M", "-o", root / "shuffled", root / "jobs"],
                   env=dict(os.environ, LC_ALL="C"), check=True)


def image_reader(root, bucket, clock=None):
    if bucket:
        from deepfetch.storage.obstore import ObstoreReader
        from fanout import CountingReader

        return CountingReader(ObstoreReader())
    from simstore import SimReader

    if clock is None:
        return SimReader(root, latency=0, stream_bps=1e12)
    return SimReader(root, clock=clock)


def images(root, work, keys, bucket):
    """Scan independent EWF acquisitions of the same reference tree."""
    import deepfetch

    hashes = {}
    for path in (root / "tree").rglob("*.dat"):
        with path.open("rb") as source:
            hashes[path.relative_to(root / "tree").as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
    if not hashes:
        raise ValueError("Missing reference tree")
    rng = random.Random(SEED)
    layouts = []
    with (work / "jobs").open("x") as jobs:
        for key in keys:
            reader = image_reader(root, bucket)
            left = set(hashes)
            with deepfetch.SyncClient(reader) as scanner:
                for path, record, pointer in scanner.walk(bucket or "src", key, nested=False):
                    name = "/".join(path.split("/")[-3:])
                    if record.kind != "file" or name not in hashes:
                        continue
                    if len(left) == len(hashes):
                        sample = pointer
                    left.remove(name)
                    jobs.write(f"{rng.randrange(1 << 32):08x}\t{hashes[name]}\t{pointer}\n")
                if left:
                    raise ValueError(f"{key} missed {len(left)} files")
                layout = scanner.layout(sample)
                layouts.append(layout)
                print(json.dumps(dict(key=key, files=len(hashes), layout_bytes=len(layout),
                                      segments=sample.series.count if sample.series else len(sample.source))),
                      flush=True)
    shuffle(work)
    return len(hashes) * len(keys), layouts


def worker(send, root, rows, clock, threads, layouts, bucket):
    import deepfetch
    import threading

    queue = iter(rows)
    reader = image_reader(root, bucket, clock)
    started = time.monotonic()
    first = None
    done = 0
    size = 0
    errors = []
    lock = threading.Lock()
    with deepfetch.SyncClient(reader) as client:
        for layout in layouts:
            client.add_layout(layout)

        def fetch():
            nonlocal done, size, first
            while True:
                with lock:
                    row = next(queue, None)
                if row is None:
                    return
                try:
                    _, expected, pointer = row.rstrip().split("\t")
                    data = client.fetch(pointer)
                    if hashlib.sha256(data).hexdigest() != expected:
                        raise ValueError("SHA-256 mismatch")
                    with lock:
                        if first is None:
                            first = time.monotonic() - started
                        done += 1
                        size += len(data)
                    del data
                except Exception as exc:
                    errors.append(str(exc))
        pool = [threading.Thread(target=fetch) for _ in range(threads)]
        for t in pool:
            t.start()
        for t in pool:
            t.join()
    if errors:
        raise ValueError((len(errors), errors[:2]))
    send.send((done, size, reader.gets, reader.heads, first))


def run(root, work, count, workers, threads, layouts=(), bucket=None):
    import multiprocessing
    from simstore import shared_clock

    ctx = multiprocessing.get_context("spawn" if bucket else "fork")
    clock = None if bucket else shared_clock()
    jobs = []
    start = time.monotonic()
    with (work / "shuffled").open() as f:
        for i in range(workers):
            rows = [next(f) for _ in range(len(range(i, count, workers)))]
            recv, send = ctx.Pipe(False)
            proc = ctx.Process(target=worker, args=(send, root, rows, clock, threads, layouts, bucket))
            proc.start()
            send.close()
            jobs.append((proc, recv))
    for proc, _ in jobs:
        proc.join()
        if proc.exitcode:
            raise RuntimeError(proc.exitcode)
    results = [recv.recv() for _, recv in jobs]
    elapsed = time.monotonic() - start
    verified, size, gets, heads = map(sum, list(zip(*results))[:4])
    first = statistics.median(r[4] for r in results)
    if verified != count:
        raise ValueError(f"Expected {count} files, verified {verified}")
    print(json.dumps(dict(workers=workers, threads=threads, verified=verified, payload=size, gets=gets,
                          store="s3" if bucket else "sim", layouts=len(layouts), heads=heads, median_first_s=round(first, 3),
                          wall_s=round(elapsed, 2), files_per_s=round(verified / elapsed, 1))), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--files", type=int, default=FULL_FILES)
    parser.add_argument("--workers", type=int, default=100)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--images", nargs="+", help="E01 keys under src, each holding the reference tree")
    parser.add_argument("--s3-bucket", help="read existing E01 keys from this S3 bucket using AWS_* settings")
    parser.add_argument("--compare", action="store_true", help="also test cold workers without layouts")
    args = parser.parse_args()
    if min(args.workers, args.threads, args.files) < 1 or (not args.images and args.workers > args.files):
        parser.error("use positive counts with at least one file per worker")
    if not args.images and (args.s3_bucket or args.compare):
        parser.error("--s3-bucket and --compare require --images")
    if args.images:
        with tempfile.TemporaryDirectory() as tmp:
            count, layouts = images(args.root, Path(tmp), args.images, args.s3_bucket)
            if args.workers > count:
                parser.error("more workers than image files")
            if args.compare:
                run(args.root, Path(tmp), count, args.workers, args.threads, bucket=args.s3_bucket)
            run(args.root, Path(tmp), count, args.workers, args.threads, layouts, args.s3_bucket)
        raise SystemExit
    (args.root / "src").mkdir(parents=True)
    build(args.root, args.files)
    scan(args.root, args.files)
    run(args.root, args.root, args.files, args.workers, args.threads)
