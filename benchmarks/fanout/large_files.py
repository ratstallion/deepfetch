"""Measure verified ZIP64 streams in fresh Linux processes. Run in the fan-out container."""

import argparse
import hashlib
import json
import multiprocessing
import resource
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import deepfetch
from simstore import SimReader, shared_clock

MIB = 1 << 20


def build(path, count, mib):
    hashes = {}
    with zipfile.ZipFile(path, "x") as archive:
        for method, label in [(zipfile.ZIP_STORED, "stored"), (zipfile.ZIP_DEFLATED, "deflate")]:
            for i in range(count):
                name = f"{label}/{i}"
                info = zipfile.ZipInfo(name)
                info.compress_type = method
                digest = hashlib.sha256()
                with archive.open(info, "w", force_zip64=True) as out:
                    for j in range(mib):
                        # Vary every chunk and file so reordering or repeating bytes fails the hash.
                        data = hashlib.shake_128(f"{i}/{j}".encode()).digest(16384) * 64
                        digest.update(data)
                        out.write(data)
                    tail = bytes(i + 1)
                    digest.update(tail)
                    out.write(tail)
                hashes[name] = digest.hexdigest()
    return hashes


def measure(root, label, expected):
    reader = SimReader(root, clock=shared_clock())
    barrier = threading.Barrier(len(expected))
    with deepfetch.SyncClient(reader) as client:
        with client.scan("src", "large.zip") as records:
            pointers = {r.path: records.pointer(r) for r in records if r.path in expected}
        if pointers.keys() != expected.keys():
            raise ValueError("Missing ZIP entries")

        def verify(name):
            digest = hashlib.sha256()
            size = 0
            barrier.wait()
            for chunk in client.stream(pointers[name]):
                if len(chunk) > MIB:
                    raise ValueError("Oversized stream chunk")
                digest.update(chunk)
                size += len(chunk)
            if digest.hexdigest() != expected[name]:
                raise ValueError(f"Incorrect bytes for {name}")
            return size

        gets, before = reader.gets, reader.bytes
        cpu, start = time.process_time(), time.monotonic()
        with ThreadPoolExecutor(len(expected)) as pool:
            total = sum(pool.map(verify, expected))
        elapsed = time.monotonic() - start
        print(json.dumps(dict(method=label, streams=len(expected), verified_bytes=total,
                              wall_s=round(elapsed, 3), cpu_s=round(time.process_time() - cpu, 3),
                              mib_s=round(total / MIB / elapsed, 2), gets=reader.gets - gets,
                              transferred=reader.bytes - before,
                              peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--mib", type=int, default=2048)
    parser.add_argument("--streams", type=int, default=4)
    args = parser.parse_args()
    if args.mib < 1 or args.streams < 1:
        parser.error("use positive sizes and stream counts")
    (args.root / "src").mkdir(parents=True)
    hashes = build(args.root / "src/large.zip", args.streams, args.mib)
    for label in ("stored", "deflate"):
        for count in sorted({1, args.streams}):
            expected = {f"{label}/{i}": hashes[f"{label}/{i}"] for i in range(count)}
            process = multiprocessing.get_context("spawn").Process(target=measure, args=(args.root, label, expected))
            process.start()
            process.join()
            if process.exitcode:
                raise SystemExit(f"{label} with {count} streams failed")
