"""The fan-out benchmark: one source scanned once, every file's pointer dealt to a
pool of worker processes that fetch it. See README.md.

    python fanout.py pointers zip            # scan once, keep the tree's file pointers
    python fanout.py run zip --workers 100   # 100 processes, 8 fetches in flight each
    python fanout.py run 7z --grouped        # fetch_many, one solid block per call
    python fanout.py probe zip               # mount cost and per-fetch breakdown, one fetch at a time
    python fanout.py profile zip             # cProfile of the fetch path, one process

Each worker process holds one SyncClient and runs 8 threads that each fetch one
pointer at a time, as a dramatiq worker process with 8 threads would. A fetch
only fetches: no typing or hashing. Every fetch's length is checked against its
record's size; deepfetch itself checks the CRC.

`run --grouped` groups the pointers by MemberPointer.block (a pointer with no
block is a group of one), shuffles the groups and deals them round-robin. Each
thread takes one group at a time and fetches it with one `fetch_many` call. A
Member's fetch time is then the time since the Member before it in its group
came out, or since the call began.
"""

from __future__ import annotations

import argparse
import cProfile
import importlib.util
import io
import json
import multiprocessing
import os
import pstats
import random
import re
import statistics
import threading
import time
from collections import deque
from pathlib import Path

import deepfetch
from deepfetch.codecs import decode as _decode
from deepfetch.images import ewf as _ewf
from simstore import SimReader, measure, minus, shared_clock, union

ROOT = Path(os.environ.get("FANOUT_DATA", "/data"))
BUCKET = "src"
# name: (key, scan keyword arguments)
FORMATS = {
    "zip": ("fs.zip", {}),
    "tar": ("fs.tar", {}),
    "tar.gz+cp": ("fs.tar.gz", {"checkpoints": "s3://idx/fs.tar.gz.dfci"}),
    # the same object with checkpoints every 1 MiB of tar bytes, not the built-in 4 MiB
    "tar.gz+cp1m": ("fs.tar.gz", {"checkpoints": "s3://idx/fs.tar.gz.1m.dfci", "spacing": 1 << 20}),
    "raw": ("disk.dd", {}),
    "raw-split": ("disk.dd.001", {}),
    "e01-ntfs": ("disk.E01", {}),
    "e01-ntfs-97seg": ("seg/disk.E01", {}),  # the same disk in 97 segments of 30 MiB, as many as at full scale
    "apfs": ("fs.apfs", {}),
    "7z": ("fs.7z", {}),
    "tar.xz": ("fs.tar.xz", {}),
    "tar.bz2": ("fs.tar.bz2", {}),
    "tar.gz": ("fs.tar.gz", {}),
    # decoder-heavy: every fetch runs one of deepfetch's own decoders
    "ntfs-lznt1": ("fs-lznt1.ntfs", {}),
    "ntfs-wof": ("fs-wof.ntfs", {}),
    "apfs-lzfse": ("fs-lzfse.apfs", {}),
    "ext4": ("fs.ext4", {}),
}
TREE_FILE = re.compile(r"(^|/)d\d{3,}/s\d{2}/f\d{7}_[0-9a-f]{8}\.dat$")
RUSTFS = dict(endpoint=os.environ.get("FANOUT_S3", "http://df-rustfs:9000"), access_key_id="deepfetch",
              secret_access_key="deepfetch-secret", region="us-east-1", virtual_hosted_style_request=False,
              client_options={"allow_http": True})
RUSTFS_BUCKET = "fanout"


# Storage


class CountingReader:
    """Counts the GETs, HEADs and bytes of a real store's reader."""

    def __init__(self, inner) -> None:
        self.inner = inner
        self.heads = self.gets = self.bytes = 0
        self.cpu = 0.0

    def __getattr__(self, name):
        return getattr(self.inner, name)

    async def head(self, bucket, key, version_id=None):
        self.heads += 1
        return await self.inner.head(bucket, key, version_id)

    async def read_range(self, obj, start, end):
        self.gets += 1
        async for chunk in self.inner.read_range(obj, start, end):
            self.bytes += len(chunk)
            yield chunk


def make_reader(args, clock=None, trace=None):
    if args.store == "rustfs":
        from deepfetch.storage.obstore import ObstoreReader

        return CountingReader(ObstoreReader(**RUSTFS))
    return SimReader(ROOT, latency=args.latency, stream_bps=args.stream_mbps * 1e6,
                     total_bps=args.total_gbps * 1e9, clock=clock, trace=trace)


def bucket_of(args) -> str:
    return RUSTFS_BUCKET if args.store == "rustfs" else BUCKET


def pointer_file(args) -> Path:
    suffix = ".rustfs" if args.store == "rustfs" else ""
    return ROOT / "ptr" / f"{args.format}{suffix}.tsv"


def load_pointers(args) -> list[tuple[int, str]]:
    rows = []
    with open(pointer_file(args)) as f:
        for line in f:
            size, ptr = line.rstrip("\n").split("\t")
            rows.append((int(size), ptr))
    random.Random(args.seed).shuffle(rows)
    return rows[: args.limit] if args.limit else rows


LOADS = {"tables": 0}


def tune(args) -> None:
    """Apply cache settings that stand in for a full-size source (see README), and
    count E01 chunk table loads."""
    if getattr(args, "ewf_tables", None):
        _ewf.EwfContainer.__init__.__kwdefaults__["tables"] = args.ewf_tables
    load_table = _ewf.load_table

    async def counted(*a, **k):
        LOADS["tables"] += 1
        return await load_table(*a, **k)

    _ewf.load_table = counted


# Timers on the decode seams, for the breakdown


TIMES = {"decode": 0.0, "crc": 0.0}
_tlock = threading.Lock()


def instrument() -> None:
    """Time every stream decoder call, every EWF chunk decode and every CRC-32."""

    def timed(name, fn):
        def wrapper(*a, **k):
            t = time.perf_counter()
            ok = False
            try:
                return fn(*a, **k)
            finally:
                dt = time.perf_counter() - t
                with _tlock:
                    TIMES[name] += dt
        return wrapper

    _decode.CheckedDecoder._decompress = timed("decode", _decode.CheckedDecoder._decompress)
    _decode._crc32 = timed("crc", _decode._crc32)
    _ewf.decode_chunk = timed("decode", _ewf.decode_chunk)


# Commands


def cmd_pointers(args) -> None:
    key, kwargs = FORMATS[args.format]
    kwargs = dict(kwargs)
    if "spacing" in kwargs:
        from deepfetch.codecs import checkpoint

        checkpoint.SPACING = kwargs.pop("spacing")
    out = pointer_file(args)
    out.parent.mkdir(parents=True, exist_ok=True)
    args.latency = 0.0
    reader = make_reader(args)
    t0 = time.monotonic()
    rows = []
    with deepfetch.SyncClient(reader) as client:
        if args.store == "rustfs" and "checkpoints" in kwargs:
            kwargs = {"checkpoints": f"s3://{RUSTFS_BUCKET}-idx/{kwargs['checkpoints'].rpartition('/')[2]}"}
        if kwargs:
            with client.scan(bucket_of(args), key, **kwargs) as scan:
                for record in scan:
                    if record.kind == "file" and TREE_FILE.search(record.path):
                        rows.append((record.size, str(scan.pointer(record))))
        else:
            for path, record, pointer in client.walk(bucket_of(args), key, nested=False):
                if record.kind == "file" and TREE_FILE.search(path):
                    rows.append((record.size, str(pointer)))
        facts = {}
        for container in client.client._mounted.values():
            if isinstance(container, _ewf.EwfContainer) and container._facts is not None:
                facts = {"tables": len(container._facts.tables), "chunks": container._facts.chunk_count}
    seconds = time.monotonic() - t0
    out.write_text("".join(f"{s}\t{p}\n" for s, p in rows))
    info = {"format": args.format, "files": len(rows), "bytes": sum(s for s, _ in rows),
            "scan_seconds_no_latency": round(seconds, 1), "gets": reader.gets, "heads": reader.heads,
            "pointer_bytes_mean": round(statistics.mean(len(p) for _, p in rows)), **facts}
    out.with_suffix(".json").write_text(json.dumps(info))
    print(json.dumps(info))


def group_rows(args, rows: list[tuple[int, str]]) -> list[list[tuple[int, str]]]:
    """Rows grouped by MemberPointer.block, a row with no block alone, in a seeded shuffle."""
    groups: dict = {}
    for size, ptr in rows:
        block = deepfetch.MemberPointer.decode(ptr).block
        groups.setdefault(block if block is not None else ptr, []).append((size, ptr))
    out = list(groups.values())
    random.Random(args.seed).shuffle(out)
    return out


def _worker(n, args, rows, clock, barrier, results) -> None:
    tune(args)
    reader = make_reader(args, clock)
    client = deepfetch.SyncClient(reader, discard_limit=args.discard_limit)
    queue = deque(rows)
    lock = threading.Lock()
    done: list[tuple[float, float, bool]] = []  # (finished at, seconds, succeeded)
    errors: dict[str, int] = {}
    got = 0

    def failed(name: str) -> None:
        with lock:
            errors[name] = errors.get(name, 0) + 1

    def run_groups() -> None:
        nonlocal got
        while True:
            with lock:
                if not queue:
                    return
                group = queue.popleft()
            sizes = dict((ptr, size) for size, ptr in group)
            left = len(group)
            t = time.perf_counter()
            try:
                for ptr, data in client.fetch_many([ptr for _, ptr in group]):
                    left -= 1
                    ok = False
                    if isinstance(data, Exception):
                        failed(type(data).__name__)
                    elif len(data) != sizes[ptr]:
                        failed("AssertionError")
                    else:
                        with lock:
                            got += len(data)
                        ok = True
                    now = time.perf_counter()
                    done.append((time.monotonic(), now - t, ok))
                    t = now
            except Exception as e:  # a storage error ends the call: count each Member it did not return
                for _ in range(left):
                    failed(type(e).__name__)
                    done.append((time.monotonic(), time.perf_counter() - t, False))

    def run() -> None:
        nonlocal got
        while True:
            with lock:
                if not queue:
                    return
                size, ptr = queue.popleft()
            t = time.perf_counter()
            ok = False
            try:
                data = client.fetch(ptr)
                if len(data) != size:
                    raise AssertionError(f"fetched {len(data)} bytes, expected {size}")
                with lock:
                    got += len(data)
                ok = True
            except Exception as e:  # counted and reported: the benchmark measures what each format does
                with lock:
                    errors[type(e).__name__] = errors.get(type(e).__name__, 0) + 1
            done.append((time.monotonic(), time.perf_counter() - t, ok))

    barrier.wait()
    started = time.monotonic()
    cpu0 = time.process_time()
    threads = [threading.Thread(target=run_groups if args.grouped else run) for _ in range(args.threads)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    cpu = time.process_time() - cpu0
    client.close()
    results.put({"n": n, "started": started, "done": done, "errors": errors, "bytes_out": got, "cpu": cpu, "gets": reader.gets,
                 "table_loads": LOADS["tables"],
                 "heads": reader.heads, "bytes_in": reader.bytes, "store_cpu": reader.cpu})


def cmd_run(args) -> None:
    rows = load_pointers(args)
    ctx = multiprocessing.get_context("fork")
    clock = shared_clock()
    barrier = ctx.Barrier(args.workers + 1)
    results = ctx.Queue()
    deal = group_rows(args, rows) if args.grouped else rows
    shares = [deal[i :: args.workers] for i in range(args.workers)]
    procs = [ctx.Process(target=_worker, args=(i, args, shares[i], clock, barrier, results))
             for i in range(args.workers)]
    for p in procs:
        p.start()
    barrier.wait()
    out = [results.get() for _ in procs]
    for p in procs:
        p.join()
    t0 = min(r["started"] for r in out)  # the first worker to leave the barrier
    done = sorted(d for r in out for d in r["done"])
    ends = [d[0] for d in done if d[2]]  # successful fetches only: a fast failure is not throughput
    secs = [d[1] for d in done]
    wall = done[-1][0] - t0
    lo, hi = (ends[len(ends) // 10], ends[len(ends) * 9 // 10]) if ends else (0, 0)
    files = len(done)
    errors: dict[str, int] = {}
    for r in out:
        for k, v in r["errors"].items():
            errors[k] = errors.get(k, 0) + v
    ok = files - sum(errors.values())
    firsts = [min(d[0] for d in r["done"]) - t0 for r in out if r["done"]]
    assert min(firsts) >= 0, "a fetch finished before the first worker started: the clocks disagree"
    cpu = sum(r["cpu"] for r in out)
    q = statistics.quantiles(secs, n=100)
    res = {
        "format": args.format, "store": args.store, "workers": args.workers, "threads": args.threads,
        "latency_ms": args.latency * 1000, "stream_mbps": args.stream_mbps, "total_gbps": args.total_gbps,
        "discard_limit": args.discard_limit, "ewf_tables": args.ewf_tables, "seed": args.seed, "limit": args.limit,
        "grouped": args.grouped, "files": files, "ok": ok, "errors": errors, "wall_s": round(wall, 2),
        "files_per_s": round(ok / wall, 1),
        "files_per_s_mid80": round((len(ends) * 8 // 10) / (hi - lo), 1) if hi > lo else None,
        "fetch_ms": {"mean": round(statistics.mean(secs) * 1e3, 1), "p50": round(q[49] * 1e3, 1),
                     "p90": round(q[89] * 1e3, 1), "p99": round(q[98] * 1e3, 1), "max": round(max(secs) * 1e3, 1)},
        "gets_per_file": round(sum(r["gets"] for r in out) / files, 3),
        "table_loads_per_file": round(sum(r["table_loads"] for r in out) / files, 3),
        "heads": sum(r["heads"] for r in out),
        "bytes_in_per_file": round(sum(r["bytes_in"] for r in out) / files),
        "bytes_out_per_file": round(sum(r["bytes_out"] for r in out) / max(ok, 1)),
        "cpu_ms_per_file": round(cpu / files * 1e3, 3),
        "store_cpu_ms_per_file": round(sum(r["store_cpu"] for r in out) / files * 1e3, 3),
        "cpu_cores_busy": round(cpu / wall, 1),
        "first_fetch_s": {"mean": round(statistics.mean(firsts), 3), "max": round(max(firsts), 3)},
    }
    save(args, "run", res)


def _fetch_traced(client, reader, ptr: str) -> dict:
    reader.trace.clear()
    g, h, b, sc = reader.gets, reader.heads, reader.bytes, reader.cpu
    TIMES["decode"] = TIMES["crc"] = 0.0
    t, c = time.monotonic(), time.process_time()
    client.fetch(ptr)
    wall, cpu = time.monotonic() - t, time.process_time() - c
    lat = [(s, e) for k, s, e in reader.trace if k == "latency"]
    xfer = [(s, e) for k, s, e in reader.trace if k == "transfer"]
    return {"wall": wall, "cpu": cpu, "gets": reader.gets - g, "heads": reader.heads - h,
            "bytes": reader.bytes - b, "latency": measure(union(lat)), "transfer": minus(xfer, lat),
            "decode": TIMES["decode"], "crc": TIMES["crc"], "store_cpu": reader.cpu - sc}


def _mean(rows: list[dict], key: str) -> float:
    return statistics.mean(r[key] for r in rows)


def cmd_probe(args) -> None:
    """One process, one fetch at a time. Cold: a new client's first fetch, then a
    second fetch on the same client. Warm: per-fetch breakdown after a warm-up."""
    tune(args)
    instrument()
    rows = load_pointers(args)
    cold, second = [], []
    for k in range(args.cold):
        reader = make_reader(args, trace=[])
        with deepfetch.SyncClient(reader, discard_limit=args.discard_limit) as client:
            cold.append(_fetch_traced(client, reader, rows[2 * k][1]))
            second.append(_fetch_traced(client, reader, rows[2 * k + 1][1]))
    reader = make_reader(args, trace=[])
    warm = []
    with deepfetch.SyncClient(reader, discard_limit=args.discard_limit) as client:
        sample = rows[2 * args.cold :]
        for _, ptr in sample[: args.warmup]:
            client.fetch(ptr)
        for size, ptr in sample[args.warmup : args.warmup + args.n]:
            warm.append({"size": size, **_fetch_traced(client, reader, ptr)})

    def summary(rs: list[dict]) -> dict:
        ms = lambda k: round(_mean(rs, k) * 1e3, 2)  # noqa: E731
        return {"fetches": len(rs), "wall_ms": ms("wall"), "latency_ms": ms("latency"),
                "transfer_ms": ms("transfer"), "cpu_ms": ms("cpu"), "decode_ms": ms("decode"),
                "crc_ms": ms("crc"), "store_cpu_ms": ms("store_cpu"),
                "python_ms": round((_mean(rs, "cpu") - _mean(rs, "decode") - _mean(rs, "crc")
                                    - _mean(rs, "store_cpu")) * 1e3, 2),
                "gets": round(_mean(rs, "gets"), 2), "heads": round(_mean(rs, "heads"), 2),
                "bytes_in": round(_mean(rs, "bytes"))}

    bands = {"under 64 KiB": (0, 64 << 10), "64 KiB to 1 MiB": (64 << 10, 1 << 20), "1 MiB and up": (1 << 20, 1 << 62)}
    res = {"format": args.format, "store": args.store, "latency_ms": args.latency * 1000,
           "ewf_tables": args.ewf_tables,
           "cold_first_fetch": summary(cold), "second_fetch": summary(second), "warm": summary(warm),
           "warm_by_size": {name: summary([r for r in warm if lo <= r["size"] < hi])
                            for name, (lo, hi) in bands.items() if any(lo <= r["size"] < hi for r in warm)}}
    save(args, "probe", res)


def cmd_profile(args) -> None:
    """cProfile of one process fetching with 8 in flight on the async Client, so the
    profiler sees the event loop. Prints the functions with the most own time."""
    import asyncio

    tune(args)
    rows = load_pointers(args)

    async def main() -> None:
        reader = make_reader(args)
        async with deepfetch.Client(reader, discard_limit=args.discard_limit) as client:
            sem = asyncio.Semaphore(args.threads)

            async def one(ptr: str) -> None:
                async with sem:
                    await client.fetch(ptr)

            await asyncio.gather(*(one(p) for _, p in rows[: args.warmup]))
            prof.enable()
            await asyncio.gather(*(one(p) for _, p in rows[args.warmup : args.warmup + args.n]))
            prof.disable()

    prof = cProfile.Profile()
    asyncio.run(main())
    s = io.StringIO()
    stats = pstats.Stats(prof, stream=s)
    stats.sort_stats("tottime").print_stats(args.top)
    stats.sort_stats("cumulative").print_stats(args.top)
    path = ROOT / "results" / f"profile-{args.format}-{args.store}.txt"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(s.getvalue())
    print(s.getvalue())


def cmd_upload(args) -> None:
    """Copy every source to RustFS, in bucket `fanout`; checkpoint indexes go to `fanout-idx`."""
    import boto3
    from boto3.s3.transfer import TransferConfig

    s3 = boto3.client("s3", endpoint_url=RUSTFS["endpoint"], aws_access_key_id=RUSTFS["access_key_id"],
                      aws_secret_access_key=RUSTFS["secret_access_key"], region_name=RUSTFS["region"])
    for bucket in (RUSTFS_BUCKET, f"{RUSTFS_BUCKET}-idx"):
        try:
            s3.create_bucket(Bucket=bucket)
        except s3.exceptions.BucketAlreadyOwnedByYou:
            pass
    config = TransferConfig(multipart_chunksize=64 << 20, max_concurrency=16)
    for p in sorted(p for p in (ROOT / BUCKET).iterdir() if p.is_file()):
        s3.upload_file(str(p), RUSTFS_BUCKET, p.name, Config=config)
        print("uploaded", p.name, flush=True)


def save(args, kind: str, res: dict) -> None:
    path = ROOT / "results" / f"{kind}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    res["at"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    res["label"] = args.label
    res["extras"] = [m for m in ("pyfwnt", "lzfse", "google_crc32c") if importlib.util.find_spec(m)]
    with open(path, "a") as f:
        f.write(json.dumps(res) + "\n")
    print(json.dumps(res, indent=1))


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=("pointers", "run", "probe", "profile", "upload"))
    ap.add_argument("format", choices=tuple(FORMATS), nargs="?", default="zip")
    ap.add_argument("--store", choices=("sim", "rustfs"), default="sim")
    ap.add_argument("--workers", type=int, default=100)
    ap.add_argument("--threads", type=int, default=8, help="fetches in flight per worker process")
    ap.add_argument("--latency", type=float, default=0.020, help="seconds per request (sim)")
    ap.add_argument("--stream-mbps", type=float, default=100, help="MB/s per GET (sim)")
    ap.add_argument("--total-gbps", type=float, default=1.5, help="GB/s across every process (sim)")
    ap.add_argument("--limit", type=int, default=0, help="fetch only this many pointers")
    ap.add_argument("--discard-limit", type=lambda v: None if v == "none" else int(v), default=64 << 20)
    ap.add_argument("--ewf-tables", type=int, default=0, help="chunk tables an E01 mount caches (default 64)")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--grouped", action="store_true", help="run: one fetch_many call per solid block")
    ap.add_argument("--cold", type=int, default=10, help="probe: cold clients")
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--n", type=int, default=300, help="probe and profile: fetches measured")
    ap.add_argument("--top", type=int, default=40)
    ap.add_argument("--label", default="", help="a note saved with the results")
    args = ap.parse_args()
    {"pointers": cmd_pointers, "run": cmd_run, "probe": cmd_probe, "profile": cmd_profile,
     "upload": cmd_upload}[args.command](args)


if __name__ == "__main__":
    main()
