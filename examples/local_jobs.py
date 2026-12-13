"""Try a scan and a fresh worker locally.

python examples/local_jobs.py /data src fs.zip
python examples/local_jobs.py /data src fs.7z --batch
python examples/local_jobs.py /data src disk.E01 --async
"""

import argparse
import asyncio
import hashlib
from contextlib import aclosing, closing

import deepfetch


# An example worker policy. Choose the cutoff for your memory budget.
STREAM_AT = 16 << 20


def jobs(files, batch):
    """Queue a pointer for streaming or a list for a batch. Never split a solid block."""
    if not batch:
        yield str(files[0][0])
        return
    blocks = {}
    nearby = []
    for pointer, size in files:
        block = pointer.block
        if block is not None:
            blocks.setdefault(block, []).append(str(pointer))
        elif size is None or size >= STREAM_AT:
            if nearby:
                yield nearby
                nearby = []
            yield str(pointer)
        else:
            nearby.append(str(pointer))
            if len(nearby) == 64:
                yield nearby
                nearby = []
    if nearby:
        yield nearby
    yield from blocks.values()


def show(pointer, size, digest):
    print(deepfetch.MemberPointer.decode(pointer).key(), size, digest.hexdigest())


def show_result(pointer, result):
    if isinstance(result, deepfetch.DeepfetchError):
        raise result
    show(pointer, len(result), hashlib.sha256(result))


def run(args):
    files = []
    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as scanner:
        with closing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            for _, record, pointer in records:
                if record.kind == "file":
                    files.append((pointer, record.size))
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = scanner.layout(files[0][0])

    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        for job in jobs(files, args.batch):
            if isinstance(job, str):
                size, digest = 0, hashlib.sha256()
                with closing(worker.stream(job)) as chunks:
                    for chunk in chunks:
                        digest.update(chunk)
                        size += len(chunk)
                show(job, size, digest)
            else:
                for pointer, result in worker.fetch_many(job):
                    show_result(pointer, result)


async def run_async(args):
    files = []
    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as scanner:
        async with aclosing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            async for _, record, pointer in records:
                if record.kind == "file":
                    files.append((pointer, record.size))
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = await scanner.layout(files[0][0])

    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        for job in jobs(files, args.batch):
            if isinstance(job, str):
                size, digest = 0, hashlib.sha256()
                async with aclosing(worker.stream(job)) as chunks:
                    async for chunk in chunks:
                        digest.update(chunk)
                        size += len(chunk)
                show(job, size, digest)
            else:
                async for pointer, result in worker.fetch_many(job):
                    show_result(pointer, result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root")
    parser.add_argument("bucket")
    parser.add_argument("key")
    parser.add_argument("--batch", action="store_true", help="fetch all files instead of the first")
    parser.add_argument("--async", action="store_true", dest="asynchronous")
    args = parser.parse_args()
    if args.asynchronous:
        asyncio.run(run_async(args))
    else:
        run(args)
