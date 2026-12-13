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


def jobs(files):
    """Queue one job per solid block. Keep nearby independent files together."""
    blocks = {}
    nearby = []
    for pointer in files:
        if pointer.block is None:
            nearby.append(str(pointer))
            if len(nearby) == 64:
                yield nearby
                nearby = []
        else:
            blocks.setdefault(pointer.block, []).append(str(pointer))
    if nearby:
        yield nearby
    yield from blocks.values()


def show(pointer, result):
    name = deepfetch.MemberPointer.decode(pointer).key()
    if isinstance(result, deepfetch.DeepfetchError):
        raise result
    print(name, len(result), hashlib.sha256(result).hexdigest())


def run(args):
    files = []
    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as scanner:
        with closing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            for _, record, pointer in records:
                if record.kind == "file":
                    files.append(pointer)
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = scanner.layout(files[0])

    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        if not args.batch:
            pointer = str(files[0])
            show(pointer, worker.fetch(pointer))
            return
        for job in jobs(files):
            for pointer, result in worker.fetch_many(job):
                show(pointer, result)


async def run_async(args):
    files = []
    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as scanner:
        async with aclosing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            async for _, record, pointer in records:
                if record.kind == "file":
                    files.append(pointer)
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = await scanner.layout(files[0])

    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        if not args.batch:
            pointer = str(files[0])
            show(pointer, await worker.fetch(pointer))
            return
        for job in jobs(files):
            async for pointer, result in worker.fetch_many(job):
                show(pointer, result)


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
