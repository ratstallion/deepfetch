"""Scan locally, then read with a fresh worker.

python examples/local_jobs.py /data src fs.zip
python examples/local_jobs.py /data src fs.7z --batch
python examples/local_jobs.py /data src disk.E01 --async
"""

import argparse
import asyncio
import hashlib
from contextlib import aclosing, closing

import deepfetch


def show(pointer, size, digest):
    print(deepfetch.MemberPointer.decode(pointer).key(), size, digest.hexdigest())


def run(args):
    files = []
    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as scanner:
        with closing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            for _, record, pointer in records:
                if record.kind == "file":
                    files.append(str(pointer))
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = scanner.layout(files[0])

    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        with closing(worker.stream_many(files)) as results:
            for pointer, chunks in results:
                size, digest = 0, hashlib.sha256()
                for chunk in chunks:
                    digest.update(chunk)
                    size += len(chunk)
                show(pointer, size, digest)


async def run_async(args):
    files = []
    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as scanner:
        async with aclosing(scanner.walk(args.bucket, args.key, nested=False)) as records:
            async for _, record, pointer in records:
                if record.kind == "file":
                    files.append(str(pointer))
                    if not args.batch:
                        break
        if not files:
            raise SystemExit("No files found")
        layout = await scanner.layout(files[0])

    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        async with aclosing(worker.stream_many(files)) as results:
            async for pointer, chunks in results:
                size, digest = 0, hashlib.sha256()
                async for chunk in chunks:
                    digest.update(chunk)
                    size += len(chunk)
                show(pointer, size, digest)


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
