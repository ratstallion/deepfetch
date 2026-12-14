"""List locally, then read with a fresh worker.

python examples/local_jobs.py /data src fs.zip
python examples/local_jobs.py /data src fs.7z --batch
python examples/local_jobs.py /data src disk.E01 --async
"""

import argparse
import asyncio
import hashlib
from contextlib import aclosing, closing
from itertools import islice

import deepfetch


class Digest:
    """A binary writer that hashes what write_many gives it, for one file."""

    def __init__(self, file: deepfetch.File):
        self.file, self.size, self.digest = file, 0, hashlib.sha256()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        if exc[0] is None:
            print(self.file.key, self.size, self.digest.hexdigest())

    def write(self, chunk: bytes) -> int:
        self.digest.update(chunk)
        self.size += len(chunk)
        return len(chunk)


def run(args):
    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as scanner:
        with closing(scanner.files(args.bucket, args.key)) as listing:
            files = list(islice(listing, None if args.batch else 1))
        if not files:
            raise SystemExit("No files found")
        layout = scanner.layout(files[0])

    with deepfetch.SyncClient(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        worker.write_many(files, Digest)


async def run_async(args):
    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as scanner:
        async with aclosing(scanner.files(args.bucket, args.key)) as listing:
            files = []
            async for file in listing:
                files.append(file)
                if not args.batch:
                    break
        if not files:
            raise SystemExit("No files found")
        layout = await scanner.layout(files[0])

    async with deepfetch.Client(deepfetch.LocalReader(args.root)) as worker:
        if layout is not None:
            worker.add_layout(layout)
        await worker.write_many(files, Digest)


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
