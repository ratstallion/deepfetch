"""The deepfetch command line. Run `deepfetch --help`.

S3 endpoint and credentials come from the standard AWS_* environment variables.
`--local ROOT` reads ROOT/bucket/key from disk instead.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from .client import Client, parse_s3_url
from .errors import DeepfetchError
from .models import MemberPointer


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Paths are Unicode; a Windows console or pipe would otherwise use its code page.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        return args.run(args) or 0
    except (DeepfetchError, ValueError, OSError) as e:  # OSError: a missing object, a denied request
        print(f"deepfetch: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    except BrokenPipeError:
        return 0


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="deepfetch", description=__doc__.splitlines()[0])
    p.add_argument("--local", metavar="ROOT", help="read ROOT/bucket/key from disk instead of S3")
    sub = p.add_subparsers(required=True, metavar="command")

    m = sub.add_parser("manifest", help="write the Manifest of s3://bucket/key or of a Member's pointer, "
                       "or 'manifest pointers PATH'")
    m.add_argument("target", help="s3://bucket/key, a dfp1. pointer to a Member that is an Archive, or the word 'pointers'")
    m.add_argument("path", nargs="*", help="with 'pointers': a Manifest file, or - for stdin. "
                   "Otherwise more s3:// keys: the Parts of a split Archive, in order")
    m.add_argument("-o", "--output", default="-", help="a path, s3://bucket/key, or - for stdout (default)")
    m.add_argument("--gzip", action="store_true", help="gzip the output")
    m.set_defaults(run=_manifest)

    ls = sub.add_parser("ls", help="list every file of s3://bucket/key and of the Archives and Filesystems "
                        "inside it: path, kind, size and pointer, tab-separated")
    ls.add_argument("target", help="s3://bucket/key")
    ls.add_argument("--flat", action="store_true", help="do not look inside files, only inside partitions")
    ls.add_argument("--deleted", action="store_true", help="also list deleted NTFS and FAT files, marked deleted")
    ls.add_argument("--snapshots", action="store_true",
                    help="also list each NTFS volume's Volume Shadow Copy snapshots and their files")
    ls.set_defaults(run=_ls)

    f = sub.add_parser("fetch", help="fetch one Member's bytes from a pointer")
    f.add_argument("pointer")
    f.add_argument("-o", "--output", default="-", help="a path, or - for stdout (default)")
    f.add_argument("--raw", action="store_true", help="stored bytes, not decoded")
    f.add_argument("--first", type=int, metavar="N", help="only the first N bytes")
    f.set_defaults(run=_fetch)

    pt = sub.add_parser("pointer", help="inspect a pointer string")
    pt.add_argument("action", choices=["decode", "key"])
    pt.add_argument("pointer")
    pt.set_defaults(run=_pointer)

    c = sub.add_parser("check-store", help="check that an endpoint supports the calls deepfetch uses")
    c.add_argument("target", help="s3://bucket/prefix to write a test object under")
    c.set_defaults(run=_check_store)
    return p


def _client(args) -> Client:
    if args.local:
        from .storage.local import LocalReader

        return Client(LocalReader(args.local))
    return Client()


def _manifest(args) -> int:
    if args.target == "pointers":
        from .manifest import read_manifest_sync
        from .models import pointer_for

        if len(args.path) > 1:
            raise ValueError("manifest pointers takes one Manifest file")
        path = args.path[0] if args.path else "-"
        src = sys.stdin.buffer if path == "-" else open(path, "rb")
        with src:
            header, records = read_manifest_sync(src)
            for record in records:
                print(pointer_for(header, record))
        return 0

    if args.target.startswith("dfp1."):
        async def run_member() -> int:
            async with _client(args) as client:
                return await _write(client, await client.scan_member(args.target), args)

        print(f"{asyncio.run(run_member())} records", file=sys.stderr)
        return 0

    targets = [parse_s3_url(t) for t in (args.target, *args.path)]
    bucket = targets[0][0]
    if any(b != bucket for b, _ in targets):
        raise ValueError("every Part of a split Archive must be in one bucket")
    key = targets[0][1] if len(targets) == 1 else [k for _, k in targets]

    async def run() -> int:
        async with _client(args) as client:
            return await _write(client, await client.scan(bucket, key), args)

    count = asyncio.run(run())
    print(f"{count} records", file=sys.stderr)
    return 0


def _ls(args) -> int:
    bucket, key = parse_s3_url(args.target)

    async def run() -> None:
        async with _client(args) as client:
            async for path, record, pointer in client.walk(bucket, key, nested=not args.flat,
                                                           deleted=args.deleted, snapshots=args.snapshots):
                size = "" if record.size is None else record.size
                kind = f"deleted {record.kind}" if getattr(record, "deleted", False) else record.kind
                print(f"{path}\t{kind}\t{size}\t{pointer}")

    asyncio.run(run())
    return 0


async def _write(client, scan, args) -> int:
    out = sys.stdout.buffer if args.output == "-" else args.output
    return await client.write_manifest(scan, out, gzip=args.gzip)


def _fetch(args) -> int:
    async def run() -> None:
        async with _client(args) as client:
            out = sys.stdout.buffer if args.output == "-" else open(args.output, "wb")
            try:
                if args.first is not None:
                    out.write(await client.fetch(args.pointer, first=args.first, raw=args.raw))
                else:
                    async for chunk in client.stream(args.pointer, raw=args.raw):
                        out.write(chunk)
            finally:
                if out is not sys.stdout.buffer:
                    out.close()

    asyncio.run(run())
    return 0


def _pointer(args) -> int:
    pointer = MemberPointer.decode(args.pointer)
    if args.action == "key":
        print(pointer.key())
    else:
        print(json.dumps(json.loads(pointer.to_json()), indent=2, ensure_ascii=False))
    return 0


def _check_store(args) -> int:
    from .storage.check import check_store

    if not args.target.startswith("s3://") or len(args.target) == 5:
        raise ValueError(f"expected s3://bucket/prefix, got {args.target!r}")
    bucket, _, prefix = args.target[5:].partition("/")

    async def run():
        async with _client(args) as client:
            if client.writer is None:
                raise ValueError("this reader cannot upload, so check-store cannot run")
            return await check_store(client.reader, client.writer, bucket, prefix)

    results = asyncio.run(run())
    for r in results:
        print(f"{'PASS' if r.ok else 'FAIL'}  {r.name}  {r.detail}")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
