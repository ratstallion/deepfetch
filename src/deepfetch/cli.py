"""deepfetch: list and fetch single files inside archives and disk images in S3.

S3 endpoint and credentials come from the standard AWS_* environment variables.
`--local ROOT` reads ROOT/bucket/key from disk instead. `--password` and `--key`
open encrypted archives and BitLocker volumes; DEEPFETCH_PASSWORD stands in for
`--password` and keeps the password out of the shell history. The three options
work before or after the ls, manifest, fetch, fetch-many and check-store commands.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from contextlib import aclosing, contextmanager, nullcontext
from tempfile import TemporaryDirectory

from .destination import direct_output, write_all
from .images.bde import VolumeKey
from .client import Client, parse_s3_url
from .errors import DeepfetchError, InvalidPointer, ObjectChanged, ShortRead
from .models import MemberPointer


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    # Paths are Unicode; a Windows console or pipe would otherwise use its code page.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        return args.run(args) or 0
    except BrokenPipeError:
        return 0
    except (DeepfetchError, ValueError, OSError, *_storage_errors()) as e:  # OSError: a missing object
        print(f"deepfetch: {type(e).__name__}: {e}", file=sys.stderr)
        return 1


def _storage_errors() -> tuple[type[BaseException], ...]:
    """obstore's own errors (denied, network), which are not OSError."""
    try:
        from obstore.exceptions import BaseError
    except ImportError:
        return ()
    return (BaseError,)


def _common(key_dest: str) -> argparse.ArgumentParser:
    """The options every reading command takes, before or after its name. Defaults
    are SUPPRESS, so a subcommand does not overwrite a value given before it. The
    --key lists get separate dests because a subcommand's list replaces the
    top-level one; _secrets joins them."""
    common = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    common.add_argument("--local", metavar="ROOT", help="read ROOT/bucket/key from disk instead of S3")
    common.add_argument("--password", help="password of an encrypted zip or 7z (or set DEEPFETCH_PASSWORD)")
    common.add_argument("--key", action="append", dest=key_dest, metavar="KIND:VALUE",
                        help="a BitLocker key, repeatable: recovery:DIGITS, password:TEXT, "
                             "startup-key:FILE.BEK or fvek:HEX")
    return common


def _parser() -> argparse.ArgumentParser:
    common = _common("key")
    p = argparse.ArgumentParser(prog="deepfetch", description=__doc__.splitlines()[0], parents=[_common("key_first")])
    sub = p.add_subparsers(required=True, metavar="command")

    doctor = sub.add_parser("doctor", help="check optional codecs and native acceleration offline")
    doctor.add_argument("--strict", action="store_true", help="fail if any optional decoder is unavailable")
    doctor.set_defaults(run=_doctor)

    m = sub.add_parser("manifest", parents=[common], help="write the Manifest of s3://bucket/key or of a Member's pointer, "
                       "or 'manifest pointers PATH'")
    m.add_argument("target", help="s3://bucket/key, a dfp1. pointer to a Member that is an Archive, or the word 'pointers'")
    m.add_argument("path", nargs="*", help="with 'pointers': a Manifest file, or - for stdin. "
                   "Otherwise more s3:// keys: the Parts of a split Archive, in order")
    m.add_argument("-o", "--output", default="-", help="a path, s3://bucket/key, or - for stdout (default)")
    m.add_argument("--gzip", action="store_true", help="gzip the output")
    m.set_defaults(run=_manifest)

    ls = sub.add_parser("ls", parents=[common], help="list every file of s3://bucket/key and of the Archives and Filesystems "
                        "inside it: path, kind, size and pointer, tab-separated")
    ls.add_argument("target", help="s3://bucket/key")
    ls.add_argument("--flat", action="store_true", help="do not look inside files, only inside partitions")
    ls.add_argument("--deleted", action="store_true", help="also list deleted NTFS and FAT files, marked deleted")
    ls.add_argument("--snapshots", action="store_true",
                    help="also list the snapshots of each NTFS and APFS volume, and their files")
    ls.set_defaults(run=_ls)

    f = sub.add_parser("fetch", parents=[common], help="fetch one Member's bytes from a pointer")
    f.add_argument("pointer")
    f.add_argument("-o", "--output", default="-", help="a path, or - for stdout (default)")
    f.add_argument("--raw", action="store_true", help="stored bytes, not decoded")
    f.add_argument("--first", type=int, metavar="N", help="only the first N bytes")
    f.set_defaults(run=_fetch)

    fm = sub.add_parser("fetch-many", parents=[common], help="fetch many Members from pointers, one per line, "
                        "decoding each solid block once")
    fm.add_argument("pointers", nargs="?", default="-", help="a file of pointers, or - for stdin (default)")
    fm.add_argument("-o", "--output", required=True, metavar="DIR",
                    help="the directory to write each Member to, named by its Member key")
    fm.set_defaults(run=_fetch_many)

    pt = sub.add_parser("pointer", help="inspect a pointer string")
    pt.add_argument("action", choices=["decode", "key"])
    pt.add_argument("pointer")
    pt.set_defaults(run=_pointer)

    c = sub.add_parser("check-store", parents=[common], help="check that an endpoint supports the calls deepfetch uses")
    c.add_argument("target", help="s3://bucket/prefix to write a test object under")
    c.set_defaults(run=_check_store)
    return p


def _doctor(args) -> int:
    import platform

    from . import __version__
    from .codecs import decode, native

    print(f"deepfetch {__version__} | Python {platform.python_version()} | {platform.system()} {platform.machine()}")
    checks = decode.extra_probes()
    checks.update(ntfs=native.fwnt, lzfse=native.has_lzfse)
    missing = []
    for extra, probe in sorted(checks.items()):
        try:
            available = bool(probe())
        except (ImportError, OSError, AttributeError) as exc:
            available = False
            print(f"{extra}: {exc}", file=sys.stderr)
        if not available:
            missing.append(extra)
        fallback = "Python fallback" if extra in ("ntfs", "lzfse") else "unavailable"
        print(f"{extra}: {'available' if available else fallback}")
    if missing:
        print("Check optional dependencies: " + ", ".join(missing))
        if "ntfs" in missing or "lzfse" in missing:
            print("A Python fallback works without native acceleration.")
    return int(args.strict and bool(missing))


def _client(args) -> Client:
    if getattr(args, "local", None):
        from .storage.local import LocalReader

        return Client(LocalReader(args.local))
    return Client()


def _secrets(args) -> dict:
    """The password= and keys= arguments from --password, DEEPFETCH_PASSWORD and --key."""
    password = getattr(args, "password", None) or os.environ.get("DEEPFETCH_PASSWORD") or None
    specs = [*getattr(args, "key_first", ()), *getattr(args, "key", ())]
    return {"password": password, "keys": tuple(_volume_key(k) for k in specs)}


def _volume_key(spec: str) -> VolumeKey:
    kind, sep, value = spec.partition(":")
    if not sep:  # the value is likely a bare secret: never echo it
        raise ValueError("--key takes KIND:VALUE, such as recovery:DIGITS")
    if kind == "recovery":
        return VolumeKey.recovery(value)
    if kind == "password":
        return VolumeKey.password(value)
    if kind == "startup-key":
        with open(value, "rb") as f:
            return VolumeKey.startup_key(f.read())
    if kind == "fvek":
        return VolumeKey.fvek(bytes.fromhex(value))
    raise ValueError("--key kind is not recovery, password, startup-key or fvek")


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
                return await _write(client, await client.scan_member(args.target, **_secrets(args)), args)

        print(f"{asyncio.run(run_member())} records", file=sys.stderr)
        return 0

    targets = [parse_s3_url(t) for t in (args.target, *args.path)]
    bucket = targets[0][0]
    if any(b != bucket for b, _ in targets):
        raise ValueError("every Part of a split Archive must be in one bucket")
    key = targets[0][1] if len(targets) == 1 else [k for _, k in targets]

    async def run() -> int:
        async with _client(args) as client:
            return await _write(client, await client.scan(bucket, key, **_secrets(args)), args)

    count = asyncio.run(run())
    print(f"{count} records", file=sys.stderr)
    return 0


def _ls(args) -> int:
    bucket, key = parse_s3_url(args.target)
    skipped: list = []

    async def run() -> None:
        async with _client(args) as client:
            async for path, record, pointer in client.walk(bucket, key, nested=not args.flat, deleted=args.deleted,
                                                           snapshots=args.snapshots, skipped=skipped,
                                                           **_secrets(args)):
                size = "" if record.size is None else record.size
                kind = f"deleted {record.kind}" if getattr(record, "deleted", False) else record.kind
                print(f"{path}\t{kind}\t{size}\t{pointer}")

    try:
        asyncio.run(run())
    finally:
        for path, error in skipped:
            print(f"deepfetch: not entered: {path}: {type(error).__name__}: {error}", file=sys.stderr)
    return 0


async def _write(client, scan, args) -> int:
    out = sys.stdout.buffer if args.output == "-" else args.output
    return await client.write_manifest(scan, out, gzip=args.gzip)


@contextmanager
def _fetch_output(name: str):
    if name == "-":
        yield sys.stdout.buffer
        return
    # Follow CLI output links as open(name, "wb") did. Never replace a device or descriptor.
    if direct_output(name):
        with open(name, "wb") as out:
            yield out
        return
    path = os.path.realpath(name)
    try:
        mode = os.stat(path).st_mode & 0o777
    except FileNotFoundError:
        mode = None
    with TemporaryDirectory(dir=os.path.dirname(path)) as staging:
        temp = os.path.join(staging, "member")
        with open(temp, "wb") as out:
            yield out
        if mode is not None and os.name == "posix":
            os.chmod(temp, mode)
        os.replace(temp, path)


def _fetch(args) -> int:
    async def run() -> None:
        async with _client(args) as client:
            with _fetch_output(args.output) as out:
                if args.first is not None:
                    data = await client.fetch(args.pointer, first=args.first, raw=args.raw, **_secrets(args))
                    write_all(out, data)
                else:
                    async for chunk in client.stream(args.pointer, raw=args.raw, **_secrets(args)):
                        write_all(out, chunk)

    asyncio.run(run())
    return 0


def _fetch_many(args) -> int:
    """Publish each file under its Member key only after the stream checks pass."""
    failed = False

    def pointers(src):
        nonlocal failed
        for line in src:
            text = line.strip()
            if not text:
                continue
            try:
                yield MemberPointer.decode(text)
            except InvalidPointer as error:
                failed = True
                print(f"deepfetch: {text}: {type(error).__name__}: {error}", file=sys.stderr)

    async def run(src, staging):
        nonlocal failed
        path = os.path.join(staging, "member")
        async with _client(args) as client:
            async with aclosing(client.stream_many(pointers(src), **_secrets(args))) as results:
                async for pointer, chunks in results:
                    try:
                        with open(path, "wb") as out:
                            async for chunk in chunks:
                                out.write(chunk)
                    except (ObjectChanged, ShortRead):
                        raise
                    except DeepfetchError as error:
                        failed = True
                        print(f"deepfetch: {pointer}: {type(error).__name__}: {error}", file=sys.stderr)
                        continue
                    os.replace(path, os.path.join(args.output, pointer.key()))

    os.makedirs(args.output, exist_ok=True)
    source = nullcontext(sys.stdin) if args.pointers == "-" else open(args.pointers, encoding="utf-8")
    with source as src, TemporaryDirectory(dir=args.output) as staging:
        asyncio.run(run(src, staging))
    return int(failed)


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
