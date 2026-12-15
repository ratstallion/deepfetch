# deepfetch for coding agents

This page covers what an agent needs to integrate deepfetch, or to change it. Using it: [docs/guide.md](docs/guide.md). Formats and limits: [docs/formats.md](docs/formats.md). Terms: [GLOSSARY.md](GLOSSARY.md).

## Project priorities

- Preserve accuracy. Compare extracted bytes with independent readers or known inputs. Report failed checks explicitly. Preserve stored pointers and Member keys.
- Measure performance on representative workloads. Track throughput, latency, CPU, memory, requests and bytes transferred. Investigate regressions even above the throughput floor.
- Keep common tasks simple. Prefer defaults that work across formats. Justify added complexity with measured benefits and keep format details out of the caller's code where possible.

## What it does

A scan reads the index of an archive or disk image in S3 and lists every file with a pointer. A fetch takes one pointer and returns that file's bytes, usually with one ranged GET, with no scan. Nothing is downloaded whole or extracted to storage.

## Install

`pip install "deepfetch[aes,brotli,deflate64,lz4,lzfse,ntfs,ppmd,zstd]"`. Python 3.11+. Core dependencies: `msgspec`, `isal`, `obstore`.

| Extra | Needed for |
| --- | --- |
| `aes` | WinZip AES, 7zAES, BitLocker |
| `deflate64` | zip method 9 (LGPL `inflate64`) |
| `zstd` | Zstandard below Python 3.14 |
| `brotli` | zip method 34 |
| `ppmd` | PPMd in zip (method 98) and 7z (LGPL `pyppmd`) |
| `lz4` | `.lz4` streams, the 7z LZ4 coder |
| `ntfs` | Faster NTFS LZNT1 and CompactOS XPRESS (LGPL `libfwnt-python`); optional, pure Python without it |
| `lzfse` | Faster LZFSE and LZVN for macOS compressed files and DMG, Linux and macOS only; optional |

An installed extra that cannot be used (`lzfse` on Windows, a broken install) emits `deepfetch.ExtraUnavailableWarning` once per process; its decoders then run in pure Python.

## Concepts

- Archive: zip, 7z, tar, gzip, L01. Image: E01, Ex01, VHD, VHDX, VMDK, raw. Filesystem: NTFS, APFS, HFS+, ext, FAT, exFAT. A Member is one file in any of them.
- `Record`: one scanned entry. `kind` is `file`, `dir`, `link`, `container` (partition, volume, snapshot) or `other`. `path` is relative to its parent. `size` is int, or None when unknown until decoded.
- `MemberPointer`: where a Member's bytes are, through every Layer. `str(pointer)` is `dfp1.…`, the string to queue or store. `MemberPointer.decode(s)` parses one. It pins the object's ETag.
- Member key: `pointer.key()`, `dfk1.…`. Stable across releases and the same for every hard-linked name. Use it as the database key.
- `files()` yields `File`s: path, size, pointer string, Member key and metadata, ready to queue. A Manifest is a saved scan: `write_manifest()` writes a Scan as JSON Lines. A Scan iterates once.

## API

```python
Client(reader=None, *, writer=None, decoders=None, mount_cache_size=256, discard_limit=64 << 20, walk_block=256 << 10,
       **s3store_kwargs)  # walk_block: 1 << 20 for cloud S3 (ADR 0026)
SyncClient(...)   # same arguments and methods, blocking; one per process, shared by threads; close() or `with`

client.files(bucket, key_or_parts, *, nested=False, concurrency=64, version_id=None, password=None, keys=(),
             deleted=False, snapshots=False, skipped=None) -> AsyncIterator[File]
client.files(pointer_or_file, ...)  # the files inside one file, paths relative to it; NotAnArchive if none
await client.fetch(pointer, into=path_or_binary_writer)  # complete read, returns None
await client.write_many(pointers, open_file, *, discard_limit=..., password=None, keys=(), failed=None) -> int
    # open_file(pointer) returns a path or a binary context manager; failed collects (pointer, error)

await client.scan(bucket, key_or_parts, *, version_id=None, chunk_size=8 << 20, concurrency=4, checkpoints=None,
                  password=None, keys=(), deleted=False, snapshots=False) -> Scan
await client.scan_member(pointer, *, chunk_size=8 << 20, concurrency=4, checkpoints=None, password=None,
                         keys=(), deleted=False, snapshots=False) -> Scan
client.walk(bucket, key, *, nested=True, concurrency=64, version_id=None, password=None, keys=(), deleted=False,
            snapshots=False, skipped=None) -> AsyncIterator[tuple[str, Record, MemberPointer]]
    # nested: True, False, or a suffix or tuple of suffixes to probe
await client.fetch(pointer, *, first=None, raw=False, discard_limit=..., password=None, keys=()) -> bytes
client.fetch_many(pointers, *, discard_limit=..., password=None, keys=()) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]
await client.layout(pointer) -> bytes | None
client.add_layout(layout: bytes) -> None
client.stream(pointer, *, raw=False, discard_limit=..., password=None, keys=()) -> AsyncIterator[bytes]
await client.write_manifest(scan, out, *, gzip=False) -> int
await client.read_manifest(source) -> Scan

file.path, file.name, file.size, file.pointer, file.key, file.meta, file.is_container
scan.header                  # ManifestHeader; scan.header.image holds an E01's stored hashes and case fields
scan.pointer(record)         # MemberPointer
record.meta()                # dict: mtime, atime, ctime, btime, fn_* (NTFS), mode, uid, gid, uname, gname, attrib
deepfetch.detect_format(first_2_kib) -> str | None
deepfetch.VolumeKey.recovery(digits) | .password(text) | .startup_key(bek_bytes) | .fvek(raw)
```

- `pointer` arguments take a `MemberPointer`, its string or a `File`. `fetch(file, into=path)` and `write_many` set a File's `mtime` and `atime` on a written path; `ctime` and `btime` stay in `meta`.
- `fetch` and `stream` check size and CRC. `stream` checks at the end, so its bytes are unverified until the loop ends cleanly.
- Use `write_many` for a selection of mixed sizes: it overlaps reads, decodes each solid block once, streams files of 16 MiB or more to paths, writes paths alongside each other and opens context-manager writers one at a time. Files waiting for a writer stay in memory, up to 256 MiB plus eight read slots of under 16 MiB each.
- Group pointers with the same non-null `pointer.block` into one `fetch_many` job. Each block yields results in archive order. Check each result for `DeepfetchError`. Storage errors raise. Pass nearby ZIP pointers together when available. A batch can share their storage reads. Use walk with nested=False to skip file probes or a suffix tuple to select them.
- For EWF Images, store the scanner's `await client.layout(pointer)` bytes and call `client.add_layout(blob)` once per worker before the first fetch. See [Store an E01 layout](docs/guide.md#store-an-e01-layout).
- Upgrade workers before scanners. A 1.7 worker rejects a tar.bz2 pointer with a bzip2 restart point.
- `walk` joins paths with `/`, such as `partition2/Users/a.zip/b.txt`. Pass `skipped=[]` to collect `(path, error)` for partitions, volumes and Archives it listed and could not enter. An encrypted file with no password is listed and not reported; `record.encrypted` says so.
- A pointer never holds a password or key: pass the same `password=` or `keys=` to `fetch`.
- Times are ISO 8601 strings: `Z` is UTC, `+HH:MM` is local with an offset, no suffix is local with an unknown zone.

## Storage

- Default reader: obstore `S3Store`, one per bucket, configured from the `AWS_*` environment variables, with kwargs taking priority. MinIO: `Client(endpoint=..., access_key_id=..., secret_access_key=..., region=..., virtual_hosted_style_request=False, client_options={"allow_http": True})`.
- `Client(deepfetch.Boto3Reader(s3_client))` uses an existing boto3 client.
- `Client(deepfetch.LocalReader(root))` reads the file `root/bucket/key`. Use it for tests and local runs.
- Environment: `AWS_*` for the default reader, `DEEPFETCH_PASSWORD` for the CLI's `--password`, and `DEEPFETCH_ZLIB` for the zlib library a `checkpoints=` scan loads. Full list: docs/guide.md#environment-variables.

## Errors

Catch the subclasses first: `ShortRead` before `IntegrityError`, `NotAnArchive` before `InvalidArchive`, `WrongPassword` before `EncryptedMember`.

| Error | Category |
| --- | --- |
| `ShortRead` | storage returned fewer bytes than the object holds: retry once; if it repeats, give up |
| `ObjectChanged`, `MemberMismatch` | rescan the object; the pointer is stale |
| `NotAnArchive` | a plain file, not an error |
| `InvalidArchive`, `CRCMismatch`, `SizeMismatch`, `CorruptData` | give up: damaged or unreadable |
| `WrongPassword` | needs the right password or keys |
| `EncryptedMember` | `e.extra` set: install that extra. Else `e.password_helps`: needs a password or keys. Else give up; `raw=True` still works. PKWARE strong encryption shows `password_helps` False before any GET; a pointer from a scan before 1.4.2 shows it only on a fetch with a password |
| `UnsupportedCompressionMethod` | `e.extra` set: install that extra. Else give up; `raw=True` still works |
| `DiscardLimitExceeded` | raise `discard_limit`, or scan with checkpoints |
| `InvalidPointer`, `UnsupportedPointerVersion`, `UnsupportedFormat`, `InvalidManifest` | upgrade deepfetch |
| `FileNotFoundError`, a botocore 404 | object missing: give up |
| obstore's `PermissionDeniedError`, `PermissionError`, a botocore 403 | access denied: give up |
| other storage exceptions (obstore, botocore, `OSError`) | retry later; the reader has already retried |
| `ValueError`, `TypeError`, `RuntimeError` | wrong call |

## Try it

```python
import deepfetch

with deepfetch.SyncClient(deepfetch.LocalReader("tests/fixtures")) as client:
    for path, record, pointer in client.walk("crypto", "zc-deflate.zip", password="deepfetch-pw"):
        if record.kind == "file":
            print(path, len(client.fetch(pointer, password="deepfetch-pw")))
```

Fixtures under `tests/fixtures/<dir>/` read as bucket `<dir>`. Most are compressed with xz or gzip, and deepfetch reads them through it; decompress an E01 set first, since its segments are found by name. [tests/fixtures/README.md](tests/fixtures/README.md) names the fixture to try for each format, with its password or key. `e01/fat.E01.xz` is an E01 holding a Filesystem that reads once decompressed.

## Working on the code

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the checks a change must pass and the rules that keep stored pointers working. In short:

- Each format is one module in a subpackage of `src/deepfetch/`: `archives/`, `images/`, `filesystems/` or `codecs/`. It detects the format, scans records and opens a Layer. `formats.py` is the one table of formats: the name `detect_format` gives each, and the Container that mounts each Layer. `client.py` scans and fetches through it, and `models.py` holds every Layer and Record type. Module paths from before 1.4.2, such as `deepfetch.ewf`, still import.
- Read the [ADRs](docs/adr/) before you change a pointer, a Layer or a Record. `tests/test_models.py` pins pointer strings and Member keys, and they must not change.
- Tests compare against a reference reader where one exists, such as the Sleuth Kit, libewf, libfsapfs or libbde. A change to a format reader is fuzzed with `python tests/fuzz.py 300`.
- Use the terms in [GLOSSARY.md](GLOSSARY.md) in names, comments and docs. Behaviour a user sees goes in `docs/guide.md` and under Unreleased in `CHANGELOG.md`.
