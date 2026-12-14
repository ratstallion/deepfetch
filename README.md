# deepfetch

List files inside archives and disk images, then read selected files by pointer. A worker can reuse a pointer without scanning the source again. Deepfetch supports local files, S3 and S3-compatible storage.

For the CLI and all optional decoders without installing Python, see the [container guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#container-image). Build locally with `docker build -t deepfetch:dev .` and check with `docker run --rm deepfetch:dev doctor`.

For a Python installation, Python 3.11 or later is required. Install the core package for ordinary ZIP and tar files.

```sh
python -m pip install deepfetch
```

The [installation guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#install) lists optional decoders. To try the development version, run `python -m pip install -e .` in a checkout.

## Try it on local files

These examples need deepfetch 1.9 or later. This one makes a ZIP in a temporary directory and reads one file from it. It needs no cloud account or sample data.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import deepfetch

with TemporaryDirectory() as root:
    with ZipFile(Path(root) / "sample.zip", "w") as archive:
        archive.writestr("notes.txt", "hello")
    with deepfetch.SyncClient(deepfetch.LocalReader(root)) as client:
        for file in client.files(".", "sample.zip"):
            print(file.path, file.meta["mtime"], client.fetch(file).decode())  # notes.txt 2026-... hello
```

`LocalReader(root)` reads `root/bucket/key`, and here the bucket is `.`. For S3, use `SyncClient()` with a bucket and an object key. `Client()` is the async equivalent.

## Which call to use

| To | Call |
| --- | --- |
| List the files of an object | `files(bucket, key)` |
| Also list the files inside archives within it | `files(bucket, key, nested=True)` |
| List the files inside one file you listed earlier | `files(pointer)` |
| Read one file into memory | `fetch(pointer)` |
| Write one file of any size to a path or writer | `fetch(pointer, into=path)` |
| Read a large file in pieces | `stream(pointer)` |
| Read many files into memory | `fetch_many(pointers)` |
| Write many files to paths, or into one ZIP | `write_many(pointers, open_file)` |
| Save a whole listing as a file | `write_manifest(scan, path)` |

Every call that takes a pointer also takes the pointer string or a `File`. The [guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md) covers each call.

## Dispatch files to workers

`files` lists the files of an object and `fetch` reads one. Each `File` has a path, a name, a size in bytes when known, a pointer string and `meta`, the file's timestamps, mode, owner and attributes as the format stores them. Queue the pointer, and store `meta` with it for a forensic record. A separate worker reads the pointer without listing the source again. Two files with the same path have different pointers.

```python
def dispatch(client, bucket, key, queue):
    for file in client.files(bucket, key):
        queue.send({"path": file.path, "pointer": file.pointer, "key": file.key, "meta": file.meta})


def dispatch_children(client, message, queue):
    try:
        children = list(client.files(message["pointer"]))
    except deepfetch.NotAnArchive:
        return  # an ordinary file
    for child in children:
        queue.send({"parent": message["key"], "path": child.path, "pointer": child.pointer, "key": child.key})


def read_message(client, message):
    return client.fetch(message["pointer"])


def copy_message(client, message, path):
    client.fetch(message["pointer"], into=path)
```

Keep one `SyncClient()` open in each worker. `read_message` returns the whole file in memory. For files of any size, pass `copy_message` a path or an open binary writer. A path is replaced only after every check passes. Discard a failed writer's output, including any unfinished archive. `file.key` is a stable database key for the file.

`files` lists the archives inside an object as files. A worker that fetches one can list it with `dispatch_children`, at any depth. To expand every archive at ingest instead, pass `nested=True`, and skip files whose `is_container` is set when you want only the files inside. Finish the iteration before marking discovery complete. The [worker guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#dispatch-files-to-workers) covers incomplete listings and async clients.

To fetch a selection at once, `write_many(files, open_file)` writes each file where `open_file(file)` says: a path, or a binary writer such as a ZIP entry. It overlaps reads, shares ranges between nearby ZIP files and decompresses each solid block once, in any input order. A file that fails its checks is reported and the rest are written. `fetch_many(files)` does the same for files that fit in memory, and yields each one with its bytes or its error.

When `fetch(file, into=path)` or `write_many` writes a `File` to a path, it sets the file's modification and access times from `meta`. Linux cannot set a file's change or creation time, so those stay in `meta` only.

## What it reads

| Kind | Formats | Extra |
| --- | --- | --- |
| Archives | zip, 7z, tar, gzip, xz, bzip2, Zstandard, lz4, split and spanned sets, nested to any depth; EnCase L01 and Lx01 | `deflate64`, `zstd`, `brotli`, `ppmd`, `lz4` for some methods |
| Images | E01, Ex01, VHD, VHDX, VMDK, raw; MBR and GPT partitions | |
| Filesystems | NTFS with shadow copies, APFS with snapshots, HFS+, ext2/3/4, FAT, exFAT | `ntfs`, `lzfse` to decode compressed files faster |
| Encryption | ZipCrypto, WinZip AES, 7zAES, BitLocker | `aes` |

Every file comes with its metadata as the format stored it: all timestamps at their stored precision and zone, owner, mode and attributes. An E01's stored MD5, SHA-1 and case fields are in `scan.header.image`. The limits of each format, such as what is not decrypted, are in [docs/formats.md](https://github.com/ratstallion/deepfetch/blob/main/docs/formats.md).

## CLI

```
deepfetch ls s3://bucket/disk.E01
deepfetch --local data ls s3://evidence/laptop.E01
deepfetch fetch dfp1.… -o out.bin --password …
deepfetch fetch-many pointers.txt -o out/
deepfetch manifest s3://bucket/dump.zip -o dump.jsonl
deepfetch check-store s3://bucket/prefix
deepfetch doctor
```

`ls` prints every file at every depth: path, kind, size and pointer. `fetch-many` writes each pointer's file under its Member key. `manifest` saves a full scan as a JSON Lines Manifest. `check-store` checks that an S3-compatible endpoint supports every call deepfetch makes. `doctor` reports which optional decoders are installed.

## Docs

- [Guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md): workers, Manifests, Images, passwords, MinIO and other storage, metadata fields, errors and retries, cost and tuning, compatibility.
- [AGENTS.md](https://github.com/ratstallion/deepfetch/blob/main/AGENTS.md): the API, errors and storage on one page, for coding agents.
- [Formats](https://github.com/ratstallion/deepfetch/blob/main/docs/formats.md): what each format reads and does not.
- [Worker pipeline example](https://github.com/ratstallion/deepfetch/tree/main/examples/worker-pipeline): dramatiq, RabbitMQ, an S3-compatible server and Mongo.
- [Changelog](https://github.com/ratstallion/deepfetch/blob/main/CHANGELOG.md). Contributing: [CONTRIBUTING.md](https://github.com/ratstallion/deepfetch/blob/main/CONTRIBUTING.md). Security reports: [SECURITY.md](https://github.com/ratstallion/deepfetch/blob/main/SECURITY.md).
