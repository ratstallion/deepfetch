# deepfetch

List files inside archives and disk images, then read selected files by pointer. A worker can reuse a pointer without scanning the source again. Deepfetch supports local files, S3 and S3-compatible storage.

For the CLI and all optional decoders without installing Python, see the [container guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#container-image). Build locally with `docker build -t deepfetch:dev .` and check with `docker run --rm deepfetch:dev doctor`.

For a Python installation, Python 3.11 or later is required. Install the core package for ordinary ZIP and tar files.

```sh
python -m pip install deepfetch
```

The [installation guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#install) lists optional decoders. To try the development version, run `python -m pip install -e .` in a checkout.

## Try it on local files

These examples require 1.9. Until it ships, use the development install above. This example creates a ZIP in a temporary directory and reads one file. It needs no cloud account or sample data.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import deepfetch

with TemporaryDirectory() as root:
    with ZipFile(Path(root) / "sample.zip", "w") as archive:
        archive.writestr("notes.txt", "hello")
    with deepfetch.SyncClient(deepfetch.LocalReader(root)) as client:
        for file in client.manifest(".", "sample.zip"):
            print(client.fetch(file.pointer).decode())  # hello
```

`LocalReader(root)` reads `root/bucket/key`. Here the bucket is `.`. For S3, use `SyncClient()` with a bucket and object key. The async equivalent is `Client()`.

## Dispatch files to workers

In 1.9, use `manifest` to discover files and `fetch` to read them. Each entry has a display path, a name, a size in bytes when known and a pointer string. Queue the pointer even if two paths match. A separate worker can read it without the original manifest.

```python
def dispatch(client, bucket, key, queue):
    for file in client.manifest(bucket, key):
        queue.send({"path": file.path, "size": file.size, "pointer": file.pointer})


def dispatch_children(client, message, queue):
    for child in client.manifest(message["pointer"]):
        queue.send({"parent_pointer": message["pointer"], "path": child.path, "pointer": child.pointer})


def read_message(client, message):
    return client.fetch(message["pointer"])


def copy_message(client, message, destination):
    client.fetch(message["pointer"], into=destination)
```

Keep a `SyncClient()` open in each worker. Use `read_message` when the consumer requires the whole file in memory. For arbitrary sizes, pass `copy_message` a path you control or an open binary writer. A path changes only after a successful read. Discard a failed writer's output, including any unfinished archive.

When a worker recognises an archive, call `dispatch_children`. Each child has its own pointer. Use the same `read_message` for a file at any depth. Store parent relationships separately.

For recursive discovery at ingest, use `manifest(bucket, key, nested=True)`. Skip entries with `file.is_container` when you only want the files inside expanded archives. Finish iteration before marking discovery complete. The [worker guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#dispatch-files-to-workers) covers partial results, direct ZIP output and async clients.

When writing a selection to a ZIP, `write_many(pointers, open_file)` groups reads and opens one output at a time. If several files fit in memory, `fetch_many(pointers)` can combine nearby reads and share decompression. It yields each pointer with its bytes or an error, possibly out of order. The [recipes](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#recipes) cover chunk consumers and lower-level scans.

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
deepfetch manifest s3://bucket/dump.zip -o dump.jsonl
deepfetch check-store s3://bucket/prefix
```

`ls` prints every file at every depth: path, kind, size and pointer. `check-store` checks that an S3-compatible endpoint supports every call deepfetch makes.

## Docs

- [Guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md): workers, Manifests, Images, passwords, MinIO and other storage, metadata fields, errors and retries, cost and tuning, compatibility.
- [AGENTS.md](https://github.com/ratstallion/deepfetch/blob/main/AGENTS.md): the API, errors and storage on one page, for coding agents.
- [Formats](https://github.com/ratstallion/deepfetch/blob/main/docs/formats.md): what each format reads and does not.
- [Worker pipeline example](https://github.com/ratstallion/deepfetch/tree/main/examples/worker-pipeline): dramatiq, RabbitMQ, an S3-compatible server and Mongo.
- [Changelog](https://github.com/ratstallion/deepfetch/blob/main/CHANGELOG.md). Contributing: [CONTRIBUTING.md](https://github.com/ratstallion/deepfetch/blob/main/CONTRIBUTING.md). Security reports: [SECURITY.md](https://github.com/ratstallion/deepfetch/blob/main/SECURITY.md).
