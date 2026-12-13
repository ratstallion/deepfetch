# deepfetch

List files inside archives and disk images, then read selected files by pointer. A worker can reuse a pointer without scanning the source again. Deepfetch supports local files, S3 and S3-compatible storage.

Python 3.11 or later is required. Install the core package for ordinary ZIP and tar files.

```sh
python -m pip install deepfetch
```

The [installation guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#install) lists optional decoders. To try the development version, run `python -m pip install -e .` in a checkout.

## Try it on local files

This example creates a ZIP in a temporary directory and reads one file. It needs no cloud account or sample data.

```python
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

import deepfetch

with TemporaryDirectory() as root:
    with ZipFile(Path(root) / "sample.zip", "w") as archive:
        archive.writestr("notes.txt", "hello")
    with deepfetch.SyncClient(deepfetch.LocalReader(root)) as client:
        with client.scan(".", "sample.zip") as scan:
            record = next(r for r in scan if r.kind == "file")
            pointer = scan.pointer(record)
        print(client.fetch(pointer).decode())  # hello
```

`LocalReader(root)` reads `root/bucket/key`. Here the bucket is `.`. For S3, use `SyncClient()` with a bucket and object key. The async equivalent is `Client()`.

## Choose a read method

| Task | Method |
|---|---|
| List the immediate contents of an archive | `scan(bucket, key)` |
| Find files across partitions and filesystems | `walk(bucket, key, nested=False)` |
| Explore nested archives too | `walk(bucket, key)` |
| Read one file into memory | `fetch(pointer)` |
| Hash or copy a large file in chunks | `stream(pointer)` |
| Get one bytes object or error per file | `fetch_many(pointers)` |
| Consume files of different sizes as chunks | `stream_many(pointers)` in 1.9 |

Consume a stream to completion before accepting its contents. A checksum failure can arrive after the first bytes. The [guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#recipes) explains when to group requests and how to handle errors.

## Fan out across workers

Queue the pointer string so the worker can open the same file with a fresh client. The worker needs permission to read the source. Pointers pin the object version or ETag.

```python
import deepfetch


async def dispatch(queue):
    async with deepfetch.Client() as client:
        async with await client.scan("evidence", "mail-export.zip") as scan:
            async for record in scan:
                if record.kind == "file":
                    queue.send(str(scan.pointer(record)))


async def read_message(client, message):
    return await client.fetch(message)
```

Supply a queue with a synchronous `send` method and keep a client open for the lifetime of each worker. When several selected files share a solid archive block, [send them together](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#solid-archives) to avoid repeating the decode.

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
