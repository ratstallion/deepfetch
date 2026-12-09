# deepfetch

Read single files out of large archives and forensic disk images in S3 or S3-compatible storage, without downloading them. One scan lists every file with its metadata and a pointer. Any worker then fetches one file from its pointer alone, usually with one ranged GET.

```
pip install "deepfetch[aes,brotli,deflate64,lz4,lzfse,ntfs,ppmd,zstd]"
```

Python 3.11+. MIT license. The extras are optional; the [guide](https://github.com/ratstallion/deepfetch/blob/main/docs/guide.md#install) says when each is needed.

## Try it on local files

```python
import deepfetch

with deepfetch.SyncClient(deepfetch.LocalReader("data")) as client:
    for path, record, pointer in client.walk("evidence", "laptop.E01"):
        print(path, record.kind, record.size)    # partition3/Users/ann/a.zip/b.txt file 2483
        if record.kind == "file":
            data = client.fetch(pointer)          # decoded, size and CRC checked
```

The file `data/evidence/laptop.E01` is bucket `evidence`, key `laptop.E01`. Against S3, drop the reader: `SyncClient()` reads the `AWS_*` environment variables. `deepfetch.Client` is the async form, with the same methods.

## Fan out across workers

```python
async with deepfetch.Client() as client:
    scan = await client.scan("evidence", "mail-export.zip")
    async for record in scan:
        if record.kind == "file":
            queue.send(str(scan.pointer(record)))   # "dfp1.…"

# in any worker, any time later
data = await client.fetch(pointer)
```

A pointer names one file through every layer: Image, partition, Filesystem, archive. Fetching needs no scan, and a pointer pins the object's ETag, so it never returns bytes from a replaced object.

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
