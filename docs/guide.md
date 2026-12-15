# deepfetch guide

How to use deepfetch, from install to running it across many workers. The [README](../README.md) has the short version, [formats.md](formats.md) lists what each format reads and does not, and [AGENTS.md](../AGENTS.md) is the API on one page. The design records are in [adr/](adr/), and what each release changed is in [spec/](spec/).

## Install

Start with `python -m pip install deepfetch` on Python 3.11 or later. For a local checkout, use `python -m pip install -e .` from the checkout. To install all optional decoders from PyPI, run the following command.

```
pip install "deepfetch[aes,brotli,deflate64,lz4,lzfse,ntfs,ppmd,zstd]"
```

| Extra | Adds | Install it when |
| --- | --- | --- |
| `aes` | WinZip AES zip Members, 7zAES and BitLocker (through `cryptography`) | Archives or volumes may be encrypted |
| `brotli` | Brotli zip Members (method 34) | You read Microsoft Store app packages |
| `deflate64` | Deflate64 (method 9), through LGPL `inflate64` | Archives come from Windows Explorer, which writes Deflate64 for large files |
| `lz4` | `.lz4` streams and the 7-Zip zstd fork's LZ4 coder, through `lz4` | You read lz4-compressed logs or tar files. There is no musllinux wheel, so Alpine builds it from source |
| `lzfse` | Faster LZFSE and LZVN, through Apple's C decoder in `lzfse`. Linux and macOS: the Windows wheel exposes no decoder, so Windows stays pure Python | You read macOS or iOS file systems, whose system files are mostly compressed, or LZFSE DMGs |
| `ntfs` | Faster LZNT1 and XPRESS Huffman, through LGPL `libfwnt-python` | You read Windows Images: CompactOS system files and NTFS compressed folders |
| `ppmd` | PPMd in zip (method 98) and 7z, through LGPL `pyppmd` | Archives were made with 7-Zip's PPMd, often for text |
| `zstd` | Zstandard (methods 93 and 20) below Python 3.14 | Archives come from newer zip or 7z tools |

A Member whose method needs a missing extra raises `UnsupportedCompressionMethod` before any request. Its `extra` attribute names the extra to install. `lzfse` and `ntfs` only speed up decoders deepfetch has in pure Python; see Throughput under [Cost and tuning](#cost-and-tuning). When one is installed but cannot be used, as `lzfse` on Windows or a broken install, deepfetch emits `ExtraUnavailableWarning` once per process and decodes in pure Python. To make that an error instead, call `warnings.simplefilter("error", deepfetch.ExtraUnavailableWarning)`: the first fetch that needs the extra raises it, and later fetches decode in pure Python. Python 3.11 or later.

## Four ideas

Capitalized words such as Archive, Member and Layer are terms with one meaning each, defined here and in the [glossary](../GLOSSARY.md).

- **Archive or Image.** One object in storage: a zip, 7z, tar or gzip Archive, or a disk Image (E01, Ex01, a virtual disk, or raw bytes). An E01 in many segment files counts as one Image. An Image holds partitions, and a partition holds a Filesystem (NTFS, APFS, ext and others). deepfetch finds the format from the bytes, not the name.
- **Scan.** Reading an object's index and listing what it holds, as one record per file, directory or partition. A scan reads only the index: the zip central directory, the NTFS MFT, the tar headers.
- **Member pointer.** A Member is one file inside an Archive, Image or Filesystem. Its pointer, a `MemberPointer` whose `str()` is `dfp1.…`, says exactly where its bytes are, through every Layer: E01, then partition, then NTFS, then zip, then the file. A worker fetches the file from the pointer alone, with no scan and usually one ranged GET. A pointer pins the object's ETag, so it never returns bytes from a replaced object.
- **Member key.** `pointer.key()`, a `dfk1.…` string that names the file, not its location details. Use it as a database key: it is the same for every pointer to the same file, including every hard-linked name of one file.

A **Manifest** is a saved scan: a JSON Lines file of every record, written by `write_manifest()` and read by `read_manifest()`. To list files ready to queue, use `files()`.

## Dispatch files to workers

Keep one client open per worker process. `files` yields only files, including those inside partitions and volumes. Each `File` has:

| Field | Holds |
| --- | --- |
| `path`, `name` | The display path, `/`-joined across partitions and nested archives, and its last component. Paths can repeat. A bare compressed stream can have an empty path. |
| `size` | Bytes, or `None` when the format does not store it |
| `pointer` | The `dfp1.` pointer string, ready for JSON, a queue or a database. It pins the source. |
| `key` | The Member key, a stable database key for the file |
| `meta` | Timestamps, mode, owner and attributes as the format stores them (see [Records and metadata](#records-and-metadata)) |
| `is_container` | Whether the listing went inside the file (`nested=True`) |

A worker needs access to the source and any decryption secrets. It does not need the listing.

```python
def ingest(client, bucket, key, queue):
    for file in client.files(bucket, key):
        queue.send({"path": file.path, "pointer": file.pointer, "key": file.key, "meta": file.meta})


def prepare_file(client, job, local_path):
    client.fetch(job["pointer"], into=local_path)


def write_bundle(client, bundle, output_names):
    def open_file(pointer):
        return bundle.open(output_names[pointer], "w", force_zip64=True)

    return client.write_many(output_names, open_file)
```

Here `bundle` is a writable `zipfile.ZipFile`, and `output_names` maps each distinct pointer to a unique output name. `write_many` calls `open_file` with each pointer as given. It accepts a path, or a context manager that yields a binary writer. Paths are written alongside each other. Context managers are opened one at a time, so a single archive writer can take every file. It overlaps up to eight reads, shares ranges between nearby ZIP files in any input order and decodes each solid block once. Files that are read and wait for their writer stay in memory: up to 256 MiB, plus up to eight files under 16 MiB that read slots hold while they wait for room. Files of 16 MiB or more stream to a path. With one archive writer, they are read into memory first, so their reads overlap, and only a file larger than 256 MiB streams. Files are written as their reads finish, not in input order. It returns the number of files written.

A file whose own read or checks fail is not written, and the rest go on. Pass `failed=[]` to collect each (pointer, error) pair. Without it, the first error raises once every other file is written. A storage error, such as `ObjectChanged` or `ShortRead`, raises at once. A failed file can leave partial bytes in a writer you supplied, so discard an unfinished bundle on any error.

- `fetch(pointer)` returns the whole file in memory. `fetch(pointer, into=...)` writes to a path or an open binary writer instead, for files of any size, and returns `None`.
- A path destination needs an existing parent directory. deepfetch writes a staging file beside it and replaces the path only after every check passes. It follows a link at the path and keeps an existing file's permission bits. A new file gets the usual permissions, 0666 less the umask.
- Pass a `File` to `fetch(into=)` or `write_many` and a written path takes the file's `mtime` and `atime` from `meta`. A time with no zone, as FAT and the zip MS-DOS field store, is set as UTC. Linux cannot set a file's change or creation time, so `ctime` and `btime` stay in `meta`. Keep `meta` as the record of the source's times.
- An open binary writer stays open. Its `write` must return a byte count. The async client runs writes in a worker thread.
- By default, an archive inside the object is listed once, as a file. Pass `nested=True`, or a tuple of suffixes, to list nested archives and their contents too. This probes eligible files and costs extra reads. See [nested discovery](#list-everything-at-every-depth) for the limits.
- Finish iteration before marking ingestion complete. If a container cannot be entered, `files` raises the first such error at the end. To accept a partial listing, pass `skipped=[]` and inspect its (path, error) pairs. A listed file can still fail to decode. Make retries safe for jobs already queued.
- For a compressed archive, separate fetches can repeat decompression or hit the discard limit. When the selection is available together, [group the pointers](#solid-archives).

`files` takes the same arguments as `walk`, except that `nested` defaults to `False`. `deepfetch ls` uses `walk`, which defaults to `nested=True`, so it also lists the files inside nested archives.

The async client takes the same arguments:

```python
async def dispatch(client, bucket, key, queue):
    async for file in client.files(bucket, key):
        await queue.put(file.pointer)


async def retrieve(client, pointer, path):
    await client.fetch(pointer, into=path)
```

For directory records, or a saved JSON Lines Manifest, use the scan APIs below.

### Address a nested file

A worker that fetches an archive can list it from its pointer, even after the ingest client has closed. Pass the pointer string, a `MemberPointer` or a `File` alone. Paths in this listing are relative to the parent. A file that is not an archive raises `NotAnArchive`.

```python
def expand(client, parent, queue):
    try:
        children = list(client.files(parent["pointer"]))
    except deepfetch.NotAnArchive:
        return
    for child in children:
        queue.send({"parent": parent["key"], "path": child.path, "pointer": child.pointer})
```

For example, two inner ZIPs can each contain `photo.jpg`. The two child pointers name different files even though their paths match. Fetching a compressed child can still require decoding part of its parent. Supply the same decryption secrets to discovery and retrieval. No secret travels in the pointer.

To discover every level in one call instead, use `files(bucket, key, nested=True)`. It probes files whatever their names. Each expanded archive comes first, with `is_container=True`, followed by its files. To queue only the files inside, skip those entries. A file that was not probed, or could not be read or recognised, has `is_container=False`, so keep it eligible for inspection. The flag describes discovery, not a file type. Do not expand an archive again in a worker if the recursive listing already gave its children.

## Recipes

### Try it on local files

The [README example](../README.md#try-it-on-local-files) creates a ZIP and reads one file. For a disk image, use `walk` to enter partitions and filesystems. This example lists the files in `data/evidence/laptop.E01` without probing every file for nested archives.

```python
import deepfetch

with deepfetch.SyncClient(deepfetch.LocalReader("data")) as client:
    for path, record, pointer in client.walk("evidence", "laptop.E01", nested=False):
        if record.kind == "file":
            print(path, record.size, str(pointer))
```

Store the pointer with the display path. Two different archive entries can have the same path. Using the path alone as a dictionary key would lose one of them. To explore only likely nested ZIP and 7z files, pass `nested=(".zip", ".7z")`. Omit the filter when names may be misleading.

The CLI does the same with `--local`: `deepfetch --local data ls s3://evidence/laptop.E01`. In a clone of the repository, `tests/fixtures` holds small samples of most formats, mostly compressed with xz or gzip. deepfetch reads them as they are, through their compression; `vdisk/disk.vhdx.xz` and `ntfs/ntfs.img.gz` hold files.

### Scan, then fetch in a worker

```python
import deepfetch

async with deepfetch.Client() as client:
    scan = await client.scan("evidence", "case-17/mail-export.zip")
    async for record in scan:
        if record.kind == "file":
            queue.send({"path": record.path, "pointer": str(scan.pointer(record)), "meta": record.meta()})

# in a worker
async with deepfetch.Client() as client:
    data = await client.fetch(message["pointer"])
```

`fetch` returns the whole file, decoded and checked against its size and CRC. Use `stream` for large files: it yields pieces of at most 1 MiB, and runs the checks when it ends, so treat the bytes as unverified until the loop finishes without an error. `fetch(pointer, first=4096)` returns only the first bytes.

To hash a large file without collecting its contents in memory, consume the stream to completion.

```python
import hashlib

digest = hashlib.sha256()
async for piece in client.stream(pointer):
    digest.update(piece)
checksum = digest.hexdigest()
```

Use one stream per large file and limit the number you run at once. `fetch_many` returns each file as one bytes object and keeps up to eight independent reads in flight. Nearby stored and Deflate files of one ZIP share a read of up to 2 MiB with up to 4 MiB of declared output, grouped by offset across the whole selection. On the first read inside a stored ZIP Member, deepfetch can transfer up to 4 KiB of intervening data to avoid a second request. Budget memory for whole files, or use `write_many` or `stream` instead.

### Fetch nearby ZIP files together

When you already have several pointers, pass them together. Nearby stored or Deflate Members of the same pinned ZIP share a storage request, in whatever order you give them. Each Member keeps its own header, size and CRC checks. Scattered files see little change. You do not need to sort offsets or wait for more work.

```python
async for pointer, result in client.fetch_many(pointers):
    if isinstance(result, deepfetch.DeepfetchError):
        print(pointer, result)
        continue
    print(pointer, len(result))
```

Results can arrive out of order, so match each result by its pointer. A storage error raises and ends the call. For large sets, submit bounded batches, and keep all the pointers of a [solid block](#solid-archives) together. To write files instead of holding them in memory, pass the same pointers to `write_many`.

[Local examples](../examples/local_jobs.py) show a scanner and a fresh worker using either client. The example reads the first file by default. Pass `--batch` to write every file with `write_many`, or `--async` to use the async client. It prints the Member key, byte count and SHA-256.

### Synchronous code and dramatiq

`SyncClient` has the same methods, blocking. Create one per process and share it between threads:

```python
client = deepfetch.SyncClient()
for record in client.scan("evidence", "dump.zip"):
    ...
data = client.fetch(pointer)
```

It runs one event loop on a private thread, and decodes in a thread pool, so the threads of one process decode in parallel. One SyncClient per process is faster than one per thread, and keeps one cache of mounted Images. It takes the same arguments as `Client`, `reader=` included, and `close()` or `with` releases it.

### List everything, at every depth

```python
async for path, record, pointer in client.walk("evidence", "laptop.E01"):
    print(path, record.kind, record.size)
# partition3/Users/ann/Downloads/photos.zip/IMG_0001.jpg file 2483021
```

`walk` scans partitions, then the Filesystem in each, then every file whose first 2 KiB name a format deepfetch reads (`nested=True`, the default), so a zip inside a zip inside an E01 is found whatever its name. Probes run 64 at a time (`concurrency=`). Where files lie close together, as in a phone extraction, the probes, Container scans and nested probes share block reads of the client's `walk_block`, 256 KiB by default, with four blocks read ahead, so 300,000 small files cost tens of thousands of GETs, not one each. A probe far from any other reads only its own bytes, so a walk of a disk Image does not read whole blocks for scattered files. Walks stop 32 layers deep, so an Archive that contains itself ends. `deepfetch ls s3://evidence/laptop.E01` prints the same list.

`pointer` is a `MemberPointer`: `str(pointer)` is the string to queue or store, and `pointer.key()` the Member key. A bare compressed stream stores no name, so a walk lists `logs/a.txt.gz` and then its decoded bytes at `logs/a.txt.gz/a.txt`.

A partition, volume or Archive that `walk` cannot open is listed and not entered: a partition with no Filesystem deepfetch reads, an encrypted volume, a file that starts like a format and does not open. Pass a list to find out which:

```python
skipped = []
async for path, record, pointer in client.walk("evidence", "laptop.E01", skipped=skipped):
    ...
for path, error in skipped:            # walk appends (path, error) for each
    print(path, type(error).__name__, error)
```

`deepfetch ls` prints these to stderr as `not entered` lines. A file whose own bytes cannot be read, such as an encrypted zip Member with no password, is listed as a file and not reported: its record's `encrypted` says so.

To inspect only selected names, use `client.walk(bucket, key, nested=(".zip", ".tar.gz"))`. A single suffix such as `nested=".zip"` also works. Matching ignores case. The walk still lists every file and enters partitions. It skips the content probe for nonmatching files, so it can miss renamed or extensionless archives. Use `nested=False` to skip all file probes.

### Fan out across workers

A pipeline that spreads work over many workers lists one level per message instead of walking:

1. List the object with `files(bucket, key)` and send each file to the fetch queue.
2. In the fetch worker, read the file. If `deepfetch.detect_format(first_2_kib)` names a format, send its pointer to the listing queue.
3. In the listing worker, `files(pointer)` lists what the file holds. Catch `NotAnArchive` and treat the file as a plain file: its first bytes only looked like an Archive.

[examples/worker-pipeline](../examples/worker-pipeline) is this pipeline, complete, on dramatiq, RabbitMQ, an S3-compatible server and Mongo.

### List and bundle a phone extraction

A full file system extraction of a phone is usually a stored ZIP64 of the device's files. Vendors often wrap it in an outer ZIP together with keychain files and hashes. The numbers below come from two public extractions on an S3-compatible server over a 1 Gb link: an iPhone 14 Plus (294,934 files, 18 GiB) and a Samsung A53 (131,416 files, 36 GiB).

1. If the extraction is inside a Deflate-compressed outer ZIP, copy the inner ZIP out to its own object first. Inside a compressed Member, every fetch decodes the inner ZIP from its start, and a file more than `discard_limit` (64 MiB) into it raises `DiscardLimitExceeded`.
2. List the files with `files(bucket, key)`. The iPhone listing took 5.6 s and 20 GETs.
3. To list the files inside the archives the phone holds as well, such as APKs, 7z files and gzip files, pass `nested=True`. The iPhone listing grew to 420,710 files in 171 s, and the Samsung listing to 1,035,144 files in 359 s. To spread that work over workers instead, use the [fan-out pipeline](#fan-out-across-workers).
4. Fetch selections with `write_many`, or `fetch_many` when the files fit in memory. A ZIP bundle of 29,496 iPhone files took 25 s, with 5,265 GETs.

```python
import zipfile

def bundle(client, files, path):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED, allowZip64=True) as archive:
        names = {file.pointer: file.path.lstrip("/") for file in files}

        def open_file(file):
            return archive.open(zipfile.ZipInfo(names[file.pointer]), "w", force_zip64=True)

        failed = []
        client.write_many(files, open_file, failed=failed)
        return failed
```

An Android extraction lists some files under several paths, because the device mounts one directory at several places. The Samsung extraction holds each app's private files under `/data/data`, `/data/user/0` and `/data_mirror/data_ce/null/0`, and shared storage under six paths. Each copy is its own ZIP entry with its own pointer. To fetch each content once, group ZIP records from `walk(bucket, key, nested=False)` by `record.size` and `record.crc32`, and confirm a match with a hash after the fetch.

### Store an E01 layout

An E01 is usually split into segment files, often 2 GB each, so a 2 TB Image has about 1,000 of them. Before a client can fetch from such an Image for the first time, it must learn where every chunk lives. It sends one HEAD per segment and walks each segment's chain of sections. At 97 segments on a store with 20 ms per request, that is 97 HEADs and 494 GETs, about 1 s, and each worker process pays it once per Image. At 1,000 segments a mount is about 6,000 requests, so 150 worker processes make about 900,000 per Image before they fetch their first files.

A layout is the result of that work, written down once. The scanner has already done it, so it saves the result as bytes. A worker that is given those bytes skips the HEADs and the section walk: the 97-segment first fetch drops to 5 GETs and no HEADs, about 0.11 s.

1. Choose a new `image_id` for each scan. Store the layout when the first record arrives, before sending any jobs. MongoDB stores the bytes as BinData.

   ```python
   saved = False
   async for path, record, pointer in client.walk("evidence", "laptop.E01", nested=False):
       if not saved:
           layout = await client.layout(pointer)
           if layout is not None:
               await db.layouts.update_one({"_id": image_id}, {"$set": {"layout": layout}}, upsert=True)
           saved = True
       if record.kind == "file":
           queue.send({"image_id": image_id, "pointer": str(pointer)})
   ```

2. Load the layout once per Image in each worker process. Concurrent jobs for that Image share the first lookup. The lock covers setup only, so fetches run in parallel. This example uses one async client per process and the PyMongo async API.

   ```python
   import asyncio
   from collections import defaultdict
   from pymongo.errors import PyMongoError

   locks = defaultdict(asyncio.Lock)
   loaded = set()

   async def fetch_job(job):
       image_id = job["image_id"]
       async with locks[image_id]:
           if image_id not in loaded:
               try:
                   doc = await db.layouts.find_one({"_id": image_id})
                   if doc is not None:
                       client.add_layout(doc["layout"])
               except (PyMongoError, ValueError):
                   pass  # Mount directly on the first fetch.
               loaded.add(image_id)
       return await client.fetch(job["pointer"])
   ```

   `SyncClient` has the same `layout` and `add_layout`.

What to know:

- A layout is made once per Image, at scan time. Pointers and Member keys do not change, and a fetch never writes or needs a new layout. Make a new one only when you scan the Image again.
- It is small: 3.6 KB at 97 segments, and about 260 KB at 2,000 segments, well under Mongo's 16 MB document limit. It holds the segments' names, ETags and sizes, and where each segment's sections and chunk tables lie. It holds no file data and no file names.
- A layout is checked, so a wrong one is never used. It names its Image's segments exactly, so a client uses it only for pointers into that same set of segments; a layout of another Image is ignored. Each GET still sends the ETag the layout lists, so a segment replaced since the scan raises `ObjectChanged` on its first read, as a pointer does.
- Without a layout, everything works as before: the worker mounts the Image the slow way on its first fetch. A missing document, a failed lookup, or `ValueError` from `add_layout` costs speed only.
- `add_layout` takes effect at the client's next mount of that Image. A client that has already mounted it keeps its mount.
- A client keeps every layout it is given for its lifetime, one per Image.
- Layouts cover EWF Images: E01, Ex01, L01 and Lx01. `layout` returns None for any other pointer.

### Keep a Manifest

```python
scan = await client.scan("evidence", "dump.zip")
await client.write_manifest(scan, "s3://manifests/dump.jsonl.gz", gzip=True)   # or a local path

stored = await client.read_manifest("s3://manifests/dump.jsonl.gz")
pointers = [stored.pointer(r) async for r in stored]
```

A Scan iterates once; a second loop raises `RuntimeError`. To both keep a Manifest and dispatch its records, write it, then read it back. An S3 upload of a Manifest is aborted on any error, so a partial Manifest never appears.

### Images

```python
scan = await client.scan("evidence", "laptop.E01")
print(scan.header.image.md5, scan.header.image.info.get("case_number"))
```

- Virtual disks (VHD, VHDX, VMDK, also inside an OVA) read like an E01: a scan lists their partitions.
- Name the first segment (`.E01` or `.Ex01`). deepfetch finds the rest (`.E02` … `.E99`, `.EAA` …) next to it. A raw Image split into `disk.dd.001`, `disk.dd.002` … (as FTK Imager writes it) is found the same way from its first object; so is a byte-split zip.
- A scan of a disk Image lists its partitions (`kind == "container"`), not their files. `client.scan_member(scan.pointer(partition))` lists a partition's files with their paths, and `walk` does both. An Image of a single Filesystem, with no partition table, lists its files directly, except APFS, which lists its volumes first. NTFS, APFS, HFS+, HFSX, ext2/3/4, FAT12/16/32 and exFAT are read; [formats.md](formats.md) lists the limits of each, and that DMG and the Apple Partition Map are not read yet.
- APFS: a scan of a container lists its volumes (`kind == "container"`, with `name`, `role` such as Data or System, and `encrypted`), as a partition table lists partitions. `scan_member` of a volume lists its files; `walk` does both. A hard link is listed under each of its names. Encrypted volumes raise `EncryptedMember` and sealed System volumes `InvalidArchive` when scanned, and `walk` lists them without entering them. See [ADR 0021](adr/0021-an-apfs-volume-is-a-layer-over-its-container.md).
- APFS snapshots: `snapshots=True` on `scan_member` of a volume lists its snapshots, one `container` record each, named `@` and the snapshot name. `scan_member` of a snapshot lists the files as they were then, and `walk(..., snapshots=True)` lists them after the live files.
- HFS+ and HFSX: every file, folder and symbolic link. A file hard link is listed at its own path and fetches the file it links to. The journal is not replayed. See [ADR 0022](adr/0022-an-hfs-file-is-addressed-by-its-catalog-leaf-node.md).
- macOS compressed files (decmpfs) on APFS and HFS+ decode on fetch, with their decoded size in the scan. `fetch(..., raw=True)` returns the resource fork that holds the compressed chunks, or for a small file the `com.apple.decmpfs` attribute value.
- `scan.header.image` holds what the imager stored: the media MD5 and SHA-1, and acquisition fields such as `case_number`, `examiner`, `acquired`, `model` and `serial_number`, as stored.
- Volume Shadow Copies: pass `snapshots=True` to `scan` or `scan_member` of an NTFS volume (`deepfetch ls --snapshots`) to list its snapshots instead of its files, one `container` record each, named `@GMT-YYYY.MM.DD-HH.MM.SS` from its creation time. `scan_member` of a snapshot lists the files as they were then. `walk(..., snapshots=True)` lists the live files, then each snapshot's. A snapshot's pointer names its store GUID, so it still fetches after older snapshots are deleted; a fetch after the store itself is gone raises `MemberMismatch`.
- Logical evidence files (EnCase L01 and Lx01) scan like an Archive: one `file` or `dir` record per entry, with paths below the collection's root, `name:stream` for an NTFS named stream, and `deleted` set for an entry EnCase marked deleted. `record.md5` and `record.sha1` are the hashes EnCase stored; a fetch of the whole file checks the MD5 and raises `CorruptData` on a mismatch. A fetch reads only the file's bytes, never the file list. Name the first segment (`.L01` or `.Lx01`).
- Deleted files: pass `deleted=True` to `scan`, `scan_member` or `walk` (`deepfetch ls --deleted`) to also list the deleted files NTFS, FAT and exFAT still record, with `record.deleted` set. They fetch like any file, but their clusters may have been reused since the deletion, and a deleted FAT file is read as one contiguous run from its first cluster. See [ADR 0017](adr/0017-deleted-files-are-an-opt-in-flag-on-the-filesystem-layer.md).
- BitLocker volumes scan as the Filesystem inside them when `keys=` unlocks them; see Passwords and volume keys.
- The journal and other encrypted volumes (fscrypt, EnCase encryption, BitLocker on Windows Vista) are not read.

### Passwords and volume keys

Pass `password=` (a str is UTF-8) to `files`, `walk`, `scan_member`, `fetch`, `stream`, `fetch_many` and `write_many` for encrypted zip and 7z Members. A 7z whose header is encrypted also needs it on `scan`. `ZipRecord.encrypted` and `SevenZipRecord.encrypted` say which files need one. A wrong password raises `WrongPassword`. `fetch(..., raw=True)` returns the encrypted bytes without one.

`EncryptedMember.password_helps` is False for encryption deepfetch does not open: PKWARE strong encryption, EFS, fscrypt, FileVault and EnCase. A scan marks a zip Member with PKWARE strong encryption in `ZipRecord.strong`, and its fetch raises before any GET, with or without a password. A pointer from a scan before 1.4.2 has no such mark: its fetch with no password says a password may help, and one with a password says it does not. `EncryptedMember.extra` is `"aes"` when a BitLocker volume needs `deepfetch[aes]` installed first.

Pass `keys=` to `scan`, `scan_member`, `walk`, `fetch` and `stream` for BitLocker volumes (ADR 0020):

```python
from deepfetch import VolumeKey

keys = [VolumeKey.recovery("123456-..."), VolumeKey.startup_key(open("key.BEK", "rb").read())]
scan = await client.scan("bucket", "laptop.E01", keys=keys)
```

Every key is tried on every locked volume. A pointer never holds a key, so a worker passes the same `keys=` to `fetch`. No key raises `EncryptedMember`, and keys that do not fit raise `WrongPassword`; `walk` lists such a volume without entering it. A recovery password or password costs about 0.9 s once per mounted volume. TPM protectors cannot be opened from an image; pass the recovery password, startup key or FVEK instead.

### Storage

With no arguments, `Client()` reads its settings from the environment: `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_REGION` or `AWS_DEFAULT_REGION`, `AWS_ENDPOINT_URL`, `AWS_ALLOW_HTTP` and `AWS_VIRTUAL_HOSTED_STYLE_REQUEST`. Keyword arguments win over the environment, and go to obstore's [S3Store](https://developmentseed.org/obstore/latest/api/store/aws/), one per bucket. For MinIO or another S3-compatible server:

```python
client = deepfetch.Client(endpoint="http://minio:9000", access_key_id="...", secret_access_key="...",
                          region="us-east-1", virtual_hosted_style_request=False,
                          client_options={"allow_http": True})
```

The CLI reads the same environment variables: `AWS_ENDPOINT_URL=http://minio:9000 AWS_ALLOW_HTTP=true AWS_VIRTUAL_HOSTED_STYLE_REQUEST=false deepfetch ls s3://bucket/key`.

obstore retries 5xx errors, timeouts and dropped connections up to 10 times, for up to 3 minutes, before it raises. `retry_config={"max_retries": 3, "retry_timeout": timedelta(seconds=30)}` shortens that for a worker that retries on its own.

If you already have a configured boto3 client, pass `reader=deepfetch.Boto3Reader(s3)`. For files on disk, `reader=deepfetch.LocalReader(root)` reads `root/bucket/key`. `deepfetch check-store s3://bucket/prefix` checks that an endpoint supports every call deepfetch makes.

### Command line

```
deepfetch ls s3://bucket/disk.E01 [--flat] [--deleted] [--snapshots]
deepfetch manifest s3://bucket/dump.zip -o dump.jsonl [--gzip]
deepfetch manifest pointers dump.jsonl
deepfetch fetch dfp1.… -o out.bin [--first N] [--raw]
deepfetch fetch-many pointers.txt -o DIR
deepfetch pointer decode dfp1.…
deepfetch pointer key dfp1.…
deepfetch check-store s3://bucket/prefix
```

`ls` prints every file at every depth, tab-separated: path, kind, size and pointer. `fetch-many` reads one pointer per line, from a file or `-` for stdin, and writes each Member to DIR under its Member key ([Solid archives](#solid-archives)). `ls`, `manifest`, `fetch`, `fetch-many` and `check-store` take `--local ROOT`, `--password` and `--key KIND:VALUE` (repeatable: `recovery:DIGITS`, `password:TEXT`, `startup-key:FILE.BEK`, `fvek:HEX`), before or after the command name. `DEEPFETCH_PASSWORD` stands in for `--password` and keeps the password out of the shell history.

`fetch -o PATH` stages regular files beside the destination. A failed read leaves an existing file intact. The CLI follows symbolic links and retains ordinary POSIX permission bits on existing files. Replacement creates a new file, so other hard links retain the original contents. Standard output, devices and pipes receive bytes as they arrive. A late error cannot retract those bytes. A prefix requested with `--first` does not verify the rest of the file.

`fetch-many` streams each file to a temporary directory inside DIR. It replaces the destination only after the stream finishes and all available checks pass. A failed member leaves any existing file intact.

## Records and metadata

Every record has `kind`, `path` and `size`:

| Field | Holds |
| --- | --- |
| `kind` | `file`, `dir`, `link` (a symbolic link or reparse point), `container` (a partition), or `other` (a device node, an anti-item) |
| `path` | The location inside its parent, `/`-joined. A walk joins the levels: `partition3/Users/a.zip/b.txt` |
| `size` | Bytes once decoded, or None when unknown until decoded (a bare gzip stream) |

`record.meta()` returns the file's metadata, only the fields the format stores and the entry holds:

| Field | Meaning |
| --- | --- |
| `mtime` | Content last changed |
| `atime` | Last accessed |
| `ctime` | Metadata last changed (the NTFS MFT entry, the ext inode). Not creation time |
| `btime` | Created |
| `fn_mtime`, `fn_atime`, `fn_ctime`, `fn_btime` | NTFS only: the same four from the `$FILE_NAME` of this name. Tools that change file times usually change only the first set, so a difference is worth a look |
| `mode` | POSIX mode |
| `uid`, `gid`, `uname`, `gname` | Owner ids and names |
| `attrib` | Windows or DOS attribute flags |

Times are ISO 8601 strings, to the precision the format stores, with trailing zeros of the fraction dropped: an NTFS time can read `…45.4968585Z` and its neighbour `…45.498862Z`. A zero time in a zip's NTFS extra field, which 7-Zip writes for a time it did not keep, is left out. NTFS and 7z times of zero read as `1601-01-01T00:00:00Z`, as stored: a zeroed NTFS time can be a sign of tampering. The suffix says what the format knows about the zone:

| Suffix | Meaning | Formats |
| --- | --- | --- |
| `Z` | UTC | NTFS, ext, tar, 7z, gzip, zip extra fields |
| `+10:00` | Local time with this offset | exFAT, when it stored one |
| none | Local time, zone unknown | FAT, exFAT without an offset, the zip MS-DOS time |

A FAT access time is a date, `2024-05-17`. Which fields each format fills:

| Format | Times | Owner and mode | `attrib` |
| --- | --- | --- | --- |
| NTFS | all four, plus `fn_` times, to 100 ns | none | yes |
| ext2/3/4 | all four (`btime` needs ext4-size inodes), to 1 ns | `mode`, `uid`, `gid` | none |
| APFS | all four, to 1 ns | `mode`, `uid`, `gid` | none (`flags` holds the BSD flags) |
| HFS+, HFSX | all four, to 1 s | `mode`, `uid`, `gid` | none (`flags` holds the BSD flags) |
| FAT | `mtime` (2 s), `btime` (10 ms), `atime` (date) | none | yes |
| exFAT | `mtime`, `btime`, `atime` (10 ms) | none | yes |
| zip | `mtime`; `atime` and `btime` when an NTFS or extended timestamp field holds them | `mode` (Unix), `uid`, `gid` (0x7875 field) | DOS and Windows writers |
| tar | `mtime`, and `atime`, `ctime` from PAX | `mode`, `uid`, `gid`, `uname`, `gname` | none |
| 7z | `mtime`, `btime`, `atime`, to 100 ns | `mode` when stored | yes |
| gzip | `mtime` | none | none |
| L01, Lx01 | all four, to 1 s | none | none (`flags` holds EnCase's entry flags) |

A hard-linked file is one record per name, with the same Member key. Each format's record type adds its own fields, such as `ZipRecord.method` or `PartitionRecord.type`; their docstrings in `deepfetch.models` describe them. [ADR 0016](adr/0016-file-metadata-is-one-field-set-of-exact-time-strings.md) explains the choices.

## Errors and retries

Every deepfetch error derives from `DeepfetchError`, in this tree:

```
DeepfetchError
├── InvalidPointer
│   ├── UnsupportedPointerVersion
│   └── UnsupportedFormat
├── InvalidManifest
├── ObjectChanged
├── InvalidArchive
│   └── NotAnArchive
├── MemberMismatch
├── IntegrityError
│   ├── ShortRead
│   ├── CRCMismatch
│   ├── SizeMismatch
│   └── CorruptData
├── UnsupportedCompressionMethod
├── EncryptedMember
│   └── WrongPassword
├── DiscardLimitExceeded
└── UnsupportedNesting          (no longer raised)
```

| Error | Means | Do |
| --- | --- | --- |
| `ShortRead` | Storage returned fewer bytes than the object holds, or than a read needed from an object whose size the pointer does not record | Retry once; if it repeats, treat the data as damaged. Catch it before `IntegrityError` |
| `ObjectChanged` | The object was replaced since the scan | Do not retry. Scan it again |
| `MemberMismatch` | The bytes at the pointer's address belong to another file | The pointer does not fit the object: scan again |
| `NotAnArchive` | `scan` or `scan_member` found no format | Treat it as a plain file. Catch it before `InvalidArchive` |
| `InvalidArchive` | A format deepfetch cannot read, or a damaged one, such as a structure that points past the end of bytes whose size is known | Record it; retrying does not help |
| `CRCMismatch`, `SizeMismatch`, `CorruptData` | The bytes fail their checks | Record it; the stored data is damaged |
| `WrongPassword` | The password or keys do not fit | Fetch with the right ones |
| `EncryptedMember` | Encrypted. `password_helps` says whether a password or key can open it; `extra` names an extra to install first | If `extra`, install it. Else if `password_helps`, pass `password=` or `keys=`. Else record it; `raw=True` still returns the stored bytes |
| `UnsupportedCompressionMethod` | No decoder; `extra` names the extra that adds one, if any | Install the extra, or record it |
| `DiscardLimitExceeded` | The file sits deep in a compressed stream | Raise `discard_limit`, or scan with checkpoints (below) |
| `InvalidPointer`, `UnsupportedPointerVersion`, `UnsupportedFormat` | A pointer this deepfetch cannot read | Upgrade the worker |
| `InvalidManifest` | A Manifest that does not decode, or is from a newer deepfetch | Upgrade, or write the Manifest again |

Storage errors are not `DeepfetchError`s. They reach you as the reader's own exceptions, after the reader's own retries:

| Reader | Not found | Denied | Other |
| --- | --- | --- | --- |
| `ObstoreReader` (default) | `FileNotFoundError` | an exception from `obstore.exceptions` | exceptions from `obstore.exceptions`, after obstore's retries |
| `Boto3Reader` | `botocore.exceptions.ClientError` with a 404 code | `ClientError` with a 403 code | botocore's exceptions, after its retries |
| `LocalReader` | `FileNotFoundError` | `PermissionError` | `OSError` |

Not found and denied do not get better with retries. Other storage errors are worth a later retry. `ValueError` and `TypeError` mean a call was wrong, such as a bad `s3://` URL or `snapshots=True` on a format that has none. `RuntimeError` means a Scan was iterated twice.

## Performance checklist

Check these first when throughput is low. The next section explains the costs behind them.

- Keep one client per worker process. A client keeps the Images and Filesystems it has mounted, so its later fetches do not read their metadata again.
- List with `files(bucket, key)` and leave `nested` off unless you need every level in one pass. A flat listing of a 295,000-file phone extraction takes 20 GETs.
- Pass a selection to `fetch_many` or `write_many` together, not one `fetch` per file. Nearby ZIP files then share reads, and each solid block decodes once.
- Keep large evidence archives out of compressed outer archives. Copy a stored ZIP out of a Deflate ZIP before you list it, and repack a solid 7z or `.tar.xz` if workers fetch single files from it.
- Install the extras your sources need. Without `deepfetch[zstd]` on Python 3.13 or earlier, a nested listing of the iPhone 14 Plus extraction cannot open 483 Zstandard files.
- For an E01 split into many segments, [store its layout](#store-an-e01-layout) at scan time.
- For a `.tar.gz` that workers fetch from one file at a time, scan with `checkpoints=` so each fetch starts near its file.
- Set `walk_block` for your storage. The default, 256 KiB, suits S3-compatible storage on your own network, where bandwidth limits a walk. For cloud S3, where each GET's latency limits it, use `Client(walk_block=1 << 20)`: a walk with 30 ms per GET takes about half as long. [ADR 0026](adr/0026-a-walk-reads-more-bytes-to-send-fewer-requests.md) has the measurements.

## Cost and tuning

- **Requests.** A fetch from a plain zip is one GET, up to 32 MiB. A longer range is read as 8 MiB ranges, 4 at a time, in order, because one S3 stream is far slower than several; an E01 likewise loads up to 3 runs of chunks ahead of the one it returns. The first fetch from an Image also reads its layout (one HEAD per segment, one small GET per section per segment, then the needed tables), and a `Client` keeps mounted Images, so later fetches from the same Image pay only for their data. Keep one Client per process for that reason. A stored E01 layout skips the HEADs and the section GETs ([Store an E01 layout](#store-an-e01-layout)).
- **Files inside compressed streams.** A file in a `.tar.gz`, or in a zip inside a deflated zip, can only be reached by decoding from the stream's start. deepfetch decodes and discards up to `discard_limit` bytes (64 MiB by default) and raises `DiscardLimitExceeded` past it. Set `Client(discard_limit=None)` to allow any amount, or scan with `checkpoints="s3://bucket/key.dfi"` to write an index that lets a fetch start near its file. The index holds a checkpoint every 1 MiB of decoded bytes, about 2.6% of the tar's size, so a fetch decodes on average 0.5 MiB before its file. An index written before 1.4.2, at 4 MiB, keeps working. Checkpoints cover gzip and Deflate only; [Solid archives](#solid-archives) covers the rest. Building an index needs a zlib library: the system libz on Linux and macOS, and on Windows the `zlib1.dll` that python.org Python 3.12 and later install. Other Windows builds need `DEEPFETCH_ZLIB` ([Environment variables](#environment-variables)). A fetch that uses an index needs no zlib library, on every platform: it inflates with isal.
- **Tar scans.** A tar has no index, so a scan walks its headers, and each header gives the place of the next. Reading the data between headers costs bandwidth, while hopping over it costs a round trip that must finish before the next header can be read. A scan therefore reads through every gap up to 64 MiB, with 32 windows of 4 MiB in flight, and hops only over larger Members. On a store with 20 ms per GET, an iOS file system extraction of 1 million files and about 740 GB scans in about 8 minutes.
- **Archives inside compressed files.** A zip, tar or filesystem Image stored inside a compressed Member, such as an Android compressed APEX, is read at many offsets. In a walk, a client decodes such a Member of up to 64 MiB once, on the first read, and keeps it for the Container on it, up to 256 MiB of these per client, loads in flight included. Larger Members, Members that do not fit, and reads outside a walk decode from the Member's start for each read, within `discard_limit`. A walk probes the files of one solid block, a 7z folder or a compressed tar, with one decode of the block.
- **Memory.** Every decoder call produces at most 1 MiB, and scans read in `chunk_size` windows (8 MiB). A tar scan holds up to 128 MiB in flight. A walk keeps up to 64 blocks of `walk_block` bytes, with up to 16 more read ahead, and frees them when it ends: 16 MiB plus 4 MiB at the default, and up to 1 GiB plus 256 MiB at the 16 MiB maximum. A client keeps up to 256 MiB of decoded compressed Members ([ADR 0026](adr/0026-a-walk-reads-more-bytes-to-send-fewer-requests.md)). A scan's memory grows with the number of directories, and for ext with the number of inodes (about 70 bytes each).
- **Compressed files in a Filesystem.** A file under NTFS compression, CompactOS (WOF) or macOS compression is read in batches of chunks, up to 4 MiB decoded each, with up to 4 batches in flight, so a large file costs about one request latency per 4 batches rather than one per batch. WOF and decmpfs read the chunk table of a file up to 1 GiB in one GET before the chunks. With `deepfetch[ntfs]`, a 64 MiB CompactOS XPRESS file fetches in 0.3 to 0.4 s on a store with 20 ms per GET, where 1.7 took 3.4 s.
- **Throughput.** Stream decoders (Deflate, LZMA and the rest) run in worker threads, so one process with several threads decodes in parallel. For NTFS compression, CompactOS (WOF) and macOS compressed files, the client sends batches of 1 MiB or more to a worker thread when a native decoder is available. Pure Python decoders yield between chunks in large batches so other reads can progress. Give each process its own client and run several processes. deepfetch has its own decoders for these, in pure Python. On Linux, one core decodes about 19 MB/s of LZNT1, 7 to 9 MB/s of XPRESS Huffman (CompactOS's default), 10 MB/s of LZX, 10 to 25 MB/s of LZFSE and 25 MB/s of LZVN. At 100 workers on 28 threads, a source whose every file is compressed this way reaches about 4,226 files/s with LZNT1, 1,518 with XPRESS and 2,073 with LZFSE, against 9,000 to 11,000 for zip or tar. `deepfetch[ntfs]` decodes LZNT1 and XPRESS Huffman 7 to 28 times as fast, and `deepfetch[lzfse]` LZFSE and LZVN 25 to 50 times, on Linux and macOS. With both installed, the same sources reach about 8,808, 8,388 and 7,000 files/s. They give the same bytes. On corrupt data they can differ from the pure decoders: libfwnt's XPRESS can return bytes where a pure decoder raises `CorruptData`, since none of these formats carries a checksum. Whenever a compiled decoder fails, the pure one decides. LZX, LZBITMAP and ADC stay pure Python: libfwnt gets some LZX chunks wrong, and the others have no package.

## Solid archives

A solid archive compresses many files as one stream. To reach a file, a fetch decodes every byte before it in that stream and throws them away. Each fetch pays that cost again, so workers fetching files from one solid archive in parallel repeat the same decoding many times over. These formats are solid:

- A 7z solid block: the 7-Zip default, up to several GB per block.
- A `.tar.xz`, `.tar.bz2`, `.tar.zst` or `.tar.lz4`: the whole tar is one stream.
- A file inside a bzip2, xz, Zstandard or lz4 Member of a zip, if that Member is itself an archive.

A single `fetch` from these formats works, within `discard_limit`. It is slow: a file 1 GB into a solid 7z block costs about 10 s of CPU, where a zip or plain tar serves over 1,000 files per second at 100 workers. `.tar.gz` with a checkpoint index is the exception, because a fetch starts within 1 MiB of its file. For `.tar.bz2`, a scan records the bzip2 block each file starts in. A fetch using a restart checks the whole block CRC even for a small file. Individual reads reached 338 files/s at 100 workers.

**Fetch a solid block at once.** `fetch_many` takes many pointers and decodes each solid block once, from its start to its last wanted file, handing each file over as the decode passes it. `pointer.block` names the block a pointer belongs to, or is None for a pointer outside a solid block. Group the pointers by block on the scan side and send one job per block:

```python
from collections import defaultdict

blocks = defaultdict(list)
async for record in scan:
    if record.kind == "file":
        pointer = scan.pointer(record)
        block = pointer.block
        if block is None:
            queue.send({"pointers": [str(pointer)]})
        else:
            blocks[block].append(str(pointer))
for pointers in blocks.values():
    queue.send({"pointers": pointers})   # one job per block

# in the worker
async for pointer, data in client.fetch_many(job["pointers"]):
    if isinstance(data, deepfetch.DeepfetchError):
        handle_error(pointer, data)   # this Member failed; the others go on
    else:
        handle_file(pointer, data)
```

- Files within a block come out in archive order. Files without a block come out as their reads finish. Each comes with the pointer as it was given, string or `MemberPointer`. Each pointer given is answered once, so a pointer given twice is answered twice.
- A file that fails its own check (CRC, size) is answered with its error in place of bytes, and the rest of the block goes on. When the block's decode itself fails, every file of the block not yet answered gets that error. A storage error, such as `ObjectChanged`, raises.
- A block is one 7z folder, or for a compressed tar, the files whose seek checkpoint or bzip2 restart point falls in the same 64 MiB of the decoded tar. So a large `.tar.bz2` or `.tar.gz` with checkpoints splits into many blocks for many workers. A `.tar.xz`, `.tar.zst` or `.tar.lz4` and a `.tar.gz` without checkpoints have one block each, which one worker decodes once.
- `discard_limit` caps only the bytes decoded before a block's first wanted file. Between wanted files, the decode goes on however far apart they are.
- After the solid blocks, the client schedules up to eight independent jobs at a time. A job can read several nearby ZIP Members.

At 100 workers on the fan-out benchmark, grouped this way, a solid 7z reaches 2,038 files/s, `.tar.xz` 1,826, `.tar.gz` without checkpoints 2,210 and `.tar.bz2` 1,675. Ungrouped, each is far below 1,000.

**Why 7z has no checkpoints.** A gzip checkpoint holds the last 32 KiB of output, which is all Deflate needs to restart. LZMA and LZMA2 need their whole dictionary, 16 to 64 MiB, to restart anywhere except at a dictionary reset. 7-Zip resets the dictionary only when it splits the work across threads. Measured with 7-Zip 24.08 on 262 MiB of text, the resets come every 64 MiB at `-mx5`, every 256 MiB at `-mx9`, and never with `-mmt=1`. LZMA2 decodes at about 106 MiB/s per thread, so at `-mx5` a fetch would still decode 32 MiB on average: about 90 files per second at best, a tenth of zip's rate. Checkpoints would also need a second index format. deepfetch 1.6 therefore leaves 7z without checkpoints.

For one file at a time from a solid 7z or `.tar.xz`, repack it as zip, non-solid 7z (`7z a -ms=off`) or `.tar.gz` with a checkpoint index.

## Environment variables

| Variable | Read by | Effect |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | `Client()` with no `reader=`, and the CLI | S3 credentials. Keyword arguments to `Client` win |
| `AWS_REGION`, `AWS_DEFAULT_REGION` | the same | The S3 region |
| `AWS_ENDPOINT_URL`, `AWS_ALLOW_HTTP`, `AWS_VIRTUAL_HOSTED_STYLE_REQUEST` | the same | An S3-compatible server such as MinIO ([Storage](#storage)) |
| `DEEPFETCH_PASSWORD` | the CLI only | Stands in for `--password`, so the password stays out of shell history |
| `DEEPFETCH_ZLIB` | a scan with `checkpoints=` | The path of the zlib library that builds a checkpoint index. When set, deepfetch tries only this path |

`DEEPFETCH_ZLIB` matters only when a scan writes a checkpoint index. On Linux and macOS, deepfetch loads the system libz and the variable is rarely needed. On Windows, deepfetch loads the `zlib1.dll` that python.org Python 3.12 and later install in their `DLLs` folder. Python 3.11, the embeddable and NuGet packages and other builds may not have that file; set `DEEPFETCH_ZLIB` to any 64-bit zlib DLL, such as Git for Windows' `C:\Program Files\Git\ucrt64\bin\zlib1.dll`. deepfetch skips a library whose `uLong` size does not match the platform's. If no library loads, the scan raises `ValueError` at the call, before it reads anything, and the message lists the paths it tried. A fetch never reads `DEEPFETCH_ZLIB`.

## Compatibility

Releases follow semantic versioning. From 1.0, a minor release adds and a major release may remove or change calls, but no release breaks the promises below. [CHANGELOG.md](../CHANGELOG.md) lists what each release changed.

- Pointer strings and Member keys stay valid across deepfetch releases. Tests pin their exact bytes, and a change to either needs a new version prefix.
- A worker reads every pointer an equal or older deepfetch made. Upgrade workers before the scanners that send them pointers.
- Manifests are versioned in their first line. This release writes version 3 and reads 1 to 3.

## Offline Linux installation

Download `deepfetch-VERSION-linux-x86_64.zip` from [GitHub Releases](https://github.com/ratstallion/deepfetch/releases) and extract it on the target system. The bundle includes all optional runtime dependencies. Use x86-64 Linux with glibc 2.28 or newer and CPython 3.11, 3.12 or 3.13 with pip and venv. In the extracted directory, run these commands with your installed Python version.

```sh
python3.12 -m venv .venv
source .venv/bin/activate
bash install.sh
```

The script checks wheel hashes with sha256sum, installs without an index and runs `pip check` and `deepfetch doctor --strict`. Activate the same environment in later shells.

## Container image

The Linux image includes the CLI, Python library and all eight extras on AMD64 and ARM64. It uses a non-root account. Run `deepfetch doctor` on a Python install or `docker run --rm "$image" doctor` in Docker. The command checks the current environment offline. A Python fallback works without native acceleration. Use `doctor --strict` to exit with status 1 if any optional check fails.

To build a local image, run these commands in the repository root.

```sh
docker build -t deepfetch:dev .
image=deepfetch:dev
```

After publication, use `image=ghcr.io/ratstallion/deepfetch:1.10` for the newest 1.10 patch. Use a full version such as `1.10.0` for a specific release or `latest` for the newest stable version.

### Local files in PowerShell

Place `input.zip` in the current directory. The CLI uses the same address syntax for both storage types. With `--local /data`, `s3://./input.zip` identifies the mounted file. No network access is needed.

```powershell
$image = "deepfetch:dev"
$reader = @("run", "--rm", "--network", "none", "-v", "${PWD}:/data", $image, "--local", "/data")
$rows = docker @reader ls s3://./input.zip
$rows
$pointer = (@($rows)[0] -split "\t")[3]
docker @reader fetch $pointer -o /data/first.bin
```

This example selects the first row and overwrites `first.bin`. For evidence, mount the input directory read-only with `:ro` and mount a separate writable output directory. On Linux, add `--user "$(id -u):$(id -g)"` before the image name to write as the current user.

### S3 in Bash

Pass AWS settings at runtime. Keep the environment file outside the repository. Use the fourth tab-separated field of the chosen row as the pointer.

```sh
docker run --rm --env-file "$HOME/deepfetch.env" "$image" ls s3://evidence/acquisition.E01
docker run --rm --env-file "$HOME/deepfetch.env" --user "$(id -u):$(id -g)" \
  -v "$PWD:/out" "$image" fetch "$pointer" -o /out/result.bin
```

### Python workers

Import Deepfetch in a long-lived worker to reuse connections. A derived image can replace the CLI entry point.

```dockerfile
FROM ghcr.io/ratstallion/deepfetch:1.10.0
COPY worker.py /app/worker.py
ENTRYPOINT ["python", "/app/worker.py"]
```

## Nested EWF images

Upgrade fetch workers before scanners. A 1.8 worker cannot read a pointer into a nested EWF image. During rollout, use `nested=False` and defer explicit expansion of those images. Only the outer image can reuse a saved layout. See [formats](formats.md) for limits.
