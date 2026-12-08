# deepfetch guide

How to use deepfetch, from install to running it across many workers. The [README](../README.md) has the short version. The design records are in [adr/](adr/), and what each release changed is in [spec/](spec/).

## Install

Install deepfetch from PyPI, with the extras you need:

```
pip install "deepfetch[aes,brotli,deflate64,zstd]"
```

| Extra | Adds | Install it when |
| --- | --- | --- |
| `aes` | WinZip AES zip Members and 7zAES (through `cryptography`) | Archives may be encrypted |
| `brotli` | Brotli zip Members (method 34) | You read Microsoft Store app packages |
| `deflate64` | Deflate64 (method 9), through LGPL `inflate64` | Archives come from Windows Explorer, which writes Deflate64 for large files |
| `zstd` | Zstandard (methods 93 and 20) below Python 3.14 | Archives come from newer zip or 7z tools |

A Member whose method needs a missing extra raises `UnsupportedCompressionMethod` before any request. Its `extra` attribute names the extra to install. Python 3.11 or later.

## Four ideas

- **Archive or Image.** One object in storage: a zip, 7z, tar or gzip Archive, or a disk Image (E01, Ex01, or raw bytes). An E01 in many segment files counts as one Image. deepfetch finds the format from the bytes, not the name.
- **Scan.** Reading an object's index and listing what it holds, as one record per file, directory or partition. A scan reads only the index: the zip central directory, the NTFS MFT, the tar headers.
- **Member pointer.** A string, `dfp1.…`, that says exactly where one file's bytes are, through every layer (E01 → partition → NTFS → zip → file). A worker fetches the file from the pointer alone, with no scan and usually one ranged GET. A pointer pins the object's ETag, so it never returns bytes from a replaced object.
- **Member key.** `pointer.key()`, a `dfk1.…` string that names the file, not its location details. Use it as a database key: it is the same for every pointer to the same file, including every hard-linked name of one file.

A **Manifest** is a scan written to JSON Lines, so the scan runs once and its pointers can be dispatched later.

## Recipes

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

### Synchronous code and dramatiq

`SyncClient` has the same methods, blocking. Create one per process and share it between threads:

```python
client = deepfetch.SyncClient()
for record in client.scan("evidence", "dump.zip"):
    ...
data = client.fetch(pointer)
```

It runs one event loop on a private thread, and decodes in a thread pool, so the threads of one process decode in parallel. One SyncClient per process is faster than one per thread, and keeps one cache of mounted Images.

### List everything, at every depth

```python
async for path, record, pointer in client.walk("evidence", "laptop.E01"):
    print(path, record.kind, record.size)
# partition3/Users/ann/Downloads/photos.zip/IMG_0001.jpg file 2483021
```

`walk` scans partitions, then the Filesystem in each, then every file whose first 2 KiB name a format deepfetch reads (`nested=True`, the default), so a zip inside a zip inside an E01 is found whatever its name. Each file costs one small GET to check its first bytes, 16 at a time (`concurrency=`). A file that cannot be opened (encrypted with no password, corrupt, an unsupported method) is listed as a file and not entered. Walks stop 32 layers deep, so an Archive that contains itself ends. `deepfetch ls s3://evidence/laptop.E01` prints the same list.

### Fan out across workers

A pipeline that spreads work over many workers scans one level per message instead of walking:

1. Scan the object. Send partitions (`kind == "container"`) back to the scan queue, and files to the fetch queue.
2. In the fetch worker, read the file. If `deepfetch.detect_format(first_2_kib)` names a format, send it to the scan queue.
3. In the scan worker, `client.scan_member(pointer)` scans what a file or partition holds. Catch `NotAnArchive` and treat the item as a plain file: its first bytes only looked like an Archive.

[examples/worker-pipeline](../examples/worker-pipeline) is this pipeline, complete, on dramatiq, RabbitMQ, an S3-compatible server and Mongo.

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
- A scan of a disk Image lists its partitions (`kind == "container"`), not their files. `client.scan_member(scan.pointer(partition))` lists a partition's files with their paths, and `walk` does both. An Image of a single volume, with no partition table, lists its files directly. NTFS, APFS, HFS+, HFSX, ext2/3/4, FAT12/16/32 and exFAT are read.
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

Pass `password=` (a str is UTF-8) to `fetch`, `stream`, `scan_member` and `walk` for encrypted zip Members, and to `scan` for a 7z whose header is encrypted. A wrong password raises `WrongPassword`. `fetch(..., raw=True)` returns the encrypted bytes without one.

Pass `keys=` to `scan`, `scan_member`, `walk`, `fetch` and `stream` for BitLocker volumes (ADR 0020):

```python
from deepfetch import VolumeKey

keys = [VolumeKey.recovery("123456-..."), VolumeKey.startup_key(open("key.BEK", "rb").read())]
scan = await client.scan("bucket", "laptop.E01", keys=keys)
```

Every key is tried on every locked volume. A pointer never holds a key, so a worker passes the same `keys=` to `fetch`. No key raises `EncryptedMember`, and keys that do not fit raise `WrongPassword`; `walk` lists such a volume without entering it. A recovery password or password costs about 0.9 s once per mounted volume. TPM protectors cannot be opened from an image; pass the recovery password, startup key or FVEK instead.

### Storage

With no arguments, `Client()` reads AWS credentials and settings from the `AWS_*` environment variables. Other endpoints take obstore options:

```python
client = deepfetch.Client(endpoint="http://minio:9000", access_key_id="...", secret_access_key="...",
                          region="us-east-1", virtual_hosted_style_request=False,
                          client_options={"allow_http": True})
```

If you already have a configured boto3 client, pass `reader=deepfetch.Boto3Reader(s3)`. For files on disk, `reader=deepfetch.LocalReader(root)` reads `root/bucket/key` (the CLI's `--local ROOT`). `deepfetch check-store s3://bucket/prefix` checks that an endpoint supports every call deepfetch makes.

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

Times are ISO 8601 strings with exactly the stored precision, and a suffix that says what the format knows about the zone:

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

Every deepfetch error derives from `DeepfetchError`. Storage errors (not found, access denied, throttling, network) reach you as your storage client's own exceptions; the client already retries throttling and dropped connections.

| Error | Means | Do |
| --- | --- | --- |
| `ObjectChanged` | The object was replaced since the scan | Do not retry. Scan it again |
| `NotAnArchive` | `scan` or `scan_member` found no format | Treat it as a plain file |
| `InvalidArchive` | A format deepfetch cannot read, or a damaged one | Record it; retrying does not help |
| `MemberMismatch` | The bytes at the pointer's address belong to another file | The pointer does not fit the object: scan again |
| `ShortRead` | Storage returned fewer bytes than asked | Retry once; then treat as damaged |
| `CRCMismatch`, `SizeMismatch`, `CorruptData` | The bytes fail their checks | Record it; the stored data is damaged |
| `EncryptedMember`, `WrongPassword` | A password is needed, or wrong | Fetch with `password=`, or `raw=True` |
| `UnsupportedCompressionMethod` | No decoder; `e.extra` names the extra | Install the extra |
| `DiscardLimitExceeded` | The file sits deep in a compressed stream | Raise `discard_limit`, or scan with checkpoints (below) |
| `InvalidPointer`, `UnsupportedFormat` | A pointer this deepfetch cannot read | Upgrade the worker |

## Cost and tuning

- **Requests.** A fetch from a plain zip is one GET, up to 32 MiB. A longer range is read as 8 MiB ranges, 4 at a time, in order, because one S3 stream is far slower than several; an E01 likewise loads up to 3 runs of chunks ahead of the one it returns. The first fetch from an Image also reads its layout (one small GET per section per segment, then the needed tables), and a `Client` keeps mounted Images, so later fetches from the same Image pay only for their data. Keep one Client per process for that reason.
- **Files inside compressed streams.** A file in a `.tar.gz`, or in a zip inside a deflated zip, can only be reached by decoding from the stream's start. deepfetch decodes and discards up to `discard_limit` bytes (64 MiB by default) and raises `DiscardLimitExceeded` past it. Set `Client(discard_limit=None)` to allow any amount, or scan with `checkpoints="s3://bucket/key.dfi"` (Linux and macOS) to write an index that lets a fetch start near its file. A file deep in a 7z solid block counts against `discard_limit` too; checkpoints do not apply to 7z.
- **Tar scans.** A tar has no index, so a scan walks its headers, and each header gives the place of the next. Reading the data between headers costs bandwidth, while hopping over it costs a round trip that must finish before the next header can be read. A scan therefore reads through every gap up to 64 MiB, with 32 windows of 4 MiB in flight, and hops only over larger Members. On a store with 20 ms per GET, an iOS file system extraction of 1 million files and about 740 GB scans in about 8 minutes.
- **Memory.** Every decoder call produces at most 1 MiB, and scans read in `chunk_size` windows (8 MiB). A tar scan holds up to 128 MiB in flight. A scan's memory grows with the number of directories, and for ext with the number of inodes (about 70 bytes each).
- **Throughput.** Decoding runs in worker threads, so one process with several threads decodes in parallel. The pure-Python decoders run at about 60 MB/s (NTFS LZNT1), 70 MB/s (CompactOS XPRESS) and 200 MB/s (LZX) of output, and hold the GIL.

## Compatibility

Releases follow semantic versioning. From 1.0, a minor release adds and a major release may remove or change calls, but no release breaks the promises below. [CHANGELOG.md](../CHANGELOG.md) lists what each release changed.

- Pointer strings and Member keys stay valid across deepfetch releases. Tests pin their exact bytes, and a change to either needs a new version prefix.
- A worker reads every pointer an equal or older deepfetch made. Upgrade workers before the scanners that send them pointers.
- Manifests are versioned in their first line. This release writes version 3 and reads 1 to 3.
