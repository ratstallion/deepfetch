# deepfetch first release spec

deepfetch 0.1 builds a **Manifest** of a zip **Archive** in S3 or S3-compatible storage, and fetches any one **Member**'s bytes from a self-contained **Member pointer**. Terms follow [GLOSSARY.md](../../GLOSSARY.md). Each section links the decision that fixed it.

Python 3.11+, MIT license. Required dependencies: `msgspec`, `isal`, `obstore`.

## Use case

An orchestrator streams the Manifest of one Archive and queues one job per Member. Each worker fetches its Member's bytes from the Member pointer in the job, as fast as possible. Archives reach several TB and tens of millions of Members, so nothing holds a whole Manifest or central directory in memory.

## Public API

```python
import deepfetch

async with deepfetch.Client() as client:            # obstore from AWS_* env vars
    scan = await client.scan("bucket", "dump.zip")  # one HEAD, then the end records
    scan.header.member_count                        # facts before any member
    async for record in scan:                       # central directory order
        pointer = scan.pointer(record)              # MemberPointer
        job_id = pointer.key()                      # "dfk1.…", the Member key
        queue.send(str(pointer))                    # "dfp1.…"

async with deepfetch.Client() as client:
    data = await client.fetch("dfp1.…")             # bytes, CRC and size checked
    head = await client.fetch("dfp1.…", first=4096) # prefix only, CRC skipped
    async for chunk in client.stream("dfp1.…"):     # chunks of at most 1 MiB
        sink.write(chunk)

with deepfetch.SyncClient(reader=deepfetch.Boto3Reader(boto3_client)) as client:
    data = client.fetch(pointer_string)
```

- `Client(reader=None, *, writer=None, decoders=None, **store_kwargs)`. With no `reader`, deepfetch builds an `ObstoreReader` whose per-bucket `S3Store`s read the standard AWS environment variables and receive `store_kwargs`. `decoders` maps a method code to a factory and overrides built-ins ([ADR 0004](../adr/0004-storage-access-through-a-reader-protocol.md), [ADR 0006](../adr/0006-compression-decoders-are-sync-transforms-behind-a-checking-wrapper.md)).
- `scan(bucket, key, *, version_id=None, chunk_size=8 MiB, concurrency=4) -> Scan`. `Scan.header` is a `ManifestHeader`. Iterating a `Scan` yields `ZipRecord`s. `Scan.pointer(record)` builds the record's pointer. A caller that stops early calls `await scan.aclose()` or uses `async with`, which cancels central directory reads still in flight ("Decide the manifest output shapes").
- `fetch(pointer, *, first=None, raw=False) -> bytes` and `stream(pointer, *, raw=False) -> AsyncIterator[bytes]`. `pointer` is a `MemberPointer` or its string form.
- `SyncClient` has the same methods. It runs one event loop on a private thread, so it works from any sync thread, including a dramatiq worker. `SyncClient.scan` returns a sync iterator. `close()` cancels calls still running on other threads, which raise `CancelledError`.
- `Client.write_manifest(scan, out, *, gzip=False)` writes a Scan to a file object, an `UploadSink` or `s3://bucket/key`. `Client.read_manifest(source)` reads one back from a file object or `s3://bucket/key`. The module-level `write_manifest(header, records, out, *, gzip=False)`, `read_manifest(source)` and their sync forms work on file objects and sinks with no client ("Decide the manifest output shapes").
- `MemberPointer.decode(s)`, `str(pointer)`, `pointer.to_json()`, `pointer.key()`.

## Data model

Frozen msgspec Structs with `forbid_unknown_fields=True`. Collection fields are tuples. Canonical JSON uses sorted keys, no whitespace, UTF-8 and omitted defaults ([ADR 0005](../adr/0005-msgspec-structs-for-all-records.md)).

**SourceObject**: `bucket: str`, `key: str`, `etag: str` (no quotes), `version_id: str | None = None`, `size: int | None = None`.

**ZipLayer**, tagged `format: "zip"`: `name: str`, `lho: int`, `csize: int`, `usize: int`, `method: int`, `crc32: int`, `hint: int`, `name_crc: int`, `encrypted: bool = False`. `lho` is already corrected for bytes in front of the zip. `hint` is the central name length plus the central extra length ([ADR 0002](../adr/0002-zip-data-offset-by-over-read.md)).

**MemberPointer**: `v: int = 1`, `source: tuple[SourceObject, ...]`, `layers: tuple[Layer, ...]`. `Layer` is the tagged union of all Layer types, only `ZipLayer` in 0.1 ([ADR 0001](../adr/0001-member-pointer-layer-chain.md)).

- String form: `dfp1.` plus unpadded base64url of the canonical JSON ([ADR 0003](../adr/0003-member-pointer-string-form-is-encoded-json.md)).
- Decoding reads `v` alone first. A newer `v` raises `UnsupportedPointerVersion`. An unknown `format` raises `UnsupportedFormat`. Any other problem raises `InvalidPointer`.
- `key()`: `dfk1.` plus unpadded base64url of `sha256(canonical({"layers": [address fields], "source": [{"bucket", "etag", "key"}]}))[:16]`. Zip address fields are `format` and `lho` ([ADR 0008](../adr/0008-member-key-is-a-hash-of-identity-fields.md)).

**ManifestHeader**: `format_version: int = 1`, `container_type: str` (`"zip"`), `source: tuple[SourceObject, ...]`, `prefix: tuple[Layer, ...] = ()`, `member_count: int | None` (`None` when a classic 16-bit count may have wrapped, that is, no Zip64 records and a central directory of at least 65,536 × 46 bytes), `zip64: bool`, `comment: str = ""`, `generator: str` (`"deepfetch 0.1.0"`) ([ADR 0007](../adr/0007-formats-mount-containers-that-scan-and-open-layers.md)).

**ZipRecord**: the ZipLayer fields without `format`, plus `kind: str` (`file`, `dir`, `link`), `mtime: str | None = None` (naive ISO 8601 from MS-DOS time) and `mode: int | None = None` (Unix mode). `record.layer()` returns the `ZipLayer`.

## Storage

```python
class ObjectInfo(msgspec.Struct, frozen=True):
    size: int
    etag: str                  # no quotes
    version_id: str | None = None

class ObjectReader(Protocol):
    async def head(self, bucket: str, key: str, version_id: str | None = None) -> ObjectInfo: ...
    def read_range(self, obj: SourceObject, start: int, end: int) -> AsyncIterator[bytes]: ...

class UploadSink(Protocol):
    async def write(self, data: bytes) -> None: ...
    async def close(self) -> None: ...
    async def abort(self) -> None: ...

class ObjectWriter(Protocol):
    async def open_upload(self, bucket: str, key: str) -> UploadSink: ...
```

- `read_range` yields the bytes in `[start, min(end, size))`, `end` exclusive. It pins the read with `If-Match` and `versionId`, and compares the response ETag. A 412 or a different ETag raises `ObjectChanged`, detected by status code. An interrupted body resumes from the first missing byte with the same pin, up to 3 times. Other storage errors propagate unwrapped.
- Callers of `read_range` check the byte count they need and raise `ShortRead`.
- Adapters: `ObstoreReader` (default, also an `ObjectWriter` through obstore's multipart writer), `Boto3Reader(client, *, max_workers=None)` (a caller's sync boto3 client in a thread pool sized from `max_pool_connections`, also an `ObjectWriter` with CreateMultipartUpload, UploadPart and CompleteMultipartUpload, abort on error), `LocalReader(root)` (`root/bucket/key`, ETag is the hex MD5 of the file, for tests and local use), and `RecordingReader(inner)` (records every call for request-count tests).
- `check_store(reader, writer, bucket, prefix)` runs the calls deepfetch depends on and returns one pass or fail result per call.

## Zip scan

1. HEAD the Archive. The result fills `SourceObject.size`, `etag` and `version_id`.
2. GET the last `min(size, 65,557)` bytes. Find the end of central directory record by searching backward for its signature, checking that its comment length reaches the end of the object. If a Zip64 locator sits 20 bytes before it, read the Zip64 end record right before the locator, with one more GET when it is outside the tail. A record with an extensible data sector (APPNOTE 4.3.14) is longer than 56 bytes, so when no signature sits at locator − 56, the scan looks back up to 64 KiB for the signature whose size field ends the record at the locator.
3. Prefix correction: `delta = (end record position - cd_size) - cd_offset`, where the end record is the Zip64 one when present. Every `lho` gains `delta`.
4. Read the central directory in `chunk_size` ranges, `concurrency` in flight, in order. Parse entries until `cd_size` bytes are consumed. Yield one `ZipRecord` per entry.
5. Sanity check: read the local header signature of the first record before yielding it, and of the record with the highest `lho` after the last record. A wrong signature raises `InvalidArchive`.
6. A disk number other than 0 raises `InvalidArchive` that names split archives.



## Zip fetch

- `ZipContainer.open(layer)` returns a `ByteSource` over the Member's stored bytes, with `size = csize` and `seekable = True`. In 0.1 the driver decodes. The nesting effort moves decoding behind `open`.
- The first read issues one GET of `[lho, lho + 30 + hint + 64 + n)`, where `n` is the stored bytes asked for. It checks the local header signature and `crc32(raw local name) == name_crc`, then finds the data offset `lho + 30 + name length + extra length`. When the header runs longer than the GET covered, one tail GET reads the rest. Later reads use the cached data offset.
- Every fetch makes at least one GET, including an empty Member and `first=0`, so the pin and the name check run and a stale pointer never returns `b""` silently.
- Raw fetch yields stored bytes, in chunks of at most 1 MiB. Decoded fetch checks the method before any GET: `encrypted` raises `EncryptedMember`, a method with no decoder raises `UnsupportedCompressionMethod`.
- `first=N`: Stored reads `min(N, csize)` stored bytes in one GET. Compressed reads a window of `min(csize, N + 64 KiB)` stored bytes, then doubles the total read until N bytes are decoded or the stored bytes end.

## Decoders

```python
class Decoder(Protocol):
    def decompress(self, data: bytes, max_length: int) -> bytes: ...
    @property
    def needs_input(self) -> bool: ...
    @property
    def eof(self) -> bool: ...

DecoderFactory = Callable[[], Decoder]
```

- Built-ins: Stored (0), handled without a decoder, and Deflate (8), backed by `isal.igzip_lib.IgzipDecompressor` with a `zlib.decompressobj(wbits=-15)` adapter when isal does not import.
- The checking wrapper caps each call at `min(OUTPUT_WINDOW, remaining + 1)` with `OUTPUT_WINDOW = 1 MiB`, counts output, computes CRC-32 (isal, else zlib) and raises `SizeMismatch` past the declared size or short at the end, and `CRCMismatch` at the end. When a full read fills the declared size, the wrapper asks the decoder for one more byte, and any output raises `SizeMismatch`. A partial read checks the size only.

## Manifest JSON Lines

- Line 1 is the `ManifestHeader`. Each later line is one `ZipRecord`. Each line is the canonical JSON plus `\n`.
- `gzip=True` writes gzip. The reader detects gzip from the magic bytes `1f 8b`.
- A sink is a binary file object or an `UploadSink`. `write_manifest(scan, "s3://bucket/key")` opens an upload through the client's writer and aborts it on any exception, so a partial Manifest never becomes visible.
- The reader rejects a `format_version` it does not know with `InvalidManifest`. It yields lines as it decompresses, and a line longer than 4 MiB raises `InvalidManifest`, so a hostile gzip cannot exhaust memory.

## Errors

All derive from `DeepfetchError`: `InvalidPointer`, `UnsupportedPointerVersion`, `UnsupportedFormat`, `UnsupportedNesting`, `InvalidManifest`, `ObjectChanged`, `InvalidArchive`, `MemberMismatch`, `IntegrityError` (`CRCMismatch`, `SizeMismatch`, `ShortRead`), `UnsupportedCompressionMethod`, `EncryptedMember`. Storage errors other than 412 reach the caller unwrapped. Request retries belong to the client. Readers upgrade first.

## CLI

- `deepfetch manifest s3://bucket/key [-o PATH | -o s3://… | -o -] [--gzip]`
- `deepfetch manifest pointers PATH` prints one pointer string per line.
- `deepfetch fetch POINTER [-o PATH] [--raw] [--first N]`
- `deepfetch pointer decode POINTER` prints the JSON. `deepfetch pointer key POINTER` prints the Member key.
- `deepfetch check-store s3://bucket/prefix`
- `--local ROOT` on any command reads `ROOT/bucket/key` through `LocalReader` instead of S3.

## Package layout

| Module | Holds |
| --- | --- |
| `deepfetch/errors.py` | The error tree |
| `deepfetch/models.py` | Structs, pointer string form, Member key |
| `deepfetch/storage/` | Protocols, `LocalReader`, `RecordingReader`, `ObstoreReader`, `Boto3Reader`, `check_store` |
| `deepfetch/decode.py` | Decoder protocol, built-ins, checking wrapper |
| `deepfetch/zip.py` | End records, central directory parser, `ZipContainer` |
| `deepfetch/manifest.py` | JSON Lines writer and reader |
| `deepfetch/client.py` | `Client`, mount cache, `Scan` |
| `deepfetch/sync.py` | `SyncClient` |
| `deepfetch/cli.py` | The CLI |

## Not in 0.1

- Nesting: pointers with more than one Layer raise `UnsupportedNesting`. The pointer shape and `prefix` are ready for it ([ADR 0001](../adr/0001-member-pointer-layer-chain.md), [ADR 0007](../adr/0007-formats-mount-containers-that-scan-and-open-layers.md)).

## Roadmap

All five items are built on branch `autonomous`, as releases 0.2 to 0.6. Each release has its own spec beside this one. In order, each its own effort:

1. **More compression methods.** Deflate64 as `deepfetch[deflate64]`, then BZIP2, LZMA, XZ and Zstandard ([ADR 0006](../adr/0006-compression-decoders-are-sync-transforms-behind-a-checking-wrapper.md)).
2. **Split zip archives.** `source` already holds several objects. The zip mount concatenates them, and the disk number check becomes a lookup.
3. **Nesting and tar.** Remove the one-Layer limit, move decoding behind `Container.open`, add tar and gzip formats and seek checkpoints for Layers inside compressed Members.
4. **Images.** E01, dd, partition tables and NTFS, with a compact source form for many-segment Images and a pointer version bump.
5. **Encryption.** ZipCrypto and WinZip AES, with keys passed per call, never stored in a pointer.
