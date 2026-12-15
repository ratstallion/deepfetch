# Changelog

All notable changes, newest first. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/): a pointer or Member key that one release writes, every later release reads and fetches (see [CONTRIBUTING.md](CONTRIBUTING.md)). Each release's full behaviour is in [docs/spec/](docs/spec/).

## Unreleased

## 1.10.0 - 2026-12-15

### Added
- `Client(walk_block=)` and `SyncClient(walk_block=)` set the block size of a walk's shared reads, from 4 KiB to 16 MiB. Use the default for S3-compatible storage on your own network, and `walk_block=1 << 20` for cloud S3, where a walk with 30 ms per GET takes about half as long. See [ADR 0026](docs/adr/0026-a-walk-reads-more-bytes-to-send-fewer-requests.md).

### Changed
- A walk reads 256 KiB blocks by default, down from 1 MiB. Over a 1 Gb link, a nested listing of a 295,000-file iPhone extraction (420,710 files listed with nesting) fell from 170 s and 9.8 GiB read to 120 s and 5.9 GiB, and of a 131,000-file Samsung extraction (1,035,144 listed) from 336 s and 20.1 GiB to 236 s and 11.5 GiB. They send 2.3 to 2.5 times as many GETs: 27,549 and 55,469.

## 1.9.0 - 2026-12-15

### Upgrading
- Upgrade fetch workers before scanners. A 1.8 worker cannot read a pointer into a nested EWF image. During rollout, list with `files` (its default is `nested=False`) or `walk(nested=False)`, and defer expanding those images.

### Added
- GitHub releases include an offline Linux x86-64 wheelhouse for CPython 3.11, 3.12 and 3.13.
- Run `deepfetch doctor` to check optional codecs and native acceleration offline.
- Build a Linux container with all optional decoders for AMD64 and ARM64. Stable releases publish it to GitHub Container Registry.
- Workers can fetch files inside a complete single-segment EWF image in a seekable member of known length.
- Both clients offer `files(bucket, key)` to list files ready to queue, across archives and disk partitions. Each `File` carries its path, size, pointer string, Member key and metadata.
- `files(pointer)` lists a nested archive in a fresh worker. Recursive listings mark expanded files with `is_container`.
- `fetch(pointer, into=...)` writes to a path or an open binary writer without collecting the whole file in memory.
- `write_many(pointers, open_file)` writes a selection to paths or binary writers. Reads overlap as in `fetch_many`, paths are written alongside each other, writers from context managers open one at a time, and a file that fails its checks is reported while the rest are written.
- A `File` passed to `fetch(into=path)` or `write_many` sets the written file's modification and access times from the source record.
- Every call that takes a pointer also takes a `File`.
- `walk` and `files` accept a source `version_id`.
- `walk` accepts a suffix or tuple of suffixes in `nested` to limit file probes. The default still checks every eligible file.

### Fixed
- A failed CLI fetch preserves an existing output file.
- A tar fetch checks the pointer's size against the Member's header, so an edited size raises MemberMismatch instead of returning short or over-long bytes.
- A pointer with a negative or out-of-range number, or an empty bucket or key, raises InvalidPointer before any read.
- In `fetch_many`, a pointer that runs past the end of its decoded block fails alone instead of stopping the batch.
- A pointer with a wrong vdisk or DMG kind no longer leaves a mount that breaks correct pointers to the same image on that client.
- Local reads distinguish replacement files with the same size and modification time. Concurrent first reads on one event loop share a single file hash.

### Changed
- Cold reads near the start of a stored ZIP member can combine its header and payload. Concurrent distant reads share header discovery.
- Batch reads group nearby ZIP members of each archive across the whole selection, in any input order, within the same byte limits.
- ZIP scans reuse the part of the central directory already read with the end record.
- Multi-chunk fetches accumulate bytes incrementally. A path destination follows a link, keeps an existing file's permission bits and stages one file beside it.
- `fetch-many` writes files through `write_many` and replaces each destination only after its checks pass.
- NTFS can read scattered fragments concurrently on seekable sources. Large ranges keep streaming.
- A nested walk shares 1 MiB block reads between probes, Container scans and nested probes that lie close together, and reads four blocks ahead. A probe far from others still reads only its own bytes. On a 295,000-file iPhone extraction over a 1 Gb link, a nested listing fell from 813 s and 769,473 GETs to 170 s and 11,254 GETs, reading 9.8 GiB instead of 0.8 GiB ([ADR 0026](docs/adr/0026-a-walk-reads-more-bytes-to-send-fewer-requests.md)).
- A Container inside a compressed Member of up to 64 MiB, such as an Android compressed APEX, decodes that Member once instead of once per read. A walk probes the files of a solid 7z folder or compressed tar with one decode of the block. On a 131,000-file Samsung extraction, a nested listing fell from 2,483 s and 69 GiB read to 336 s and 20.1 GiB.
- `walk` and `files` probe up to 64 files at a time by default, up from 16.
- `write_many` hands each file it has read to a write task and reads on, holding up to 256 MiB of files that wait for the writer. With one archive writer, it reads large files into memory within that budget so their reads overlap. Bundles into one ZIP now match `fetch_many`: 136 to 275 files/s on the Samsung selection.
- `fetch_many` can read nearby stored and Deflate ZIP Members in one request. Each Member retains its own checks and result.
- Parallel reads can pass large storage chunks through without first joining them into one range buffer.

## 1.8.1 - 2026-12-14

### Changed
- Package metadata and the copyright notice use the project maintainer's handle, `ratstallion`. Runtime behaviour and pointer formats are unchanged.

## 1.8.0 - 2026-12-13

### Upgrading
- Upgrade workers before scanners. A 1.8 scanner writes a restart point for each tar header after the first bzip2 block. Workers on deepfetch 1.7 and earlier reject those pointers with `InvalidPointer`. Member keys do not change, and 1.7 pointers still fetch.

### Added
- `Client.fetch_many(pointers)` decodes each solid block once and yields each file as the decode passes it, in archive order, with its error in place of bytes when its own check fails. `MemberPointer.block` names the block a pointer belongs to: one 7z folder, or the files of a compressed tar that share a 64 MiB checkpoint or restart group. Without checkpoints or restarts the whole tar is one block. Grouped by block at 100 workers, a solid 7z reaches 2,038 files/s, `.tar.xz` 1,826, `.tar.gz` without checkpoints 2,210 and `.tar.bz2` 1,675, from about 1. The command is `deepfetch fetch-many`. See the guide's [Solid archives](docs/guide.md#solid-archives).
- bzip2 restart points, written by default. A `.tar.bz2` scan records the bzip2 block each file starts in, in a new optional `restart` field (`Restart`) on `TarLayer` and `TarRecord`, and a fetch decodes from that block, with no index object. At 100 workers, individual reads reached 338 files/s. Group by block to avoid repeating the decode and CRC check.
- Stored EWF layouts. `Client.layout(pointer)` returns the layout of an E01, Ex01, L01 or Lx01 Image as bytes to store, and `Client.add_layout(bytes)` gives it to a worker's client, whose first fetch from that Image then sends no HEAD and walks no segment. At 97 segments the first fetch falls from 97 HEADs, 494 GETs and 0.99 s to 5 GETs and 0.11 s. See the guide's [Store an E01 layout](docs/guide.md#store-an-e01-layout).
- The fan-out benchmark has sources for `tar.bz2`, single and split raw disks, and `run --grouped`, which fetches through `fetch_many`.

### Changed
- Compressed files in NTFS, CompactOS (WOF) and macOS compression read 4 batches of chunks at once, and WOF and decmpfs read chunk tables in batches. With the decoder extras, a 64 MiB file fetches in 0.3 to 0.4 s, from 3.4 s. With the extras, `ntfs-wof` rises from 4,142 to 8,388 files/s, `apfs-lzfse` from 3,605 to 7,000 and `ntfs-lznt1` from 7,344 to 8,808. For large batches native decoders run in a worker thread and Python decoders yield between chunks. Both use the same storage requests.

### Fixed
- A fetch that starts at a bzip2 restart point checks the entire block CRC before returning even a small Member.
- Keeping errors from failed solid blocks no longer keeps the partially decoded files in memory.

### Documentation
- The glossary defines Restart point, Solid block and Layout. ADRs 0023 to 0025 record the three decisions.

## 1.7.0 - 2026-12-09

### Added
- The extra `deepfetch[ntfs]` (libfwnt-python, LGPL-3.0-or-later) decodes NTFS LZNT1 and CompactOS XPRESS Huffman 7 to 28 times as fast. LZX stays pure Python.
- The extra `deepfetch[lzfse]` (lzfse, MIT) decodes LZFSE and LZVN, in macOS compressed files and LZFSE DMGs, 25 to 50 times as fast, through Apple's C decoder with its output capped at the expected size. Linux and macOS; on Windows it has no effect.
- With both extras, the fan-out benchmark at 100 workers rises from 3,678 to 7,344 files/s on NTFS with LZNT1, from 1,554 to 4,142 on CompactOS XPRESS4K, and from 2,131 to 3,605 on APFS with LZFSE.
- `ExtraUnavailableWarning`: emitted once per process when the `ntfs` or `lzfse` extra is installed but cannot be used, for example `lzfse` on Windows, which exports no C decoder. Its decoders then run in pure Python. A warnings filter of `"error"` turns it into an exception.
- The fan-out benchmark has four decoder-heavy sources: NTFS with LZNT1, NTFS with CompactOS XPRESS4K, APFS with LZFSE, and ext4 with metadata checksums.

### Changed
- A fetch from a seek checkpoint inflates with isal, about 2.5 times as fast as stdlib zlib. CPU per tar.gz fetch on the fan-out benchmark falls from 2.15 to 1.37 ms; files/s stays at 1,625, bound by bandwidth.
- The pure-Python LZNT1 decoder copies runs of literals at once: 1.2 to 1.3 times as fast, and 3,678 to 4,564 files/s on the NTFS LZNT1 fan-out source.
- The guide's Throughput notes give Linux numbers, say which decoders run on the event loop, and describe the new extras.

### Documentation
- The guide explains why solid archives are slow to fetch, why 7z has no checkpoints, and the ways forward. It lists every environment variable deepfetch reads.
- formats.md lists the zstd fork's Brotli, LZ5 and Lizard coders and legacy lz4 frames as unsupported and not on the roadmap.

## 1.6.0 - 2026-12-09

### Upgrading
- Rescan any 7z Archive with BCJ2 folders that 1.5 or earlier scanned. 1.5 could not read BCJ2, so its BCJ2 pointers lack the four inputs and raise `UnsupportedCompressionMethod` on 1.6. Scanning again gives pointers that fetch. The Member keys do not change, so stored records still match.
- Upgrade workers before scanners. A worker older than 1.6 raises `InvalidPointer` on a 1.6 BCJ2 pointer.

### Added
- PPMd, with the new extra `deepfetch[ppmd]` (pyppmd, LGPL-2.1-or-later): zip method 98 (PPMd variant I) and the 7z PPMd coder (variant H). A zip PPMd Member stops at its declared size, as 7-Zip's decoder does, so a stream with no end mark reads. A model over 128 MiB raises before it is allocated.
- BCJ2 in 7z. A BCJ2 Member's pointer lists the folder's four inputs in a new optional `SevenZipLayer.inputs` field (`SevenZipInput`), left out of every other pointer, so no pointer version changes and no Member key changes. A BCJ2 fetch reads its pack streams at once: up to four GETs. A deepfetch older than 1.6 raises `InvalidPointer` on such a pointer; a BCJ2 pointer from 1.5 raises `UnsupportedCompressionMethod` until the Archive is scanned again.
- The 7z ARM64 and RISC-V filters on every Python, ported to pure Python from liblzma. Python 3.16's own filters take over when present.
- lz4 frames, with the new extra `deepfetch[lz4]` (BSD-3-Clause): `.lz4` and `.tar.lz4` objects and Members scan as a `stream` with `method: "lz4"`, and the 7-Zip zstd fork's LZ4 coder decodes in 7z. Concatenated and skippable frames read in order.
- Seek checkpoints on Windows. A scan with `checkpoints=` loads the `zlib1.dll` that python.org Python 3.12 and later install, and `DEEPFETCH_ZLIB` names any other zlib library, on any platform. A library whose `uLong` does not match `ctypes.c_ulong` is skipped.

### Changed
- A `stream` Layer with a `method` deepfetch does not know raises `InvalidPointer`, not `KeyError`.

## 1.5.0 - 2026-12-09

### Added
- Differencing VHD and VHDX disks and VMDK snapshot chains. A scan finds each parent by the file name the child records, under the scanned object's key prefix, and checks it is the parent the child records: a VHD's unique ID, a VHDX's DataWriteGuid, a VMDK's CID. The pointer's source lists the child, then each parent. A fixed VHD can be a parent. Sector bitmaps decide which sectors come from the parent. A chain holds up to 16 parents. A fetch mounts a parent only when a read reaches it.
- VMDK descriptor files with FLAT, VMFS, SPARSE and ZERO extents, such as monolithicFlat, twoGbMaxExtentSparse and ESXi `-flat.vmdk` disks. A scan finds the extents by name next to the descriptor, and the pointer lists them after it, up to 1,024.
- ext3 and ext4 journals that need recovery are replayed in memory, as the kernel and e2fsck do. Such a scan marks its records and pointers `journal`, and only a pointer with `journal` replays on fetch, so pointers from 1.4.2 keep their view. A deepfetch older than 1.5 raises `InvalidPointer` on a `journal` pointer. Journal checksums (v2 and v3) are checked, and a failing transaction ends the log.
- ext checksums: with metadata_csum, the superblock and group descriptor checksums, and on fetch the inode's checksum and each extent block's. With gdt_csum, the group descriptors' CRC-16. A mismatch raises `CorruptData`. A fetch costs about 24 µs more.
- DMG: a new `dmg` Layer (`DmgLayer`, `DmgRecord`) reads UDIF images and sparse images as the disk they hold. UDIF chunks may be raw, zero, ADC, zlib, bzip2, LZFSE or LZMA. A UDIF is found by its `koly` trailer, which costs one more request in a scan of a parent of known size. A walk enters a stored `.dmg` inside a zip or tar. Encrypted DMGs raise `InvalidArchive`.
- The Apple Partition Map, read by the `part` Layer.

### Fixed
- A VHDX whose header names a log is read with the log replayed in memory, as MS-VHDX requires. 1.4 read its metadata and block table without the log. A log with no valid sequence raises `CorruptData`.
- The active VHDX header is the valid one with the higher sequence number. 1.4 took the first valid one.

### Changed
- A differencing disk or VMDK extent list inside another format, such as an OVA, raises `InvalidArchive`, and `walk` lists it under `skipped`.
- A VHD, VHDX or VMDK split into numbered objects raises `InvalidArchive`. It read as one concatenated range before, which was never documented.
- A VHDX block size below 1 MiB, the spec's minimum, raises `InvalidArchive`.

## 1.4.2 - 2026-12-08

### Changed
- Behaviour change: a structure that points past the end of a parent whose size deepfetch knows, such as a file's extents past the end of its volume, a partition past the end of its disk or a zip Member past the end of the object, raises `InvalidArchive`, not `ShortRead`. `ShortRead` now means only that storage returned fewer bytes than a range inside the object, which a retry may fix. A worker that retried `ShortRead` for such a structure now stops at once.
- E01 and Ex01 chunk tables decode each entry when a fetch looks it up, not all entries when the table loads, and the mount caches tables up to 64 MiB of entries instead of 64 tables. On the fan-out benchmark at 100 workers with one table cached, E01 fetches rise from 2,494 to 5,578 files/s and CPU per file falls from 10.2 to 1.2 ms.
- A tar.gz scan with `checkpoints=` writes a seek checkpoint every 1 MiB of output, not every 4 MiB. On the fan-out benchmark, tar.gz fetches rise from 598 to 1,624 files/s at 100 workers and bytes read per file fall from 2.5 MB to 0.9 MB; the index is about 4 times larger. Indexes written by 1.4.1 and earlier still work at their old speed.
- An E01, Ex01, L01 or Lx01 Image inside another format raises `InvalidArchive`, so `walk` lists it under `skipped`. Before, an E01 inside a zip raised `NotAnArchive`.
- The format modules moved into subpackages: `deepfetch.archives`, `deepfetch.images`, `deepfetch.filesystems` and `deepfetch.codecs`. The old import paths, such as `deepfetch.ewf` and `deepfetch.zip.Parts`, still load the same modules. Pointers and Member keys do not change.

### Added
- `ZipLayer.strong` and `ZipRecord.strong` mark a zip Member under PKWARE strong encryption, which deepfetch does not open. A fetch raises `EncryptedMember` with `password_helps=False` before it reads any bytes.
- E01 test fixtures that hold an NTFS partition and a FAT volume, checked file by file, and [tests/fixtures/README.md](tests/fixtures/README.md), which names a fixture to try for each format.

### Fixed
- A tar.gz scan with `checkpoints=` held every 32 KiB window it wrote to the index until the scan ended, about 3% of the decoded size at 1 MiB spacing. It now drops each window once the index holds it.

## 1.4.1 - 2026-12-08

### Added
- `walk(..., skipped=[])` collects `(path, error)` for each partition, volume or Archive walk lists and cannot enter, such as a partition with no Filesystem deepfetch reads or an encrypted volume. `deepfetch ls` prints them to stderr.
- `EncryptedMember.password_helps` and `EncryptedMember.extra`, so a worker can tell a missing password from encryption deepfetch does not open and from a missing extra.
- The CLI takes `--password` (or `DEEPFETCH_PASSWORD`) and `--key KIND:VALUE` for BitLocker. `--local`, `--password` and `--key` work before or after the command. A bad `--key` never echoes its value.
- `SevenZipRecord.encrypted`.
- `BdeLayer`, `L01Layer`, `L01Record`, `VssLayer`, `VssRecord` and `Layer` are exported from `deepfetch`.
- [AGENTS.md](AGENTS.md), the API on one page, and [docs/formats.md](docs/formats.md), what each format reads and does not.

### Fixed
- A BitLocker volume opened without the `cryptography` package raises `EncryptedMember` with `extra="aes"`.
- A zero time in a zip's NTFS extra field, which 7-Zip writes for a time it did not keep, is left out instead of read as 1601-01-01.
- `walk` lists the decoded bytes of a bare compressed stream inside another file at the file's path plus its name without the suffix (`a.txt.gz/a.txt`), not at the file's own path again.
- The `NotAnArchive` message lists every format deepfetch reads.
- Every deepfetch error survives pickling with its message and attributes, so it crosses a process pool. `ObjectChanged`, `UnsupportedPointerVersion` and `DiscardLimitExceeded` failed to unpickle before.
- The CLI reports obstore's storage errors, such as access denied, as an error line, not a traceback.
- The example worker retries `ShortRead` once and stops on `ObjectChanged`, as the guide says.
- The guide documents the error tree, the storage exceptions of each reader, obstore's retries, the environment variables, the CLI options, and that every 7z fetch of an encrypted Member needs `password=`. README links work on PyPI.

## 1.4.0 - 2026-12-08

### Added
- APFS: a scan of an APFS container, raw, in a GPT partition or in an Image, lists its volumes, and `scan_member` of a volume lists its files. `snapshots=True` lists a volume's snapshots, and each lists and fetches its files as they were. Encrypted and sealed volumes are listed and raise when scanned. Every file matches libfsapfs, and every snapshot dissect.apfs, byte for byte. See [ADR 0021](docs/adr/0021-an-apfs-volume-is-a-layer-over-its-container.md).
- HFS+ and HFSX: a scan lists every file, folder and symbolic link, and a fetch costs one catalog node read plus the file's data. Every file matches libfshfs. See [ADR 0022](docs/adr/0022-an-hfs-file-is-addressed-by-its-catalog-leaf-node.md).
- macOS file compression (decmpfs) on both, with pure-Python LZVN, LZFSE and LZBITMAP decoders. A range read decodes only the 64 KiB chunks it covers.
- `detect_format` names `apfs` and `hfs`, so `walk` enters an APFS or HFS+ volume stored as a file.

## 1.3.0 - 2026-12-07

### Added
- BitLocker: a scan of a BitLocker volume, raw, in a partition or in an Image, lists the Filesystem inside when `keys=` unlocks it, and a fetch decrypts only the sectors of the file it reads. Keys are `VolumeKey.recovery`, `VolumeKey.password`, `VolumeKey.startup_key` and `VolumeKey.fvek`, passed to `scan`, `scan_member`, `walk`, `fetch` and `stream`; a pointer never holds one. Windows 7 and later volumes and To Go, all six cipher methods, used-space-only and partly converted volumes. Reads match libbde byte for byte. Needs `deepfetch[aes]`. See [ADR 0020](docs/adr/0020-a-bitlocker-volume-is-a-layer-and-its-keys-never-enter-a-pointer.md).

## 1.2.0 - 2026-12-07

### Added
- Volume Shadow Copies: `snapshots=True` on `scan`, `scan_member` and `walk` (`deepfetch ls --snapshots`) lists an NTFS volume's snapshots, and each snapshot lists and fetches its files as they were when it was taken. Reads match libvshadow byte for byte. See [ADR 0018](docs/adr/0018-a-shadow-copy-is-a-layer-named-by-its-store-guid.md).
- EnCase logical evidence files, L01 and Lx01: a scan lists every collected file and directory with its path, times, flags and stored hashes, and a fetch reads only that file's bytes and checks its MD5. Entries match libewf. See [ADR 0019](docs/adr/0019-a-logical-evidence-file-entry-is-an-extent-of-its-ewf-media.md).

### Fixed
- `walk` stopped with an error at a file whose first bytes look like a volume or Archive it does not hold, such as a copy of an NTFS boot sector. It now lists such a file as a file and goes on.

## 1.1.0 - 2026-12-07

### Changed
- A tar scan reads 32 windows of 4 MiB ahead and hops only over Members larger than 64 MiB. On a simulated store with 20 ms per GET, an iOS file system extraction of 1 million files and about 740 GB scans in about 8 minutes, down from 49. A tar scan now holds up to 128 MiB in flight, up from 24 MiB.
- Tar headers are read by deepfetch's own parser instead of `tarfile.TarInfo.frombuf`. It reads every header block the way `frombuf` does, which a test checks on more than 14,000 blocks, and makes the CPU cost of a tar scan about 40% lower.

## 1.0.1 - 2026-12-04

### Fixed
- The README and guide install deepfetch from PyPI, not from its git repository.

## 1.0.0 - 2026-12-03

The first stable release: pointers, Member keys and Manifests written by 1.0 are read by every later release (see [docs/guide.md](docs/guide.md#compatibility)).

### Added
- Virtual disks: VHD (fixed and dynamic), VHDX, and VMDK (monolithic sparse and streamOptimized), also inside an OVA, read as the media they hold.
- Bare xz, bzip2 and Zstandard streams scan as one file, or as the tar inside.
- Split raw Images and byte-split zips (`disk.dd.001`, `dump.zip.001`) are found from their first object, as E01 segments are.
- `tests/fuzz.py`, a mutation fuzzer over every format.

### Fixed
- On Python 3.12 and later, a reader that forwards `open_upload` through `__getattr__` (such as `RecordingReader`) was not seen as able to upload, so `write_manifest` to S3 raised. Uploading is now detected by the method itself.
- CI and the example use RustFS as the S3-compatible test server: MinIO no longer publishes its Docker images or binaries.
- Found by fuzzing: a Stored zip Member whose sizes differ raised a bare ValueError; a VMDK with a huge grain size could exhaust memory. Both raise InvalidArchive, and virtual disk reads are capped at 8 MiB.

### Changed
- Stored ranges over 32 MiB read as 8 MiB pieces, 4 at a time, and E01 reads load 3 runs ahead: large files read 3 to 5 times faster from S3.
- LZNT1 and XPRESS decode about twice as fast.
- A tar scan reads 3 windows ahead while headers follow on: a tar of small files (an iOS file system extraction) scans 2.4 times faster from S3.

## 0.9.0

### Added
- File metadata on every record (`record.meta()`): modified, accessed, changed and created times at their stored precision and zone, owner, mode and attributes; NTFS `$FILE_NAME` times.
- E01 and Ex01 scans report the stored media hashes and acquisition fields (`header.image`).
- Deleted files from NTFS, FAT and exFAT with `deleted=True`.
- `Client.walk` and `deepfetch ls`: everything at every depth. `detect_format`, `NotAnArchive`, `path` and `size` on every record.
- NTFS lists a hard-linked file once per name.

### Changed
- Manifests are format version 3; versions 1 and 2 still read. `read_manifest` returns a Scan.
- Decoding runs in worker threads; SyncClient batches records and pieces; many scans make far fewer requests (see docs/spec/0.9.md).

### Fixed
- An EWF run of zeroed chunks could decode gigabytes into memory.
- A zip `ux` extra field hid every extra field after it.
- Ten other findings of an adversarial review, each with a test.

## 0.8.0
- 7z Archives, Ex01 Images, FAT, exFAT and ext2/3/4 Filesystems, NTFS named streams and CompactOS (WOF) files, Brotli zip Members.

## 0.7.0
- LZNT1-compressed NTFS files.

## 0.6.0
- Encrypted zip Members: ZipCrypto and WinZip AES.

## 0.5.0
- Disk Images: E01 and raw, MBR and GPT partition tables, NTFS.

## 0.4.0
- Nested Archives, tar, gzip, and seek checkpoints for tar inside compressed streams.

## 0.3.0
- Split zip Archives, spanned and byte-split.

## 0.2.0
- Deflate64, BZIP2, LZMA, XZ and Zstandard zip Members.

## 0.1.0
- Manifests of zip Archives in S3, and fetches of single Members from a self-contained pointer.
