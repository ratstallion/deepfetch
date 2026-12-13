# Formats

What deepfetch reads in each format, and what it does not. deepfetch finds every format from its bytes, not its name. Formats nest: a zip in a 7z in an NTFS partition of an E01 reads like any other file. A nested E01, Ex01, L01 or Lx01 must fit in one seekable member of known length, such as a Stored ZIP member. A Deflate ZIP member does not support this access.

A ZIP inside a stream of unknown decoded size, such as a bare gzip stream, cannot be scanned directly. Fetch the decoded ZIP to a file first and scan that file with a local reader.

The [guide](guide.md) shows how to scan and fetch. When a read is not possible, the error says why; [Errors and retries](guide.md#errors-and-retries) says what to do about each.

## Archives

| Format | Reads | Not read |
| --- | --- | --- |
| zip | Zip64, data descriptors, bytes in front of the zip, CP437, UTF-8 and Unicode Path names, duplicate names, directories, symbolic links. Spanned (`dump.z01` … `dump.zip`, found from the last part) and byte-split (`dump.zip.001` …, found from the first) sets | Methods with no decoder raise `UnsupportedCompressionMethod` before any request; `raw=True` still returns the stored bytes |
| 7z | Solid and non-solid; LZMA, LZMA2, PPMd (`deepfetch[ppmd]`), BZip2, Deflate, Deflate64, Copy, Delta; the BCJ, BCJ2, ARM, ARMT, ARM64, PPC, SPARC, IA64 and RISC-V filters; the 7-Zip zstd fork's Zstandard and LZ4 coders (`deepfetch[zstd]`, `deepfetch[lz4]`); 7zAES, with or without an encrypted header. A BCJ2 fetch reads its four pack streams at once, so it costs up to four GETs | The zstd fork's Brotli, LZ5 and Lizard coders raise `UnsupportedCompressionMethod`. They are not on the roadmap. Brotli could use the existing `deepfetch[brotli]` extra; LZ5 and Lizard have no maintained Python package. A BCJ2 pointer from a scan before 1.6 raises `UnsupportedCompressionMethod` too: scan again. Checkpoints do not apply, so a file deep in a solid block counts against `discard_limit` and is slow to fetch alone. `fetch_many` decodes each solid block once for all its files ([Solid archives](guide.md#solid-archives)) |
| tar | ustar, GNU, PAX, in any of the streams below | |
| gzip, xz, bzip2, Zstandard, lz4 streams | A `.tar.gz` and its kin scan as the tar. A bare stream scans as one file, named for its file without the suffix in a walk. lz4 needs `deepfetch[lz4]` | Legacy lz4 frames (`lz4 -l`, magic `02 21 4C 18`), not on the roadmap; the `lz4.block` module in `deepfetch[lz4]` could decode them. An lz4 or Zstandard stream that starts with a skippable frame is not detected. Only gzip has checkpoints. A `.tar.bz2` scan records each file's bzip2 block, so a fetch decodes from there, at bzip2's speed. A file deep in an xz, Zstandard or lz4 tar is slow to fetch alone; `fetch_many` decodes the stream once for many files ([Solid archives](guide.md#solid-archives)) |
| EnCase L01, Lx01 (logical evidence files) | Every collected file and directory, its times, flags and stored MD5 and SHA-1. A fetch checks the MD5 | An entry with more than one extent, or a typed extent, raises `InvalidArchive`. A nested multi-segment set raises `InvalidArchive` |

Compression methods in zip: Stored, Deflate, Deflate64 (`deepfetch[deflate64]`), BZIP2, LZMA, XZ, Zstandard (`deepfetch[zstd]` below Python 3.14), Brotli (`deepfetch[brotli]`) and PPMd (method 98, `deepfetch[ppmd]`). Callers can add a decoder with `Client(decoders={method: factory})`.

## Disk images

| Format | Reads | Not read |
| --- | --- | --- |
| E01, Ex01 | Every segment, found from the first (`.E01` … `.E99`, `.EAA` …). The stored media MD5 and SHA-1, case number, examiner and other acquisition fields, in `scan.header.image` | EnCase-encrypted Ex01 raises `EncryptedMember` with `password_helps` False. For unsupported nested images, `walk` reports it in `skipped` with `InvalidArchive` |
| VHD, VHDX, VMDK | VHD fixed, dynamic and differencing. VHDX dynamic and differencing, with its log replayed in memory. VMDK monolithic sparse, streamOptimized, descriptor files with FLAT, VMFS, SPARSE and ZERO extents, and snapshot chains. A single-object disk also inside an OVA. A scan finds each parent and extent by the file name the disk records, next to the scanned object, and checks each parent's identity (VHD unique ID, VHDX DataWriteGuid, VMDK CID). Up to 16 parents and 1,024 extents | A missing or mismatched parent or extent raises `InvalidArchive`. A chain or extent list inside another format raises `InvalidArchive`, and `walk` reports it in `skipped`. VMFSSPARSE, SESPARSE, VMFSRDM and VMFSRAW extents raise `InvalidArchive`. A VHDX log with no valid sequence raises `CorruptData`. A VHD, VHDX or VMDK split into numbered objects is not read |
| raw | One object, or a byte-split set (`disk.dd.001` …, found from the first) | |
| DMG | UDIF (`.dmg`) with raw, zero, ADC, zlib, bzip2, LZFSE and LZMA chunks, and sparse images (`.sparseimage`). A UDIF is found by its `koly` trailer, checked before the disk formats on a parent of known size that can be read at any offset; a sparse image by its `sprs` header. A walk enters a stored `.dmg` inside a zip or tar | Encrypted DMGs raise `InvalidArchive`. Multi-segment UDIF and sparse bundles are not read. A UDIF inside a compressed Member is listed as a file |

A scan of an Image lists its partitions as `container` records. `scan_member` of a partition lists its files; `walk` does both. An Image that holds one Filesystem and no partition table lists its files directly.

## Partition tables

MBR, with the logical partitions of an extended partition, GPT, and the Apple Partition Map. An APM lists one partition per entry other than `Apple_partition_map` and `Apple_Free`, numbered by slot from 1; `type` is the entry's type string. When sector 0 is also a valid MBR, the MBR is read.

## Filesystems

| Filesystem | Reads | Not read |
| --- | --- | --- |
| NTFS | Every file and directory with its path, named streams, LZNT1 and CompactOS (WOF) compressed files (faster with `deepfetch[ntfs]`), `$STANDARD_INFORMATION` and `$FILE_NAME` times. Deleted files with `deleted=True`. Volume Shadow Copies with `snapshots=True` | EFS-encrypted files raise `EncryptedMember` with `password_helps` False |
| APFS | Every volume of a container, then every file of a volume; hard links under each name; macOS compressed files (zlib, LZVN, LZFSE, LZBITMAP; LZVN and LZFSE faster with `deepfetch[lzfse]` on Linux and macOS). Snapshots with `snapshots=True` | Encrypted (FileVault) volumes raise `EncryptedMember` with `password_helps` False. Sealed System volumes, Fusion containers, a checkpoint area stored as a B-tree, and hashed or ephemeral trees raise `InvalidArchive`. A dataless file's fetch raises `UnsupportedCompressionMethod`. `walk` lists what it cannot enter and goes on |
| HFS+, HFSX | Every file, folder and symbolic link; file hard links; macOS compressed files, as APFS | The journal is not replayed. Classic HFS and the HFS wrapper are not detected |
| ext2, ext3, ext4 | Extents, block maps, holes, uninitialized extents, inline data. A journal that needs recovery is replayed in memory, as the kernel and e2fsck do, and the records and pointers then carry `journal: true`; a pointer without it reads the Filesystem as written back. With metadata_csum, the superblock and group descriptor checksums are checked, and a fetch checks its inode and the extent blocks it reads; with gdt_csum, the group descriptors' CRC-16 | fscrypt files raise `EncryptedMember` with `password_helps` False. Fast-commit journals that need recovery raise `InvalidArchive`. An external journal is not replayed. A scan does not check inode, directory block or bitmap checksums. The Sleuth Kit does not replay journals, so the two differ on a dirty journal |
| FAT12, FAT16, FAT32, exFAT | Long and Unicode names. Deleted files with `deleted=True`, read as one contiguous run from the first cluster | |

## Encryption

| What | Opened with | Notes |
| --- | --- | --- |
| ZipCrypto | `password=` | No extra needed |
| WinZip AES | `password=` | `deepfetch[aes]` |
| 7zAES | `password=` on `scan` when the header is encrypted, and on every `fetch` and `stream` | `deepfetch[aes]`. `SevenZipRecord.encrypted` says which files need it |
| BitLocker, Windows 7 and later, and To Go | `keys=[VolumeKey...]`: recovery password, password, startup key (.BEK) or FVEK | `deepfetch[aes]`. A fetch decrypts only that file's sectors. Windows Vista volumes are not detected. TPM protectors cannot be opened from an Image |
| PKWARE strong encryption, EFS, fscrypt, FileVault, EnCase | Not opened | `EncryptedMember` with `password_helps` False. A zip Member with PKWARE strong encryption raises it before any GET (`ZipRecord.strong`); a pointer from a scan before 1.4.2 raises `password_helps` True on a fetch with no password |

A pointer never holds a password or key. A worker passes the same `password=` or `keys=` to `fetch`.
