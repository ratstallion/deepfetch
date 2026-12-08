# Formats

What deepfetch reads in each format, and what it does not. deepfetch finds every format from its bytes, not its name. Formats nest: a zip in a 7z in an NTFS partition of an E01 reads like any other file. E01, Ex01, L01 and Lx01 are the exception: they are read only as objects in storage, not as files inside another format.

The [guide](guide.md) shows how to scan and fetch. When a read is not possible, the error says why; [Errors and retries](guide.md#errors-and-retries) says what to do about each.

## Archives

| Format | Reads | Not read |
| --- | --- | --- |
| zip | Zip64, data descriptors, bytes in front of the zip, CP437, UTF-8 and Unicode Path names, duplicate names, directories, symbolic links. Spanned (`dump.z01` … `dump.zip`, found from the last part) and byte-split (`dump.zip.001` …, found from the first) sets | PPMd and other methods with no decoder raise `UnsupportedCompressionMethod` before any request; `raw=True` still returns the stored bytes |
| 7z | Solid and non-solid; LZMA, LZMA2, BZip2, Deflate, Deflate64, Copy, Delta; the BCJ, ARM, ARMT, PPC, SPARC and IA64 filters; 7zAES, with or without an encrypted header | PPMd, BCJ2, ARM64 and RISC-V raise `UnsupportedCompressionMethod`. Checkpoints do not apply, so a file deep in a solid block counts against `discard_limit` |
| tar | ustar, GNU, PAX, in any of the streams below | |
| gzip, xz, bzip2, Zstandard streams | A `.tar.gz` and its kin scan as the tar. A bare stream scans as one file, named for its file without the suffix in a walk | lz4 |
| EnCase L01, Lx01 (logical evidence files) | Every collected file and directory, its times, flags and stored MD5 and SHA-1. A fetch checks the MD5 | An entry with more than one extent, or a typed extent, raises `InvalidArchive`. An L01 inside another container raises `InvalidArchive` |

Compression methods in zip: Stored, Deflate, Deflate64 (`deepfetch[deflate64]`), BZIP2, LZMA, XZ, Zstandard (`deepfetch[zstd]` below Python 3.14) and Brotli (`deepfetch[brotli]`). Callers can add a decoder with `Client(decoders={method: factory})`.

## Disk images

| Format | Reads | Not read |
| --- | --- | --- |
| E01, Ex01 | Every segment, found from the first (`.E01` … `.E99`, `.EAA` …). The stored media MD5 and SHA-1, case number, examiner and other acquisition fields, in `scan.header.image` | EnCase-encrypted Ex01 raises `EncryptedMember` with `password_helps` False. An E01 or Ex01 inside another format is listed as a file and not read; `walk` reports it in `skipped` with `InvalidArchive` |
| VHD, VHDX, VMDK | VHD fixed and dynamic, VHDX, VMDK monolithic sparse and streamOptimized; also inside an OVA | Differencing VHD and VHDX disks raise `InvalidArchive`. A VMDK descriptor whose data is in other files (flat and split extents) is not read; a `-flat.vmdk` extent reads as a raw disk. A VHDX log is not replayed |
| raw | One object, or a byte-split set (`disk.dd.001` …, found from the first) | |
| DMG | Not read yet: a scan does not list its files | |

A scan of an Image lists its partitions as `container` records. `scan_member` of a partition lists its files; `walk` does both. An Image that holds one Filesystem and no partition table lists its files directly.

## Partition tables

MBR, with the logical partitions of an extended partition, and GPT. The Apple Partition Map is not read yet.

## Filesystems

| Filesystem | Reads | Not read |
| --- | --- | --- |
| NTFS | Every file and directory with its path, named streams, LZNT1 and CompactOS (WOF) compressed files, `$STANDARD_INFORMATION` and `$FILE_NAME` times. Deleted files with `deleted=True`. Volume Shadow Copies with `snapshots=True` | EFS-encrypted files raise `EncryptedMember` with `password_helps` False |
| APFS | Every volume of a container, then every file of a volume; hard links under each name; macOS compressed files (zlib, LZVN, LZFSE, LZBITMAP). Snapshots with `snapshots=True` | Encrypted (FileVault) volumes raise `EncryptedMember` with `password_helps` False. Sealed System volumes, Fusion containers, a checkpoint area stored as a B-tree, and hashed or ephemeral trees raise `InvalidArchive`. A dataless file's fetch raises `UnsupportedCompressionMethod`. `walk` lists what it cannot enter and goes on |
| HFS+, HFSX | Every file, folder and symbolic link; file hard links; macOS compressed files | The journal is not replayed. Classic HFS and the HFS wrapper are not detected |
| ext2, ext3, ext4 | Extents, block maps, holes, uninitialized extents, inline data | The journal is not replayed. fscrypt files raise `EncryptedMember` with `password_helps` False |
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
