# Test fixtures

Each folder here reads as one bucket through `LocalReader("tests/fixtures")`: `walk("ntfs", "ntfs.img.gz")` walks `tests/fixtures/ntfs/ntfs.img.gz`. deepfetch reads through the `.xz` and `.gz` that most fixtures are stored in. The `make_*` script next to each fixture builds it, and the `.json` beside it lists what a reader should find.

## Which fixture to try for each format

| Format | Fixture | Notes |
| --- | --- | --- |
| zip, encrypted zip | `crypto/zc-deflate.zip`, `crypto/aes256-deflate.zip` | Password `deepfetch-pw`. `crypto/nested-zc.zip` holds an encrypted zip. |
| zip compression methods | `7z-lzma.zip`, `7z-bzip2.zip`, `7z-deflate64.zip`, `7z-ppmd.zip` | These sit in `tests/fixtures` itself: read them with `LocalReader("tests")` and bucket `fixtures`. |
| 7z | `sevenzip/lzma2-solid.7z`, `sevenzip/aes.7z` | Password `secret` for `aes*.7z`. |
| 7z codecs | `sevenzip/ppmd.7z`, `sevenzip/filter-ARM64.7z`, `sevenzip/filter-RISCV.7z`, `sevenzip/bcj2-x86.7z`, `sevenzip/bcj2-aes.7z` | `bcj2-*.7z` come from `sevenzip/make_bcj2.sh` (7-Zip 25.01 in `python:3.11-slim`), listed in `expected-bcj2.json`; password `secret` for `bcj2-aes.7z`. The rest come from `make_sevenzip.sh`. |
| tar, tar.gz, xz, bzip2, zstd | none | Make one: `tar czf x.tar.gz somedir`, or `.tar.lz4` with the `lz4` package. A tar.gz scan with `checkpoints=` needs a zlib: Linux, macOS, python.org Python 3.12+ on Windows, or `DEEPFETCH_ZLIB`. |
| E01 holding NTFS | `e01/disk.E01.xz`, `e01/disk.E02.xz` | Not readable as stored: the make script zeroed its random chunks to stay small. `tests/test_e01_fs.py` puts them back. |
| E01 holding FAT16 | `e01/fat.E01.xz` | Decompress it first: a scan finds an Image's segments by name. |
| E01 of partitions with no Filesystem | `images/mbr.E01.xz` to `.E03`, `images/gpt.E01.xz` to `.E05` | Decompress every segment first. |
| Ex01 holding NTFS | `ex01/deflate.Ex01.xz`, `.Ex02` | Zeroed chunks, as `e01/disk`. `tests/test_ex01.py` puts them back. |
| L01, Lx01 | `l01/ntfs.L01.xz`, `l01/ntfs.Lx01.xz` | Decompress first. |
| VHD, VHDX, VMDK, raw | `vdisk/disk.vhdx.xz`, `vdisk/dynamic.vhd.xz`, `vdisk/sparse.vmdk.xz`, `vdisk/disk.raw.xz` | Each holds a partition table and files; `files.sha256` lists them. |
| Differencing VHD, VHDX and VMDK, VMDK extents | `vdisk/fat-differential.vhd.xz` with `fat-parent.vhd.xz`, `vdisk/ntfs-differential.vhdx.xz` with `ntfs-parent.vhdx.xz`, `vdisk/ext2-differential.vmdk.xz` with `ext2.vmdk.xz`, `vdisk/snap2.vmdk.xz` on `snap.vmdk.xz` and `sparse.vmdk.xz`, `vdisk/split.vmdk` with `split-s001.vmdk.xz` | Decompress every object into one folder first: a scan finds parents and extents by name. dfVFS samples, Apache-2.0. |
| MBR and GPT | `images/mbr.raw.xz`, `images/gpt.raw.xz` | Partitions with no Filesystem. |
| DMG, Apple Partition Map | `dmg/hfsplus_zlib.dmg.xz`, `dmg/hfsplus.sparseimage.xz`, `dmg/apm.dmg.xz` | Decompress a UDIF first: it is found by its trailer. dfVFS samples, Apache-2.0 (`dmg/NOTICE`). |
| BitLocker | `bde/bde_aes128.vol.xz` | `keys=[VolumeKey.password("KeRaMiCs")]`. `bdetogo.vol.xz` takes `bde-TEST`. |
| NTFS | `ntfs/ntfs.img.gz` | Named streams, sparse, compressed and fragmented files. |
| NTFS with WOF compression | `wof/wof.img.gz` | |
| Volume Shadow Copies | `vss/vss.raw.xz` | Pass `snapshots=True`. |
| FAT12, FAT16, FAT32, exFAT | `fat/fat32.img.xz`, `fat/exfat.img.xz` | |
| ext2, ext3, ext4 | `ext/ext4.img.xz` | |
| ext with a dirty journal | `ext/ext4j.img.xz`, `ext/ext3j.img.xz` | Built by `ext/make_journal.sh`. A scan replays the journal. |
| APFS | `apfs/apfs.raw.xz` | |
| HFS+ | `hfs/hfsplus.raw.xz` | |

`applelz/` holds LZVN, LZFSE and LZBITMAP streams for the decoder tests, not files to scan. `rtl/rtl.json.gz` holds LZNT1 and XPRESS Huffman streams that Windows' own `RtlCompressBuffer` wrote, from seeded text, x86-like and mixed inputs (`rtl/make_rtl.py`, run on Windows), for `tests/test_native.py`, which checks the pure and compiled decoders against them. `branch/` holds ARM64 and RISC-V filtered streams from XZ Utils 5.8.4 (`branch/make_branch.py`) for the branch filter tests. `7z-ppmd.zip` comes from `make_compression.py` with 7-Zip 24.08: order 8, a 16 MiB model, restore method 0, with an end mark.

## Independent samples

The optional tests in [independent.py](../independent.py) compare Windows 11 WOF files with Windows hashes, compressed and plain copies on the NPS NTFS disk with fiwalk hashes, and Apple compression streams with the original bytes. They also exercise E01 layout reuse, APFS and HFS+. Each test runs with installed decoders and with the pure Python decoders.

[The manifest](independent.txt) lists SHA-256 and source URL for each file. Save the 18 files (45 MB total) under their original names in a separate directory. Set `DEEPFETCH_SAMPLES` to that directory and run `python -m pytest -q tests/independent.py` from the checkout. The normal suite needs no downloads.

Sources include [qnxprobe](https://github.com/abrignoni/qnxprobe), [Digital Corpora](https://digitalcorpora.org/corpora/disk-images/), [ntfs-forensic](https://github.com/SecurityRonin/ntfs-forensic/tree/main/tests/data), [apfs-forensic](https://github.com/SecurityRonin/apfs-forensic/tree/main/tests/data) and [hfsplus-forensic](https://github.com/SecurityRonin/hfsplus-forensic/blob/main/docs/validation.md).
