# Test fixtures

Each folder here reads as one bucket through `LocalReader("tests/fixtures")`: `walk("ntfs", "ntfs.img.gz")` walks `tests/fixtures/ntfs/ntfs.img.gz`. deepfetch reads through the `.xz` and `.gz` that most fixtures are stored in. The `make_*` script next to each fixture builds it, and the `.json` beside it lists what a reader should find.

## Which fixture to try for each format

| Format | Fixture | Notes |
| --- | --- | --- |
| zip, encrypted zip | `crypto/zc-deflate.zip`, `crypto/aes256-deflate.zip` | Password `deepfetch-pw`. `crypto/nested-zc.zip` holds an encrypted zip. |
| zip compression methods | `7z-lzma.zip`, `7z-bzip2.zip`, `7z-deflate64.zip` | These sit in `tests/fixtures` itself: read them with `LocalReader("tests")` and bucket `fixtures`. |
| 7z | `sevenzip/lzma2-solid.7z`, `sevenzip/aes.7z` | Password `secret` for `aes*.7z`. |
| tar, tar.gz, xz, bzip2, zstd | none | Make one: `tar czf x.tar.gz somedir`. A tar.gz scan with `checkpoints=` needs Linux or macOS. |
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

`applelz/` holds LZVN, LZFSE and LZBITMAP streams for the decoder tests, not files to scan.
