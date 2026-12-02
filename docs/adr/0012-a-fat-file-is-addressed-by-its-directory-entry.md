# A FAT or exFAT file is addressed by its directory entry

FAT has no inode table. The only thing that names one file inside a FAT12, FAT16, FAT32 or exFAT Filesystem, and stays put, is the 32-byte directory entry that holds its first cluster and size: the short (8.3) entry in FAT, the Stream Extension entry in exFAT. A `FatLayer` (`format: "fat"`) holds `entry`, that entry's byte offset from the start of the Filesystem, `ecrc`, the CRC-32 of the entry's 32 bytes, plus `name` and `size`. The address, and so the Member key, is `entry` alone. A fetch reads the entry, compares its CRC-32 with `ecrc` and its size field with `size`, and raises `MemberMismatch` on either difference. It then takes the first cluster, and in exFAT the NoFatChain flag and the valid data length, from the entry it just checked.

One tag covers all four variants. The boot sector, which every mount reads, says which one a volume is, and the Layer's fields and checks are the same for all of them.

## Considered options

- **The first cluster as the address.** It is not unique: every empty file has cluster 0. It also says nothing about the entry, so the size and the exFAT flags would have to go into the pointer. Rejected.
- **The offset of the first entry of the whole entry set, including the long name entries.** A set can cross a cluster boundary into a cluster that is not adjacent, so reading it needs the directory's chain. One 32-byte read cannot do it. Rejected.
- **Check the long name.** Its entries come before the short entry and can lie in another cluster. The exFAT name hash needs the volume's up-case table. `ecrc` covers the short name, the exFAT name length and hash, the first cluster, the size and the timestamps, so the long name adds little. Rejected. `name` is carried for error messages and readers, and is not compared.
- **Separate `fat` and `exfat` tags.** These would be two identical Structs, two record decoders and two client branches, with no field that differs. Rejected.

## Consequences

- A fetch costs one 32-byte read for the entry, the FAT reads for the chain (none for a file of one cluster or an exFAT contiguous file), and one read per run of adjacent clusters.
- A pointer to a directory reads its entry and returns its bytes: none in FAT, where a directory's size field is 0, and the raw directory entries in exFAT, whose directories have a size.
- Listing deleted files later can reuse this Layer: a deleted entry also has a fixed offset. `ecrc` would then match the deleted entry's bytes.
