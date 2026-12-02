# Deleted files are an opt-in flag on the Filesystem Layer

A forensic Image still records many deleted files: an NTFS MFT record that is free but still holds the file's attributes, and a FAT or exFAT directory entry whose first byte or in-use bit marks it deleted. A scan with `deleted=True` lists them as ordinary records with `deleted` set, and their pointers fetch their bytes. A scan without it lists exactly what it did before.

A deleted file's Layer is the live file's Layer with `deleted: true`: `NtfsLayer` and `FatLayer` gain `deleted: bool = False`, which canonical JSON omits when false, as ADR 0011 did for NTFS streams. Every existing pointer and Member key is byte-identical. The address holds `deleted` when set, so a deleted file's Member key differs from a live file at the same address: NTFS can reuse a free record under the same sequence number, and a FAT entry offset can hold a new file.

What a fetch checks:

- NTFS: the record must still be free, with the Layer's sequence number and a `$FILE_NAME` of its name. Data comes from its data runs.
- FAT and exFAT: the entry must still be deleted and match the Layer's CRC-32. Deletion frees the cluster chain, so the data is read as one contiguous run from the first cluster, the assumption The Sleuth Kit makes.

Neither check proves the data clusters were not reused after the deletion. Records say so: `deleted` means "these are the bytes the Filesystem still points at", not "the file as it was".

Paths: an NTFS deleted file is listed under its path when its parent directories, live or deleted, still lead to the root (a deleted directory's sequence number is one past the one its children recorded), else under `$OrphanFiles/`, as The Sleuth Kit names it. A deleted FAT short name whose first byte is lost starts with `_`, unless deleted long-name entries before it carry a checksum that one first byte satisfies, which gives the long name back. Deleted directories are listed but not entered on FAT, whose deleted directory clusters are often reused.

## Considered options

- **A new Layer format, `ntfs-deleted`.** Older readers would raise `UnsupportedFormat`, a clearer error than `InvalidPointer`. But it copies every NTFS field and check, as ADR 0011 rejected for streams. Rejected.
- **List deleted files by default.** Callers who want live files only, most of them, would have to filter, and every existing pipeline would see new records. Rejected.
- **Recover names from NTFS directory index slack** (the `$I30` remnants `fls` lists as `r/-`). Those names point to no record, or to a record now in use, so there are no bytes to fetch. Not listed.
- **Check cluster reuse against the allocation bitmap.** It would flag overwritten clusters, at the cost of reading the bitmap. Left for later.

## Consequences

- A pointer with `deleted` raises `InvalidPointer` in a deepfetch older than 0.9, because Structs forbid unknown fields.
- On the Windows 10 E01, `deleted=True` lists 7 deleted NTFS files: every entry `fls -d` shows with a free MFT record, with the same names and paths, and the bytes of each match `icat -r`. On the FAT12, FAT32, exFAT and Windows exFAT test images the deleted entries match `fls -d` path for path.
