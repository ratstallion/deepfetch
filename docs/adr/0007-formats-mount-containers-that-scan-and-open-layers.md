# Formats mount containers that scan and open Layers

Every container format (zip now, then tar, gzip, E01, partition tables, NTFS) implements one method, `mount(parents) -> Container`. A Container has two methods. `scan()` returns the facts known before the first entry, an async iterator of entries, and a trailer of facts known only at the end. `open(layer)` returns the bytes one **Layer** addresses. Formats read their parent only through a `ByteSource` with `size`, `seekable` and an async `read(start, end)`, so a format never knows whether its parent is a storage object or another **Member**. The first Layer receives every object in the pointer's `source` and decides how to combine them. Every later Layer receives one parent. The format-neutral driver caches mounted Containers keyed by the source, the Layers above the container, and its format, so a worker pays a container's metadata reads (an E01 chunk table, an NTFS MFT location) once, not once per fetch. A zip Container reads nothing when mounted, so a first-release fetch still costs the single over-read GET from ADR 0002. A slice of a slice collapses to one range on the storage object, so a stored Member inside a stored Member costs one GET at any depth.

The prototype on branch `prototype/format-boundary` (issue #15) ran zip, zip in zip, tar, tar.gz and a toy E01, MBR and NTFS chain through this interface.

## Considered options

- **One `open(parents, layer)` per format, with no mount step.** It is one method shorter, but NTFS needs the boot sector and MFT location and E01 needs its chunk tables. That state belongs to neither the parent bytes nor one file, and without a mount step each format would need its own cache. Rejected.
- **Flat pointers, with each inner container given its own reference, as in an earlier tool.** Pointers stay small, but they are no longer self-contained, and a worker needs the stored outer reference to fetch. Rejected to keep ADR 0001.

## Consequences

- The manifest header gains `prefix`, the Layers every line shares, in format version 1. It is empty for a plain zip. A member line holds only its last Layer plus manifest-only facts.
- `member_count` is optional in the header. Formats that learn it at the end, such as tar, write a trailer line. Zip still writes it in the header. This amends "Decide the manifest output shapes" (#8). Amended in 0.4 by "Decide the tar Layer and how tar is scanned": no trailer line, tar writes `member_count` as `None`.
- Entry kinds are `file`, `dir`, `link` and `container`. A container entry, such as a partition or the tar inside a gzip, is something a caller mounts and scans one level deeper. Link entries carry their target name when the format stores it in metadata, as tar does, and the caller resolves it. A zip symlink's target is its data, so a zip link record holds no target ("Decide zip details beyond offsets").
- Each Layer carries a field that detects a wrong target, such as the zip and tar `name` or the NTFS sequence number. The integrity check differs by format: zip has CRC-32, tar and NTFS have none, and E01 has per-chunk checksums.
- A pointer carries every source object, so a 1 TB E01 in 1.5 GB segments makes a pointer of about 50 KB. A compact source form waits for the E01 effort and a pointer version bump.
- A non-seekable parent, such as a Deflate Member or a gzip stream, makes every read below it decode from the start until seek checkpoints exist.
- Source objects carry an optional `size` ("Decide whether source objects carry their size"). Manifest generation writes it from one HEAD. A `ByteSource` whose object has no `size` makes one HEAD the first time a format reads it.
