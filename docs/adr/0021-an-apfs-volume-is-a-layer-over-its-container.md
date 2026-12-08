# An APFS volume is a Layer over its container's bytes

An APFS container holds up to 100 volumes that share its blocks, and each volume may have snapshots. A volume is not a range of bytes: its files are found through the container's object map. deepfetch still gives it a Layer. An `ApfsVolumeLayer` (`format: "apfsvol"`) holds `volume`, the volume's UUID, and `snapshot`, the transaction ID of a snapshot, or 0 for the live volume. Its `open` returns the container's bytes unchanged. The `ApfsLayer` (`format: "apfs"`) that follows it names one file by its `inode` number, checked against the inode's creation time `created` in nanoseconds. To read the file, the client takes the mounted container from the cache, asks it for the volume the `ApfsVolumeLayer` names, and opens the file there.

A scan of a container lists one `container` record per volume, as a scan of a partition table lists partitions. `scan_member` on a volume record lists its files. With `snapshots=True` a volume scan lists one `container` record per snapshot instead, each with the volume's Layer plus the snapshot's transaction ID. This is how Volume Shadow Copies work (ADR 0018).

## Considered options

- **A `volume` field on the file Layer, and one scan of a container listing every volume's files.** This needs one Layer type fewer and one scan fewer. But one encrypted or sealed volume would stop the scan of the others, since a scan raises once. Snapshots would also need a path convention of their own, unlike VSS. With volumes as container records, `walk` keeps a volume listed and goes on when its inner scan fails. Rejected.
- **A snapshot as a field of the file Layer.** This is the same trade. A snapshot is a whole view of the volume, as a VSS snapshot is, so it sits on the volume Layer. Rejected.
- **The physical address of the leaf node that holds the file's records, in the file Layer.** This saves one object-map read per fetch on a cold worker. The mount caches B-tree nodes by physical address, and the object map of a volume of a million files is about 5 MB, so a warm worker pays 1 metadata read per fetch either way. An optional field can still add it later without a pointer version bump, as ADR 0011 added NTFS named streams. Rejected for now.
- **The inode's `private_id` as the address.** Extents are keyed by `private_id`, but Apple's tools and every listing name a file by its inode number, and the inode record gives `private_id` in the same read. Rejected.

## Consequences

- A pointer to a file in an APFS container on a GPT disk is `[part, apfsvol, apfs]`. One in a snapshot differs only in the `apfsvol` Layer's `snapshot`.
- The `apfsvol` Layer passes bytes through, so `fetch` of a volume record returns the container's bytes. This is the one Layer whose bytes are not its own.
- The mount cache holds the container once, under the `apfsvol` Layer. The container holds its volumes and snapshots and the B-tree nodes they share, and counts those nodes, so the cache's byte limit covers them and a fetch from any volume keeps the container in the cache.
- An encrypted volume is listed with `encrypted` set and raises `EncryptedMember` when scanned. A sealed System volume raises `InvalidArchive`. Neither stops the scan of the volumes next to it.
