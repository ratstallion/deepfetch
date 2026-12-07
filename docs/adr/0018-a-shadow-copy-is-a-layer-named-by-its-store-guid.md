# A shadow copy is a Layer named by its store GUID

An NTFS volume can hold Volume Shadow Copy snapshots: copy-on-write stores that keep the old contents of every block changed since each snapshot was taken. A snapshot reads as a whole volume, built from its own store, every newer store, and the live volume. deepfetch lists the snapshots of a volume with `snapshots=True`, one `vss` record per snapshot with `kind == "container"`, and a snapshot's files are scanned and fetched through a `VssLayer` between the volume's Layers and the `NtfsLayer`: `[EwfLayer, PartitionLayer, VssLayer, NtfsLayer]`.

`VssLayer` holds `store`, the store GUID from the volume's VSS catalog, and `size`, the volume size the store records. Both are checked when the container mounts: a store no longer in the catalog, or one of another size, raises `MemberMismatch`. A fetch reads the catalog and the block lists of the named store and every newer store, then only the blocks the file needs.

## Considered options

- **Name a snapshot by its position in the catalog.** Windows deletes the oldest snapshot first when space runs low, so positions shift. A pointer by position would silently read another snapshot. Rejected.
- **Name it by the shadow copy ID** that `vssadmin` shows. It is unique too, but it lives in the store header, one more read before the catalog says where the store is. The record carries it as `copy`. Rejected as the address.
- **List snapshot files in the volume's own scan.** Every scan of an NTFS volume would read the catalog and list each file once per snapshot, most of them unchanged. Snapshots are opt-in, as deleted files are (ADR 0017). Rejected.

## Consequences

- A pointer through a `VssLayer` raises `UnsupportedFormat` in a deepfetch older than 1.2.
- The snapshot record's `path` is `@GMT-YYYY.MM.DD-HH.MM.SS`, the name Windows gives a snapshot in a share, so a walk path reads `partition2/@GMT-2021.05.01-17.40.03/Users/a.txt`.
- On the dfVFS sample volume both snapshots match libvshadow byte for byte, and synthetic volumes with forwarders, overlays and repeated descriptors match it too.
