# An HFS+ file is addressed by its catalog leaf node and CNID

HFS+ keeps every file record in the catalog B-tree, keyed by parent folder ID and name. The tree orders names by HFS+'s case-folding comparison on HFS+ and by binary order on HFSX. A file's catalog node ID (CNID) finds its record only through a thread record lookup, then a lookup by parent and name. An `HfsLayer` (`format: "hfs"`) holds `node`, the number of the catalog leaf node that holds the file record, plus the record's `cnid`, its creation date `created` as stored, `name` and `size`. The address, and so the Member key, is `cnid` alone. A fetch reads that one node, finds the file record with that CNID, and raises `MemberMismatch` if there is none or if the creation date or name differs. It then reads the data fork from the record's extents, and the extents overflow file for a fork with more than eight extents.

## Considered options

- **The CNID alone.** It names the file, but a fetch then needs two lookups, one for the thread record and one for the file record. The second needs the case-folding table of TN1150 on HFS+. Rejected.
- **The CNID and the parent's CNID.** This needs one lookup, but still in HFS+ name order. Rejected.
- **The byte offset of the record.** A node's records move when the node is rewritten, and the node number with a search by CNID inside the node costs the same one read. Rejected.

## Consequences

- A fetch costs one catalog node read, then one read per run of data. A decmpfs file costs one more read, for its attribute record. APFS keeps attributes beside the inode, so it pays none.
- deepfetch never compares HFS+ names, so it needs no Unicode tables. A scan visits every leaf in order and builds paths from parent IDs.
- This follows ADR 0012, which addresses a FAT file by its directory entry. An image does not change, so a location is as stable as an ID.
