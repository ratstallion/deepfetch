# Seek checkpoints live in a sidecar index checked by CRC

A Member inside a gzip stream or a Deflate zip Member can only be reached by decoding from the start, unless a seek checkpoint lets the decode start near it. A checkpoint needs the 32 KiB of output before a Deflate block boundary. That window is too large to put in every pointer, so the scan writes windows to a separate index object, and the pointer's Layer holds where its entry sits in that index plus the CRC-32 of the entry. A fetch reads the entry with one bounded GET, checks the CRC, and decodes from the checkpoint.

The index is not pinned by ETag, because the scan yields pointers before the index upload completes. The entry CRC detects a replaced or changed index instead. Checkpoints are found with the system libz through ctypes, because neither CPython's `zlib` nor isal reports block boundaries. Only byte-aligned boundaries are used, because restoring an unaligned one needs `inflatePrime`, which CPython does not expose.

## Considered options

- **Windows inline in the pointer.** Self-contained, but 14 to 44 KB per pointer, repeated across every Member that shares a checkpoint. Rejected.
- **An index outside the pointer, keyed by Archive digest**, as an earlier tool did. It breaks ADR 0001: a worker needs the index location from somewhere other than the pointer. Rejected.
- **No checkpoints, decode from the start.** Simple, but a Member deep in a large tar.gz costs minutes per fetch. Kept only as the fallback within a discard limit.

## Consequences

- ADR 0001 is amended: a pointer stays self-contained, and a Layer may name one bounded read of a sidecar object that the scan wrote.
- A checkpointed fetch costs two GETs: the index entry and the compressed bytes.
- Building checkpoints needs a loadable libz (Linux, macOS). Restoring needs only stdlib zlib.
- A read from a checkpoint cannot check the outer stream's CRC.
- Deleting or rewriting the index breaks checkpointed pointers with an integrity error, not with wrong bytes.
