# Zip member pointers find the data by over-reading the local header

A zip **Member**'s data starts after its local header, whose extra field length often differs from the central directory's copy. 7-Zip, bsdtar, Info-ZIP on Unix, pyaff4 and every Zip64 writer differ in some case. The zip **Layer** of a **Member pointer** therefore stores the local header offset, the compressed size, and a header length hint (the central name length plus the central extra length), not the exact data offset. A fetch makes one GET from the local header offset through `30 + hint + 64 + compressed size`. It parses the local header, slices out the data, and discards the rest. If the local header is longer than predicted, the fetch streams what arrived and makes one GET for the missing tail.

Manifest generation reads no local headers, so a caller can start queueing fetches as soon as the central directory streams in. It corrects every offset for bytes in front of the zip, and it reads the local headers of the first Member and the Member with the highest offset to fail the build early when offsets are wrong.

## Considered options

- **Read every local header at manifest time and store the exact data offset.** Each fetch would then read only the data. It costs one GET per Member at build time, about 39 minutes for 1 million Members at 64 in flight. Coalescing adjacent headers means reading the member data in between, close to the whole Archive. Rejected.
- **Fixed slack of 1,024 bytes with no hint in the pointer.** The pointer is one field smaller, but every fetch over-reads about 1 KB, and names longer than the slack cost a second GET. Rejected.
- **Abort and reissue on a long header.** Closing a response body mid-stream drops the connection. Rejected for a tail GET.

## Consequences

- The slack of 64 bytes is a library constant and no pointer records it, so a later release can change it without invalidating stored pointers.
- A bad local header signature raises an error that names the Member and offset. The fetch never searches for a nearby signature.
- The CRC comes from the central directory, so a fetch never reads a data descriptor.
