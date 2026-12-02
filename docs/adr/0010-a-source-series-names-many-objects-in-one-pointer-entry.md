# A source series names many objects in one pointer entry

A disk Image in hundreds of segments would make every pointer about 100 KB, because a pointer carries every source object (ADR 0001, ADR 0007). A pointer may instead carry one `series`: the bucket, the first key, the count, a naming rule that derives every key, and a digest of the keys and their ETags. A worker HEADs the series once per mount, checks the digest, and pins every later GET with the ETags it read.

A pointer with a series is version 2, and its `source` is empty. Every other pointer stays version 1 and encodes byte for byte as before, so stored pointers, the pinned pointer string and Member keys of existing Archives do not change. A Manifest header with a series is format version 2 for the same reason.

## Considered options

- **Tag `SourceObject` and make `source` a tagged union.** It changes the canonical JSON of every v1 pointer. Rejected.
- **Truncated ETags per object.** Still kilobytes for large Images, and a GET still needs a HEAD first to pin. Rejected.
- **No pin for series.** A replaced segment would return wrong bytes silently. Rejected.

## Consequences

- A series mount costs one HEAD per object, 16 at a time, once per worker per Image. A 700-segment Image takes about 700 HEADs. The format's own mount adds its metadata reads: an EWF Image reads about 4 small ranges per segment, about 2,800 GETs for 700 segments.
- The same Image named as a list and as a series gets different Member keys. Scan chooses the form deterministically: a series for more than 8 objects that follow one naming rule.
- Readers before this ADR raise `UnsupportedPointerVersion` on a v2 pointer and `InvalidManifest` on a v2 Manifest, as ADR 0003 and "Decide error handling, retries and version skew" intend.
