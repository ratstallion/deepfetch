# Member pointers are a source plus a flat list of layers

A Member pointer holds a top-level integer `version`, a `source` (an ordered list of objects in storage, each with a key and an ETag or version ID), and a flat list of **Layers**, outermost first. Each Layer takes the bytes the Layer before it produced and returns a child byte stream. Mixed nesting, such as an EnCase image holding a zip holding a tar, is then a longer list, with no new pointer shape. The first release ships this shape with exactly one object and one zip Layer, and rejects longer chains, so pointers stored now stay valid when nesting ships.

## Considered options

- **Nested parent chain, as in dfvfs path specs.** It holds the same information, but a reader receives it innermost first and must reverse it. Pointers into one Archive don't share a visible prefix, and the string form needs nesting syntax. Rejected.
- **Flat zip-only pointer now, migrate later.** It is simpler for one release, but every stored pointer would need rewriting when nesting ships. Rejected.

## Consequences

- "Self-contained" means a fetch needs no Manifest and no full scan. It does not mean zero metadata reads. A Layer may read a bounded amount of its container's own metadata at fetch time, such as an E01 chunk table, an MFT record, or an over-read zip local header.
- A reader refuses a `version` newer than the ones it knows, and refuses an unknown `format` with an error that names it. A new format adds a format name and does not bump the version.
- Amended by ADR 0009: a Layer may also name one bounded read of a sidecar Checkpoint index that the scan wrote, checked by a CRC the Layer holds.
