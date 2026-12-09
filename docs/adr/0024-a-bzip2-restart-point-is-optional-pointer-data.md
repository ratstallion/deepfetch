# A bzip2 restart point is optional pointer data

A bzip2 block decodes with no state from the blocks before it, so a fetch from a `.tar.bz2` can start at the block its Member starts in. Blocks are not byte-aligned and nothing records where they lie, so a scan finds each one: a 48-bit magic at any bit shift, confirmed by decoding the block alone. The scan writes `Restart(cin, uout, bit)` into `TarLayer.restart` and `TarRecord.restart`: the stored byte and bit where the block starts and the decoded offset it starts at. A fetch decodes from there block by block. It never needs the stream's end-of-stream CRC, which covers the whole stream.

## Considered options

- **A Seek checkpoint and Checkpoint index.** A bzip2 block needs no saved output, so an index object holds nothing a pointer cannot. Rejected.
- **An opt-in scan option, as `checkpoints=` is.** It costs nothing extra to write, and the scan already decodes every block. Rejected: written by default.
- **Find the block at fetch time.** That needs the bits before the Member, which is what the fetch tries to skip. Rejected.

## Consequences

- A `.tar.bz2` scanned by 1.8 has pointers that deepfetch 1.7 and earlier reject with `InvalidPointer`, since pointers forbid unknown fields. Upgrade workers before scanners. Member keys do not change, and 1.7 pointers still fetch, from the stream's start.
- A tar.bz2 fetch decodes at most one bzip2 block before its Member, and rises from about 1 to 469 files/s at 100 workers, but bzip2 decodes at about 32 MB/s per core, so single fetches stay CPU-bound. `fetch_many` uses the restart points to split a stream into 64 MiB blocks (ADR 0023).
- Only bzip2 over a seekable parent gets restart points. A bzip2 Member of a zip or 7z does not.
