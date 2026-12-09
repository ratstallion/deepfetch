# A solid block is fetched in archive order by fetch_many

A Member of a solid 7z folder or a compressed tar can only be reached by decoding every byte before it. With one `fetch` per Member, 100 workers fetching from one block decode its start 100 times over, and on the fan-out benchmark a solid 7z, `.tar.xz` or `.tar.bz2` served about 1 file/s at 100 workers. `Client.fetch_many(pointers)` takes many pointers, groups them by `MemberPointer.block`, and decodes each block once from its first wanted Member to its last, yielding `(pointer, bytes or error)` in archive order as the decode passes each Member. `block` is a `dfb1.` string computed from the pointer alone: a hash of the source, the Layers above the Member, the 7z folder, and for a stream with seek checkpoints or restart points, which 64 MiB group of decoded bytes the Member's own point lies in.

## Considered options

- **7z checkpoints at LZMA2 dictionary resets.** 7-Zip resets only when it splits work across threads, and never with `-mmt=1`, so a fetch would still decode tens of MiB on average: about 90 files/s at best. Rejected. Finding the resets also means reading the whole folder at scan time.
- **A decoded-block cache shared by workers.** It needs storage writes or a shared service, and deepfetch never expands an Archive into storage. Rejected.
- **A block id stored in the scan record.** Old Manifests would lack it, and it duplicates what the pointer already says. Rejected: `block` is derived, so 1.7 pointers have one.
- **Results in request order.** That holds early Members in memory until later ones are wanted. Rejected: archive order streams.

## Consequences

- The caller groups pointers by `block` before dispatch: one job per block. A queue that hands out single pointers gets no benefit.
- A Member's own failure is yielded as its result and the block goes on. A failed decode is yielded for each Member not yet yielded. A storage error raises, as in `fetch`.
- Grouping by 64 MiB keeps a large checkpointed or restartable stream spread over many workers. A stream with neither is one block, which one worker decodes once.
- `block` changes nothing in pointers or Member keys.
