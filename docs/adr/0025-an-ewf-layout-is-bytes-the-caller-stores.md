# An EWF layout is bytes the caller stores

A client's first fetch from an EWF Image HEADs every segment and walks every segment's section chain: at 97 segments, 97 HEADs and 494 GETs, about 1 s. Each worker process pays this once per Image, and a 2 TB Image in 2 GB segments has about 1,000 segments. `Client.layout(pointer)` returns that work as bytes: `dfl1` and zlib-compressed msgpack holding the Image's source, each segment's key, ETag, size, section offsets and chunk tables, and the Image's facts. `Client.add_layout(bytes)` gives it to another client, whose next mount of that Image sends no HEAD and walks no section chain.

## Considered options

- **Put the layout in each pointer.** A 1,000-segment layout is about 130 KB, against a few hundred bytes for a pointer, and every pointer of one Image would repeat it. Rejected.
- **A layout object written to storage beside the Image, as a Checkpoint index is.** deepfetch would then write to the evidence bucket, and every worker would GET it. The caller already has a database for pointers. Rejected.
- **Cache mounts across processes.** That needs shared memory or a service. Rejected.

## Consequences

- The caller stores the bytes, keyed by its own Image id, and loads them into each worker's client once. Without a layout, a fetch works as before.
- Every GET still sends the segment's ETag from the layout, so a replaced segment raises `ObjectChanged`. A layout is used only for pointers whose source names the same segments, so one of another Image is never used.
- The format is versioned by its `dfl1` prefix. A layout this release cannot read raises `ValueError` in `add_layout`, and the caller fetches without it.
