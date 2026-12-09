# A 7z Layer carries its folder's pack stream and coders

A 7z keeps every fact about its Members in the end header at the back of the Archive, and that header is usually packed itself, sometimes encrypted. A fetch that read the header would cost two or three GETs and a header decode, and an encrypted header would need the password even to locate a Member. So the 7z **Layer** (`format: "7z"`) carries everything a fetch needs: the folder's pack stream offset and size in the parent (`pack`, `psize`), its coder chain in decode order with each coder's method ID, property bytes and output size (`coders`), the Member's `offset` and `size` in the folder's output, its `crc32`, its `name` and its `index` in the file list. A fetch is one GET of the pack stream, decoded from the folder's start. The address field is `index`, the only field unique for every Member, including Members with no data.

## Considered options

- **Folder index only, read the header at fetch.** Pointers stay small, but every worker pays the header reads once per Archive and needs the password for an encrypted header. Rejected: it breaks the one-GET fetch that zip has (ADR 0002).
- **Store the decoded end header as a sidecar, like a Checkpoint index (ADR 0009).** It saves pointer bytes but adds a GET and an object to keep in step. Rejected: the coder chain is tens of bytes, under 60 even with 7zAES's salt and IV.
- **Address by `pack` and `offset`.** Every Member with no data has the same location. Rejected.

## Consequences

- Each Member of a solid folder repeats the same `coders` and `pack`. A Manifest of a large solid Archive grows by about 100 bytes per line.
- A pointer holds no secret. 7zAES properties are a salt and an IV, which 7-Zip stores in the clear.
- A 7z Layer has no field next to the data to check, like zip's local header name. The ETag pin and the Member CRC-32 catch a wrong target. A read that stops before the Member's end checks only its size.
- The coder list is a straight chain. A folder whose coders take several streams, BCJ2, is listed with its coders in header order and its fetch raises `UnsupportedCompressionMethod`. Supporting BCJ2 later needs a new field, which bumps the pointer `v` for those pointers only.

## Update, 1.6 (2026-12-09)

BCJ2 is read from 1.6 on, without a pointer `v` bump. `SevenZipLayer.inputs` lists BCJ2's four inputs, each a pack stream with its own coder chain, and `coders` holds only the BCJ2 coder. The field is left out of a pointer when empty, so no other pointer or Member key changes, as ADR 0011 did for `NtfsLayer.stream`. A reader older than 1.6 raises `InvalidPointer` on a BCJ2 pointer; it could only raise `UnsupportedCompressionMethod` before. A BCJ2 pointer written by 1.5 has no inputs and raises `UnsupportedCompressionMethod` until the Archive is scanned again. A BCJ2 fetch reads the four pack streams at once, so it costs four GETs.
