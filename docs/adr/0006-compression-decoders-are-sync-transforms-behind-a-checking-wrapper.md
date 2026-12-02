# Compression decoders are sync incremental transforms behind a checking wrapper

A decoder is a sync object with the stdlib bz2 and lzma decompressor protocol: `decompress(data, max_length) -> bytes` plus the `needs_input` and `eof` properties. A factory that takes no arguments builds one decoder per fetch. Decoders know nothing about zip. The zip **Layer** maps its `method` code to a factory, and later formats such as E01 zlib chunks or tar.zst map their own codes to the same decoders. Callers pass `decoders={method_code: factory}` to add methods or override built-ins.

Every decoder runs inside one wrapper. The wrapper counts output bytes and computes CRC-32. It passes `max_length = min(1 MiB, remaining + 1)` on every call, so one call returns at most 1 MiB, and output past the declared size shows up as one extra byte and raises at once. This bounds memory per call and stops decompression bombs. It raises at the end if the CRC or the final size does not match. Decoders stay pure transforms, so a caller's decoder cannot skip the check.

Decoders are sync because decoding is CPU work and an async method would add only overhead. The fetch loop calls the decoder inline once per input chunk, and the chunk size bounds how long one call holds the event loop. This keeps one process per pod as fast as it can be when workers scale out horizontally. Each pointer already holds the compressed size, and LZMA and PPMd carry their parameters inside the stream, so factories need no arguments.

## Considered options

- **Zip-specific decoder interface, given the zip Layer's fields.** It would expose general purpose flags, but no method in the roadmap needs them, and E01 and tar could not reuse it. Rejected.
- **Async decoders.** They fit the async core in name only, because decoding never waits on I/O. Rejected.
- **Each decoder checks its own CRC.** It duplicates the check per method and trusts third-party decoders to do it. Rejected.

## Consequences

- A decoded fetch of a **Member** whose **Compression method** has no decoder raises `UnsupportedCompressionMethod`, carrying the code and method name, before any GET. A raw fetch still works. Manifests list such Members normally and carry no "decodable" field, because what decodes depends on what is installed where the worker runs.
- A **Member** with the encryption flag set or method 99 raises `EncryptedMember` instead. Raw fetch still works.
- Roadmap after Stored (0) and Deflate (8): Deflate64 (9) next, as the optional extra `deepfetch[deflate64]` backed by `inflate64` (LGPL-2.1+, loaded only when installed). Then BZIP2 (12), LZMA (14), XZ (95) and Zstandard (93), using `compression.zstd` on Python 3.14 and `backports.zstd` before it. PPMd (98) only on request. Legacy methods 1 to 6 and 10, the IBM methods and methods 94, 96 and 97 only on demand.
- `isal` is a required dependency. It decodes Deflate and computes the wrapper's CRC-32, with stdlib zlib as a fallback when the import fails. On Linux x86-64 it decoded Deflate 2 to 2.6 times faster than zlib on text and logs, and its CRC-32 ran 3 to 8 times faster (research for issue #18). Its wheels cover glibc and musl Linux on x86-64 and aarch64.
- "Decide how decoders bound output per call" replaced the original `decompress(chunk)` plus `flush()` pair, which could return about 1 GB from one 1 MiB Deflate chunk before the size check ran. bz2, lzma, isal's `IgzipDecompressor` and `compression.zstd` already implement the new protocol. zlib needs a small adapter over `unconsumed_tail`. A caller's factory must return an object with this protocol.
- Amended by the compression effort (0.2): `inflate64` has no `max_length`, so its adapter bounds output by feeding 256-byte input slices and holding the surplus ("Decide how Deflate64 bounds its output"). BZIP2, XZ and Zstandard decoders read concatenated streams and leave the end to the size check ("Decide how decoders read concatenated streams"). A decoder exception becomes `CorruptData` ("Decide what a corrupt compressed stream raises").
