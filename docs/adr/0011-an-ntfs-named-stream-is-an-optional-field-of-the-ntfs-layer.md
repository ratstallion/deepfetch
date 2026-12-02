# An NTFS named stream is an optional field of the NTFS Layer

A pointer to an NTFS named stream (an alternate data stream such as `Zone.Identifier`) is an `NtfsLayer` with `stream` set to the stream's name. `stream` defaults to the empty string, which means the unnamed `$DATA`. Canonical JSON omits default values, so an `NtfsLayer` without a stream encodes exactly as it did in 0.7. Its address adds `stream` only when the field is set, so every existing Member key is unchanged too. `NtfsRecord` gains the same field, omitted the same way, and a stream's record has the path `dir/file.txt:Zone.Identifier`.

## Considered options

- **A new Layer format, such as `ntfs-stream`.** Older readers would raise `UnsupportedFormat` on a stream pointer, which is a clearer error than `InvalidPointer`. But the new format would copy every NTFS field and check, and `client.py` and the Manifest reader would need a second branch for the same MFT record. Rejected.
- **A stream name inside `name`, such as `file.txt:Zone.Identifier`.** It needs no new field, but `name` is the check against a reused record, and a `:` is a legal character in a POSIX `$FILE_NAME`. The split would be ambiguous. Rejected.

## Consequences

- Every pointer string and Member key from 0.7 and before stays byte-identical. `tests/test_models.py` pins an NTFS pointer and key from 0.7 to prove it.
- A 0.7 reader given a stream pointer raises `InvalidPointer`, because Structs forbid unknown fields. Stream pointers do not bump `v`: a version bump would not help, because 0.7 already reads `v` 2.
- The Member key of a stream differs from its file's key, because the address holds `stream`.
