# File metadata is one field set of exact time strings

Forensic callers need each file's metadata as the source format stores it: every timestamp at its stored precision and zone, the owner, the mode and the attribute flags. Before 0.9 most records carried one `mtime`, cut to whole seconds, as a string in some records and integer seconds in others, and NTFS, FAT, ext and 7z dropped the creation and access times.

Every record that names a file now inherits `FileMeta`, one set of optional fields with the same names in every format: `mtime`, `atime`, `ctime`, `btime`, `mode`, `uid`, `gid`, `uname`, `gname` and `attrib`. A field the format does not store is None and is left out of the Manifest line. `ctime` keeps its POSIX meaning, the last change to the metadata, and `btime` is the creation time, so the Windows "created" time is `btime`, never `ctime`. NTFS records add `fn_mtime`, `fn_atime`, `fn_ctime` and `fn_btime` from the `$FILE_NAME` that gives the record its name. Tools that change file times usually change only `$STANDARD_INFORMATION`, so a forensic caller compares the two sets.

Times are ISO 8601 strings with exactly the precision stored: `2023-11-14T22:13:20.1234567Z` for an NTFS FILETIME, nine fraction digits at most for ext4 nanoseconds, trailing zeros cut. The suffix tells the zone: `Z` when the format stores UTC, `+HH:MM` when it stores local time with its offset (exFAT), and none when it stores local time of an unknown zone (FAT, the zip MS-DOS field). A FAT access time is a date, `YYYY-MM-DD`. A time outside years 1 to 9999 is None.

The Manifest format version is 3. Version 1 and 2 Manifests still read, and their integer tar and gzip times convert to strings.

## Considered options

- **Integer nanoseconds since 1970 (`mtime_ns`).** Exact and cheap to compare, but it cannot say that a FAT time is local with no zone, so a caller would treat local times as UTC. NTFS times past year 2262 do not fit in 64 bits. Rejected.
- **Python `datetime`.** It keeps microseconds only, so NTFS ticks and ext4 nanoseconds lose digits, and it does not encode to JSON as is. Rejected.
- **Per-format field names** (`crtime` for ext, `created` for NTFS). Each format's own name, but a caller needs a table to read a creation time. Rejected: one name per thing.
- **Keep writing Manifest version 2 by default** (the "readers upgrade first" rule in the error handling ticket). No deepfetch release has shipped, so no older reader reads these Manifests. Writing version 2 would drop the metadata from every Manifest until a later default switch. Rejected for this one bump.

## Consequences

- A Manifest line of an NTFS file grows by about 300 bytes for its eight times.
- An ext scan keeps 52 more bytes per in-use inode, about 70 bytes in all, to have the times and owner of a file when its directory entry is reached.
- A zip `mtime` is the UTC time of an NTFS or extended timestamp extra field when the central directory holds one, else the MS-DOS local time. Times that only the local header holds are not read, because that would cost one GET per Member.
- A pointer carries no metadata, and the Member key is unchanged. A worker that has only a pointer gets the metadata from the Manifest record or the scan that made the pointer.
