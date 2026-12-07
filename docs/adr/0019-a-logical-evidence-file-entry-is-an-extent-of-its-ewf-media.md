# A logical evidence file entry is an extent of its EWF media

An EnCase logical evidence file (L01, or Lx01 on EWF2) is an EWF container whose media is not a disk: EnCase writes the collected files end to end and stores that stream in chunks, as an E01 stores a disk. A text section, the file list, names each file and the offset and size of its bytes in the stream. deepfetch reads the media as an `EwfLayer`, unchanged, and each file entry as an `L01Layer` on it: `[EwfLayer, L01Layer]`. A scan of an L01 is an Archive scan with container type `l01`.

`L01Layer` holds `id`, the entry's GUID (`mid`), `name`, the media `offset` and `size` of its bytes, `md5`, the hash EnCase stored, and `fill`, set for a sparse entry stored as one byte. A fetch reads only the extent, never the file list, so it costs what an E01 fetch of the same bytes costs. A read of the whole file checks the MD5.

The media size is the `tb` value of the file list's `rec` category; the volume section's geometry does not hold it. Mounting an L01 for a fetch reads the start of the file list for it: one request of 64 KiB, as EnCase writes `rec` first.

## Considered options

- **Address an entry by its media offset.** Sparse entries that share content point at the same offset (`du`), so two files would share a Member key. Rejected.
- **Check the entry against the file list at fetch.** It would need the file list's entry for the GUID, found only by parsing the file list or by the GUID index sections, whose layout no specification documents. The stored MD5 and the pinned ETag already catch a wrong extent. Rejected.
- **Read an L01 as a disk Image**, with one `EwfRecord` for the media. A caller would get a stream of concatenated files with no names. Rejected.

## Consequences

- A pointer through an `L01Layer` raises `UnsupportedFormat` in a deepfetch older than 1.2.
- An entry with more than one extent, or a typed extent, raises `InvalidArchive` at scan: no sample of either exists, and libewf reads neither.
- On the keramics L01 and Lx01 samples every entry matches libewf: name, size, MD5, times and bytes.
