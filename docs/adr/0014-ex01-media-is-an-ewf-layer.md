# Ex01 media is an EWF Layer

An Ex01 Image (EWF version 2, EnCase 7 and later) is addressed by the same `EwfLayer` as an E01: `{"format": "ewf", "size": ..., "chunk": ...}`. The Layer names the media bytes, and those are the same thing in both versions. `EwfContainer` reads the first segment's signature at mount (`EVF\x09\x0d\x0a\xff\x00` or `EVF2\r\n\x81\x00`) and walks that version's sections. Every Layer above the media (partitions, NTFS, anything nested) is unchanged, and so is every E01 pointer and Member key.

An Ex01 Image of more than 8 segments is written as a source series (ADR 0010). Up to `.Ex99` its keys already follow the `num` rule. Past `.Ex99` libewf names segments `.ExAA` to `.ExZZ`, then `.EyAA` to `.EzZZ`, so a new naming value `ewf2` covers those. `make_series` tries `ewf2` after `ewf` and `num`, so a key list that formed a series before still forms the same one.

## Considered options

- **A new `ewf2` Layer format.** An older deepfetch would then raise `UnsupportedFormat` before any GET, as ADR 0001 intends for new formats. It costs a second Layer type, record type and mount branch whose fields and meaning repeat `EwfLayer`, and every format above would see two media formats where there is one. Rejected.
- **`ewf2` naming for every Ex01 series.** It reads better, but it would try a new rule before `num` and so could change the naming of an existing series. Rejected.

## Consequences

- Given an Ex01 pointer, deepfetch 0.7 or earlier reads the first segment, finds no EWF1 signature, and raises `InvalidArchive`, not `UnsupportedFormat`. Readers upgrade first, so a deployment only sees this if a worker runs an older version than the scanner.
- Given a series with `naming: "ewf2"`, deepfetch 0.7 or earlier raises `ValueError` from the series rule. Only Ex01 Images of more than 99 segments write it.
- An Ex01 and an E01 of the same disk get different Member keys, because their source objects differ.
