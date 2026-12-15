# A walk reads more bytes to send fewer requests

A walk reads the first 2,048 bytes of every file to learn its format, and a Container scan makes many small reads close together. Before 1.9 each of those reads was one GET. A walk of a full file system extraction of an iPhone, 420,710 files, sent 769,473 GETs and took 813 s on a 1 GbE lab network. Request latency set the pace, not bandwidth.

From 1.9 a walk's reads go through three caches that trade bytes read for requests sent:

- **Windowed blocks** (`parts.py`). A read of at most one block that lands in or next to a block read lately is served from whole aligned blocks. The block was a fixed 1 MiB in 1.9. From 1.10 it is the client's `walk_block`, 256 KiB by default (see Tuning data). A walk keeps `BLOCKS` (64) of them in one `Window` over all its sources, and frees them when it ends. A miss also starts up to the next `AHEAD` (4), with at most `AHEAD_MAX` (16) such reads in flight. The first read in a region reads only its own bytes, so reads far apart stay small. The `WINDOWED` ContextVar turns this on only inside a walk.
- **Held decodes** (`client.py`, `source.py`). In a walk, a Container on a compressed Member of at most `HELD_MAX` (64 MiB) decoded bytes reads a whole decode of the Member. A `HeldPool` keeps up to `HELD_BYTES` (256 MiB) of them per client, loads in flight included.
- **Grouped probes** (`client.py`). The files of one solid block are probed with one `fetch_many` decode, up to `PROBE_GROUP` (8,192) files a group and `concurrency` decodes at once.

Measured on the lab network:

| Extraction | Before | After | GETs before | GETs after | Read before | Read after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| iPhone, 420,710 files listed | 813 s | 171 s | 769,473 | 11,601 | 0.8 GiB | 10.3 GiB |
| Samsung, 1,035,144 files listed | 2,483 s | 359 s | 1,053,488 | 25,398 | 69 GiB | 21.5 GiB |

The iPhone walk reads 13 times the bytes with 66 times fewer requests. The Samsung walk reads fewer bytes as well, because held decodes stopped compressed APEX Members being decoded from their start for every read.

## Considered options

- **One GET per probe, more concurrency.** The request count stays at one per file, and the lab server already limited single-file reads at 64 workers (695 files/s). Rejected.
- **A list of extensions a walk does not open, such as `.bin` and `.apk`.** It hides real Containers, since APEX and APK files hold file system images, and the cost was the per-read GET, not the files themselves. Rejected.
- **Larger blocks.** Once nearby probes share 1 MiB blocks, larger blocks add bytes and remove few requests. Rejected.

## Consequences

- Where bytes cost more than requests, a walk now costs more. That holds across cloud regions, over the internet, and on metered links. Inside one region or on a local network the trade is a gain.
- To move back towards fewer bytes, in order of effect: lower `walk_block`, set `AHEAD` to 0, or stop setting `WINDOWED` in `_walk`'s `inside`. Lower `HELD_MAX` only if memory is the problem, since held decodes cut bytes read as well as time.
- Each cache has a fixed bound, listed above. Outside a walk, `fetch`, `fetch_many` and `write_many` neither read whole blocks nor start a held decode, so they read only the bytes they need. They do use a decode a walk has already kept.

## Tuning data

The best `BLOCK` and `AHEAD` depend on the store. On a 1 GbE network the walk is limited by bandwidth, so smaller blocks are faster. With 30 ms per GET and no bandwidth limit, the walk is limited by latency, and what counts is how far ahead it reads. Walk times in seconds, measured 2026-12-15:

| `BLOCK`, `AHEAD` | iPhone, 1 GbE | Samsung, 1 GbE | 80,200-file synthetic, 30 ms per GET |
| --- | ---: | ---: | ---: |
| 1 MiB, 4 (1.9) | 170, 9.8 GiB | 336, 20.1 GiB | 9.0 |
| 1 MiB, 0 | 233, 7.1 GiB | | |
| 512 KiB, 8 | | | 9.7 |
| 256 KiB, 4 (1.10 default) | 120, 5.9 GiB | 234 to 236, 11.5 GiB | 17.8 |
| 256 KiB, 16 | 130, 7.8 GiB | 272, 15.6 GiB | 10.7 |
| 128 KiB, 8 | 109, 5.3 GiB | | |

Reading ahead only when the block before a miss is cached saved 4% of bytes on the iPhone walk and changed no time. Most extra bytes come from whole blocks around probes of files of a few hundred KiB, not from read-ahead.

From these numbers, 1.10 made the block a client setting, `walk_block`, and set its default to 256 KiB for S3-compatible storage on the caller's own network. No one value suits both kinds of store, but one setting is enough: with four blocks read ahead, 256 KiB is the best measured block on 1 GbE and 1 MiB the best with 30 ms per GET, so only the block size changes between them. Cloud S3 callers pass `walk_block=1 << 20`.
