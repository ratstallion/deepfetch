# Fan-out benchmark

Measures the main way deepfetch is used: one source is scanned once, and each file's pointer goes to a pool of worker processes that fetch it. The floor is 1,000 files/s at 100 workers on every format. Every release must pass it, and no format may fall below its number in the last release.

## What it models

- Store: every HEAD and GET waits 20 ms before its first byte, then streams at no more than 100 MB/s per GET and 1.5 GB/s across all workers. `simstore.py` serves local files at that speed. The 1.5 GB/s budget is one clock shared by every process.
- Workers: 100 processes. Each has one `SyncClient` and 8 threads that fetch one pointer at a time, as a dramatiq process with 8 threads would. A fetch returns the bytes and nothing else: no typing, no hashing. The benchmark checks each length; deepfetch checks the CRC.
- Pointers: shuffled and dealt round-robin, so each worker fetches files from across the whole source, as a queue hands them out.
- Sources: one generated tree. At full scale it is 1.2 million files and 176 GB: 87% of files under 64 KiB, 11% up to 1 MiB, 1.9% up to 8 MiB and 0.1% up to 64 MiB, log-uniform within each band. Files under 1 MiB are half text (about 3:1 under Deflate) and half random bytes; larger files are 20% text. `sources.py` writes the tree and builds each format from it:

| Name | Source |
| --- | --- |
| `zip` | Info-ZIP, Deflate level 6 |
| `tar` | GNU tar |
| `tar.gz+cp` | `gzip -6` of the tar, scanned with seek checkpoints |
| `tar.gz` | the same object, scanned without checkpoints |
| `e01-ntfs` | EnCase 6 E01, fast Deflate, 32 KiB chunks, 1.4 GiB segments, of an MBR disk with one NTFS partition (4 KiB clusters) filled by ntfs-3g |
| `raw` | The same MBR disk as `e01-ntfs`, stored as one object |
| `raw-split` | The same disk split into 2 GiB objects |
| `apfs` | an APFS container with one volume, one extent per file, written by `tests/apfsfix.py` |
| `7z` | 7-Zip LZMA2 level 5, solid |
| `tar.xz` | `xz -6 -T1`: one block |
| `tar.bz2` | `bzip2 -9` of the tar: 900 kB blocks, scanned with restart points |
| `ntfs-lznt1` | a bare NTFS volume whose files ntfs-3g wrote into a compressed folder: LZNT1 in 64 KiB units |
| `ntfs-wof` | a bare NTFS volume, every file CompactOS (WOF) XPRESS4K, chunks from wimlib's XPRESS encoder |
| `apfs-lzfse` | APFS, every file decmpfs type 12: LZFSE chunks of 64 KiB from Apple's reference encoder |
| `ext4` | `mke2fs -d` with metadata_csum: CRC-32C on every inode and extent block |

The last four are decoder-heavy: every fetch runs one of deepfetch's own decoders. The image installs the decoder extras (`libfwnt-python`, `lzfse`) in `/opt/extras`, on `PYTHONPATH`. To measure pure Python, run with `-e PYTHONPATH=/repo/src:/repo/tests:/repo/benchmarks/fanout`. `--label` saves a note with each result, and each result lists the extras it could import.

The gate runs the decoder-heavy sources twice. With the extras, each must hold its number in the last release. In pure Python, each must reach 1,000 files/s. In 1.8, with the extras: 8,808 (`ntfs-lznt1`), 8,388 (`ntfs-wof`), 7,000 (`apfs-lzfse`), 9,418 (`ext4`); in pure Python: 4,226, 1,518, 2,073, 9,416.

At 100 workers on the same host, alternating 1.7 and 1.8 with the extras disabled, the medians were 4,312 and 4,226 files/s for LZNT1, 1,559 and 1,518 for XPRESS, and 2,080 and 2,073 for LZFSE. The median longest fetch fell from 4.38 to 4.13 s, 14.38 to 12.48 s and 8.54 to 7.96 s respectively. These are whole-run rates on the 24,000-file sample. Pure Python and native decoders use the same read sizes.

The solid sources (`7z`, `tar.xz`, `tar.gz`, `tar.bz2`) reach the floor only through `fetch_many`, so the gate runs them with `run --grouped`. In 1.8: 2,058, 1,835, 2,238 and 1,721 files/s.

## Running it

Run it on Linux: seek checkpoints need libz, and Windows rounds a 20 ms sleep to its 15.6 ms timer. From the repository root:

```sh
docker build -t deepfetch-fanout benchmarks/fanout
docker volume create df-fanout
run() { docker run --rm --privileged -v df-fanout:/data -v "$PWD:/repo" deepfetch-fanout "$@"; }

run python benchmarks/fanout/sources.py /data --files 24000   # 2% sample, about 50 GB in all
for f in zip tar tar.gz+cp e01-ntfs raw raw-split apfs ntfs-lznt1 ntfs-wof apfs-lzfse ext4 7z tar.xz tar.gz tar.bz2; do
  run python benchmarks/fanout/fanout.py pointers $f
  case "$f" in
    7z|tar.xz|tar.gz|tar.bz2) run python benchmarks/fanout/fanout.py run "$f" --grouped ;;
    *) run python benchmarks/fanout/fanout.py run "$f" ;;
  esac
  run python benchmarks/fanout/fanout.py probe $f                # mount cost, per-fetch breakdown
done
run python benchmarks/fanout/fanout.py profile zip               # cProfile of the fetch path
```

`--privileged` is for the source build only: ntfs-3g needs FUSE and a loop device. Results append to `/data/results/run.jsonl` and `probe.jsonl`.

| Command | Measures |
| --- | --- |
| `pointers` | Scans once with no latency. Keeps the pointer of every file of the tree, which is 24,000 in each format. |
| `run` | Files/s over the whole run and over the middle 80% of successful fetches, fetch latency percentiles, GETs and bytes read per file, CPU per file, and each worker's time to its first fetch. |
| `probe` | One process, one fetch at a time. A cold client's first fetch (the mount cost) against its second fetch. Then each warm fetch split into latency wait, transfer wait, decode, CRC, store client CPU and the rest, which is deepfetch's Python. |
| `profile` | cProfile of one process with 8 fetches in flight on the async `Client`. |

Useful options: `--total-gbps 0` lifts the shared bandwidth cap. `--limit N` fetches N pointers only. `--discard-limit none` lets a fetch decode any amount from a stream's start. `--store rustfs` reads from a real S3 server: run `upload` first, then `pointers --store rustfs`. `run --grouped` groups the pointers by `MemberPointer.block` and fetches each group with one `fetch_many` call.

## Raw disks

The 24,000-file NTFS disk reached 7,620 files/s as one object and 7,605 as three parts at 100 workers. These are medians of three runs. To add both sources to an existing E01 sample, run `python benchmarks/fanout/sources.py /data --only raw` in the benchmark container. It exports the original disk from the E01 and splits it at 2 GiB boundaries.

## Scale

`--files 24000` is a 2% sample of the full source. Per-fetch work does not depend on the source's size for zip, tar, tar.gz and NTFS, since a pointer names its offset or MFT record. Two things do depend on size:

- An E01 mount caches chunk tables up to 64 MiB. A table of 65,534 entries holds 256 KiB, so the cache holds 256 of them. The 2% Image has 4 tables of uneven size, so every lookup hits the cache. A full-size Image has about 107 tables of 65,534 entries, which also fit. `--ewf-tables N` caps the count at N to model a larger Image. With the MFT's table always cached, about 0.4 table loads per fetch would miss. `--ewf-tables 1` gives 0.33 loads per file at 100 workers, the closest setting, and `--ewf-tables 2` gives 0.16. `run` reports table loads per file. `probe` runs one fetch at a time, so concurrent fetches share no loads: at 1 table it makes 1.2 loads per fetch.
- An E01 mount walks every segment. The 2% Image has 3 segments of 1.4 GiB; a full-size one has about 100. `sources.py` does not build the 97-segment copy that `e01-ntfs-97seg` reads: build it with `ewfacquire -S 30MiB` from the same disk.
- Each worker fetches 240 files instead of 12,000, so a mount is spread over fewer fetches. `probe` reports the mount cost apart, and `run` reports the middle 80% rate.
