# Worker pipeline example

A queue-driven pipeline of dramatiq workers over RabbitMQ, Mongo and RustFS (an S3-compatible server), with deepfetch doing every scan and fetch and the per-file work stubbed out. Messages carry only a `dfp1.` pointer string and a path. Each stage that needs a file's bytes fetches them from the pointer alone, in its own container, so a run shows that a pointer made by one worker delivers the right bytes to another.

| Queue | Worker does |
| --- | --- |
| `deepfetch-scan` | List an object's files with `files(bucket, key)`, across its partitions and volumes, or the files inside a nested Archive with `files(pointer)`. Each file goes to fetch with its metadata. |
| `deepfetch-fetch` | Fetches the file from its pointer, hashes it and guesses its type from magic bytes. A file whose first bytes name a format deepfetch reads (`detect_format`) goes back to scan. Writes one doc per file. |
| `deepfetch-batch` | Claims one source's `FETCHED` docs into batches of up to 500. |
| `deepfetch-verify` | Fetches each batched file again from the pointer stored in Mongo and checks the SHA-256 of the first fetch. |

## The file doc

Each file has one doc in `deepfetch_example.files`:

| Field | Holds |
| --- | --- |
| `_id` | An ObjectId, so the doc carries its creation time |
| `member_key` | deepfetch's Member key (`dfk1.…`), with a unique index. A retried or repeated message updates the existing doc instead of adding one. |
| `pointer` | The `dfp1.` pointer string: all a worker needs to fetch the file |
| `source_key`, `path`, `paths` | The object the file came from, and its path inside it, joined across nesting levels. A hard-linked file is one doc: `path` is the first name seen and `paths` holds every name |
| `size`, `fetched_size`, `sha256`, `type` | From the scan record and the fetch |
| `meta` | The file's metadata from the scan record, `record.meta()`: every time the format stores (`mtime`, `atime`, `ctime`, `btime`, and NTFS's `fn_` times) as exact ISO 8601 strings, plus `mode`, `uid`, `gid`, `uname`, `gname` and `attrib` where the format has them |
| `status` | `FETCHED`, `BATCHED`, `VERIFIED`, `UNREADABLE`, `CHANGED` (the object was replaced after its scan, also set as `changed` on the source) or `VERIFY_FAILED`, with `error` holding the deepfetch exception when one was raised. A `ShortRead` is retried once, then marked `UNREADABLE` |
| `fetched_by`, `verified_by`, `fetch_count` | Which container did each stage, and how many times the fetch ran |

`pointer`, `member_key` and `meta` come from deepfetch. For an E01 or Ex01, the scan worker also reads the scan header and stores the Image's own facts (`scan.header.image`: the MD5 and SHA-1 the imager stored, case number, examiner, acquisition date and so on) on the source's doc in `deepfetch_example.sources`. Everything else is this example's own bookkeeping.

## Run

```
python examples/worker-pipeline/make_inputs.py [extra files, such as an E01's segments]
cd examples/worker-pipeline
docker compose up -d --build
docker compose run --rm seed
# wait for the queues to drain (RabbitMQ UI at http://127.0.0.1:15672, guest/guest)
docker compose run --rm check
docker compose down -v
```

Mongo listens on `mongodb://127.0.0.1:27018` and RustFS's console on http://127.0.0.1:9101 (`example` / `example-secret`).

`make_inputs.py` builds Archives and Images from the repository's test fixtures, in every format deepfetch reads, and writes `inputs/expected.json`, the SHA-256 each file should arrive with. `check` compares Mongo against it. Files with no expected hash, such as those of a real disk Image passed as an extra argument, go to `inputs/unverified.tsv` (partition start, MFT record, SHA-256, path) to check with The Sleuth Kit's `icat`.

`seed --repeat` queues every scan twice. Each file must still have one doc.
