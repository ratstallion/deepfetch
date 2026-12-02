"""Report what landed in Mongo and check it against /inputs/expected.json.

    python -m pipeline.check

Prints doc counts by source and status, every doc that did not reach VERIFIED,
expected files that never arrived, and SHA-256 mismatches. Docs with no expected
hash (files of a real disk Image) are written to /inputs/unverified.tsv as
partition start, MFT record, SHA-256 and path, for The Sleuth Kit's icat to check.
"""

import json
from collections import Counter
from pathlib import Path

from pymongo import MongoClient

from deepfetch import MemberPointer
from deepfetch.models import NtfsLayer, PartitionLayer

files = MongoClient("mongodb://mongo:27017").deepfetch_example.files
expected = json.loads(Path("/inputs/expected.json").read_text(encoding="utf-8"))
docs = list(files.find())

for (source, status), n in sorted(Counter((d["source_key"], d.get("status")) for d in docs).items()):
    print(f"{source:45} {status:14} {n}")

failed = [d for d in docs if d.get("status") != "VERIFIED"]
for d in failed[:40]:
    print("NOT VERIFIED", d["source_key"], d["path"], d.get("status"), d.get("error"))

# Expected hashes of the test fixtures are full SHA-256s or 16-digit prefixes.
seen = {f"{d['source_key']}|{p}": d for d in docs for p in d.get("paths") or [d["path"]]}
missing = sorted(set(expected) - set(seen))
mismatched = [k for k in expected if k in seen and not (seen[k].get("sha256") or "").startswith(expected[k])]
for k in missing[:20]:
    print("MISSING", k)
for k in mismatched[:20]:
    print("SHA-256 MISMATCH", k, seen[k].get("sha256"), expected[k])

unverified = list({id(d): d for k, d in seen.items() if k not in expected}.values())
with open("/inputs/unverified.tsv", "w", encoding="utf-8") as f:
    for d in unverified:
        layers = MemberPointer.decode(d["pointer"]).layers
        part = next((layer for layer in layers if isinstance(layer, PartitionLayer)), None)
        ntfs = next((layer for layer in layers if isinstance(layer, NtfsLayer)), None)
        if part and ntfs and d.get("sha256"):
            f.write(f"{d['source_key']}\t{part.start}\t{ntfs.record}\t{d['sha256']}\t{d['path']}\n")

keys = Counter(d["member_key"] for d in docs)
print(f"\n{len(docs)} docs, {len(failed)} not VERIFIED, {len(expected) - len(missing) - len(mismatched)} of "
      f"{len(expected)} expected files verified, {len(missing)} missing, {len(mismatched)} SHA-256 mismatches, "
      f"{len(unverified)} with no expected hash (written to unverified.tsv)")
print(f"{sum(1 for d in docs if d.get('fetch_count', 0) > 1)} docs fetched more than once (repeat or retry); "
      f"{sum(1 for n in keys.values() if n > 1)} Member keys with more than one doc")
no_mtime = Counter(d["source_key"] for d in docs if not (d.get("meta") or {}).get("mtime"))
print("docs with no mtime, by source:", dict(no_mtime) or "none")
print("fetched by", dict(Counter(d.get("fetched_by") for d in docs)))
print("verified by", dict(Counter(d.get("verified_by") for d in docs)))
