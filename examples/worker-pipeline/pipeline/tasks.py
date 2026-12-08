"""A queue-driven worker pipeline over deepfetch, with the per-file work stubbed out.

Messages carry a `dfp1.` pointer string, a path and the file's metadata. Every
stage that needs a file's bytes fetches them from the pointer alone, in its own
process, so a run shows that a pointer made by one worker delivers the right
bytes to another.

  scan     scan an object, or scan_member a nested Archive or partition;
           partitions go back to this queue, files go to fetch
  fetch    fetch a file, hash it, guess its type from magic bytes, and write its
           doc with the metadata from the scan record; a file whose first bytes
           name a format deepfetch reads goes back to scan
  batch    claim one source's FETCHED docs into batches of up to 500; fetch asks
           for it once per source while a request is waiting, not once per file
  verify   fetch each batched file again from the pointer stored in Mongo and
           check its SHA-256 against the first fetch

Each file has one doc in `deepfetch_example.files`, with an ObjectId `_id` and a
unique `member_key` (the deepfetch Member key), so a retried or repeated message
updates the existing doc.
"""

import hashlib
import os
import socket
import threading
import uuid
from datetime import datetime, timezone

import dramatiq
import msgspec
from dramatiq.brokers.rabbitmq import RabbitmqBroker
from pymongo import ASCENDING, MongoClient
from pymongo.errors import DuplicateKeyError

from deepfetch import MemberPointer, NotAnArchive, SyncClient, detect_format, errors

BUCKET = os.environ.get("PIPELINE_BUCKET", "source")
broker = RabbitmqBroker(url=os.environ.get("PIPELINE_RABBIT", "amqp://guest:guest@rabbit:5672"))
dramatiq.set_broker(broker)

SCAN, FETCH, BATCH, VERIFY = "deepfetch-scan", "deepfetch-fetch", "deepfetch-batch", "deepfetch-verify"
BATCH_SIZE = 500
HOST = socket.gethostname()

_lock = threading.Lock()
_client: SyncClient | None = None
_db = None


def client() -> SyncClient:
    """One deepfetch client per worker process, shared by its threads."""
    global _client
    with _lock:
        if _client is None:
            # discard_limit=None: reach any Member, however deep in a solid or compressed stream.
            _client = SyncClient(
                endpoint=os.environ.get("PIPELINE_S3", "http://s3:9000"), virtual_hosted_style_request=False,
                client_options={"allow_http": True}, access_key_id="example", secret_access_key="example-secret",
                region="us-east-1", discard_limit=None)
        return _client


def db():
    """The example database. The first call per process creates the indexes."""
    global _db
    with _lock:
        if _db is None:
            _db = MongoClient(os.environ.get("PIPELINE_MONGO", "mongodb://mongo:27017")).deepfetch_example
            _db.files.create_index([("member_key", ASCENDING)], unique=True)
            _db.files.create_index([("source_key", ASCENDING), ("status", ASCENDING), ("batch_id", ASCENDING)])
        return _db


def now():
    return datetime.now(timezone.utc)


def dispatch(scan, source_key: str, parent: str) -> int:
    """Queue each record of a Scan: partitions to scan, files to fetch with their
    metadata. The fetch worker sends a file that holds an Archive back to scan."""
    n = 0
    for record in scan:
        path = f"{parent}/{record.path}" if parent else record.path or "media"
        pointer = str(scan.pointer(record))
        if record.kind == "container":
            scan_member.send(source_key, path, pointer)
        elif record.kind == "file":
            meta = record.meta() if hasattr(record, "meta") else {}
            fetch_file.send(source_key, path, pointer, record.size, meta)
        n += 1
    return n


@dramatiq.actor(queue_name=SCAN, max_retries=3, time_limit=3_600_000)
def scan_object(source_key: str):
    scan = client().scan(BUCKET, source_key)
    if scan.header.image is not None:  # an E01 or Ex01: its stored hashes and case fields
        db().sources.update_one({"_id": source_key}, {"$set": {"image": msgspec.to_builtins(scan.header.image)}},
                                upsert=True)
    n = dispatch(scan, source_key, "")
    print(f"[{HOST}] scan {source_key}: {n} records", flush=True)


@dramatiq.actor(queue_name=SCAN, max_retries=3, time_limit=3_600_000)
def scan_member(source_key: str, path: str, pointer: str, size: int | None = None, meta: dict | None = None):
    try:
        n = dispatch(client().scan_member(pointer), source_key, path)
    except errors.ObjectChanged as e:
        changed(source_key, e)  # retrying the same pointer cannot help
        return
    except errors.DeepfetchError as e:
        # NotAnArchive: a partition with no Filesystem deepfetch reads, or a file whose
        # first bytes only looked like an Archive. Anything else (encrypted, corrupt) is
        # logged. Either way the bytes are kept as a file.
        if not isinstance(e, NotAnArchive):
            print(f"[{HOST}] {path} does not open: {type(e).__name__}: {e}", flush=True)
        fetch_file.send(source_key, path, pointer, size, meta or {}, probed=True)
        return
    print(f"[{HOST}] scan {path}: {n} records", flush=True)


MAGIC = [(b"MZ", "pe"), (b"PK\x03\x04", "zip"), (b"\x7fELF", "elf"), (b"%PDF", "pdf"), (b"\x89PNG", "png"),
         (b"\xff\xd8\xff", "jpeg"), (b"SQLite format 3", "sqlite"), (b"regf", "registry"), (b"ElfFile", "evtx"),
         (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2")]


def guess(head: bytes) -> str:
    for magic, name in MAGIC:
        if head.startswith(magic):
            return name
    return "text" if head and all(32 <= b < 127 or b in b"\r\n\t" for b in head[:512]) else "data"


def sha256_of(pointer: str) -> tuple[str, int, bytes]:
    """The SHA-256, size and first 2 KiB of the file a pointer names."""
    h, n, head = hashlib.sha256(), 0, b""
    for chunk in client().stream(pointer):
        if len(head) < 2048:
            head += chunk[: 2048 - len(head)]
        h.update(chunk)
        n += len(chunk)
    return h.hexdigest(), n, head


def upsert(member_key: str, fields: dict) -> None:
    """Write one file's doc, keyed by its Member key. A hard-linked file has one
    Member key under each of its names, so `path` is the first name seen and
    `paths` collects every name. Two workers racing on a new key both upsert; the
    loser hits the unique index and updates instead."""
    path = fields.pop("path")
    update = {"$set": fields, "$inc": {"fetch_count": 1}, "$addToSet": {"paths": path},
              "$setOnInsert": {"created_at": now(), "path": path}}
    try:
        db().files.update_one({"member_key": member_key}, update, upsert=True)
    except DuplicateKeyError:
        db().files.update_one({"member_key": member_key}, update)


@dramatiq.actor(queue_name=FETCH, max_retries=3, time_limit=3_600_000)
def fetch_file(source_key: str, path: str, pointer: str, size: int | None, meta: dict, probed: bool = False,
               short_reads: int = 0):
    fields = {"source_key": source_key, "path": path, "pointer": pointer, "size": size, "meta": meta,
              "batch_id": None, "fetched_by": HOST, "fetched_at": now()}
    try:
        digest, n, head = sha256_of(pointer)
        if not probed and detect_format(head) is not None:
            scan_member.send(source_key, path, pointer, size, meta)  # back here, probed, if it does not open
            return
        fields |= {"status": "FETCHED", "type": guess(head), "sha256": digest, "fetched_size": n}
    except errors.ShortRead as e:
        if short_reads == 0:  # storage may have cut a response short: try once more
            fetch_file.send(source_key, path, pointer, size, meta, probed, short_reads=1)
            return
        fields |= {"status": "UNREADABLE", "error": f"{type(e).__name__}: {e}"}  # the data is truncated
    except errors.ObjectChanged as e:
        changed(source_key, e)
        fields |= {"status": "CHANGED", "error": f"{type(e).__name__}: {e}"}
    except errors.DeepfetchError as e:
        fields |= {"status": "UNREADABLE", "error": f"{type(e).__name__}: {e}"}
    upsert(MemberPointer.decode(pointer).key(), fields)
    if fields["status"] == "FETCHED":
        request_batches(source_key)


def changed(source_key: str, error: errors.ObjectChanged) -> None:
    """Mark a source whose object was replaced after its scan. Its pointers no
    longer fit, so the fix is a new scan of the object, not a retry."""
    db().sources.update_one({"_id": source_key}, {"$set": {"changed": str(error)}}, upsert=True)
    print(f"[{HOST}] {source_key} changed since its scan; scan it again", flush=True)


def request_batches(source_key: str) -> None:
    """Queue one batch run for a source unless one is already waiting. The filter
    misses a source already marked requested, and the upsert then hits its _id,
    which is how "already waiting" shows up."""
    try:
        db().sources.update_one({"_id": source_key, "requested": {"$ne": True}}, {"$set": {"requested": True}},
                                upsert=True)
    except DuplicateKeyError:
        return
    make_batches.send(source_key)


@dramatiq.actor(queue_name=BATCH, max_retries=3)
def make_batches(source_key: str):
    # Cleared before claiming, so a doc fetched during the claim asks again.
    db().sources.update_one({"_id": source_key}, {"$set": {"requested": False}})
    files = db().files
    while True:
        ids = [d["_id"] for d in files.find({"source_key": source_key, "status": "FETCHED", "batch_id": None},
                                            {"_id": 1}).limit(BATCH_SIZE)]
        if not ids:
            return
        batch = str(uuid.uuid4())
        claimed = files.update_many({"_id": {"$in": ids}, "batch_id": None},
                                    {"$set": {"batch_id": batch, "status": "BATCHED"}}).modified_count
        if claimed:
            verify_batch.send(batch)


@dramatiq.actor(queue_name=VERIFY, max_retries=3, time_limit=3_600_000)
def verify_batch(batch_id: str):
    files = db().files
    for doc in files.find({"batch_id": batch_id}):
        try:
            digest, _, _ = sha256_of(doc["pointer"])
            update = {"status": "VERIFIED" if digest == doc["sha256"] else "VERIFY_FAILED"}
            if digest != doc["sha256"]:
                update["error"] = f"second fetch sha256 {digest} != first {doc['sha256']}"
        except errors.DeepfetchError as e:
            update = {"status": "VERIFY_FAILED", "error": f"{type(e).__name__}: {e}"}
        files.update_one({"_id": doc["_id"]}, {"$set": update | {"verified_by": HOST, "verified_at": now()}})
    print(f"[{HOST}] batch {batch_id} verified", flush=True)
