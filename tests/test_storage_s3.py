"""The same contract tests against Boto3Reader and ObstoreReader, on moto's threaded
server and, when DEEPFETCH_TEST_S3_ENDPOINT is set, on that endpoint too. The real
endpoint takes credentials from the AWS_* environment variables and uses the bucket
in DEEPFETCH_TEST_S3_BUCKET (default deepfetch-test), creating it when missing."""

import os
import socket
import uuid

import pytest

boto3 = pytest.importorskip("boto3")
from botocore.config import Config  # noqa: E402

from deepfetch.errors import DeepfetchError, ObjectChanged  # noqa: E402
from deepfetch.models import SourceObject  # noqa: E402
from deepfetch.storage import RESUME_ATTEMPTS, Boto3Reader, ObstoreReader, check_store  # noqa: E402
from deepfetch.storage import obstore as obstore_adapter  # noqa: E402

DATA = os.urandom(300_000)
MiB = 1024 * 1024
FAKE_CREDS = {"access_key_id": "testing", "secret_access_key": "testing", "region": "us-east-1"}


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _endpoints():
    params = ["moto"]
    if os.environ.get("DEEPFETCH_TEST_S3_ENDPOINT"):
        params.append("real")
    return params


@pytest.fixture(scope="module", params=_endpoints())
def endpoint(request):
    """(endpoint url, credentials, bucket, admin boto3 client) with DATA at key `data`."""
    server = None
    if request.param == "moto":
        from moto.server import ThreadedMotoServer

        port = _free_port()
        server = ThreadedMotoServer(ip_address="127.0.0.1", port=port, verbose=False)
        server.start()
        url, creds, bucket = f"http://127.0.0.1:{port}", FAKE_CREDS, "deepfetch-test"
    else:
        url = os.environ["DEEPFETCH_TEST_S3_ENDPOINT"]
        creds = {
            "access_key_id": os.environ["AWS_ACCESS_KEY_ID"],
            "secret_access_key": os.environ["AWS_SECRET_ACCESS_KEY"],
            "region": os.environ.get("AWS_DEFAULT_REGION", "us-east-1"),
        }
        bucket = os.environ.get("DEEPFETCH_TEST_S3_BUCKET", "deepfetch-test")
    admin = _boto3_client(url, creds)
    try:
        admin.head_bucket(Bucket=bucket)
    except Exception:
        admin.create_bucket(Bucket=bucket)
    admin.put_object(Bucket=bucket, Key="data", Body=DATA)
    yield url, creds, bucket, admin
    if server is not None:
        server.stop()


def _boto3_client(url, creds):
    return boto3.client(
        "s3", endpoint_url=url, region_name=creds["region"],
        aws_access_key_id=creds["access_key_id"], aws_secret_access_key=creds["secret_access_key"],
        config=Config(s3={"addressing_style": "path"}),
    )


@pytest.fixture(params=["boto3", "obstore"])
def reader(request, endpoint):
    url, creds, _, _ = endpoint
    if request.param == "boto3":
        return Boto3Reader(_boto3_client(url, creds))
    return ObstoreReader(
        endpoint=url, virtual_hosted_style_request=False, client_options={"allow_http": True}, **creds,
    )


@pytest.fixture
def bucket(endpoint):
    return endpoint[2]


@pytest.fixture
def admin(endpoint):
    return endpoint[3]


@pytest.fixture
def data_obj(admin, bucket):
    etag = admin.head_object(Bucket=bucket, Key="data")["ETag"].strip('"')
    return SourceObject(bucket=bucket, key="data", etag=etag)


async def read(reader, obj, start, end):
    return b"".join([chunk async for chunk in reader.read_range(obj, start, end)])


async def test_head(reader, data_obj):
    info = await reader.head(data_obj.bucket, "data")
    assert info.size == len(DATA)
    assert info.etag == data_obj.etag and '"' not in info.etag


async def test_head_missing_is_the_clients_own_error(reader, bucket):
    with pytest.raises(Exception) as e:
        await reader.head(bucket, "no-such-key")
    assert not isinstance(e.value, DeepfetchError)
    from deepfetch.client import _not_found

    assert _not_found(e.value)  # how split-set discovery knows a set has ended


async def test_read_range_exact(reader, data_obj):
    assert await read(reader, data_obj, 1000, 250_000) == DATA[1000:250_000]


async def test_read_range_clamps_to_size(reader, data_obj):
    assert await read(reader, data_obj, len(DATA) - 10, len(DATA) + 1000) == DATA[-10:]
    sized = SourceObject(bucket=data_obj.bucket, key="data", etag=data_obj.etag, size=len(DATA))
    assert await read(reader, sized, len(DATA) - 10, len(DATA) + 1000) == DATA[-10:]


async def test_read_range_past_end_is_empty(reader, data_obj):
    assert await read(reader, data_obj, len(DATA), len(DATA) + 10) == b""
    assert await read(reader, data_obj, len(DATA) + 5, len(DATA) + 10) == b""


async def test_empty_range_sends_no_request(reader, bucket):
    # The key does not exist, so any request would raise.
    assert await read(reader, SourceObject(bucket=bucket, key="no-such-key", etag="e"), 10, 10) == b""
    assert await read(reader, SourceObject(bucket=bucket, key="no-such-key", etag="e"), 10, 3) == b""


async def test_wrong_etag_raises_object_changed(reader, data_obj):
    wrong = SourceObject(bucket=data_obj.bucket, key="data", etag="0" * 32)
    with pytest.raises(ObjectChanged):
        await read(reader, wrong, 0, 10)


async def test_wrong_etag_is_a_412_from_storage(reader, data_obj, admin):
    try:
        admin.get_object(Bucket=data_obj.bucket, Key="data", IfMatch='"' + "0" * 32 + '"')
    except Exception as e:
        if e.response["ResponseMetadata"]["HTTPStatusCode"] != 412:
            raise
    else:
        pytest.skip("this endpoint ignores If-Match on GET")
    wrong = SourceObject(bucket=data_obj.bucket, key="data", etag="0" * 32)
    with pytest.raises(ObjectChanged) as e:
        await read(reader, wrong, 0, 10)
    assert e.value.actual is None  # mapped from the 412, not from the ETag compare


async def test_version_pin_reads_the_pinned_version(reader, admin, endpoint):
    bucket = f"deepfetch-versions-{uuid.uuid4().hex[:8]}"
    admin.create_bucket(Bucket=bucket)
    admin.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    old = admin.put_object(Bucket=bucket, Key="k", Body=b"old bytes")
    admin.put_object(Bucket=bucket, Key="k", Body=b"new bytes!")
    info = await reader.head(bucket, "k", old["VersionId"])
    assert (info.size, info.etag, info.version_id) == (9, old["ETag"].strip('"'), old["VersionId"])
    obj = SourceObject(bucket=bucket, key="k", etag=info.etag, version_id=info.version_id)
    assert await read(reader, obj, 0, 100) == b"old bytes"


@pytest.mark.parametrize("size", [10, 17 * MiB + 3])
async def test_upload_round_trip(reader, bucket, admin, size):
    key = f"up-{uuid.uuid4().hex}"
    body = os.urandom(size)
    sink = await reader.open_upload(bucket, key)
    for i in range(0, size, 3 * MiB):
        await sink.write(body[i:i + 3 * MiB])
    await sink.close()
    assert admin.get_object(Bucket=bucket, Key=key)["Body"].read() == body
    admin.delete_object(Bucket=bucket, Key=key)


async def test_aborted_multipart_upload_leaves_nothing(reader, bucket, admin):
    key = f"aborted-{uuid.uuid4().hex}"
    sink = await reader.open_upload(bucket, key)
    await sink.write(os.urandom(17 * MiB))
    await sink.abort()
    keys = [o["Key"] for o in admin.list_objects_v2(Bucket=bucket, Prefix=key).get("Contents", [])]
    uploads = [u["Key"] for u in admin.list_multipart_uploads(Bucket=bucket, Prefix=key).get("Uploads", [])]
    assert (keys, uploads) == ([], [])


async def test_check_store(reader, bucket):
    results = await check_store(reader, reader, bucket, "checks/")
    assert [r for r in results if not r.ok] == []


# Resume of an interrupted body, with fakes in place of the network.


class Dropped(Exception):
    pass


class FakeBody:
    """A response body over DATA[start:end] that raises Dropped after `drop_after` bytes."""

    def __init__(self, start, end, drop_after=None):
        self.pos, self.end, self.drop_at = start, end, None if drop_after is None else start + drop_after

    def read(self, amt):
        if self.drop_at is not None and self.pos >= self.drop_at:
            raise Dropped()
        stop = min(self.end, self.pos + amt, self.drop_at or self.end)
        chunk, self.pos = DATA[self.pos:stop], stop
        return chunk

    def close(self):
        pass


class FakeBotoClient:
    class meta:
        class config:
            max_pool_connections = 2

    def __init__(self, drops):
        self.drops, self.ranges = list(drops), []

    def get_object(self, Bucket, Key, Range, IfMatch, **kw):
        start, last = map(int, Range.removeprefix("bytes=").split("-"))
        end = min(last + 1, len(DATA))
        self.ranges.append((start, end))
        drop = self.drops.pop(0) if self.drops else None
        return {"ETag": IfMatch, "ContentLength": end - start, "Body": FakeBody(start, end, drop)}


def fake_obstore_get(drops, ranges):
    drops = list(drops)

    class Result:
        def __init__(self, start, end):
            self.meta = {"e_tag": '"e"', "size": len(DATA), "version": None}
            self.range = (start, end)

        def stream(self, min_chunk_size):
            body = FakeBody(*self.range, drops.pop(0) if drops else None)

            class Stream:
                def __aiter__(self):
                    return self

                async def __anext__(self):
                    chunk = body.read(50_000)
                    if not chunk:
                        raise StopAsyncIteration
                    return chunk

            return Stream()

    async def get_async(store, path, *, options):
        start, end = options["range"]
        end = min(end, len(DATA))
        ranges.append((start, end))
        return Result(start, end)

    return get_async


@pytest.fixture(params=["boto3", "obstore"])
def faked(request, monkeypatch):
    """Return make(drops) -> (reader, ranges requested)."""

    def make(drops):
        if request.param == "boto3":
            client = FakeBotoClient(drops)
            return Boto3Reader(client), client.ranges
        ranges = []
        monkeypatch.setattr(obstore_adapter.obs, "get_async", fake_obstore_get(drops, ranges))
        return ObstoreReader(store_factory=lambda bucket: object()), ranges

    return make


async def test_resume_starts_at_first_missing_byte(faked):
    reader, ranges = faked([123_457])
    obj = SourceObject(bucket="b", key="k", etag="e")
    assert await read(reader, obj, 1000, 290_000) == DATA[1000:290_000]
    assert ranges == [(1000, 290_000), (1000 + 123_457, 290_000)]


async def test_resume_gives_up_after_resume_attempts(faked):
    reader, ranges = faked([10] * (RESUME_ATTEMPTS + 1))
    with pytest.raises(Dropped):
        await read(reader, SourceObject(bucket="b", key="k", etag="e"), 0, 100_000)
    assert len(ranges) == RESUME_ATTEMPTS + 1


async def test_client_end_to_end(reader, bucket, admin):
    """Scan, Manifest upload and fetch through the Client on a real S3 API."""
    import zipfile

    import zipfix
    from deepfetch import Client

    members = [("a.txt", b"alpha" * 1000), ("b/c.bin", bytes(range(256)) * 300)]
    admin.put_object(Bucket=bucket, Key="e2e.zip", Body=zipfix.make(members, compression=zipfile.ZIP_DEFLATED))
    async with Client(reader) as client:
        scan = await client.scan(bucket, "e2e.zip")
        pointers = [scan.pointer(r) async for r in scan]
        assert [await client.fetch(p) for p in pointers] == [d for _, d in members]
        assert await client.fetch(pointers[1], first=10) == members[1][1][:10]
        await client.write_manifest(await client.scan(bucket, "e2e.zip"), f"s3://{bucket}/e2e.jsonl")
        stored = await client.read_manifest(f"s3://{bucket}/e2e.jsonl")
        assert stored.header.member_count == 2 and len([r async for r in stored]) == 2
