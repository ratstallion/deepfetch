"""Upload every file in /inputs (except expected.json) to the source bucket, then
queue one scan per Archive or Image. Later segments (.E02, .E03 ...) are uploaded
but not queued: deepfetch finds them from the first segment.

    python -m pipeline.seed [--repeat]

--repeat queues every scan a second time, to show that repeated messages do not
duplicate file docs.
"""

import re
import sys
from pathlib import Path

import boto3
from botocore.config import Config

from pipeline.tasks import BUCKET, scan_object

s3 = boto3.client("s3", endpoint_url="http://minio:9000", region_name="us-east-1", aws_access_key_id="example",
                  aws_secret_access_key="example-secret", config=Config(s3={"addressing_style": "path"}))
try:
    s3.head_bucket(Bucket=BUCKET)
except Exception:
    s3.create_bucket(Bucket=BUCKET)

keys = []
for f in sorted(Path("/inputs").iterdir()):
    if f.name in ("expected.json", "unverified.tsv"):
        continue
    s3.upload_file(str(f), BUCKET, f.name)
    print("uploaded", f.name, flush=True)
    if not re.search(r"\.(E0[2-9]|E[1-9]\d|E[A-Z]{2}|Ex0[2-9]|Ex[1-9]\d)$", f.name, re.I):
        keys.append(f.name)

for _ in range(2 if "--repeat" in sys.argv else 1):
    for key in keys:
        scan_object.send(key)
print(f"queued {len(keys)} scans", flush=True)
