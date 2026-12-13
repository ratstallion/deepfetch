# Contributing

## Set up

```
uv venv --python 3.11 && uv pip install -e ".[dev]"
.venv/bin/python -m pytest -q          # .venv/Scripts/python on Windows
```

The suite runs in under a minute with no network. The S3 tests run against moto; set `DEEPFETCH_TEST_S3_ENDPOINT` and AWS credentials to also run them against MinIO or another endpoint.

To run the S3 suite and `check-store` against a local RustFS, an S3-compatible server, as CI does:

```
docker run -d --name deepfetch-s3 -p 127.0.0.1:9000:9000   -e RUSTFS_ACCESS_KEY=deepfetch -e RUSTFS_SECRET_KEY=deepfetch-secret rustfs/rustfs:1.0.7
export AWS_ACCESS_KEY_ID=deepfetch AWS_SECRET_ACCESS_KEY=deepfetch-secret AWS_DEFAULT_REGION=us-east-1
DEEPFETCH_TEST_S3_ENDPOINT=http://127.0.0.1:9000 python -m pytest -q tests/test_storage_s3.py
AWS_ENDPOINT_URL=http://127.0.0.1:9000 AWS_ALLOW_HTTP=true AWS_VIRTUAL_HOSTED_STYLE_REQUEST=false   deepfetch check-store s3://deepfetch-test/ci
```

`.github/workflows/ci.yml` runs the suite on Linux, macOS and Windows, these S3 server steps, and a checked build of the package.

## Before a pull request

- `python -m pytest -q` passes.
- A change to a format reader is fuzzed: `python tests/fuzz.py 300` prints no findings.
- Behaviour a user sees is in `docs/guide.md` and in `CHANGELOG.md` under Unreleased.
- A decision that is hard to reverse gets a short record in `docs/adr/`.

## Rules that keep stored pointers working

Callers store pointers and Member keys for years, so:

- `tests/test_models.py` pins exact pointer strings and Member keys. They must not change.
- A new field on a Layer has a default that canonical JSON leaves out, so existing pointers encode exactly as before. A new Layer format is fine: older readers raise `UnsupportedFormat`.
- Readers upgrade first: a release that can read something new keeps writing what the release before it reads, unless nothing older reads it at all.
- A module that moves keeps its old import path: add it to `src/deepfetch/_moved.py`.

## Tests

Tests compare against a reference where one exists: the Sleuth Kit, libewf, `qemu-img`, `zipfile`, `tarfile`. Fixtures are built by the `make_*.sh` scripts next to them and stored compressed. Keep tests focused: one test per behaviour, parametrized over formats where they share it.

## Style

Plain sentences in docs and comments, no em dashes, sentence case headings. A short comment above a function or class says what it does and how it is used.

## Container releases

CI builds the Dockerfile on native AMD64 and ARM64 runners. Each image must pass `doctor --strict` and a local ZIP round trip. For stable tags, the release workflow publishes the tested images after PyPI and GitHub release publication. It updates the minor and latest tags only for the most recent stable release in each series.

On first publication, check that the GHCR package is public and allows the repository to publish. Verify an anonymous pull of the full version and run `docker buildx imagetools inspect ghcr.io/ratstallion/deepfetch:VERSION` to confirm both platforms.
