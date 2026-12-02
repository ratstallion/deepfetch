# Contributing

## Set up

```
uv venv --python 3.11 && uv pip install -e ".[dev]"
.venv/bin/python -m pytest -q          # .venv/Scripts/python on Windows
```

The suite runs in under a minute with no network. The S3 tests run against moto; set `DEEPFETCH_TEST_S3_ENDPOINT` and AWS credentials to also run them against MinIO or another endpoint (see the README).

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

## Tests

Tests compare against a reference where one exists: the Sleuth Kit, libewf, `qemu-img`, `zipfile`, `tarfile`. Fixtures are built by the `make_*.sh` scripts next to them and stored compressed. Keep tests focused: one test per behaviour, parametrized over formats where they share it.

## Style

Plain sentences in docs and comments, no em dashes, sentence case headings. A short comment above a function or class says what it does and how it is used.
