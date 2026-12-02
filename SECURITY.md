# Security policy

deepfetch reads untrusted bytes: Archives and disk Images from anywhere. A crafted input that makes it crash with an exception other than `DeepfetchError`, hang, use memory out of proportion to what it reads, or return the bytes of a file other than the one a pointer names is a security bug.

## Reporting

Report it privately through the repository's security advisories ("Report a vulnerability"), not in a public issue. Include the input, or a script that builds it, and the deepfetch version. Expect an answer within a week.

## Supported versions

Fixes go into the latest release. Pointers and Member keys stay valid across releases, so upgrading is the fix.

## What deepfetch checks

Every read is pinned to the object's ETag, every fetch checks the size and, where the format stores one, the CRC of what it returns, and every decoder call produces at most 1 MiB. `tests/fuzz.py` mutates a sample of every format and runs scan and fetch on the result; run it after changing a format reader.
