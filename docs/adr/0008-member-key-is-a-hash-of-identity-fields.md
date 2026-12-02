# The Member key is a hash of identity fields, separate from the pointer string

A **Member key** is `dfk1.` plus unpadded base64url of the first 16 bytes of SHA-256 over canonical JSON of the identity fields only: each source object's `bucket`, `key` and `etag`, and each **Layer**'s address fields, outermost first. For zip the address fields are `format` and `lho`. `MemberPointer.key()` calculates it, and Manifest lines do not store it. The `dfp1.` pointer string stays canonical, but it is stable only within one pointer version, because ADR 0005 bumps the version whenever a field is added.

## Considered options

- **The pointer string as the ID, stable within one pointer version.** It costs nothing, but every stored key changes when deepfetch adds a field to a Layer. A consumer that keys Archives across releases would rebuild a key on its own side and guess which fields matter. Rejected.
- **The pointer string stable forever.** This is what an earlier tool did: every new field vanishes at its default, with golden round-trip tests and format inference for old refs. It reverses ADR 0005's version bump. Rejected.

## Consequences

- A new decode field, such as `name_crc` or a source object's `size`, never changes the Member key.
- `version_id` is not in the key, so a caller that pins by version and one that does not get the same key for the same bytes.
- Duplicate Member names in one zip get different keys, because `lho` differs.
- Each new format declares its address fields. A new format does not bump the key version. Only a change to the identity rule makes `dfk2`.
- A test pins one pointer and its expected key.
