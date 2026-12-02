# The member pointer string form is base64url of canonical JSON

A **Member pointer** has one definition, its JSON form. The JSON uses sorted keys, no whitespace and UTF-8, so the same **Member** always gives the same bytes. The string form is `dfp1.` followed by unpadded base64url of those bytes, and it decodes back to exactly that JSON. `dfp1` versions the encoding and is separate from the pointer's `v`. `deepfetch pointer decode` prints the JSON for debugging.

## Considered options

- **Readable URI, such as `deepfetch:1:s3://bucket/key?etag=…!zip;lho=…`.** It reads at a glance and is about 30% shorter. It needs percent-encoding for arbitrary keys, a separator for nested **Layers**, and new syntax when `source` holds several objects for split archives. Each addition is a second grammar to keep in sync with the JSON form, and stored pointers would pin every mistake in it. Rejected.

## Consequences

- Nesting and multi-object sources need no change to the string form.
- Because the encoding is canonical, the same Member gives the same string within one pointer version. A version bump changes it, so a key that must survive upgrades is the Member key from ADR 0008, not the string.
- Each source object holds `bucket`, `key`, `etag` and an optional `version_id`. This extends ADR 0001, which named only the key and an ETag or version ID.
- Later decisions add two optional-at-first fields to version 1 before any pointer is stored: a source object's `size` ("Decide whether source objects carry their size") and the zip Layer's `name_crc`, the CRC-32 of the raw central name bytes ("Decide which bytes the zip name check compares"). The fetch compares `name_crc`, not `name`.
