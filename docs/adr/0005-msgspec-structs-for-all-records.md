# Manifest records and member pointers are msgspec Structs

Every **Manifest** record and every **Member pointer** is a frozen msgspec Struct, and the public API returns those Structs directly. At 10 million records, msgspec decodes a typed **Manifest** in 2.7 s and holds it in 3.3 GB, against 12.4 s and 12.8 GB for Pydantic v2 (research for issue #4). Whole-Manifest work is where that gap shows, and the use case streams whole Manifests.

## Considered options

- **Pydantic models.** It is the familiar default and has a larger ecosystem, but it is 4 to 6 times slower on whole-Manifest work and holds about 4 times the memory. Rejected.
- **msgspec internally, Pydantic at the public edge.** Callers would get Pydantic models, but every type needs two definitions plus conversion code, and the conversion costs back most of the speed. Rejected.
- **Dataclasses with hand-written checks.** No dependency, but slowest on every measured path. Rejected.

## Consequences

- msgspec is a required dependency. Callers who want dicts call `msgspec.to_builtins`. No Pydantic adapter ships until a caller asks for one.
- Structs are frozen, so a **Member pointer** is hashable and a worker cannot change one by accident. Freezing is shallow and a `list` field is unhashable, so collection fields such as the source objects and **Layers** are declared as `tuple[..., ...]`.
- msgspec does not validate on construction, only on decode. Structs deepfetch builds itself skip the checks, so tests cover them.
- Pydantic cannot hold a Struct as a field without a custom adapter. A caller that carries a pointer in its own Pydantic task model stores the `dfp1.` string form and decodes it in the worker.
- Structs set `forbid_unknown_fields=True`. An older reader raises on a field it does not know instead of fetching wrong bytes, so adding a field bumps the pointer `v` or the Manifest header version.
- **Layers** are a tagged union keyed on `format`. Decoding a pointer first reads `v` alone, then the full pointer, and maps msgspec errors to `UnsupportedPointerVersion`, `UnsupportedFormat` and `InvalidPointer`. msgspec's error types never reach callers.
- One shared encoder with `order="sorted"` and omitted defaults produces the canonical JSON from ADR 0003. Structs declare value ranges (offsets, sizes and `hint` at least 0, `crc32` within 32 bits, `method` within 16 bits), and a fixed test pins the example pointer string.
- msgspec is mostly maintained by one person. If it stalls, the Structs are plain field declarations and are cheap to port.
