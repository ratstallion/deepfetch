# A BitLocker volume is a Layer, and its keys never enter a pointer

A BitLocker volume stores its sectors encrypted under a full volume encryption key (FVEK), which the volume's metadata holds wrapped by key protectors: a recovery password, a password, a startup key file, a TPM. deepfetch reads the volume inside through a `BdeLayer` between the volume's Layers and the Filesystem: `[EwfLayer, PartitionLayer, BdeLayer, NtfsLayer]`. A fetch decrypts only the sectors of the file it reads.

`BdeLayer` holds `volume`, the volume GUID from the FVE metadata, and `size`, the decrypted volume size. Both are checked when the volume unlocks: a volume of another GUID or size raises `MemberMismatch`, so a key that happens to fit two volumes never decrypts the wrong one.

The caller passes keys in a separate argument, `keys=`, a list of `VolumeKey` values of explicit kinds: `VolumeKey.recovery`, `VolumeKey.password`, `VolumeKey.startup_key` (the bytes of a `.BEK` file) and `VolumeKey.fvek`. `scan`, `scan_member`, `walk`, `fetch` and `stream` take it. Every key is tried on every locked volume, and the AES-CCM tag of the wrapped key says which one fits, with no sector decrypted. A volume whose clear key is stored, as on a suspended volume, opens with no key.

## Considered options

- **Keep the key, or a hash of it, in the pointer.** A pointer is written to Manifests, logs and queues, and a recovery password in any of them opens the volume for whoever reads it. A hash of a password lets whoever reads it test guesses offline, and the volume GUID already names the volume. Rejected.
- **A key provider callback** the client calls with a volume GUID. It fits a key vault, but a list covers every case found so far, and a caller can build the list from a vault before the call. Rejected until a caller needs it.
- **Guess the key kind from a string.** A 48-digit user password reads as a recovery password, and a password made of hex reads as an FVEK. Rejected for explicit kinds.
- **Reuse `password=`** for volume keys. A zip password and a volume key fit different places, and one argument for both would need kinds anyway. Rejected; Archive passwords keep `password=`.

## Consequences

- A pointer through a `BdeLayer` raises `UnsupportedFormat` in a deepfetch older than 1.3.
- A locked volume and no `keys=` raises `EncryptedMember` at its scan or fetch; keys given and none fits raises `WrongPassword`. `walk` lists such a volume and does not enter it, as it does an encrypted zip.
- A recovery password or password costs about 0.9 s of key stretching once per mount; the mounted volume is cached with the keys' SHA-256 in its cache key (ADR 0007), so a call with other keys or none never reuses it.
- TPM protectors cannot be opened from an image. A caller with such a volume passes its recovery password, a startup key, or the FVEK.
- Windows Vista volumes are not read.
