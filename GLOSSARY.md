# deepfetch

deepfetch reads individual files out of very large archives and disk images stored in S3 or S3-compatible object storage, without downloading the whole object.

## Language

### Containers

**Archive**:
A single object in object storage that packages many **Members**, such as a zip or tar file.
_Avoid_: Bundle, package, blob

**Member**:
One file stored inside an **Archive**.
_Avoid_: Entry, item, inner file

**Member name**:
The path of a **Member** as its **Archive** stores it, such as `logs/2026/app.log`. The filename is its last segment.
_Avoid_: Inner path, filename, entry name

**Part**:
One of the storage objects that together hold a split **Archive**, such as `dump.z01` or `dump.zip.001`. Read in order, the Parts are the **Archive**'s bytes.
_Avoid_: Volume, segment, disk, span

**Image**:
A single object in object storage that holds a byte-for-byte copy of a disk or partition, such as an E01 or dd file. Its files live inside a **Filesystem**, not as **Members** of an **Archive**.
_Avoid_: Disk dump, forensic archive

**Filesystem**:
The on-disk structure, such as NTFS or ext4, that organizes files inside an **Image**.
_Avoid_: Partition, volume

**Named stream**:
A second, named sequence of bytes attached to one file in an NTFS **Filesystem**, such as `Zone.Identifier`, next to the file's main bytes.
_Avoid_: ADS, fork, alternate stream

**File metadata**:
The facts a format stores about a file besides its bytes: its modified, accessed, changed and created times, owner, mode and attribute flags. Every record carries them under the same names.
_Avoid_: Stat, attributes (for the whole set), timestamps (for the whole set)

### Locating members

**Manifest**:
The index of every **Member** in one **Archive**, or every file in one **Filesystem**, holding what is needed to fetch and decode each one.
_Avoid_: Catalog, listing, table of contents

**Member pointer**:
A self-contained reference to one **Member**, or one file in a **Filesystem**, that is enough to fetch and decode its bytes without the **Manifest**.
_Avoid_: Pointer, handle, locator

**Member key**:
A short, fixed identifier for one **Member**. It stays the same across pointer versions while the **Member**'s storage object and its location inside that object stay the same.
_Avoid_: ID, hash, dedupe key

**Layer**:
One step of a **Member pointer**. It addresses a **Member**, a partition, or a file in a **Filesystem** inside the bytes the step before it produced. A **Member** inside a nested **Archive** is still a **Member**.
_Avoid_: Hop, segment, path spec

**Seek checkpoint**:
A point inside compressed bytes where decoding can restart without the bytes before it, with the decoded output it depends on. It lets a read reach a **Member** deep inside a compressed stream.
_Avoid_: Index point, access point

**Checkpoint index**:
The object a scan writes beside the **Manifest** that holds every **Seek checkpoint** of one compressed stream. A **Member pointer** names the entry it needs.
_Avoid_: Sidecar, gzip index

**Restart point**:
A point inside compressed bytes where decoding can start with no state at all, such as the start of a bzip2 block. Unlike a **Seek checkpoint** it needs no saved output, so a **Member pointer** holds it whole and no **Checkpoint index** is written.
_Avoid_: Checkpoint, block offset

**Solid block**:
The **Member**s that one decode serves: those of one 7z folder, or those of one compressed tar whose **Seek checkpoint** or **Restart point** falls in the same 64 MiB of decoded bytes. `fetch_many` decodes each once.
_Avoid_: Chunk, batch, group

**Layout**:
What a client learns when it first mounts an EWF **Image**: its segments with their ETags and sizes, and where each segment's sections and chunk tables lie. A scanner stores it as bytes so that workers skip that work.
_Avoid_: Image index, segment map

**Compression method**:
The algorithm a **Member**'s stored bytes are encoded with, such as Deflate, as recorded by the **Archive**.
_Avoid_: Codec, encoding
