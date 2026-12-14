"""Manifest records and Member pointers as frozen msgspec Structs (ADR 0005).

The canonical JSON form (sorted keys, no whitespace, omitted defaults) is the one
definition of a pointer. Its string form is `dfp1.` plus unpadded base64url of
that JSON (ADR 0003). The Member key is a separate hash of identity fields only
(ADR 0008).
"""

from __future__ import annotations

import base64
import hashlib
from typing import ClassVar, Union

import msgspec

from . import times
from .errors import InvalidManifest, InvalidPointer, UnsupportedFormat, UnsupportedPointerVersion

POINTER_VERSION = 2  # the newest version this deepfetch reads; it writes 1 unless a series needs 2
MANIFEST_FORMAT_VERSION = 3  # version 3 records carry FileMeta (ADR 0016)
_STRING_PREFIX = "dfp1."
_KEY_PREFIX = "dfk1."
_BLOCK_PREFIX = "dfb1."
BLOCK_GROUP = 64 << 20  # decoded bytes of a stream that one MemberPointer.block group spans

_STRUCT = dict(frozen=True, forbid_unknown_fields=True, omit_defaults=True)

_encoder = msgspec.json.Encoder(order="sorted")


def canonical(obj: object) -> bytes:
    """Canonical JSON bytes of a Struct or builtin value."""
    return _encoder.encode(obj)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


class SourceObject(msgspec.Struct, **_STRUCT):
    """One storage object a pointer reads from. Every GET pins `etag`, and
    `version_id` when present. `size` is optional. When present, a short read past it
    raises InvalidArchive, and a short read inside it raises ShortRead."""

    bucket: str
    key: str
    etag: str
    version_id: str | None = None
    size: int | None = msgspec.field(default=None)

    def identity(self) -> dict:
        return {"bucket": self.bucket, "etag": self.etag, "key": self.key}


class SourceSeries(msgspec.Struct, **_STRUCT):
    """Many storage objects named by one rule (ADR 0010). `naming` "ewf" derives
    .E01 … .E99, .EAA … .ZZZ from `first`; "num" counts up its trailing digits at
    their width (.001, .002); "ewf2" derives .Ex01 … .Ex99, .ExAA … .EzZZ
    (ADR 0014), or the same from .Lx01; "l01" derives .L01 … .L99, .LAA … .ZZZ.
    `digest` is unpadded base64url of the first 16 bytes
    of SHA-256 over the canonical JSON list of [key, etag] pairs, checked at mount."""

    bucket: str
    first: str
    count: int
    naming: str
    digest: str

    def identity(self) -> dict:
        return {"bucket": self.bucket, "count": self.count, "digest": self.digest,
                "first": self.first, "naming": self.naming}


class _Layer(msgspec.Struct, **_STRUCT):
    """A Layer: its `format` tag, and ADDRESS, the fields that with the tag make
    its part of the Member key (ADR 0008)."""

    ADDRESS: ClassVar[tuple[str, ...]] = ()

    def address(self) -> dict:
        return {"format": self.__struct_config__.tag, **{f: getattr(self, f) for f in self.ADDRESS}}


class ZipLayer(_Layer, tag="zip", tag_field="format", **_STRUCT):
    """Addresses one Member of a zip. `lho` is the local header offset, already
    corrected for bytes in front of the zip. `hint` is the central name length
    plus the central extra length (ADR 0002). `name_crc` is the CRC-32 of the raw
    central name bytes, compared with the local header's name at fetch. `strong`
    marks PKWARE strong encryption, which deepfetch does not decrypt; like
    NtfsLayer.stream (ADR 0011) it is left out at its default, so other pointers
    encode as before 1.4.2."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("lho",)

    name: str
    lho: int
    csize: int
    usize: int
    method: int
    crc32: int
    hint: int
    name_crc: int
    encrypted: bool = False
    strong: bool = False


class Seek(msgspec.Struct, **_STRUCT):
    """A seek checkpoint inside compressed bytes (ADR 0009): entry [at, at + n) of the
    sidecar index s3://bucket/key holds the 32 KiB window, raw-Deflate compressed,
    and `crc` is the CRC-32 of those n bytes. Decoding restarts at stored offset
    `cin`, which decodes to offset `uout`."""

    bucket: str
    key: str
    at: int
    n: int
    crc: int
    cin: int
    uout: int


class Restart(msgspec.Struct, **_STRUCT):
    """A point in a compressed stream where decoding starts with no saved state, such
    as a bzip2 block. Its first bit is bit `bit` of stored byte `cin`, counted from
    the most significant bit (0 to 7), and it decodes to offset `uout`. Unlike a
    Seek it needs no index object."""

    cin: int
    uout: int
    bit: int = 0


class TarLayer(_Layer, tag="tar", tag_field="format", **_STRUCT):
    """Addresses one tar Member. `offset` is its first data byte in the parent's
    decoded bytes, `hcrc` the CRC-32 of the 512-byte header block right before it.
    `seek` is the checkpoint to start from when the parent is compressed, and
    `restart` the restart point, for a parent whose stream has them (bzip2). Both
    are left out when unset, so other pointers encode as before 1.8."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("offset",)

    name: str
    offset: int
    size: int
    hcrc: int
    seek: Seek | None = None
    restart: Restart | None = None


class GzipLayer(_Layer, tag="gzip", tag_field="format", **_STRUCT):
    """The decoded bytes of a gzip stream, every gzip member in order. No fields:
    the stream has nothing to address inside it."""

    ADDRESS: ClassVar[tuple[str, ...]] = ()


class StreamLayer(_Layer, tag="stream", tag_field="format", **_STRUCT):
    """The decoded bytes of a bare compressed stream: `method` is `xz`, `bzip2`,
    `zstd` or `lz4`. Like gzip, the stream has nothing to address inside it."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("method",)

    method: str


class VdiskLayer(_Layer, tag="vdisk", tag_field="format", **_STRUCT):
    """The media of a virtual disk: `kind` is `vhd`, `vhdx` or `vmdk`, `size` the
    media size in bytes, checked against the disk's own header at the first read."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("kind",)

    kind: str
    size: int


class DmgLayer(_Layer, tag="dmg", tag_field="format", **_STRUCT):
    """The media of an Apple disk image: `kind` is `udif` (a .dmg with a koly
    trailer) or `sparse` (a .sparseimage), `size` the media size in bytes, checked
    against the image's own header at the first read."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("kind",)

    kind: str
    size: int


class EwfLayer(_Layer, tag="ewf", tag_field="format", **_STRUCT):
    """The media of an EWF (E01) Image: every segment's chunks in order. `size` is
    the media size in bytes, `chunk` the bytes per chunk."""

    ADDRESS: ClassVar[tuple[str, ...]] = ()

    size: int
    chunk: int


class PartitionLayer(_Layer, tag="part", tag_field="format", **_STRUCT):
    """One partition: table entry `index`, `start` and `size` in bytes, and `ecrc`,
    the CRC-32 of its 16-byte MBR or 128-byte GPT entry or of the first 136 bytes of
    its Apple Partition Map entry, the wrong-target check."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("start",)

    index: int
    start: int
    size: int
    ecrc: int


class VssLayer(_Layer, tag="vss", tag_field="format", **_STRUCT):
    """The media of one Volume Shadow Copy snapshot of an NTFS volume. `store` is
    the store GUID from the volume's VSS catalog, which stays the same while older
    snapshots are deleted, and `size` the volume size the store records; both are
    checked at the first read."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("store",)

    store: str
    size: int


class BdeLayer(_Layer, tag="bde", tag_field="format", **_STRUCT):
    """The decrypted bytes of a BitLocker volume. `volume` is the volume GUID from
    its FVE metadata and `size` the decrypted volume size; both are checked when
    the volume is unlocked, so a key that fits two volumes never decrypts the wrong
    one. The pointer holds no key: a fetch passes `keys=`."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("volume",)

    volume: str
    size: int


class L01Layer(_Layer, tag="l01", tag_field="format", **_STRUCT):
    """One file entry of a logical evidence file (L01 or Lx01), on the EwfLayer of
    its media. `id` is the entry's GUID from the file list, `name` its name as
    stored, and `size` bytes of it start at media `offset`. `fill` marks a sparse
    entry stored as one byte that repeats `size` times. `md5` is the MD5 the file
    list stores for the data, checked when a read covers the whole file; None
    when the file list stores none."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("id",)

    id: str
    name: str
    offset: int
    size: int
    md5: str | None = None
    fill: bool = False


class NtfsLayer(_Layer, tag="ntfs", tag_field="format", **_STRUCT):
    """One file in an NTFS Filesystem: MFT `record` number and its sequence number
    `seq`, which with `name` detect a reused record, and the data `size`. `stream`
    names a named $DATA stream; empty means the unnamed one, and an empty `stream`
    is left out of the JSON and the address, so those pointers and keys are as
    before (ADR 0011). `deleted` marks a file whose MFT record is free (ADR 0017):
    a fetch then checks that the record is still free, and the bytes may since
    have been overwritten. False is left out the same way."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("record", "seq")

    record: int
    seq: int
    name: str
    size: int
    stream: str = ""
    deleted: bool = False

    def address(self) -> dict:
        out = super().address()
        if self.stream:
            out["stream"] = self.stream
        if self.deleted:
            out["deleted"] = True
        return out


class SevenZipCoder(msgspec.Struct, **_STRUCT):
    """One coder of a 7z folder: its 7z `method` ID (0x21 for LZMA2, 0x06F10701 for
    7zAES), its `props` bytes, and `size`, the bytes it outputs."""

    method: int
    size: int
    props: bytes = b""


class SevenZipInput(msgspec.Struct, **_STRUCT):
    """One input of a 7z coder that takes several, as BCJ2 takes four: the pack
    stream at `pack`, `psize` bytes in the parent, decoded by `coders` in order,
    first coder first. No coders means the pack stream is the input as stored."""

    pack: int
    psize: int
    coders: tuple[SevenZipCoder, ...] = ()


class SevenZipLayer(_Layer, tag="7z", tag_field="format", **_STRUCT):
    """Addresses one Member of a 7z (ADR 0015). `pack` and `psize` are its folder's
    packed bytes in the parent, `coders` decode them in order, first coder first,
    and the Member is [offset, offset + size) of the last coder's output. `index`
    is its place in the 7z file list. A Member with no data has no coders.

    `inputs` is set for a folder whose coder takes several inputs, BCJ2: `coders`
    is then that one coder, which reads `inputs` in its order (main, call, jump,
    range coder), and `pack` and `psize` still span every pack stream of the folder.
    It is left out of a pointer when empty, so it needs no pointer version bump."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("index",)

    name: str
    index: int
    pack: int
    psize: int
    size: int
    coders: tuple[SevenZipCoder, ...] = ()
    offset: int = 0
    crc32: int | None = None
    inputs: tuple[SevenZipInput, ...] = ()

    @property
    def encrypted(self) -> bool:
        return _sevenzip_encrypted(self.coders, self.inputs)


def _sevenzip_encrypted(coders: tuple[SevenZipCoder, ...], inputs: tuple[SevenZipInput, ...]) -> bool:
    """Whether a 7zAES coder is in the folder, in its chain or in an input's chain."""
    return any(c.method == SEVENZIP_AES for c in coders) or any(
        c.method == SEVENZIP_AES for i in inputs for c in i.coders)


SEVENZIP_AES = 0x06F10701  # the 7z method ID of 7zAES
SEVENZIP_COPY = 0x00  # the 7z method ID of Copy


class ExtLayer(_Layer, tag="ext", tag_field="format", **_STRUCT):
    """One file in an ext2, ext3 or ext4 Filesystem: `inode` number and its
    generation `gen`, which with the data `size` detect a reused inode. `name` is
    the file's name, for messages: an inode does not store its name. `journal`
    says the scan replayed a journal that needed recovery, so a fetch replays it
    too; it is left out of a pointer when False."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("inode", "gen")

    inode: int
    gen: int
    name: str
    size: int
    journal: bool = False


class FatLayer(_Layer, tag="fat", tag_field="format", **_STRUCT):
    """One file in a FAT12, FAT16, FAT32 or exFAT Filesystem (ADR 0012). `entry` is
    the byte offset in the Filesystem of the 32-byte directory entry that holds the
    file's first cluster and size: the short entry in FAT, the Stream Extension
    entry in exFAT. `ecrc`, the CRC-32 of that entry, is the wrong-target check.
    `deleted` marks a deleted entry (ADR 0017): its clusters are read as one
    contiguous run from its first cluster, because deletion frees the chain, and
    they may since have been overwritten. False is left out of the JSON and the address."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("entry",)

    entry: int
    ecrc: int
    name: str
    size: int
    deleted: bool = False

    def address(self) -> dict:
        out = super().address()
        if self.deleted:
            out["deleted"] = True
        return out


class ApfsVolumeLayer(_Layer, tag="apfsvol", tag_field="format", **_STRUCT):
    """One volume of an APFS container (ADR 0021), named by its volume UUID, or one
    snapshot of it, named by the snapshot's transaction ID `snapshot`. 0 is the live
    volume and is left out of the JSON and the address. Its bytes are the
    container's bytes, passed through: the ApfsLayer after it reads the volume
    through the container."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("volume",)

    volume: str
    snapshot: int = 0

    def address(self) -> dict:
        out = super().address()
        if self.snapshot:
            out["snapshot"] = self.snapshot
        return out


class ApfsLayer(_Layer, tag="apfs", tag_field="format", **_STRUCT):
    """One file of an APFS volume: its `inode` number and `created`, the inode's
    creation time in nanoseconds since 1970, which with the data `size` detect a
    wrong target. `size` is the decoded size of a decmpfs-compressed file. `name`
    is the file's name, for messages: an inode does not store its name."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("inode", "created")

    inode: int
    created: int
    name: str
    size: int


class HfsLayer(_Layer, tag="hfs", tag_field="format", **_STRUCT):
    """One file of an HFS+ or HFSX volume (ADR 0022). `node` is the catalog leaf
    node that holds the file record, read in one parent read. The record's catalog
    node ID `cnid`, creation date `created` (seconds since 1904, as stored) and
    `name` are the wrong-target check. `size` is the data fork's size, or the
    decoded size of a decmpfs-compressed file."""

    ADDRESS: ClassVar[tuple[str, ...]] = ("cnid",)

    node: int
    cnid: int
    created: int
    name: str
    size: int


# The tagged union of every Layer type.
Layer = Union[ZipLayer, TarLayer, GzipLayer, EwfLayer, PartitionLayer, VssLayer, NtfsLayer, SevenZipLayer, ExtLayer, FatLayer,
              StreamLayer, VdiskLayer, L01Layer, BdeLayer, ApfsVolumeLayer, ApfsLayer, HfsLayer, DmgLayer]


class MemberPointer(msgspec.Struct, **_STRUCT):
    """A self-contained reference to one Member (ADR 0001). The storage objects are
    `source`, or one `series` with `source` empty (ADR 0010, version 2)."""

    v: int
    source: tuple[SourceObject, ...]
    layers: tuple[Layer, ...]
    series: SourceSeries | None = None

    @classmethod
    def of(cls, source: tuple[SourceObject, ...], layers: tuple[Layer, ...],
           series: SourceSeries | None = None) -> MemberPointer:
        return cls(v=2 if series is not None else 1, source=tuple(source), layers=tuple(layers), series=series)

    def to_json(self) -> bytes:
        return canonical(self)

    def __str__(self) -> str:
        return _STRING_PREFIX + _b64(self.to_json())

    def key(self) -> str:
        """The Member key: stable across pointer versions (ADR 0008)."""
        ident = {
            "layers": [layer.address() for layer in self.layers],
            "source": [s.identity() for s in self.source],
        }
        if self.series is not None:
            ident["series"] = self.series.identity()
        return _KEY_PREFIX + _b64(hashlib.sha256(canonical(ident)).digest()[:16])

    @property
    def block(self) -> str | None:
        """The solid block this Member belongs to, for `Client.fetch_many`, or None
        for a Member best fetched alone. Equal blocks promise that one read of one
        decoded parent, from one start, serves every Member that has the block:
        the same source, the same Layers above, and for a 7z Member the same folder.
        A stream with seek checkpoints or restart points splits into groups of
        BLOCK_GROUP decoded bytes, by where each Member's own point lies, so a
        large stream runs as several tasks.

        A tar Member under a gzip, a compressed stream or a compressed zip Member
        has a block, and so does a 7z Member of a folder that has a decoding coder.
        Other Members read their bytes directly and have none.

        The string is `dfb1.` plus unpadded base64url of the first 16 bytes of
        SHA-256 over canonical JSON of the source identity, the Layers above in
        full (they name exactly how the parent is decoded, password aside), the
        7z folder's pack offset, and the group number."""
        if not self.layers or not isinstance(self.layers[-1], (TarLayer, SevenZipLayer)):
            return None
        layer, above = self.layers[-1], self.layers[:-1]
        # Equal ETags can name distinct versions. Each fetch must use its own version pin.
        sources = [s.identity() if s.version_id is None else {**s.identity(), "version_id": s.version_id}
                   for s in self.source]
        ident: dict = {"layers": list(above), "source": sources}
        if self.series is not None:
            ident["series"] = self.series.identity()
        if isinstance(layer, SevenZipLayer):
            if layer.inputs or any(c.method != SEVENZIP_COPY for c in layer.coders):
                ident["folder"] = layer.pack
            else:
                return None
        elif isinstance(layer, TarLayer) and above and (
                isinstance(above[-1], (GzipLayer, StreamLayer))
                or isinstance(above[-1], ZipLayer) and above[-1].method != 0):
            point = layer.restart or layer.seek
            ident["group"] = point.uout // BLOCK_GROUP if point is not None else 0
        else:
            return None
        return _BLOCK_PREFIX + _b64(hashlib.sha256(canonical(ident)).digest()[:16])

    @staticmethod
    def decode(value: str | bytes) -> MemberPointer:
        """Decode the string form (`dfp1.…`) or the JSON form."""
        if isinstance(value, str):
            if not value.startswith(_STRING_PREFIX):
                raise InvalidPointer("pointer string does not start with 'dfp1.'")
            body = value[len(_STRING_PREFIX):]
            try:
                raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
            except ValueError as e:
                raise InvalidPointer(f"pointer string is not base64url: {e}") from None
        else:
            raw = value
        return _decode_pointer_json(raw)


class _VersionOnly(msgspec.Struct):
    v: int


class _FormatOnly(msgspec.Struct):
    format: str


class _LayersOnly(msgspec.Struct):
    layers: list[_FormatOnly] = []


_pointer_decoder = msgspec.json.Decoder(MemberPointer)
_KNOWN_FORMATS = {t.__struct_config__.tag for t in Layer.__args__}


def _decode_pointer_json(raw: bytes) -> MemberPointer:
    try:
        version = msgspec.json.decode(raw, type=_VersionOnly).v
    except msgspec.DecodeError as e:
        raise InvalidPointer(f"pointer JSON has no integer 'v': {e}") from None
    if version > POINTER_VERSION:
        raise UnsupportedPointerVersion(version, POINTER_VERSION)
    if version < 1:
        raise InvalidPointer(f"pointer version {version} is not valid")
    try:
        pointer = _pointer_decoder.decode(raw)
    except msgspec.DecodeError as e:
        try:
            for layer in msgspec.json.decode(raw, type=_LayersOnly).layers:
                if layer.format not in _KNOWN_FORMATS:
                    raise UnsupportedFormat(layer.format) from None
        except msgspec.DecodeError:
            pass
        raise InvalidPointer(str(e)) from None
    for obj in pointer.source:
        if not obj.bucket or not obj.key:
            raise InvalidPointer("a pointer source object needs a bucket and a key")
    _check_ranges(pointer, "pointer")
    return pointer


_INT_MAX = (1 << 63) - 1


def _check_ranges(value, where: str) -> None:
    """Raise InvalidPointer for an integer outside 0 to 2**63 - 1 anywhere in a
    decoded pointer. Offsets, sizes and counts are never negative, and storage
    ranges are signed 64-bit, so an edited pointer fails here before any read."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        if not 0 <= value <= _INT_MAX:
            raise InvalidPointer(f"{where} is {value}, outside 0 to 2**63 - 1")
    elif isinstance(value, msgspec.Struct):
        for name in value.__struct_fields__:
            _check_ranges(getattr(value, name), f"{where}.{name}")
    elif isinstance(value, (tuple, list)):
        for i, item in enumerate(value):
            _check_ranges(item, f"{where}[{i}]")
    elif isinstance(value, dict):
        for k, item in value.items():
            _check_ranges(item, f"{where}[{k!r}]")


class ImageFacts(msgspec.Struct, **_STRUCT):
    """What an EWF Image records about its acquisition: the MD5 and SHA-1 of its
    media as the imager computed them (hex), and `info`, its acquisition fields by
    name (case_number, evidence_number, description, examiner, notes, acquired,
    system_date, software_version, os, model, serial_number, device_label) as
    stored, dates included."""

    md5: str | None = None
    sha1: str | None = None
    info: dict[str, str] = msgspec.field(default_factory=dict)


class ManifestHeader(msgspec.Struct, **_STRUCT):
    """Line 1 of a Manifest: facts known before the first Member (ADR 0007)."""

    format_version: int
    container_type: str
    source: tuple[SourceObject, ...]
    generator: str
    series: SourceSeries | None = None  # instead of source, format version 2 (ADR 0010)
    member_count: int | None = None
    zip64: bool = False
    comment: str = ""
    prefix: tuple[Layer, ...] = ()
    image: ImageFacts | None = None  # the scan of an EWF Image (format version 3)


class File(msgspec.Struct, **_STRUCT):
    """One file that `Client.files` lists, ready to queue. `pointer` is the encoded
    pointer string. `is_container` says the listing went inside the file. `meta`
    holds the file's metadata as the format stores it (`FileMeta.meta`): times,
    mode, owner and attributes, with None fields left out. Keep it with the pointer
    for a forensic record. A File can be passed to `fetch` and `write_many` in
    place of its pointer, and they set its `mtime` and `atime` on a written path."""

    path: str
    size: int | None
    pointer: str
    is_container: bool = False
    meta: dict[str, str | int] = msgspec.field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.path.rpartition("/")[2]

    @property
    def key(self) -> str:
        """The Member key (`MemberPointer.key`): a stable database key for the file."""
        return MemberPointer.decode(self.pointer).key()


class _Record(msgspec.Struct, **_STRUCT):
    """A Manifest record: its LAYER's fields plus facts only the Manifest carries."""

    LAYER: ClassVar[type]

    def layer(self) -> Layer:
        """The record's Layer: every field of LAYER, copied from the record."""
        return self.LAYER(**{f: getattr(self, f) for f in self.LAYER.__struct_fields__})


class FileMeta(_Record, kw_only=True, **_STRUCT):
    """File metadata as the format stores it, under the same names in every record
    (ADR 0016). A field the format does not store, or the entry does not hold, is None.

    Times are exact ISO 8601 strings (see `deepfetch.times`): `Z` for UTC, an
    offset for local time with a known zone, no suffix for local time of an
    unknown zone. `mtime` is the last change to the content, `atime` the last
    access, `ctime` the last change to the metadata (the NTFS MFT entry, the ext
    inode), `btime` the creation. `mode` is the POSIX mode, `uid` and `gid` the
    owner ids, `uname` and `gname` the owner names (tar), `attrib` the Windows or
    DOS attribute flags."""

    mtime: str | None = None
    atime: str | None = None
    ctime: str | None = None
    btime: str | None = None
    mode: int | None = None
    uid: int | None = None
    gid: int | None = None
    uname: str | None = None
    gname: str | None = None
    attrib: int | None = None

    def meta(self) -> dict:
        """The metadata fields this record holds, None ones left out: the FileMeta
        fields plus a format's own, such as NTFS's `fn_` times. Store it next to
        the pointer to keep a file's metadata with its bytes."""
        return {f: v for f in self.__struct_fields__ if f in _META_FIELDS and (v := getattr(self, f)) is not None}


_META_FIELDS = frozenset(FileMeta.__struct_fields__) | {"fn_mtime", "fn_atime", "fn_ctime", "fn_btime"}


class ZipRecord(FileMeta, **_STRUCT):
    """One Manifest line for a zip Member: the ZipLayer fields plus facts only
    the Manifest carries. `kind` is `file`, `dir` or `link`. `mtime` is the UTC
    time of an NTFS or extended timestamp extra field when the central directory
    holds one, else the MS-DOS local time."""

    kind: str
    name: str
    lho: int
    csize: int
    usize: int
    method: int
    crc32: int
    hint: int
    name_crc: int
    encrypted: bool = False
    strong: bool = False

    @property
    def path(self) -> str:
        """The Member name, which is its path in the Archive."""
        return self.name

    @property
    def size(self) -> int:
        """The uncompressed size, `usize`."""
        return self.usize

    LAYER: ClassVar[type] = ZipLayer


class TarRecord(FileMeta, **_STRUCT):
    """One Manifest line for a tar Member: the TarLayer fields plus facts only the
    Manifest carries. `kind` is `file`, `dir`, `link` or `other`. `link` is the
    target of a symbolic or hard link, which the caller resolves. `mode` is the
    header's mode field, which most writers fill with permission bits only."""

    kind: str
    name: str
    offset: int
    size: int
    hcrc: int
    seek: Seek | None = None
    link: str | None = None
    restart: Restart | None = None

    @property
    def path(self) -> str:
        return self.name

    LAYER: ClassVar[type] = TarLayer


class GzipRecord(FileMeta, **_STRUCT):
    """The one Manifest line of a gzip stream that holds no tar: its decoded bytes.
    `name` is the gzip header's FNAME, or empty, and `mtime` its MTIME."""

    kind: str = "file"
    name: str = ""

    @property
    def path(self) -> str:
        return self.name

    @property
    def size(self) -> None:
        """Unknown until the stream is decoded."""
        return None

    LAYER: ClassVar[type] = GzipLayer


class StreamRecord(FileMeta, **_STRUCT):
    """The one Manifest line of a bare xz, bzip2, Zstandard or lz4 stream that holds
    no tar: its decoded bytes. These formats store no name or time."""

    LAYER: ClassVar[type] = StreamLayer

    method: str
    kind: str = "file"

    @property
    def path(self) -> str:
        return ""

    @property
    def size(self) -> None:
        """Unknown until the stream is decoded."""
        return None


class EwfRecord(_Record, **_STRUCT):
    """The one record of an EWF Image whose media holds no partition table or
    Filesystem deepfetch reads: the media bytes."""

    kind: str
    size: int
    chunk: int

    @property
    def path(self) -> str:
        return ""

    LAYER: ClassVar[type] = EwfLayer


class VdiskRecord(_Record, **_STRUCT):
    """The one record of a virtual disk whose media holds no partition table or
    Filesystem deepfetch reads: the media bytes. Its `kind` field is the disk
    format; as a record it is always a file."""

    LAYER: ClassVar[type] = VdiskLayer

    kind: str
    size: int

    @property
    def path(self) -> str:
        return ""


class DmgRecord(_Record, **_STRUCT):
    """The one record of a DMG whose media holds no partition table or Filesystem
    deepfetch reads: the media bytes. Its `kind` field is the image format; as a
    record it is always a file."""

    LAYER: ClassVar[type] = DmgLayer

    kind: str
    size: int

    @property
    def path(self) -> str:
        return ""


class PartitionRecord(_Record, **_STRUCT):
    """One partition. `type` is the MBR type byte as two hex digits or the GPT type
    GUID or the Apple Partition Map type string, `name` the GPT or APM partition
    name. `kind` is "container"."""

    kind: str
    index: int
    start: int
    size: int
    ecrc: int
    type: str
    name: str = ""

    @property
    def path(self) -> str:
        """`partition` and the 1-based table index, such as `partition2`."""
        return f"partition{self.index}"

    LAYER: ClassVar[type] = PartitionLayer


class VssRecord(_Record, **_STRUCT):
    """One Volume Shadow Copy snapshot of an NTFS volume, listed by a scan with
    `snapshots=True`. `copy` is the shadow copy ID that Windows tools show,
    `created` its creation time. `kind` is "container": scan_member lists the
    snapshot's files."""

    kind: str
    store: str
    size: int
    copy: str
    created: str | None

    @property
    def path(self) -> str:
        """`@GMT-YYYY.MM.DD-HH.MM.SS`, the name Windows gives a snapshot in a share,
        or the store GUID when the time is unreadable."""
        t = self.created
        if t is None or len(t) < 19:
            return self.store
        return f"@GMT-{t[0:4]}.{t[5:7]}.{t[8:10]}-{t[11:13]}.{t[14:16]}.{t[17:19]}"

    LAYER: ClassVar[type] = VssLayer


class L01Record(FileMeta, **_STRUCT):
    """One file entry of a logical evidence file (L01 or Lx01). `kind` is file or
    dir. `path` is the entry names below the file list's root, `/`-joined, with
    `:stream` after a file's path for an NTFS named stream, which EnCase lists as
    an entry named `file·stream`. An entry stored with no name takes its `id`.
    `flags` are EnCase's entry flags as stored, `deleted` is flag 0x80, and `sha1`
    the SHA-1 the file list stores, or None. A directory's size is 0: EnCase
    keeps no directory data."""

    kind: str
    id: str
    name: str
    offset: int
    size: int
    path: str
    md5: str | None = None
    fill: bool = False
    sha1: str | None = None
    flags: int = 0
    deleted: bool = False

    LAYER: ClassVar[type] = L01Layer


class NtfsRecord(FileMeta, **_STRUCT):
    """One in-use file or directory of an NTFS Filesystem, or one named $DATA
    `stream` of it. `kind` is file, dir or link (a reparse point other than WOF
    compression). `path` is built from parent references, `/`-joined, with
    `:stream` after a stream's file path. The FileMeta times and `attrib` come
    from $STANDARD_INFORMATION. The `fn_` times come from the $FILE_NAME that
    gives `name`. Tools that change file times usually change only the first set."""

    kind: str
    record: int
    seq: int
    name: str
    size: int
    path: str
    stream: str = ""
    deleted: bool = False
    fn_mtime: str | None = None
    fn_atime: str | None = None
    fn_ctime: str | None = None
    fn_btime: str | None = None

    LAYER: ClassVar[type] = NtfsLayer


class SevenZipRecord(FileMeta, **_STRUCT):
    """One Manifest line for a 7z Member: the SevenZipLayer fields plus facts only
    the Manifest carries. `kind` is `file`, `dir`, `link` (its data is the target)
    or `other` (an anti-item, which marks a deletion). `attrib` is the 7z attribute
    word as stored: Windows attributes, with a Unix mode in the high 16 bits when
    bit 15 is set, which `mode` then holds too."""

    kind: str
    name: str
    index: int
    pack: int
    psize: int
    size: int
    coders: tuple[SevenZipCoder, ...] = ()
    offset: int = 0
    crc32: int | None = None
    inputs: tuple[SevenZipInput, ...] = ()

    @property
    def path(self) -> str:
        return self.name

    @property
    def encrypted(self) -> bool:
        """Whether a fetch needs `password=`: a 7zAES coder is in the Member's folder."""
        return _sevenzip_encrypted(self.coders, self.inputs)

    LAYER: ClassVar[type] = SevenZipLayer


class ExtRecord(FileMeta, **_STRUCT):
    """One file, directory or symbolic link of an ext2, ext3 or ext4 Filesystem,
    once per name. `kind` is file, dir or link. `path` is the directory names from
    the root, `/`-joined. `mode` is i_mode, `link` a symbolic link's target.
    `btime` and nanoseconds need an inode with extra space (ext4)."""

    kind: str
    inode: int
    gen: int
    name: str
    size: int
    path: str
    link: str | None = None
    journal: bool = False

    LAYER: ClassVar[type] = ExtLayer


class FatRecord(FileMeta, **_STRUCT):
    """One in-use file or directory of a FAT or exFAT Filesystem. `kind` is file or
    dir. `path` is `/`-joined from the root. Times are local: FAT stores no zone,
    and exFAT stores an offset with each time when it knows one. FAT keeps the
    access time as a date only. A directory's size is 0 in FAT and its allocated
    length in exFAT."""

    kind: str
    entry: int
    ecrc: int
    name: str
    size: int
    path: str
    deleted: bool = False

    LAYER: ClassVar[type] = FatLayer


class ApfsVolumeRecord(_Record, **_STRUCT):
    """One volume of an APFS container, or, listed with `snapshots=True`, one
    snapshot of a volume. `kind` is "container": scan_member lists its files.
    `name` is the volume's or the snapshot's name. `role` is the volume role
    (System, Data, Preboot, Recovery, VM, Update and others) or empty. `encrypted`
    marks a volume deepfetch cannot read without its key. `created` is a
    snapshot's creation time."""

    kind: str
    volume: str
    snapshot: int = 0
    name: str = ""
    role: str = ""
    encrypted: bool = False
    created: str | None = None

    @property
    def path(self) -> str:
        """The volume name, or `@` and the snapshot name, so a snapshot's files
        never share paths with the live volume's in a walk."""
        if self.snapshot:
            return f"@{self.name or self.snapshot}"
        return self.name or self.volume

    @property
    def size(self) -> None:
        """None: the volumes of a container share its space."""
        return None

    LAYER: ClassVar[type] = ApfsVolumeLayer


class ApfsRecord(FileMeta, **_STRUCT):
    """One file, directory or symbolic link of an APFS volume, once per name, so a
    hard link is listed under each of its names. `kind` is file, dir, link or
    other (a FIFO, socket or device). `path` is the directory names from the root,
    `/`-joined. `link` is a symbolic link's target. `attrib` is not used: the BSD
    flags are in `flags`."""

    kind: str
    inode: int
    created: int
    name: str
    size: int
    path: str
    link: str | None = None
    flags: int = 0

    LAYER: ClassVar[type] = ApfsLayer


class HfsRecord(FileMeta, **_STRUCT):
    """One file, folder or symbolic link of an HFS+ or HFSX volume. `kind` is file,
    dir, link or other. `path` is `/`-joined from the root. A file hard link is
    listed under its own path with the Layer of the file it links to. `link` is a
    symbolic link's target, `flags` the BSD flags."""

    kind: str
    node: int
    cnid: int
    created: int
    name: str
    size: int
    path: str
    link: str | None = None
    flags: int = 0

    LAYER: ClassVar[type] = HfsLayer


# Every record has `kind`, `path` (its location inside its parent, `/`-joined) and
# `size` (None when unknown), and every record that names a file has the FileMeta fields.
Record = Union[ZipRecord, TarRecord, GzipRecord, EwfRecord, PartitionRecord, VssRecord, NtfsRecord, SevenZipRecord, ExtRecord,
               FatRecord, StreamRecord, VdiskRecord, L01Record, ApfsVolumeRecord, ApfsRecord, HfsRecord, DmgRecord]


def pointer_for(header: ManifestHeader, record: Record) -> MemberPointer:
    """The pointer for one Manifest record: the header's source and prefix plus the record's Layer."""
    return MemberPointer.of(header.source, (*header.prefix, record.layer()), header.series)


_header_decoder = msgspec.json.Decoder(ManifestHeader)
_record_decoders = {
    "zip": msgspec.json.Decoder(ZipRecord),
    "tar": msgspec.json.Decoder(TarRecord),
    "gzip": msgspec.json.Decoder(GzipRecord),
    "stream": msgspec.json.Decoder(StreamRecord),
    "vdisk": msgspec.json.Decoder(VdiskRecord),
    "dmg": msgspec.json.Decoder(DmgRecord),
    "ewf": msgspec.json.Decoder(EwfRecord),
    "part": msgspec.json.Decoder(PartitionRecord),
    "vss": msgspec.json.Decoder(VssRecord),
    "ntfs": msgspec.json.Decoder(NtfsRecord),
    "7z": msgspec.json.Decoder(SevenZipRecord),
    "ext": msgspec.json.Decoder(ExtRecord),
    "fat": msgspec.json.Decoder(FatRecord),
    "l01": msgspec.json.Decoder(L01Record),
    "apfsvol": msgspec.json.Decoder(ApfsVolumeRecord),
    "apfs": msgspec.json.Decoder(ApfsRecord),
    "hfs": msgspec.json.Decoder(HfsRecord),
}


def decode_header(line: bytes) -> ManifestHeader:
    try:
        version = msgspec.json.decode(line, type=dict).get("format_version")
    except msgspec.DecodeError as e:
        raise InvalidManifest(f"Manifest header is not JSON: {e}") from None
    if version not in (1, 2, 3):
        raise InvalidManifest(f"Manifest format version {version!r} is not one this deepfetch reads")
    try:
        return _header_decoder.decode(line)
    except msgspec.DecodeError as e:
        raise InvalidManifest(f"bad Manifest header: {e}") from None


def decode_record(line: bytes, container_type: str = "zip", format_version: int = MANIFEST_FORMAT_VERSION) -> Record:
    """One Manifest record line. The header's container_type picks the record type.
    Before format version 3, tar and gzip records held `mtime` as integer seconds."""
    decoder = _record_decoders.get(container_type)
    if decoder is None:
        raise InvalidManifest(f"Manifest container type {container_type!r} is not one this deepfetch reads")
    try:
        if format_version < 3 and container_type in ("tar", "gzip"):
            fields = msgspec.json.decode(line, type=dict)
            if isinstance(fields.get("mtime"), int):
                fields["mtime"] = times.unix_time(fields["mtime"])
            line = msgspec.json.encode(fields)
        return decoder.decode(line)
    except msgspec.DecodeError as e:
        raise InvalidManifest(f"bad Manifest record: {e}") from None


# Source series (ADR 0010)

SERIES_MIN = 9  # a scan writes a series only for more objects than 8


def _ewf_ext(n: int, letter: str = "E") -> str:
    """The extension of EWF segment n (1-based): E01 … E99, then EAA … EZZ, FAA … ZZZ.
    An L01 runs the same way from L."""
    if n < 100:
        return f"{letter}{n:02d}"
    k = n - 100
    first = ord(letter) + k // 676
    if first > ord("Z"):
        raise ValueError(f"EWF naming ends at segment {n - 1}")
    return chr(first) + chr(ord("A") + k % 676 // 26) + chr(ord("A") + k % 26)


def _ewf2_ext(n: int, ext: str) -> str:
    """The extension of Ex01 segment n (1-based), in the letter case of `ext`, the
    first segment's: Ex01 … Ex99, then ExAA … ExZZ, EyAA … EzZZ, as libewf names them."""
    if n < 100:
        return f"{ext[:2]}{n:02d}"
    k = n - 100
    if k >= 3 * 676:
        raise ValueError(f"Ex01 naming ends at segment {n - 1}")
    letter = "A" if ext[0].isupper() else "a"
    return (ext[0] + chr(ord(ext[1]) + k // 676) + chr(ord(letter) + k % 676 // 26)
            + chr(ord(letter) + k % 26))


def series_keys(bucket_first: str, count: int, naming: str) -> list[str]:
    """Every key of a series, from its first key."""
    if naming in ("ewf", "l01"):
        stem, ext = bucket_first[:-3], bucket_first[-3:]
        letter = "E" if naming == "ewf" else "L"
        if ext.upper() != f"{letter}01":
            raise ValueError(f"an {naming} series starts at .{letter}01, not {bucket_first!r}")
        upper = ext.isupper()
        return [stem + (_ewf_ext(n, letter) if upper else _ewf_ext(n, letter).lower()) for n in range(1, count + 1)]
    if naming == "num":
        digits = len(bucket_first) - len(bucket_first.rstrip("0123456789"))
        if not digits:
            raise ValueError(f"a num series key ends in digits, not {bucket_first!r}")
        stem, start = bucket_first[:-digits], int(bucket_first[-digits:])
        return [f"{stem}{start + i:0{digits}d}" for i in range(count)]
    if naming == "ewf2":
        stem, ext = bucket_first[:-4], bucket_first[-4:]
        if ext.lower() not in ("ex01", "lx01"):
            raise ValueError(f"an ewf2 series starts at .Ex01 or .Lx01, not {bucket_first!r}")
        return [stem + _ewf2_ext(n, ext) for n in range(1, count + 1)]
    raise ValueError(f"unknown series naming {naming!r}")


def series_digest(pairs: list[tuple[str, str]]) -> str:
    """The digest of a series: its [key, etag] pairs, hashed (ADR 0010)."""
    return _b64(hashlib.sha256(canonical([list(p) for p in pairs])).digest()[:16])


def make_series(source: tuple[SourceObject, ...]) -> SourceSeries | None:
    """A SourceSeries for `source` when it has at least SERIES_MIN objects in one
    bucket, with no version IDs, whose keys follow one naming rule. Else None."""
    if len(source) < SERIES_MIN or len({s.bucket for s in source}) != 1 or any(s.version_id for s in source):
        return None
    keys = [s.key for s in source]
    for naming in ("ewf", "num", "ewf2", "l01"):  # a new rule goes last, so no earlier series changes
        try:
            if series_keys(keys[0], len(keys), naming) == keys:
                return SourceSeries(bucket=source[0].bucket, first=keys[0], count=len(keys), naming=naming,
                                    digest=series_digest([(s.key, s.etag) for s in source]))
        except ValueError:
            continue
    return None
