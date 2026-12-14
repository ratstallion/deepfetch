"""The formats deepfetch reads, in one table.

Each row says how a file's first bytes name the format (`detect_format`), and
which Container mounts the format's Layer (`mount`). To add a format, add its
row here; `Client._scan` decides how its scan starts.
"""

from __future__ import annotations

import importlib
import tarfile
from typing import TYPE_CHECKING, Any, Callable, NamedTuple

from .archives.gzip import MAGIC as GZIP_MAGIC
from .archives.stream import stream_method
from .filesystems.apfs import is_apfs
from .filesystems.ext import is_ext
from .filesystems.fat import is_fat
from .filesystems.hfs import is_hfs
from .images.bde import is_bde
from .images.dmg import is_dmg_head
from .images.part import is_partition_table
from .images.vdisk import vdisk_kind
from .errors import InvalidPointer
from .models import (
    ApfsVolumeLayer,
    BdeLayer,
    DmgLayer,
    EwfLayer,
    ExtLayer,
    FatLayer,
    GzipLayer,
    HfsLayer,
    L01Layer,
    Layer,
    NtfsLayer,
    PartitionLayer,
    SevenZipLayer,
    StreamLayer,
    TarLayer,
    VdiskLayer,
    VssLayer,
    ZipLayer,
)

if TYPE_CHECKING:
    from .storage.base import ByteSource

SB_OFFSET = 1024  # where HFS+ keeps its volume header and ext its superblock
EWF_SIGNATURES = (b"EVF\x09\x0d\x0a\xff\x00", b"EVF2\r\n\x81\x00")  # E01 and Ex01 (ADR 0014)
EWF_LOGICAL = (b"LVF\x09\x0d\x0a\xff\x00", b"LEF2\r\n\x81\x00")  # L01 and Lx01
SEVENZIP_SIGNATURE = b"7z\xbc\xaf\x27\x1c"
_ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")


def is_tar(block: bytes) -> bool:
    """Whether `block` is a valid tar header: 512 bytes with a good checksum."""
    if len(block) < 512:
        return False
    # Most heads fail here: the checksum field up to its first NUL holds octal
    # digits and spaces, or is a base-256 number, before tarfile parses anything.
    field = block[148:156].split(b"\0", 1)[0]
    if field[:1] not in (b"\x80", b"\xff") and field.translate(None, b"01234567 "):
        return False
    try:
        tarfile.TarInfo.frombuf(block[:512], "utf-8", "surrogateescape")
    except tarfile.HeaderError:
        return False
    return True


def is_ext_head(head: bytes) -> bool:
    """Whether the first 2 KiB of a parent hold an ext superblock at byte 1024."""
    return len(head) >= SB_OFFSET + 1024 and is_ext(head[SB_OFFSET : SB_OFFSET + 1024])


# A Container factory: (parent, Layer, client, volume keys) -> Container. The client
# gives the zip and gzip Containers its decoders and checkpoint restore.
Mount = Callable[["ByteSource", Layer, Any, tuple], Any]


class Format(NamedTuple):
    """One format: `name` as `detect_format` gives it, `detect` the name its first
    bytes give (None for none, or a Layer no file starts with), `layer` its Layer
    type and `mount` the factory of the Container that reads it."""

    name: str
    detect: Callable[[bytes], str | None] | None
    layer: type
    mount: Mount


def _named(name: str, test: Callable[[bytes], bool]) -> Callable[[bytes], str | None]:
    return lambda head: name if test(head) else None


def _container(path: str, *, kind: bool = False) -> Mount:
    """A Mount for the Container class at `path` (under deepfetch), imported on the
    first mount. With `kind`, the Layer's `kind` field is the second argument."""

    def mount(parent, layer, client, keys):
        module, _, name = path.rpartition(".")
        cls = getattr(importlib.import_module(f"deepfetch.{module}"), name)
        return cls(parent, layer.kind) if kind else cls(parent)

    return mount


def _zip(parent, layer, client, keys):
    from .archives.zip import ZipContainer

    return ZipContainer(parent, decoders=client._decoders, restore=client._restore_deflate)


def _gzip(parent, layer, client, keys):
    from .archives.gzip import GzipContainer

    return GzipContainer(parent, restore=client._restore_gzip)


def _bde(parent, layer, client, keys):
    from .images.bde import BdeContainer

    return BdeContainer(parent, keys)


# In detection order. APFS comes first: a container starts with a checksum, which
# can look like any magic below. BitLocker comes before FAT: a To Go volume starts
# like a FAT boot sector. HFS+ and ext are known by their headers at byte 1024.
FORMATS: tuple[Format, ...] = (
    Format("apfs", _named("apfs", is_apfs), ApfsVolumeLayer, _container("filesystems.apfs.ApfsContainer")),
    Format("zip", _named("zip", lambda h: h[:4] in _ZIP_SIGNATURES), ZipLayer, _zip),
    Format("7z", _named("7z", lambda h: h[:6] == SEVENZIP_SIGNATURE), SevenZipLayer,
           _container("archives.sevenzip.SevenZipContainer")),
    Format("gzip", _named("gzip", lambda h: h[:2] == GZIP_MAGIC), GzipLayer, _gzip),
    Format("stream", stream_method, StreamLayer, _container("archives.stream.StreamContainer")),
    Format("ewf", _named("ewf", lambda h: h[:8] in EWF_SIGNATURES), EwfLayer, _container("images.ewf.EwfContainer")),
    Format("l01", _named("l01", lambda h: h[:8] in EWF_LOGICAL), L01Layer, _container("archives.l01.L01Container")),
    Format("vdisk", vdisk_kind, VdiskLayer, _container("images.vdisk.VdiskContainer", kind=True)),
    Format("dmg", _named("dmg", is_dmg_head), DmgLayer, _container("images.dmg.DmgContainer", kind=True)),
    Format("bde", _named("bde", lambda h: is_bde(h[:512])), BdeLayer, _bde),
    Format("ntfs", _named("ntfs", lambda h: h[3:11] == b"NTFS    "), NtfsLayer,
           _container("filesystems.ntfs.NtfsContainer")),
    Format("vss", None, VssLayer, _container("images.vss.VssContainer")),
    Format("fat", _named("fat", lambda h: is_fat(h[:512])), FatLayer, _container("filesystems.fat.FatContainer")),
    Format("tar", _named("tar", lambda h: is_tar(h[:512])), TarLayer, _container("archives.tar.TarContainer")),
    Format("part", _named("part", lambda h: is_partition_table(h[:512])), PartitionLayer,
           _container("images.part.PartitionContainer")),
    Format("hfs", _named("hfs", lambda h: is_hfs(h[SB_OFFSET : SB_OFFSET + 1024])), HfsLayer,
           _container("filesystems.hfs.HfsContainer")),
    Format("ext", _named("ext", is_ext_head), ExtLayer, _container("filesystems.ext.ExtContainer")),
)

_BY_LAYER = {f.layer: f for f in FORMATS}


def detect_format(head: bytes) -> str | None:
    """The format the first bytes of a file name, for the formats a scan reads: zip,
    7z, gzip, xz, bzip2, zstd, lz4, tar, ewf, l01 (an L01 or Lx01), vhd, vhdx, vmdk,
    dmg (a sparseimage or an encrypted DMG), bde (a BitLocker volume), ntfs, fat,
    apfs (an APFS container), part (a partition table), hfs (HFS+ or HFSX) or ext.
    None for none. Pass at least the first 2 KiB: HFS+ and ext are known by their
    headers at byte 1024. A UDIF DMG is known by its trailer, not its first bytes,
    so it gives None. A name is a guess from a few bytes: a scan can still raise
    NotAnArchive."""
    for f in FORMATS:
        if f.detect is not None and (name := f.detect(head)) is not None:
            return name
    return None


def other_format(head: bytes) -> bool:
    """Whether the first bytes also name a format other than zip, even when they
    start with a zip signature. HFS+ and ext, known only past byte 1024, are
    checked apart."""
    return any(f.detect is not None and f.name not in ("zip", "hfs", "ext") and f.detect(head) for f in FORMATS)


def mount(layer: Layer, parent: ByteSource, client, keys: tuple = ()):
    """A new Container for `layer` over `parent`."""
    f = _BY_LAYER.get(type(layer))
    if f is None:
        raise InvalidPointer(f"no Container reads a {layer.__struct_config__.tag} Layer on its own")
    return f.mount(parent, layer, client, keys)
