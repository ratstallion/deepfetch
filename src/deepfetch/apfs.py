"""APFS: containers, volumes, snapshots and files (ADR 0021).

Placeholder: the interface the client calls. The reader lands in the APFS build.
"""

from __future__ import annotations

from typing import AsyncIterator

from .models import ApfsLayer, ApfsRecord, ApfsVolumeLayer, ApfsVolumeRecord
from .storage.base import ByteSource

NX_MAGIC = b"NXSB"  # at offset 32 of block 0, after the object header


def is_apfs(head: bytes) -> bool:
    """Whether `head`, the first bytes of a parent, starts an APFS container."""
    return len(head) >= 36 and head[32:36] == NX_MAGIC


class ApfsContainer:
    """A mounted APFS container (ADR 0007). `open` of a volume Layer returns the
    container's bytes unchanged; `volume` returns the mounted volume."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self.nbytes = 0

    def open(self, layer: ApfsVolumeLayer) -> ByteSource:
        return self._parent

    def open_stored(self, layer: ApfsVolumeLayer) -> ByteSource:
        return self._parent

    def scan(self) -> AsyncIterator[ApfsVolumeRecord]:
        """One container record per volume."""
        raise NotImplementedError

    def volume(self, layer: ApfsVolumeLayer) -> ApfsVolume:
        """The mounted volume or snapshot `layer` names, cached per container."""
        raise NotImplementedError


class ApfsVolume:
    """One mounted APFS volume, or one snapshot of it."""

    nbytes = 0

    def scan(self, *, chunk_size: int, concurrency: int) -> AsyncIterator[ApfsRecord]:
        raise NotImplementedError

    def snapshots(self) -> AsyncIterator[ApfsVolumeRecord]:
        raise NotImplementedError

    def open(self, layer: ApfsLayer) -> ByteSource:
        raise NotImplementedError

    def open_stored(self, layer: ApfsLayer) -> ByteSource:
        raise NotImplementedError
