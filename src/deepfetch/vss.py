"""Volume Shadow Copies: the snapshots Windows keeps inside an NTFS volume.

Microsoft documents the mechanism, not the layout. The layout here follows the
libvshadow format document by Joachim Metz, and the read rules follow libvshadow's
behaviour, which the tests check against libvshadow itself (docs/spec/1.2.md).

A snapshot is the live volume with older 16 KiB blocks laid over it. Each store
(one per snapshot, oldest first) holds a block list: descriptors that say where
the copy of a block lives. A block of snapshot k is found in store k, else in the
next newer store, and so on, else on the live volume. A mount reads the catalog
and, for a snapshot, the block lists of its store and every newer one, once.

The `vss` Layer is the media of one snapshot, as an `ewf` Layer is an Image's:
the NTFS Filesystem below it is read as on any volume.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import AsyncIterator, NamedTuple

from .errors import InvalidArchive, MemberMismatch
from .models import Seek, VssLayer, VssRecord
from .source import read_exact
from .storage.base import ByteSource
from .times import filetime

VSS_ID = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752").bytes_le
BLOCK = 0x4000  # VSS reads and copies in 16 KiB blocks
HEADER_AT = 0x1E00  # the volume header, inside the NTFS boot area
_SECTOR = 512
_FORWARDER, _OVERLAY, _NOT_USED = 1, 2, 4
_CATALOG, _BLOCK_LIST, _STORE_HEADER, _BITMAP = 2, 3, 4, 6
_EMPTY = bytes(32)
_ZEROS = bytes(1 << 20)
_RUN = 8 << 20  # largest volume read
_CHAIN_READ = 256 << 10  # read this much at each chain block, in case the next follows it


def _read(parent: ByteSource, start: int, end: int):
    return read_exact(parent, start, end, "VSS volume")


def _guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


class _Store(NamedTuple):
    """One store, from its two catalog entries."""

    guid: str
    created: int  # FILETIME
    size: int  # the volume size it records
    block_list: int
    header: int
    bitmap: int
    previous_bitmap: int


async def has_snapshots(parent: ByteSource) -> bool:
    """Whether the volume's VSS header names a catalog."""
    return bool(await _catalog_offset(parent))


async def _catalog_offset(parent: ByteSource) -> int:
    if parent.size is not None and parent.size < HEADER_AT + 512:
        return 0
    head = await _read(parent, HEADER_AT, HEADER_AT + 512)
    if head[:16] != VSS_ID:
        return 0
    version, record = int.from_bytes(head[16:20], "little"), int.from_bytes(head[20:24], "little")
    if version not in (1, 2) or record != 1:
        raise InvalidArchive(f"VSS volume header version {version}, record type {record} is not one deepfetch reads")
    return int.from_bytes(head[48:56], "little")


class _Chain:
    """Reads the 16 KiB blocks of one linked chain. Each block's header gives the
    offset of the next. A read takes _CHAIN_READ bytes, so blocks that lie one
    after another cost one read between them."""

    def __init__(self, parent: ByteSource, record: int, what: str):
        self._parent, self._record, self._what = parent, record, what
        self._start, self._buf = 0, b""

    async def blocks(self, offset: int) -> AsyncIterator[bytes]:
        seen = set()
        size = self._parent.size
        while offset:
            if offset in seen or offset % _SECTOR or (size is not None and offset + BLOCK > size):
                raise InvalidArchive(f"VSS {self._what} chain has a bad or repeated block offset {offset}")
            seen.add(offset)
            if not (self._start <= offset and offset + BLOCK <= self._start + len(self._buf)):
                end = offset + _CHAIN_READ if size is None else min(offset + _CHAIN_READ, size)
                self._start, self._buf = offset, await _read(self._parent, offset, end)
            block = self._buf[offset - self._start : offset - self._start + BLOCK]
            if block[:16] != VSS_ID or int.from_bytes(block[20:24], "little") != self._record:
                raise InvalidArchive(f"VSS {self._what} block at offset {offset} has a bad header")
            yield block
            offset = int.from_bytes(block[40:48], "little")


async def read_catalog(parent: ByteSource) -> list[_Store]:
    """The stores of a volume, oldest first. Empty when the volume has none.
    A store with no in-volume data (a type 2 entry with no type 3) is left out:
    its copies live on another volume."""
    at = await _catalog_offset(parent)
    if not at:
        return []
    copies: dict[bytes, tuple[int, int]] = {}  # store GUID: (volume size, creation time)
    lists: dict[bytes, tuple[int, int, int, int]] = {}
    async for block in _Chain(parent, _CATALOG, "catalog").blocks(at):
        for p in range(128, BLOCK, 128):
            entry = block[p : p + 128]
            kind = int.from_bytes(entry[:8], "little")
            if kind == 2:
                copies[entry[16:32]] = (int.from_bytes(entry[8:16], "little"), int.from_bytes(entry[48:56], "little"))
            elif kind == 3:
                lists[entry[16:32]] = tuple(int.from_bytes(entry[o : o + 8], "little") for o in (8, 32, 48, 72))
    stores = [_Store(_guid(g), created, size, *lists[g]) for g, (size, created) in copies.items() if g in lists]
    stores.sort(key=lambda s: s.created)
    return stores


class _Desc:
    """One block descriptor. `orig` is the volume offset the block had, `rel` the
    forwarded offset in the next store (for a forwarder), `off` the volume offset
    of the copy. `bitmap` marks the 512-byte sectors an overlay holds. `overlay`
    is the overlay that a plain descriptor carries."""

    __slots__ = ("orig", "rel", "off", "flags", "bitmap", "overlay")

    def __init__(self, orig: int, rel: int, off: int, flags: int, bitmap: int):
        self.orig, self.rel, self.off, self.flags, self.bitmap = orig, rel, off, flags, bitmap
        self.overlay: _Desc | None = None


class _StoreMap:
    """The block map of one store: `forward` by the block's volume offset, and
    `reverse`, the forwarders by the offset they forward to."""

    def __init__(self) -> None:
        self.forward: dict[int, _Desc] = {}
        self.reverse: dict[int, _Desc] = {}

    def add(self, d: _Desc) -> None:
        """Apply one descriptor, in block list order, by libvshadow's rules: a later
        plain descriptor replaces an earlier one but keeps its overlay, overlays of
        one block merge their sectors, and a block that a forwarder pointed at takes
        that forwarder's original offset."""
        if d.flags & _NOT_USED:
            return
        if not d.flags & _OVERLAY:
            earlier = self.reverse.pop(d.orig, None)
            if earlier is not None:
                d.orig = earlier.orig
        if d.flags & _FORWARDER and d.orig == d.rel:
            return  # a forwarder to its own offset changes nothing
        old = self.forward.get(d.orig)
        if old is not None:
            if d.flags & _OVERLAY:
                target = old if old.flags & _OVERLAY else old.overlay
                if target is not None:
                    target.bitmap |= d.bitmap
                else:
                    old.overlay = d
                return
            if old.flags & _OVERLAY:
                d.overlay = old
                if self.reverse.get(old.rel) is old:
                    del self.reverse[old.rel]
            else:
                d.overlay = old.overlay
        self.forward[d.orig] = d
        if d.flags & _FORWARDER:
            self.reverse[d.rel] = d


async def _store_map(parent: ByteSource, store: _Store) -> _StoreMap:
    m = _StoreMap()
    async for block in _Chain(parent, _BLOCK_LIST, "block list").blocks(store.block_list):
        for p in range(128, BLOCK - 31, 32):
            raw = block[p : p + 32]
            if raw == _EMPTY:
                continue
            m.add(_Desc(int.from_bytes(raw[:8], "little"), int.from_bytes(raw[8:16], "little"),
                        int.from_bytes(raw[16:24], "little"), int.from_bytes(raw[24:28], "little"),
                        int.from_bytes(raw[28:32], "little")))
    return m


async def _bitmap(parent: ByteSource, offset: int) -> bytes:
    """A store bitmap: one bit per 16 KiB block of the volume, least significant first."""
    return b"".join([block[128:] async for block in _Chain(parent, _BITMAP, "bitmap").blocks(offset)])


def _bit(bitmap: bytes, i: int) -> bool:
    return i // 8 < len(bitmap) and bool(bitmap[i // 8] >> (i % 8) & 1)


def _run(bitmap: int, sector: int, value: int) -> int:
    """How many sectors from `sector` on have bit `value` in an overlay bitmap."""
    n = 0
    while sector + n < 32 and (bitmap >> (sector + n) & 1) == value:
        n += 1
    return n


class _Snapshot:
    """The maps needed to read snapshot `k` of `stores`: those of store k and every
    newer one, and when k is the newest, its bitmaps."""

    def __init__(self, k: int, maps: list[_StoreMap], bitmap: bytes, previous: bytes | None):
        self.k, self.maps, self.bitmap, self.previous = k, maps, bitmap, previous

    def resolve(self, pos: int) -> tuple[int | None, int]:
        """Where the byte at `pos` of the snapshot lives: (volume offset, length of
        the run that lies there), or (None, length) for zeros."""
        i, at = 0, pos
        run = BLOCK
        while True:
            m = self.maps[i]
            rel = at % BLOCK
            run = min(run, BLOCK - rel)
            d = m.forward.get(at - rel)
            used = d is not None
            if used:
                ov = d if d.flags & _OVERLAY else d.overlay
                read_at = d.rel if d.flags & _FORWARDER else d.off
                if ov is not None:
                    if i != 0:  # an overlay applies only to the snapshot being read
                        if d is ov:
                            used = False
                    else:
                        sector = rel // _SECTOR
                        tail = rel % _SECTOR
                        if ov.bitmap >> sector & 1:
                            d, read_at = ov, ov.off
                            run = min(run, _run(ov.bitmap, sector, 1) * _SECTOR - tail)
                        else:
                            if d is ov:
                                used = False
                            run = min(run, _run(ov.bitmap, sector, 0) * _SECTOR - tail)
            if used:
                if d.flags & _FORWARDER and i + 1 < len(self.maps):
                    i, at = i + 1, read_at + rel
                    continue
                return read_at + rel, run
            if i + 1 < len(self.maps):
                i += 1
                continue
            if self.k_is_newest and self._zero(at):
                return None, run
            return at, run

    @property
    def k_is_newest(self) -> bool:
        return len(self.maps) == 1

    def _zero(self, at: int) -> bool:
        """libvshadow's rule for the newest snapshot read as itself: a block that no
        forwarder points at, set in the current bitmap and in the previous one
        (when there is one), reads as zeros."""
        block = at // BLOCK
        if (at - at % BLOCK) in self.maps[0].reverse:
            return False
        return _bit(self.bitmap, block) and (self.previous is None or _bit(self.previous, block))


async def scan_vss(parent: ByteSource) -> AsyncIterator[VssRecord]:
    """One VssRecord per snapshot of the volume in `parent`, oldest first."""
    for store in await read_catalog(parent):
        header = await _Chain(parent, _STORE_HEADER, "store header").blocks(store.header).__anext__()
        yield VssRecord(kind="container", store=store.guid, size=store.size,
                        copy=_guid(header[128 + 16 : 128 + 32]), created=filetime(store.created))


class VssContainer:
    """A mounted VSS volume (ADR 0007). The first read of a snapshot reads the
    catalog and the block lists it needs once; they are cached for every later read."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._stores: list[_Store] | None = None
        self._snapshots: dict[str, _Snapshot] = {}
        self._lock = asyncio.Lock()
        self.nbytes = 0

    async def snapshot(self, layer: VssLayer) -> _Snapshot:
        async with self._lock:
            snap = self._snapshots.get(layer.store)
            if snap is not None:
                return snap
            if self._stores is None:
                self._stores = await read_catalog(self._parent)
            k = next((i for i, s in enumerate(self._stores) if s.guid == layer.store), None)
            if k is None:
                raise MemberMismatch(f"the volume has no shadow copy store {layer.store}")
            store = self._stores[k]
            if store.size != layer.size:
                raise MemberMismatch(f"shadow copy store {layer.store} is {store.size} bytes, the Layer says {layer.size}")
            maps = list(await asyncio.gather(*(_store_map(self._parent, s) for s in self._stores[k:])))
            bitmap, previous = b"", None
            if k == len(self._stores) - 1:
                bitmap = await _bitmap(self._parent, store.bitmap) if store.bitmap else b""
                previous = await _bitmap(self._parent, store.previous_bitmap) if store.previous_bitmap else None
            snap = _Snapshot(k, maps, bitmap, previous)
            self._snapshots[layer.store] = snap
            self.nbytes += sum(len(m.forward) + len(m.reverse) for m in maps) * 150 + len(bitmap) * 2
            return snap

    def open(self, layer: VssLayer) -> VssMedia:
        return VssMedia(self, layer)

    def open_stored(self, layer: VssLayer) -> VssMedia:
        return self.open(layer)


class VssMedia:
    """The bytes of one snapshot (storage.base.ByteSource)."""

    def __init__(self, container: VssContainer, layer: VssLayer):
        self._c, self._layer = container, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield [start, min(end, size)). Pieces that lie one after another on the
        volume are read together, up to 8 MiB."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        snap = await self._c.snapshot(self._layer)
        end = min(end, self.size)
        pos = start
        while pos < end:
            at, n = snap.resolve(pos)
            n = min(n, end - pos)
            if at is None:
                for k in range(0, n, len(_ZEROS)):
                    yield _ZEROS[: min(len(_ZEROS), n - k)]
                pos += n
                continue
            while pos + n < end and n < _RUN:
                nxt, m = snap.resolve(pos + n)
                if nxt != at + n:
                    break
                n = min(n + m, end - pos, _RUN)
            yield await _read(self._c._parent, at, at + n)
            pos += n
