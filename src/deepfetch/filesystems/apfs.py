"""APFS: containers, volumes, snapshots and files (ADR 0021).

Written from Apple's "Apple File System Reference" (2020-06-22). Page numbers
below refer to it.

`ApfsContainer` mounts a container from its latest valid checkpoint: the
container superblock with the largest transaction ID (xid) whose magic and
Fletcher-64 checksum are valid in the checkpoint descriptor area (p. 26). Its
object map gives each volume superblock. `scan` lists one record per volume.

`ApfsVolume` reads one volume, or one snapshot of it. Every object with a
header has its checksum checked. An object-map lookup takes the mapping with
the largest xid not above the volume's bound: the checkpoint's xid for the live
volume, the snapshot's xid for a snapshot, whose file-system tree root comes
from the volume superblock the snapshot kept (p. 117).

A scan reads the volume's object map and file-system tree level by level: each
level's nodes are sorted by address and read in merged runs, and every leaf is
read once. A fetch walks the trees from the root. B-tree index nodes and
object-map nodes are cached by address in the container, up to CACHE_BYTES.
File-system leaves are not cached, so every fetch reads at least the leaf that
holds its inode.

A file's data is its file extent records, keyed by the inode's private_id
(p. 74 and 104). Physical block 0 is a hole, as is any range no extent covers.
A decmpfs file (UF_COMPRESSED and a `com.apple.decmpfs` attribute) decodes
through `decmpfs`, its resource fork being the `com.apple.ResourceFork`
attribute, inline or a data stream keyed by the attribute's own stream ID.

Not read: encrypted volumes (EncryptedMember), sealed volumes, Fusion
containers and a checkpoint descriptor area stored as a B-tree (InvalidArchive).
"""

from __future__ import annotations

import asyncio
import struct
import sys
import uuid
from array import array
from bisect import bisect_left, bisect_right
from collections import OrderedDict, deque
from itertools import accumulate
from typing import AsyncIterator, Callable, Iterator, NamedTuple

from . import decmpfs
from ..errors import CorruptData, EncryptedMember, InvalidArchive, MemberMismatch, ShortRead
from ..models import ApfsLayer, ApfsRecord, ApfsVolumeLayer, ApfsVolumeRecord, Seek
from ..source import aclose, read_exact
from ..storage.base import ByteSource
from ..times import unix_time

NX_MAGIC = b"NXSB"  # at offset 32 of block 0, after the object header
APSB_MAGIC = b"APSB"
CACHE_BYTES = 32 << 20  # B-tree nodes a container keeps, counted in its nbytes

_MIN_BS, _MAX_BS = 4096, 65536
_FUSION = 0x100  # NX_INCOMPAT_FUSION (p. 38)
_FS_UNENCRYPTED = 0x1  # apfs_fs_flags (p. 61)
_CASE_INSENSITIVE, _NORM_INSENSITIVE, _SEALED = 0x1, 0x8, 0x20  # apfs_incompatible_features (p. 69)
_STORAGE = 0xC0000000
_VIRTUAL, _PHYSICAL = 0, 0x40000000
_T_NX, _T_BTREE, _T_NODE, _T_OMAP, _T_FS, _T_FSTREE, _T_SNAPMETA = 0x1, 0x2, 0x3, 0xB, 0xD, 0xE, 0x10
_BTNODE_ROOT, _BTNODE_LEAF, _BTNODE_FIXED = 0x1, 0x2, 0x4
_BTREE_EPHEMERAL, _BTREE_PHYSICAL, _BTREE_HASHED, _BTREE_NOHEADER = 0x8, 0x10, 0x80, 0x100
_OMAP_VAL_DELETED = 0x1
_J_SNAP_META, _J_INODE, _J_XATTR, _J_EXTENT, _J_DREC = 1, 3, 4, 8, 9
_XATTR_STREAM, _XATTR_EMBEDDED = 0x1, 0x2
_INO_EXT_DSTREAM = 8
_ID_MASK = (1 << 60) - 1
_KEY_MAX = (1 << 64) - 1  # the largest key as id << 4 | type
_ROOT_INO = 2
_SYMLINK = b"com.apple.fs.symlink\0"
_DECMPFS = decmpfs.XATTR.encode() + b"\0"
_FORK = decmpfs.RESOURCE_FORK.encode() + b"\0"
_S_IFMT = 0xF000
_KINDS = {0x8000: "file", 0x4000: "dir", 0xA000: "link"}
_ROLES = {0: "", 0x1: "System", 0x2: "User", 0x4: "Recovery", 0x8: "VM", 0x10: "Preboot", 0x20: "Installer",
          0x40: "Data", 0x80: "Baseband", 0xC0: "Update", 0x100: "xART", 0x140: "Hardware", 0x180: "Backup",
          0x1C0: "Sidecar", 0x240: "Enterprise", 0x2C0: "Prelogin"}  # apfs_role (p. 64)

_MAX_DEPTH = 16  # deepest B-tree read; levels fall by one per step, so no cycle is possible
_DESC_LIMIT = 32 << 20  # largest checkpoint descriptor area read
_GAP = 256 << 10  # largest gap a scan reads through between two nodes
_STRETCH = 8 << 20  # largest merged read of nodes
_SMALL_LIMIT = 1 << 16  # largest symbolic link target or decmpfs attribute read from a data stream
_INLINE_LIMIT = 64 << 20  # largest decoded size of a decmpfs file whose bytes are in its attribute (type 5 streams zeros)
_ZEROS = bytes(1 << 20)


def is_apfs(head: bytes) -> bool:
    """Whether `head`, the first bytes of a parent, starts an APFS container."""
    return len(head) >= 36 and head[32:36] == NX_MAGIC


def fletcher64(block: bytes) -> int:
    """The Fletcher-64 checksum of an object (p. 10): 32-bit little-endian words
    from byte 8 to the end, sums modulo 2^32 - 1. Sums of the words and of their
    running sums give the same result as the reference loop, in C speed."""
    if sys.byteorder == "little":
        words = memoryview(block).cast("I")[2:]
    else:
        words = struct.unpack(f"<{len(block) // 4 - 2}I", block[8:])
    m = 0xFFFFFFFF
    s1 = sum(words) % m
    s2 = sum(accumulate(words)) % m
    c1 = m - (s1 + s2) % m
    c2 = m - (s1 + c1) % m
    return c2 << 32 | c1


def _check(buf: bytes, oid: int, kinds: tuple[int, ...], what: str) -> tuple[int, int, int]:
    """(xid, type, subtype) of the object in `buf`, after checking its checksum,
    that its oid is `oid` and its type one of `kinds`. CorruptData otherwise."""
    if struct.unpack_from("<Q", buf)[0] != fletcher64(buf):
        raise CorruptData(f"APFS {what} at oid {oid:#x} fails its Fletcher-64 checksum")
    got, xid, otype, subtype = struct.unpack_from("<QQII", buf, 8)
    if got != oid:
        raise CorruptData(f"APFS {what} at oid {oid:#x} names itself oid {got:#x}")
    if otype & 0xFFFF not in kinds:
        raise CorruptData(f"APFS {what} at oid {oid:#x} has object type {otype:#x}")
    return xid, otype, subtype


class _Node(NamedTuple):
    """A parsed B-tree node: `level` (0 for a leaf), `bt_flags` (the tree's flags,
    from a root node's btree_info, else 0) and its (key, value) pairs in order."""

    level: int
    bt_flags: int
    entries: list[tuple[bytes, bytes]]


def _node(buf: bytes, oid: int, subtype: int, root: bool, fixed: tuple[int, int, int] | None = None) -> _Node:
    """Parse and check one B-tree node (p. 122 to 133). `fixed` gives (key size,
    leaf value size, index value size) for a tree of fixed-size entries. Every
    key and value must lie inside the node, or CorruptData."""
    bs = len(buf)
    _xid, otype, sub = _check(buf, oid, (_T_BTREE, _T_NODE), "B-tree node")
    if sub != subtype:
        raise CorruptData(f"APFS B-tree node {oid:#x} has subtype {sub:#x}, not {subtype:#x}")
    flags, level, nkeys, toff, tlen = struct.unpack_from("<HHIHH", buf, 32)
    if bool(flags & _BTNODE_ROOT) != root or (otype & 0xFFFF == _T_BTREE) != root:
        raise CorruptData(f"APFS B-tree node {oid:#x} is {'not ' if root else ''}a root where one was expected")
    if bool(flags & _BTNODE_LEAF) != (level == 0) or level > _MAX_DEPTH:
        raise CorruptData(f"APFS B-tree node {oid:#x} has level {level} and flags {flags:#x}")
    bt_flags = 0
    vend = bs
    if root:
        vend -= 40  # btree_info_t
        bt_flags, node_size = struct.unpack_from("<II", buf, vend)
        if node_size != bs:
            raise InvalidArchive(f"APFS B-tree with {node_size}-byte nodes in {bs}-byte blocks")
        if bt_flags & (_BTREE_EPHEMERAL | _BTREE_HASHED | _BTREE_NOHEADER):
            raise InvalidArchive(f"APFS B-tree flags {bt_flags:#x}: an ephemeral or hashed tree, which deepfetch "
                                 "does not read")
    kstart = 56 + toff + tlen
    fixed_kv = bool(flags & _BTNODE_FIXED)
    step = 4 if fixed_kv else 8
    if kstart > vend or nkeys * step > tlen:
        raise CorruptData(f"APFS B-tree node {oid:#x} has a table of contents past its end")
    if fixed_kv and fixed is None:
        raise CorruptData(f"APFS B-tree node {oid:#x} has fixed-size entries in a tree of variable ones")
    entries = []
    for i in range(nkeys):
        at = 56 + toff + i * step
        if fixed_kv:
            koff, voff = struct.unpack_from("<HH", buf, at)
            klen, vlen = fixed[0], fixed[1] if level == 0 else fixed[2]
        else:
            koff, klen, voff, vlen = struct.unpack_from("<HHHH", buf, at)
        if voff == 0xFFFF:
            continue  # a ghost: a key with no value
        ks, vs = kstart + koff, vend - voff
        if ks + klen > vend or vs < kstart or vs + vlen > vend:
            raise CorruptData(f"APFS B-tree node {oid:#x} entry {i} lies outside the node")
        entries.append((buf[ks : ks + klen], buf[vs : vs + vlen]))
    if level and any(len(v) < 8 for _, v in entries):
        raise CorruptData(f"APFS B-tree index node {oid:#x} has a child value shorter than an oid")
    return _Node(level, bt_flags, entries)


_OMAP_FIXED = (16, 16, 8)


class _OmapNode(NamedTuple):
    """A parsed object-map node in columns, about the size of its block: each
    entry's oid and xid, and its paddr, the child's in an index node; `flags`
    of a leaf's values."""

    level: int
    oids: array
    xids: array
    paddrs: array
    flags: array

    def find(self, oid: int, xid: int) -> int:
        """The index of the last entry at or before (oid, xid), or -1."""
        i = bisect_right(self.oids, oid) - 1
        if i < 0 or self.oids[i] != oid:
            return i
        first = bisect_left(self.oids, oid)
        j = bisect_right(self.xids, xid, first, i + 1) - 1
        return j if j >= first else first - 1


def _omap_node(buf: bytes, paddr: int, root: bool) -> _OmapNode:
    node = _node(buf, paddr, _T_OMAP, root, _OMAP_FIXED)
    if root and not node.bt_flags & _BTREE_PHYSICAL:
        raise CorruptData(f"APFS object map tree {paddr:#x} is not a physical tree")
    oids, xids, paddrs, flags = array("Q"), array("Q"), array("Q"), array("I")
    for k, v in node.entries:
        if len(k) < 16 or len(v) < (16 if node.level == 0 else 8):
            raise CorruptData(f"APFS object map node {paddr:#x} has a short entry")
        oid, xid = struct.unpack_from("<QQ", k)
        oids.append(oid)
        xids.append(xid)
        if node.level:
            paddrs.append(struct.unpack_from("<Q", v)[0])
        else:
            f, p = struct.unpack_from("<IxxxxQ", v)
            flags.append(f)
            paddrs.append(p)
    return _OmapNode(node.level, oids, xids, paddrs, flags)


class _IndexNode(NamedTuple):
    """A parsed file-system or snapshot tree index node: `bt_flags` as in _Node,
    each child's first key as id << 4 | type, and the child oids."""

    level: int
    bt_flags: int
    keys: array
    children: array


def _jkey(k: bytes) -> int:
    """A j_key_t as id << 4 | type, which sorts as the tree does (p. 71)."""
    if len(k) < 8:
        raise CorruptData("APFS file-system key shorter than its header")
    v, = struct.unpack_from("<Q", k)
    return (v & _ID_MASK) << 4 | v >> 60


class _VolInfo(NamedTuple):
    """The facts of one volume superblock."""

    oid: int
    xid: int
    uuid: str
    name: str
    role: str
    encrypted: bool
    sealed: bool
    hashed: bool  # directory entry keys carry a name hash
    omap: int  # paddr of the volume's omap_phys_t
    root: int  # virtual oid of the file-system tree root
    snap_meta: int  # paddr of the snapshot metadata tree
    snap_meta_virtual: bool


def _volinfo(buf: bytes, oid: int) -> _VolInfo:
    """Parse and check a volume superblock (p. 51)."""
    xid, _, _ = _check(buf, oid, (_T_FS,), "volume superblock")
    if buf[32:36] != APSB_MAGIC:
        raise CorruptData(f"APFS volume superblock {oid:#x} has no APSB magic")
    incompat, = struct.unpack_from("<Q", buf, 56)
    root_type, _, snap_type = struct.unpack_from("<III", buf, 116)
    omap, root, _, snap_meta = struct.unpack_from("<QQQQ", buf, 128)
    fs_flags, = struct.unpack_from("<Q", buf, 264)
    role, = struct.unpack_from("<H", buf, 964)
    if root_type & _STORAGE != _VIRTUAL or snap_type & _STORAGE not in (_VIRTUAL, _PHYSICAL):
        raise InvalidArchive(f"APFS volume {oid:#x} has tree types {root_type:#x} and {snap_type:#x}")
    name = bytes(buf[704:960]).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")
    return _VolInfo(oid, xid, str(uuid.UUID(bytes=bytes(buf[240:256]))), name,
                    _ROLES.get(role, f"{role:#x}"), not fs_flags & _FS_UNENCRYPTED, bool(incompat & _SEALED),
                    bool(incompat & (_CASE_INSENSITIVE | _NORM_INSENSITIVE)), omap, root, snap_meta,
                    snap_type & _STORAGE == _VIRTUAL)


class _Nx(NamedTuple):
    """What mounting a container learns."""

    bs: int
    blocks: int
    xid: int
    omap: int  # paddr of the container object map's tree root
    volumes: list[_VolInfo]


class ApfsContainer:
    """A mounted APFS container (ADR 0007). `open` of a volume Layer returns the
    container's bytes unchanged; `volume` returns the mounted volume. The first
    use reads block 0, the checkpoint descriptor area, the container object map
    and every volume superblock. B-tree nodes are cached here for every volume
    and snapshot, as they share the container's blocks."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._nx: _Nx | None = None
        self._lock = asyncio.Lock()
        self._volumes: dict[tuple[str, int], ApfsVolume] = {}
        self._cache: OrderedDict[tuple[int, str], tuple] = OrderedDict()
        self.nbytes = 0

    def open(self, layer: ApfsVolumeLayer) -> ByteSource:
        return self._parent

    def open_stored(self, layer: ApfsVolumeLayer) -> ByteSource:
        return self._parent

    async def mount(self) -> _Nx:
        async with self._lock:
            if self._nx is None:
                self._nx = await self._mount()
            return self._nx

    async def _mount(self) -> _Nx:
        head = await self._read_at(0, _MIN_BS)
        if not is_apfs(head):
            raise InvalidArchive("not an APFS container: no NXSB magic in block 0")
        bs, = struct.unpack_from("<I", head, 36)
        if bs < _MIN_BS or bs > _MAX_BS or bs & (bs - 1):
            raise InvalidArchive(f"APFS block size {bs} is not a power of two from 4096 to 65536")
        if bs != _MIN_BS:
            head = await self._read_at(0, bs)
        _check(head, struct.unpack_from("<Q", head, 8)[0], (_T_NX,), "container superblock")
        desc_blocks, = struct.unpack_from("<I", head, 104)
        desc_base, = struct.unpack_from("<Q", head, 112)
        if desc_blocks & 0x80000000:
            raise InvalidArchive("APFS checkpoint descriptor area is a B-tree, which deepfetch does not read")
        blocks, = struct.unpack_from("<Q", head, 40)
        if not desc_blocks or desc_blocks * bs > _DESC_LIMIT or not 0 < desc_base <= blocks - desc_blocks:
            raise InvalidArchive(f"APFS checkpoint descriptor area of {desc_blocks} blocks at {desc_base} is not valid")
        area = await self._read_at(desc_base * bs, (desc_base + desc_blocks) * bs)
        best: bytes | None = None
        best_xid = -1
        for i in range(desc_blocks):
            blk = area[i * bs : (i + 1) * bs]
            if blk[32:36] != NX_MAGIC or struct.unpack_from("<I", blk, 24)[0] & 0xFFFF != _T_NX:
                continue
            if struct.unpack_from("<Q", blk)[0] != fletcher64(blk):
                continue  # a torn checkpoint: an older one stands
            xid, = struct.unpack_from("<Q", blk, 16)
            if xid > best_xid:
                best, best_xid = blk, xid
        if best is None:
            raise InvalidArchive("APFS checkpoint descriptor area holds no valid container superblock")
        sb = best
        if struct.unpack_from("<I", sb, 36)[0] != bs:
            raise InvalidArchive("APFS checkpoint superblock disagrees with block 0 on the block size")
        blocks, = struct.unpack_from("<Q", sb, 40)
        if struct.unpack_from("<Q", sb, 64)[0] & _FUSION:
            raise InvalidArchive("APFS Fusion container, which spans two devices: deepfetch does not read it")
        self._bs, self._blocks = bs, blocks
        omap_paddr, = struct.unpack_from("<Q", sb, 160)
        tree = await self._omap_tree(omap_paddr)
        max_fs, = struct.unpack_from("<I", sb, 180)
        oids = [o for o in struct.unpack_from(f"<{min(max_fs, 100)}Q", sb, 184) if o]

        async def volume(oid: int) -> _VolInfo:
            paddr = await self.omap_get(tree, oid, best_xid)
            return _volinfo(await self.block(paddr), oid)

        return _Nx(bs, blocks, best_xid, tree, list(await asyncio.gather(*(volume(o) for o in oids))))

    async def _read_at(self, start: int, end: int) -> bytes:
        return await read_exact(self._parent, start, end, "APFS")

    async def block(self, paddr: int) -> bytes:
        """Block `paddr`, read from the parent. CorruptData when it is outside the container."""
        if not 0 < paddr < self._blocks:
            raise CorruptData(f"APFS block {paddr} is outside the container's {self._blocks} blocks")
        return await self._read_at(paddr * self._bs, (paddr + 1) * self._bs)

    async def _omap_tree(self, paddr: int) -> int:
        """The paddr of the B-tree root of the object map whose omap_phys_t is at `paddr`."""
        buf = await self.block(paddr)
        _check(buf, paddr, (_T_OMAP,), "object map")
        tree_type, = struct.unpack_from("<I", buf, 40)
        tree, = struct.unpack_from("<Q", buf, 48)
        if tree_type & _STORAGE != _PHYSICAL:
            raise CorruptData(f"APFS object map {paddr:#x} has tree type {tree_type:#x}")
        return tree

    def _get(self, key: tuple[int, str]):
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
        return hit

    def _put(self, key: tuple[int, str], value) -> None:
        if key in self._cache:
            return
        self._cache[key] = value
        self.nbytes += self._bs  # a parsed node takes about its block's size
        while self.nbytes > CACHE_BYTES and self._cache:
            self._cache.popitem(last=False)
            self.nbytes -= self._bs

    async def omap_node(self, paddr: int, root: bool) -> _OmapNode:
        """An object-map node, through the cache."""
        node = self._get((paddr, "omap"))
        if node is None:
            node = _omap_node(await self.block(paddr), paddr, root)
            self._put((paddr, "omap"), node)
        return node

    async def omap_get(self, tree: int, oid: int, xid: int) -> int:
        """The paddr object map `tree` gives `oid`: its mapping with the largest
        xid not above `xid`. CorruptData when there is none."""
        node = await self.omap_node(tree, True)
        while True:
            i = node.find(oid, xid)
            if i < 0:
                break
            if node.level == 0:
                if node.oids[i] != oid or node.flags[i] & _OMAP_VAL_DELETED:
                    break
                return node.paddrs[i]
            child = await self.omap_node(node.paddrs[i], False)
            if child.level != node.level - 1:
                raise CorruptData(f"APFS object map node {node.paddrs[i]:#x} has level {child.level} under "
                                  f"level {node.level}")
            node = child
        raise CorruptData(f"APFS object map has no object {oid:#x} at or before transaction {xid}")

    async def tree_index(self, paddr: int, oid: int, subtype: int, root: bool) -> _Node | _IndexNode:
        """A file-system or snapshot tree node: an index node through the cache, a
        leaf (returned as _Node) always read from the parent."""
        hit = self._get((paddr, "tree"))
        if hit is not None:
            if hit[0] != oid or hit[1] != root:
                raise CorruptData(f"APFS block {paddr} holds tree node {hit[0]:#x}, not {oid:#x}")
            return hit[2]
        node = _node(await self.block(paddr), oid, subtype, root)
        if node.level == 0:
            return node
        return self.keep_index(paddr, oid, root, node)

    def keep_index(self, paddr: int, oid: int, root: bool, node: _Node) -> _IndexNode:
        """Cache a file-system or snapshot tree index node in its compact form."""
        index = _IndexNode(node.level, node.bt_flags, array("Q", (_jkey(k) for k, _ in node.entries)),
                           array("Q", (struct.unpack_from("<Q", v)[0] for _, v in node.entries)))
        self._put((paddr, "tree"), (oid, root, index))
        return index

    async def scan(self) -> AsyncIterator[ApfsVolumeRecord]:
        """One container record per volume, in nx_fs_oid order."""
        nx = await self.mount()
        for v in nx.volumes:
            yield ApfsVolumeRecord(kind="container", volume=v.uuid, name=v.name, role=v.role, encrypted=v.encrypted)

    def volume(self, layer: ApfsVolumeLayer) -> ApfsVolume:
        """The mounted volume or snapshot `layer` names, cached per container. It
        mounts on first use, which raises MemberMismatch when the container has no
        such volume or snapshot."""
        key = (layer.volume, layer.snapshot)
        vol = self._volumes.get(key)
        if vol is None:
            vol = self._volumes[key] = ApfsVolume(self, layer.volume, layer.snapshot)
        return vol


class _Mounted(NamedTuple):
    """A mounted volume or snapshot: the volume superblock facts, the omap tree
    root, the xid bound of every lookup, and the file-system tree's root oid."""

    info: _VolInfo
    omap: int
    xid: int
    root: int


class _Extent(NamedTuple):
    logical: int  # byte offset in the stream
    length: int  # bytes
    block: int  # first physical block, 0 for a hole


class ApfsVolume:
    """One mounted APFS volume, or one snapshot of it. Its node cache is the
    container's, and counted there: `nbytes` is 0."""

    nbytes = 0

    def __init__(self, container: ApfsContainer, volume: str, snapshot: int):
        self._c = container
        self._uuid = volume
        self._snapshot = snapshot
        self._mounted: _Mounted | None = None
        self._lock = asyncio.Lock()

    async def mount(self) -> _Mounted:
        """The mounted volume. EncryptedMember for an encrypted volume and
        InvalidArchive for a sealed one."""
        async with self._lock:
            if self._mounted is None:
                self._mounted = await self._mount()
        info = self._mounted.info
        if info.encrypted:
            raise EncryptedMember(f"APFS volume {info.name!r} is encrypted, which deepfetch does not read yet",
                                  password_helps=False)
        if info.sealed:
            raise InvalidArchive(f"APFS volume {info.name!r} is sealed (a signed system volume), which deepfetch "
                                 "does not read")
        return self._mounted

    async def _mount(self) -> _Mounted:
        nx = await self._c.mount()
        info = next((v for v in nx.volumes if v.uuid == self._uuid), None)
        if info is None:
            raise MemberMismatch(f"the APFS container has no volume {self._uuid}")
        omap = await self._c._omap_tree(info.omap)
        live = _Mounted(info, omap, nx.xid, info.root)
        if not self._snapshot:
            return live
        key = self._snapshot << 4 | _J_SNAP_META
        for _, val in await self._snap_records(live, key, key):
            if len(val) < 50:
                raise CorruptData("APFS snapshot metadata record is short")
            sblock, = struct.unpack_from("<Q", val, 8)
            snap = _volinfo(await self._c.block(sblock), sblock)
            if snap.uuid != info.uuid:
                raise CorruptData(f"APFS snapshot {self._snapshot} superblock names volume {snap.uuid}")
            return _Mounted(info, omap, self._snapshot, snap.root)
        raise MemberMismatch(f"APFS volume {info.name!r} has no snapshot with transaction {self._snapshot}")

    async def _snap_records(self, m: _Mounted, lo: int = 0, hi: int = _KEY_MAX) -> list[tuple[bytes, bytes]]:
        """The records of the volume's snapshot metadata tree with keys in [lo, hi]."""
        if not m.info.snap_meta:
            return []
        return await self._range(m, lo, hi, m.info.snap_meta, _T_SNAPMETA, not m.info.snap_meta_virtual)

    async def snapshots(self) -> AsyncIterator[ApfsVolumeRecord]:
        """One container record per snapshot of the volume, in xid order."""
        if self._snapshot:
            raise ValueError("this volume is already a snapshot")
        m = await self.mount()
        rows = []
        for key, val in await self._snap_records(m):
            k = _jkey(key)
            if k & 0xF != _J_SNAP_META:
                continue
            if len(val) < 50:
                raise CorruptData("APFS snapshot metadata record is short")
            created, = struct.unpack_from("<Q", val, 16)
            nlen, = struct.unpack_from("<H", val, 48)
            name = _text(val[50 : 50 + nlen])
            rows.append((k >> 4, name, _ns(created)))
        for xid, name, created in sorted(rows):
            yield ApfsVolumeRecord(kind="container", volume=m.info.uuid, snapshot=xid, name=name, created=created)

    # Fetch: lookups that walk the file-system tree from its root.

    async def _resolve(self, m: _Mounted, oid: int, physical: bool) -> int:
        return oid if physical else await self._c.omap_get(m.omap, oid, m.xid)

    async def _range(self, m: _Mounted, lo: int, hi: int, root: int | None = None, subtype: int = _T_FSTREE,
                     physical: bool = False) -> list[tuple[bytes, bytes]]:
        """Every record whose key, as id << 4 | type, lies in [lo, hi], of the
        file-system tree, or of the tree at `root` (a physical address when
        `physical`). Index nodes come from the cache; each leaf is read."""
        out: list[tuple[bytes, bytes]] = []
        children_physical = False

        async def visit(oid: int, level: int | None) -> None:
            nonlocal children_physical
            at = await self._resolve(m, oid, physical if level is None else children_physical)
            node = await self._c.tree_index(at, oid, subtype, level is None)
            if level is None:
                children_physical = bool(node.bt_flags & _BTREE_PHYSICAL)
                if subtype == _T_FSTREE:
                    _virtual_children(node)
            elif node.level != level:
                raise CorruptData(f"APFS tree node {oid:#x} has level {node.level}, not {level}")
            if isinstance(node, _Node):
                for k, v in node.entries:
                    if lo <= _jkey(k) <= hi:
                        out.append((k, v))
                return
            keys = node.keys
            for i, child in enumerate(node.children):
                if keys[i] > hi:
                    break
                if i + 1 < len(keys) and keys[i + 1] < lo:
                    continue
                await visit(child, node.level - 1)

        await visit(m.root if root is None else root, None)
        return out

    async def _extents(self, m: _Mounted, stream: int, records: list[tuple[bytes, bytes]] | None = None) -> list[_Extent]:
        """The file extents of data stream `stream`, in order, from `records` when
        they hold them, else looked up. CorruptData when two overlap."""
        if records is None:
            records = await self._range(m, stream << 4 | _J_EXTENT, stream << 4 | _J_EXTENT)
        nx = await self._c.mount()
        out = []
        for k, v in records:
            if _jkey(k) != stream << 4 | _J_EXTENT:
                continue
            if len(k) < 16 or len(v) < 16:
                raise CorruptData("APFS file extent record is short")
            logical, = struct.unpack_from("<Q", k, 8)
            length, block = struct.unpack_from("<QQ", v)
            length &= (1 << 56) - 1
            if block and (block >= nx.blocks or -(-length // nx.bs) > nx.blocks - block):
                raise CorruptData(f"APFS file extent at block {block} runs outside the container")
            out.append(_Extent(logical, length, block))
        out.sort()
        for a, b in zip(out, out[1:]):
            if a.logical + a.length > b.logical:
                raise CorruptData(f"APFS data stream {stream:#x} has overlapping extents at {b.logical}")
        return out

    async def stream(self, m: _Mounted, extents: list[_Extent], start: int, end: int) -> AsyncIterator[bytes]:
        """Bytes [start, end) of a data stream: one parent read per run of extents
        that follow on in the container, zeros for holes."""
        bs = (await self._c.mount()).bs
        parent = self._c._parent
        for off, n in _pieces(extents, bs, start, end):
            if off is None:
                for z in _zeros(n):
                    yield z
                continue
            got = 0
            chunks = parent.read(off, off + n)
            try:
                async for chunk in chunks:
                    got += len(chunk)
                    yield chunk
            finally:
                await aclose(chunks)
            if got != n:
                raise ShortRead(f"APFS: wanted {n} bytes at offset {off}, got {got}")

    async def _small_stream(self, m: _Mounted, stream: int, size: int) -> bytes:
        if size > _SMALL_LIMIT:
            raise CorruptData(f"APFS attribute data stream of {size} bytes is past {_SMALL_LIMIT}")
        return b"".join([c async for c in self.stream(m, await self._extents(m, stream), 0, size)])

    def open(self, layer: ApfsLayer) -> ApfsFile:
        """A ByteSource over the file's bytes, a decmpfs file decoded."""
        return ApfsFile(self, layer, stored=False)

    def open_stored(self, layer: ApfsLayer) -> ApfsFile:
        """The file's bytes as stored: for a decmpfs file, its resource fork, or for
        a type that keeps its bytes in the attribute, the `com.apple.decmpfs`
        attribute value; else the same as `open`."""
        return ApfsFile(self, layer, stored=True)

    # Scan

    async def scan(self, *, chunk_size: int = 8 << 20, concurrency: int = 4) -> AsyncIterator[ApfsRecord]:
        """Yield one ApfsRecord per file, directory, symbolic link and other object
        a directory names, once per name, breadth first from the root.

        Step one reads every leaf of the volume's object map, keeping the newest
        mapping of each oid within the xid bound. Step two reads the file-system
        tree a level at a time, through that map, and keeps compact facts of every
        inode and directory entry. Reads of one level are sorted by address,
        merged across gaps under 256 KiB into reads of at most `chunk_size`, and
        `concurrency` of them run at once. Step three joins the facts into paths."""
        m = await self.mount()
        nx = await self._c.mount()
        stretch = max(nx.bs, min(chunk_size, _STRETCH))
        blocks = _Blocks(self._c, stretch, max(1, concurrency))

        # Step one: the object map.
        where: dict[int, tuple[int, int]] = {}  # oid: (xid, paddr)
        async for _, _, paddr, root, node in blocks.levels([(m.omap, m.omap)], _omap_node):
            self._c._put((paddr, "omap"), node)
            if node.level:
                continue
            for oid, xid, flags, paddr in zip(node.oids, node.xids, node.flags, node.paddrs):
                if xid > m.xid:
                    continue
                old = where.get(oid)
                if old is None or xid > old[0]:
                    where[oid] = (xid, -1 if flags & _OMAP_VAL_DELETED else paddr)

        def paddr_of(oid: int) -> int:
            hit = where.get(oid)
            if hit is None or hit[1] < 0:
                raise CorruptData(f"APFS object map has no object {oid:#x} at or before transaction {m.xid}")
            return hit[1]

        # Step two: the file-system tree.
        facts = _Facts()
        later: list[tuple[int, bytes, int, int]] = []  # (inode, attribute name, stream, size)
        hashed = m.info.hashed

        def parse(buf: bytes, oid: int, root: bool) -> _Node:
            node = _node(buf, oid, _T_FSTREE, root)
            if root:
                _virtual_children(node)
            return node

        async for rank, oid, paddr, root, node in blocks.levels([(m.root, paddr_of(m.root))], parse, paddr_of):
            if node.level:
                self._c.keep_index(paddr, oid, root, node)
                continue
            for pos, (k, v) in enumerate(node.entries):
                key = _jkey(k)
                kind, oid = key & 0xF, key >> 4
                if kind == _J_INODE:
                    facts.inode(oid, v)
                elif kind == _J_DREC:
                    facts.drec(oid, k, v, hashed, rank << 16 | pos)
                elif kind == _J_XATTR:
                    name, flags, data = _xattr(k, v)
                    if name not in (_SYMLINK, _DECMPFS):
                        continue
                    if flags & _XATTR_EMBEDDED:
                        facts.xattr(oid, name, data)
                    elif len(data) >= 16:
                        later.append((oid, name, *struct.unpack_from("<QQ", data)))
        for oid, name, stream, size in later:
            facts.xattr(oid, name, await self._small_stream(m, stream, size))
        facts.finish()

        # Step three: paths, breadth first from the root.
        pending = deque([(_ROOT_INO, "")])
        seen = {_ROOT_INO}
        while pending:
            parent, path = pending.popleft()
            for child, raw_name in facts.children(parent):
                i = facts.find(child)
                if i is None:
                    continue  # a directory entry whose inode is gone
                name = _text(raw_name)
                full = f"{path}/{name}" if path else name
                rec = facts.record(i, child, name, full)
                if rec.kind == "dir" and child not in seen:
                    seen.add(child)
                    pending.append((child, full))
                yield rec


def _virtual_children(root: _Node | _IndexNode) -> None:
    """InvalidArchive unless a file-system tree's root says its children are
    virtual, as on every volume that is not sealed (p. 151)."""
    if root.bt_flags & _BTREE_PHYSICAL:
        raise InvalidArchive("APFS file-system tree with physical child nodes, which deepfetch does not read")


def _pieces(extents: list[_Extent], bs: int, start: int, end: int) -> Iterator[tuple[int | None, int]]:
    """(container offset or None for zeros, length) covering [start, end) of a
    stream, merging pieces that follow on in the container."""
    pend_off: int | None = None
    pend_len = 0
    pos = start

    def pieces() -> Iterator[tuple[int | None, int]]:
        nonlocal pos
        i = max(0, bisect_right([e.logical for e in extents], start) - 1)
        for e in extents[i:]:
            if e.logical >= end:
                break
            s, t = max(e.logical, pos), min(e.logical + e.length, end)
            if t <= s:
                continue
            if s > pos:
                yield None, s - pos
            yield (e.block * bs + s - e.logical if e.block else None), t - s
            pos = t
        if pos < end:
            yield None, end - pos

    for off, n in pieces():
        if pend_len and (off is None and pend_off is None
                         or off is not None and pend_off is not None and pend_off + pend_len == off):
            pend_len += n
            continue
        if pend_len:
            yield pend_off, pend_len
        pend_off, pend_len = off, n
    if pend_len:
        yield pend_off, pend_len


def _zeros(n: int) -> Iterator[bytes]:
    while n > 0:
        k = min(n, len(_ZEROS))
        yield _ZEROS[:k]
        n -= k


def _text(raw: bytes) -> str:
    """A NUL-terminated UTF-8 name. backslashreplace keeps invalid UTF-8 visible."""
    return bytes(raw).split(b"\0", 1)[0].decode("utf-8", "backslashreplace")


def _ns(t: int) -> str | None:
    """An APFS time: nanoseconds since 1970, UTC. Apple's reference stores it
    unsigned, but macOS writes a date before 1970 as a negative value, so it is
    read as signed: unsigned, those dates would fall after the year 2262."""
    if t >= 1 << 63:
        t -= 1 << 64
    return unix_time(t // 1_000_000_000, t % 1_000_000_000)


def _xattr(k: bytes, v: bytes) -> tuple[bytes, int, bytes]:
    """(name with its NUL, flags, data) of an extended attribute record (p. 82):
    the inline value, or the j_xattr_dstream_t of a data stream."""
    if len(k) < 10 or len(v) < 4:
        raise CorruptData("APFS extended attribute record is short")
    nlen, = struct.unpack_from("<H", k, 8)
    flags, dlen = struct.unpack_from("<HH", v)
    if 10 + nlen > len(k):
        raise CorruptData("APFS extended attribute name runs past its key")
    if flags & _XATTR_EMBEDDED:
        if 4 + dlen > len(v):
            raise CorruptData("APFS extended attribute value runs past its record")
        return bytes(k[10 : 10 + nlen]), flags, bytes(v[4 : 4 + dlen])
    if not flags & _XATTR_STREAM or len(v) < 4 + 48:
        raise CorruptData(f"APFS extended attribute has flags {flags:#x} and no data")
    stream, size = struct.unpack_from("<QQ", v, 4)
    return bytes(k[10 : 10 + nlen]), flags, struct.pack("<QQ", stream, size)


def _dstream_size(v: bytes) -> int:
    """The data size from an inode value's INO_EXT_TYPE_DSTREAM extended field
    (p. 108 to 110), or 0 when it has none."""
    if len(v) < 96:
        return 0
    n, _used = struct.unpack_from("<HH", v, 92)
    data = 96 + 4 * n
    for i in range(n):
        if 96 + 4 * i + 4 > len(v):
            raise CorruptData("APFS inode extended fields run past the record")
        xtype, _flags, size = struct.unpack_from("<BBH", v, 96 + 4 * i)
        if xtype == _INO_EXT_DSTREAM:
            if data + 8 > len(v):
                raise CorruptData("APFS inode data stream field runs past the record")
            return struct.unpack_from("<Q", v, data)[0]
        data += (size + 7) & ~7
    return 0


class _Inode(NamedTuple):
    """The fields of j_inode_val_t (p. 74) a reader needs."""

    private_id: int
    create: int
    mod: int
    change: int
    access: int
    bsd_flags: int
    uid: int
    gid: int
    mode: int
    size: int  # the data stream's size


_INODE = struct.Struct("<8xQQQQQ20xIIIH")  # private_id, then times, bsd_flags, owner, group, mode


def _inode(v: bytes) -> _Inode:
    if len(v) < 92:
        raise CorruptData("APFS inode record is short")
    return _Inode(*_INODE.unpack_from(v), _dstream_size(v))


def _kind(mode: int) -> str:
    return _KINDS.get(mode & _S_IFMT, "other")


# Facts kept per inode during a scan: create, mod, change, access, bsd_flags, uid, gid, mode, size.
_FACT = struct.Struct("<QQQQIIIHQ")


class _Facts:
    """Compact facts of every inode and directory entry a scan reads: about 60
    bytes per inode and 30 plus the name per entry."""

    def __init__(self):
        self.ids = array("Q")
        self.data = bytearray()
        self.parents = array("Q")
        self.children_ = array("Q")
        self.order = array("Q")  # each entry's place in the tree, so entries list in key order
        self.name_at = array("Q")
        self.names = bytearray()
        self.links: dict[int, str] = {}
        self.decmpfs: dict[int, int] = {}  # inode: decoded size

    def inode(self, oid: int, v: bytes) -> None:
        ino = _inode(v)
        self.ids.append(oid)
        self.data += _FACT.pack(ino.create, ino.mod, ino.change, ino.access, ino.bsd_flags, ino.uid, ino.gid,
                                ino.mode, ino.size)

    def drec(self, parent: int, k: bytes, v: bytes, hashed: bool, order: int) -> None:
        if hashed:
            if len(k) < 12:
                raise CorruptData("APFS directory entry key is short")
            nlen = struct.unpack_from("<I", k, 8)[0] & 0x3FF
            name = k[12 : 12 + nlen]
        else:
            if len(k) < 10:
                raise CorruptData("APFS directory entry key is short")
            nlen, = struct.unpack_from("<H", k, 8)
            name = k[10 : 10 + nlen]
        if len(name) != nlen or len(v) < 18:
            raise CorruptData("APFS directory entry runs past its record")
        self.parents.append(parent)
        self.children_.append(struct.unpack_from("<Q", v)[0])
        self.order.append(order)
        self.name_at.append(len(self.names))
        self.names += name

    def xattr(self, oid: int, name: bytes, data: bytes) -> None:
        if name == _SYMLINK:
            self.links[oid] = _text(data)
            return
        try:
            self.decmpfs[oid] = decmpfs.parse(data).size
        except InvalidArchive:
            pass  # listed with its stream size; its fetch raises

    def finish(self) -> None:
        """Sort inodes by number and entries into tree order, grouped by parent."""
        n, size = len(self.ids), _FACT.size
        by_id = sorted(range(n), key=self.ids.__getitem__)
        self.ids = array("Q", (self.ids[i] for i in by_id))
        data = self.data
        self.data = bytearray().join(data[i * size : (i + 1) * size] for i in by_id)
        self.name_at.append(len(self.names))
        keys = [p << 64 | o for p, o in zip(self.parents, self.order)]
        self.sorted = sorted(range(len(keys)), key=keys.__getitem__)
        del keys
        self.spans: dict[int, tuple[int, int]] = {}
        for j, i in enumerate(self.sorted):
            p = self.parents[i]
            s = self.spans.get(p)
            self.spans[p] = (j, j + 1) if s is None else (s[0], j + 1)

    def children(self, parent: int) -> Iterator[tuple[int, bytes]]:
        s, e = self.spans.get(parent, (0, 0))
        for j in range(s, e):
            i = self.sorted[j]
            yield self.children_[i], bytes(self.names[self.name_at[i] : self.name_at[i + 1]])

    def find(self, oid: int) -> int | None:
        i = bisect_right(self.ids, oid) - 1
        return i if i >= 0 and self.ids[i] == oid else None

    def record(self, i: int, oid: int, name: str, path: str) -> ApfsRecord:
        create, mod, change, access, flags, uid, gid, mode, size = _FACT.unpack_from(self.data, i * _FACT.size)
        kind = _kind(mode)
        if kind == "dir":
            size = 0
        elif flags & decmpfs.UF_COMPRESSED and oid in self.decmpfs:
            size = self.decmpfs[oid]
        return ApfsRecord(kind=kind, inode=oid, created=create, name=name, size=size, path=path,
                          link=self.links.get(oid) if kind == "link" else None, flags=flags,
                          mtime=_ns(mod), atime=_ns(access), ctime=_ns(change), btime=_ns(create),
                          mode=mode, uid=uid, gid=gid)


class _Blocks:
    """Reads the nodes of a B-tree a level at a time for a scan: sorted by address,
    merged into reads of at most `stretch` bytes across gaps under _GAP, with
    `concurrency` reads in flight."""

    def __init__(self, c: ApfsContainer, stretch: int, concurrency: int):
        self._c, self._stretch, self._concurrency = c, stretch, concurrency

    async def levels(self, roots: list[tuple[int, int]], parse: Callable,
                     paddr_of: Callable[[int], int] | None = None) -> AsyncIterator[tuple]:
        """(rank, oid, paddr, root, parsed node) of every node under the root (oid,
        paddr), a level at a time. `rank` is the node's place in key order within
        its level. Index node values are child paddrs when `paddr_of` is None,
        else oids it maps."""
        level: list[tuple[int, int]] = roots  # (oid, paddr), in key order
        want: int | None = None
        seen: set[int] = set()
        root = True
        while level:
            nxt: list[tuple[int, int, int]] = []  # (parent rank, position, child)
            rank_of = {}
            for r, (oid, paddr) in enumerate(level):
                rank_of.setdefault(paddr, (r, oid))
            async for paddr, buf in self._read(sorted(rank_of)):
                r, oid = rank_of[paddr]
                node = parse(buf, oid, root)
                if want is not None and node.level != want:
                    raise CorruptData(f"APFS tree node {oid:#x} has level {node.level}, not {want}")
                if node.level:
                    kids = node.paddrs if isinstance(node, _OmapNode) else [
                        struct.unpack_from("<Q", v)[0] for _, v in node.entries]
                    nxt.extend((r, p, c) for p, c in enumerate(kids))
                yield r, oid, paddr, root, node
                if want is None:
                    want = node.level
            if want == 0 or not nxt:
                return
            want -= 1
            root = False
            nxt.sort()
            level = []
            for _, _, child in nxt:
                if child in seen:
                    raise CorruptData(f"APFS tree names node {child:#x} twice")
                seen.add(child)
                level.append((child, child if paddr_of is None else paddr_of(child)))

    async def _read(self, paddrs: list[int]) -> AsyncIterator[tuple[int, bytes]]:
        """(paddr, block) of each address in sorted `paddrs`."""
        c = self._c
        bs = c._bs
        groups: list[list[int]] = []
        for p in paddrs:
            if not 0 < p < c._blocks:
                raise CorruptData(f"APFS block {p} is outside the container's {c._blocks} blocks")
            g = groups[-1] if groups else None
            if g and (p - g[-1] - 1) * bs < _GAP and (p + 1 - g[0]) * bs <= self._stretch:
                g.append(p)
            else:
                groups.append([p])

        async def fetch(g: list[int]) -> bytes:
            return await c._read_at(g[0] * bs, (g[-1] + 1) * bs)

        ahead: deque[tuple[list[int], asyncio.Future]] = deque()
        it = iter(groups)
        try:
            while True:
                while len(ahead) < self._concurrency:
                    g = next(it, None)
                    if g is None:
                        break
                    ahead.append((g, asyncio.ensure_future(fetch(g))))
                if not ahead:
                    return
                g, task = ahead.popleft()
                buf = await task
                for p in g:
                    at = (p - g[0]) * bs
                    yield p, buf[at : at + bs]
        finally:
            for _, t in ahead:
                t.cancel()
            await asyncio.gather(*(t for _, t in ahead), return_exceptions=True)


class ApfsFile:
    """The bytes of one APFS file (storage.base.ByteSource).

    The first read loads the file's records: the leaf, or leaves, of the
    file-system tree holding its inode, attributes and extents, through cached
    index and object-map nodes. It checks that the inode exists and that its
    creation time and size match the Layer. A decmpfs file whose resource fork is
    a data stream costs one more lookup for the fork's extents."""

    def __init__(self, volume: ApfsVolume, layer: ApfsLayer, stored: bool):
        self._vol = volume
        self._layer = layer
        self._stored = stored
        self._loaded = False
        self._mounted: _Mounted | None = None
        self._extents: list[_Extent] = []
        self._info: decmpfs.Decmpfs | None = None
        self._attr: bytes | None = None  # the decmpfs attribute value
        self._fork: bytes | list[_Extent] | None = None  # inline bytes or extents
        self._fork_size = 0
        # A stored read of a decmpfs file is longer than the decoded size the Layer
        # holds, so its size is unknown until the first read loads the file.
        self.size: int | None = None if stored else layer.size
        self.seekable = volume._c._parent.seekable

    async def _load(self) -> None:
        vol, layer = self._vol, self._layer
        m = self._mounted = await vol.mount()
        ino = layer.inode
        records = await vol._range(m, ino << 4 | _J_INODE, ino << 4 | _J_EXTENT)
        found = next((v for k, v in records if _jkey(k) == ino << 4 | _J_INODE), None)
        if found is None:
            raise MemberMismatch(f"APFS volume has no inode {ino} ({layer.name!r})")
        inode = _inode(found)
        if inode.create != layer.created:
            raise MemberMismatch(f"APFS inode {ino} was created at {inode.create}, not {layer.created} "
                                 f"({layer.name!r})")
        attrs = {}
        for k, v in records:
            if _jkey(k) == ino << 4 | _J_XATTR:
                name, flags, data = _xattr(k, v)
                if name in (_DECMPFS, _FORK):
                    attrs[name] = (flags, data)
        size = 0 if _kind(inode.mode) == "dir" else inode.size
        if inode.bsd_flags & decmpfs.UF_COMPRESSED and _DECMPFS in attrs:
            flags, data = attrs[_DECMPFS]
            self._attr = data if flags & _XATTR_EMBEDDED else await vol._small_stream(m, *struct.unpack("<QQ", data))
            self._info = decmpfs.parse(self._attr)
            size = self._info.size
        if size != layer.size:
            raise MemberMismatch(f"APFS file {layer.name!r} holds {size} bytes, the Layer says {layer.size}")
        if self._info is not None:
            if _FORK in attrs:
                flags, data = attrs[_FORK]
                if flags & _XATTR_EMBEDDED:
                    self._fork, self._fork_size = data, len(data)
                else:
                    stream, self._fork_size = struct.unpack("<QQ", data)
                    self._fork = await vol._extents(m, stream)
            if self._stored:
                self.size = self._fork_size if self._fork is not None else len(self._attr)
            else:
                decmpfs.check(self._info)
                if not self._info.in_fork and self._info.type != 5 and self._info.size > _INLINE_LIMIT:
                    raise CorruptData(f"APFS decmpfs file {layer.name!r} claims {self._info.size} bytes in its "
                                      "attribute")
            return
        self.size = layer.size
        own = records if inode.private_id == ino else None
        self._extents = await vol._extents(m, inode.private_id, own)

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` and `discard_limit`
        are not used: a file's blocks are read directly, and a decmpfs file decodes
        only the chunks the range covers."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        if not self._loaded:
            await self._load()
            self._loaded = True
        end = min(end, self.size)
        if start >= end:
            return
        vol, m = self._vol, self._mounted
        if self._info is None:
            source = vol.stream(m, self._extents, start, end)
        elif self._stored:
            source = self._fork_read(start, end) if self._fork is not None else _one(self._attr[start:end])
        else:
            source = decmpfs.decmpfs_read(self._info, self._fork_read if self._fork is not None else None,
                                          self._fork_size, start, end)
        try:
            async for chunk in source:
                yield chunk
        finally:
            await aclose(source)

    def _fork_read(self, start: int, end: int) -> AsyncIterator[bytes]:
        """Bytes [start, end) of the resource fork."""
        end = min(end, self._fork_size)
        if isinstance(self._fork, bytes):
            return _one(self._fork[start:end])
        return self._vol.stream(self._mounted, self._fork, start, end)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    if data:
        yield data
