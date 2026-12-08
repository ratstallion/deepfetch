"""A writer of small, valid APFS containers for tests, from Apple's "Apple File
System Reference" (2020-06-22).

    img = ApfsImage(node_entries=4)          # at most 4 entries a node: deep trees
    vol = img.volume("Data", role=0x40)
    vol.mkdir("docs")
    vol.file("docs/a.txt", b"hello", extent_blocks=1)
    vol.snapshot("before")                  # the volume as it is now
    vol.file("docs/b.txt", b"later")
    data = img.build()

Every object has its Fletcher-64 checksum. A volume's file-system tree is
virtual: its nodes keep the same oids from one snapshot to the next and each
version maps them at its own xid, so the volume object map holds older mappings
for the snapshots. File data is written when a file is added, so a snapshot and
the live volume share the blocks of files that did not change. A clone shares
its source's blocks under a stream of its own.
"""

from __future__ import annotations

import copy
import struct
import unicodedata
import uuid
import zlib
from itertools import accumulate

BS = 4096
T0 = 1_700_000_000_123_456_789  # a creation time in nanoseconds; each object adds its own offset

_OBJ_PHYSICAL, _OBJ_EPHEMERAL = 0x40000000, 0x80000000
_T_NX, _T_BTREE, _T_NODE, _T_OMAP, _T_CPM, _T_FS, _T_FSTREE, _T_SNAPMETA, _T_OMAP_SNAP = (
    0x1, 0x2, 0x3, 0xB, 0xC, 0xD, 0xE, 0x10, 0x13)
_J_SNAP_META, _J_INODE, _J_XATTR, _J_DSTREAM_ID, _J_EXTENT, _J_DREC, _J_SNAP_NAME = 1, 3, 4, 6, 8, 9, 11
_S_IFDIR, _S_IFREG, _S_IFLNK = 0x4000, 0x8000, 0xA000
_DT_DIR, _DT_REG, _DT_LNK = 4, 8, 10
UF_COMPRESSED = 0x20


def fletcher64(block: bytes) -> int:
    words = memoryview(block).cast("I")[2:]
    m = 0xFFFFFFFF
    s1, s2 = sum(words) % m, sum(accumulate(words)) % m
    c1 = m - (s1 + s2) % m
    return (m - (s1 + c1) % m) << 32 | c1


def seal(block: bytearray) -> bytes:
    """`block` with its checksum written."""
    struct.pack_into("<Q", block, 0, fletcher64(block))
    return bytes(block)


def _crc32c(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = crc >> 1 ^ 0x82F63B78 if crc & 1 else crc >> 1
    return crc


def name_hash(name: str, case_insensitive: bool) -> int:
    """The 22-bit directory entry hash (p. 79): CRC-32C of the NFD name as UTF-32,
    without the final complement."""
    norm = unicodedata.normalize("NFD", name.casefold() if case_insensitive else name)
    return _crc32c(norm.encode("utf-32-le")) & 0x3FFFFF


def _a8(n: int) -> int:
    return (n + 7) & ~7


def jkey(oid: int, kind: int) -> bytes:
    return struct.pack("<Q", kind << 60 | oid)


class _Tree:
    """A B-tree to write: sorted (key, value) pairs. `fixed` is (key size, value
    size) for trees of fixed-size entries."""

    def __init__(self, entries, subtype: int, physical: bool, fixed: tuple[int, int] | None, bt_flags: int,
                 max_entries: int | None):
        self.entries = entries
        self.subtype, self.physical, self.fixed, self.bt_flags = subtype, physical, fixed, bt_flags
        self.max_entries = max_entries

    def levels(self, bs: int) -> list[list[list[tuple[bytes, bytes]]]]:
        """The nodes of each level, leaves first, as lists of entries; an index
        entry's value is filled in with the child's oid when written."""
        levels = []
        items = self.entries
        while True:
            nodes = self._pack(items, bs, leaf=not levels)
            levels.append(nodes)
            if len(nodes) == 1:
                return levels
            items = [(n[0][0], None) for n in nodes]

    def _pack(self, items, bs: int, leaf: bool) -> list:
        room = bs - 56 - 40
        cap = self.max_entries or 1 << 30
        nodes, cur, used = [], [], 0
        for k, v in items:
            vlen = (self.fixed[1] if leaf else 8) if self.fixed else (len(v) if leaf else 8)
            need = (4 if self.fixed else 8) + _a8(len(k)) + _a8(vlen)
            if cur and (used + need > room or len(cur) >= cap):
                nodes.append(cur)
                cur, used = [], 0
            cur.append((k, v))
            used += need
        nodes.append(cur)
        return nodes


def btnode(bs: int, oid: int, xid: int, tree: _Tree, entries, level: int, root: bool, nkeys_total: int,
           nnodes: int) -> bytes:
    """One B-tree node object (p. 122 to 133)."""
    buf = bytearray(bs)
    fixed = tree.fixed is not None
    flags = (1 if root else 0) | (2 if level == 0 else 0) | (4 if fixed else 0)
    storage = _OBJ_PHYSICAL if tree.physical else 0
    struct.pack_into("<QQII", buf, 8, oid, xid, (_T_BTREE if root else _T_NODE) | storage, tree.subtype)
    step = 4 if fixed else 8
    tlen = _a8(len(entries) * step)
    kstart = 56 + tlen
    vend = bs - (40 if root else 0)
    kused = vused = 0
    for i, (k, v) in enumerate(entries):
        buf[kstart + kused : kstart + kused + len(k)] = k
        vused += _a8(len(v))
        buf[vend - vused : vend - vused + len(v)] = v
        if fixed:
            struct.pack_into("<HH", buf, 56 + i * step, kused, vused)
        else:
            struct.pack_into("<HHHH", buf, 56 + i * step, kused, len(k), vused, len(v))
        kused += _a8(len(k))
    free = vend - vused - kstart - kused
    struct.pack_into("<HHIHHHHHHHH", buf, 32, flags, level, len(entries), 0, tlen, kused, free,
                     0xFFFF, 0, 0xFFFF, 0)
    if root:
        ksize, vsize = tree.fixed or (0, 0)
        longest_k = max((len(k) for k, _ in tree.entries), default=0)
        longest_v = max((len(v) for _, v in tree.entries), default=0)
        struct.pack_into("<IIIIIIQQ", buf, vend, tree.bt_flags, bs, ksize, vsize, longest_k, longest_v,
                         nkeys_total, nnodes)
    return seal(buf)


class _Inode:
    def __init__(self, oid: int, parent: int, mode: int, t: int):
        self.oid, self.parent, self.mode = oid, parent, mode
        self.private_id = oid
        self.times = (t, t + 1, t + 2, t + 3)  # create, mod, change, access
        self.bsd_flags = 0
        self.nlink = 1
        self.uid, self.gid = 501, 20
        self.size: int | None = None  # the dstream size; None for no data stream
        self.xattrs: dict[str, tuple[bytes, int | None]] = {}  # name: (inline value, or b"" and stream id)
        self.children = 0


class Volume:
    """One volume being written. Paths are `/`-joined from the root."""

    def __init__(self, img: ApfsImage, name: str, role: int, case_insensitive: bool, hashed: bool,
                 encrypted: bool, sealed: bool):
        self.img, self.name, self.role = img, name, role
        self.case_insensitive, self.hashed = case_insensitive, hashed or case_insensitive
        self.encrypted, self.sealed = encrypted, sealed
        self.uuid = uuid.uuid5(uuid.NAMESPACE_URL, f"deepfetch-apfs-test/{name}")
        self.next_id = 16
        self.inodes: dict[int, _Inode] = {}
        self.drecs: dict[tuple[int, str], tuple[int, int]] = {}  # (parent, name): (child, type)
        self.extents: dict[int, list[tuple[int, int, int]]] = {}  # stream: [(logical, length, block)]
        self.snapshots: list[tuple[str, int, dict]] = []  # (name, xid, frozen state)
        # The root and the private directory, which parent 1 names (p. 96).
        self.inodes[2] = _Inode(2, 1, _S_IFDIR | 0o755, T0)
        self.inodes[3] = _Inode(3, 1, _S_IFDIR | 0o755, T0)
        self.drecs[(1, "root")] = (2, _DT_DIR)
        self.drecs[(1, "private-dir")] = (3, _DT_DIR)
        self.paths: dict[str, int] = {"": 2}

    def _new(self, path: str, mode: int, dtype: int) -> _Inode:
        parent_path, _, name = path.rpartition("/")
        parent = self.paths[parent_path]
        oid = self.next_id
        self.next_id += 1
        ino = _Inode(oid, parent, mode, T0 + oid * 1000)
        self.inodes[oid] = ino
        self.drecs[(parent, name)] = (oid, dtype)
        self.inodes[parent].children += 1
        self.paths[path] = oid
        return ino

    def mkdir(self, path: str) -> int:
        return self._new(path, _S_IFDIR | 0o755, _DT_DIR).oid

    def file(self, path: str, data: bytes = b"", *, extent_blocks: int | None = None, holes: list[tuple[int, int]] = (),
             size: int | None = None, private_id: int | None = None) -> int:
        """A regular file holding `data`. `extent_blocks` splits it into extents
        of that many blocks, written apart from each other. `holes` lists byte
        ranges, block aligned, left as holes: either no extent or one at block 0.
        `size` past the data leaves a hole at the end."""
        ino = self._new(path, _S_IFREG | 0o644, _DT_REG)
        if private_id is not None:
            ino.private_id = private_id
        ino.size = len(data) if size is None else size
        self.extents[ino.private_id] = self.img.write_extents(data, extent_blocks, holes)
        return ino.oid

    def symlink(self, path: str, target: str) -> int:
        ino = self._new(path, _S_IFLNK | 0o755, _DT_LNK)
        ino.xattrs["com.apple.fs.symlink"] = (target.encode() + b"\0", None)
        return ino.oid

    def hardlink(self, existing: str, path: str) -> None:
        oid = self.paths[existing]
        parent_path, _, name = path.rpartition("/")
        parent = self.paths[parent_path]
        self.drecs[(parent, name)] = (oid, _DT_REG)
        self.inodes[parent].children += 1
        self.inodes[oid].nlink += 1
        self.paths[path] = oid

    def clone(self, existing: str, path: str) -> int:
        """A clone: a new inode and stream whose extents name the source's blocks."""
        src = self.inodes[self.paths[existing]]
        ino = self._new(path, src.mode, _DT_REG)
        ino.size = src.size
        self.extents[ino.private_id] = list(self.extents[src.private_id])
        return ino.oid

    def compressed(self, path: str, kind: int, size: int, attr: bytes = b"", fork: bytes | None = None,
                   fork_inline: bool = True) -> int:
        """A decmpfs file of `kind` and decoded `size`: `attr` follows the 16-byte
        header in `com.apple.decmpfs`; `fork`, when given, is the resource fork,
        inline in its attribute or in a data stream."""
        ino = self._new(path, _S_IFREG | 0o644, _DT_REG)
        ino.bsd_flags |= UF_COMPRESSED
        ino.xattrs["com.apple.decmpfs"] = (struct.pack("<4sIQ", b"fpmc", kind, size) + attr, None)
        if fork is not None:
            self.xattr(path, "com.apple.ResourceFork", fork, stream=not fork_inline)
        return ino.oid

    def xattr(self, path: str, name: str, value: bytes, stream: bool = False) -> None:
        ino = self.inodes[self.paths[path]]
        if not stream:
            ino.xattrs[name] = (value, None)
            return
        sid = self.next_id
        self.next_id += 1
        self.extents[sid] = self.img.write_extents(value, None, ())
        ino.xattrs[name] = (b"", sid, len(value))

    def remove(self, path: str) -> None:
        """Unlink `path` (a file with one name)."""
        oid = self.paths.pop(path)
        parent_path, _, name = path.rpartition("/")
        parent = self.paths[parent_path]
        del self.drecs[(parent, name)]
        self.inodes[parent].children -= 1
        del self.inodes[oid]

    def snapshot(self, name: str) -> int:
        """Keep the volume as it is now as snapshot `name`; returns its xid."""
        xid = self.img.next_xid()
        self.snapshots.append((name, xid, copy.deepcopy((self.inodes, self.drecs, self.extents))))
        return xid

    # Writing

    def records(self, state) -> list[tuple[bytes, bytes]]:
        inodes, drecs, extents = state
        recs = []
        for ino in inodes.values():
            recs.append((jkey(ino.oid, _J_INODE), self._inode_val(ino)))
            for name, value in ino.xattrs.items():
                nb = name.encode() + b"\0"
                k = jkey(ino.oid, _J_XATTR) + struct.pack("<H", len(nb)) + nb
                if value[1] is None:
                    flags = 0x2 | (0x4 if name.startswith("com.apple.fs.") else 0)
                    recs.append((k, struct.pack("<HH", flags, len(value[0])) + value[0]))
                else:
                    sid, n = value[1], value[2]
                    dstream = struct.pack("<QQQQQ", n, -(-n // BS) * BS, 0, n, 0)
                    recs.append((k, struct.pack("<HH", 0x1, 48) + struct.pack("<Q", sid) + dstream))
        for (parent, name), (child, dtype) in drecs.items():
            nb = name.encode() + b"\0"
            if self.hashed:
                k = jkey(parent, _J_DREC) + struct.pack("<I", name_hash(name, self.case_insensitive) << 10 | len(nb)) + nb
            else:
                k = jkey(parent, _J_DREC) + struct.pack("<H", len(nb)) + nb
            recs.append((k, struct.pack("<QQH", child, T0, dtype)))
        streams = {i.private_id for i in inodes.values() if i.size is not None}
        streams |= {v[1] for i in inodes.values() for v in i.xattrs.values() if v[1] is not None}
        for sid in streams:
            recs.append((jkey(sid, _J_DSTREAM_ID), struct.pack("<I", 1)))
            for logical, length, block in extents.get(sid, []):
                recs.append((jkey(sid, _J_EXTENT) + struct.pack("<Q", logical), struct.pack("<QQQ", length, block, 0)))
        recs.sort(key=lambda kv: _fs_order(kv[0], self.hashed))
        return recs

    def _inode_val(self, ino: _Inode) -> bytes:
        create, mod, change, access = ino.times
        count = ino.children if ino.mode & 0xF000 == _S_IFDIR else ino.nlink
        val = struct.pack("<QQQQQQQiIIIIIHHQ", ino.parent, ino.private_id, create, mod, change, access, 0, count, 0, 0,
                          ino.bsd_flags, ino.uid, ino.gid, ino.mode, 0, 0)
        if ino.size is None:
            return val
        dstream = struct.pack("<QQQQQ", ino.size, -(-ino.size // BS) * BS, 0, ino.size, 0)
        return val + struct.pack("<HHBBH", 1, 40, 8, 0x20, 40) + dstream  # xf_used_data counts the data only


def _fs_order(k: bytes, hashed: bool):
    v, = struct.unpack_from("<Q", k)
    oid, kind = v & ((1 << 60) - 1), v >> 60
    if kind == _J_DREC:
        if hashed:
            return oid, kind, struct.unpack_from("<I", k, 8)[0] & ~0x3FF, k[12:]
        return oid, kind, 0, k[10:]
    if kind == _J_XATTR:
        return oid, kind, 0, k[10:]
    if kind == _J_EXTENT:
        return oid, kind, struct.unpack_from("<Q", k, 8)[0], b""
    return oid, kind, 0, b""


class ApfsImage:
    """A container being written. `node_entries` caps the entries of every B-tree
    node, to build trees of several levels from few records."""

    def __init__(self, node_entries: int | None = None, fusion: bool = False):
        self.node_entries = node_entries
        self.fusion = fusion
        self.volumes: list[Volume] = []
        self.blocks: dict[int, bytes] = {}
        self.desc_blocks = 8
        self.next_block = 1 + self.desc_blocks + 4  # block 0, the descriptor area, an unused data area
        self.xid = 1
        self.torn = False  # write a newer checkpoint with a bad checksum, which a reader must skip

    def next_xid(self) -> int:
        self.xid += 1
        return self.xid

    def volume(self, name: str, *, role: int = 0, case_insensitive: bool = False, hashed: bool = True,
               encrypted: bool = False, sealed: bool = False) -> Volume:
        vol = Volume(self, name, role, case_insensitive, hashed, encrypted, sealed)
        self.volumes.append(vol)
        return vol

    def alloc(self, n: int = 1) -> int:
        at = self.next_block
        self.next_block += n
        return at

    def write_extents(self, data: bytes, extent_blocks: int | None, holes) -> list[tuple[int, int, int]]:
        """Write `data`'s blocks; [(logical, length, block)] of its extents. A
        hole in `holes` gets an extent at block 0 when it starts at an even
        block, else no extent."""
        nblocks = -(-len(data) // BS)
        hole_blocks = set()
        for s, e in holes:
            hole_blocks.update(range(s // BS, -(-e // BS)))
        out, b = [], 0
        step = extent_blocks or max(1, nblocks)
        while b < nblocks:
            if b in hole_blocks:
                e = b
                while e < nblocks and e in hole_blocks:
                    e += 1
                if b % 2 == 0:
                    out.append((b * BS, (e - b) * BS, 0))
                b = e
                continue
            e = b
            while e < nblocks and e - b < step and e not in hole_blocks:
                e += 1
            at = self.alloc(e - b)
            chunk = data[b * BS : e * BS]
            for i in range(e - b):
                self.blocks[at + i] = chunk[i * BS : (i + 1) * BS].ljust(BS, b"\0")
            out.append((b * BS, (e - b) * BS, at))
            if extent_blocks:
                self.alloc(1)  # a gap, so extents do not follow on
            b = e
        return out

    def _tree(self, tree: _Tree, xid: int, oids=None) -> tuple[int, list[tuple[int, int]]]:
        """Write `tree`; (root oid, [(oid, paddr)] of every node). `oids`, for a
        virtual tree, gives each node's oid by its place: (level from the top, index)."""
        levels = tree.levels(BS)
        nnodes = sum(len(lv) for lv in levels)
        written: list[tuple[int, int]] = []
        child_ids: list[int] = []
        top = len(levels) - 1
        for depth, nodes in enumerate(levels):
            ids = []
            for i, entries in enumerate(nodes):
                if depth:
                    entries = [(k, struct.pack("<Q", child_ids[j])) for j, (k, _) in
                               enumerate(entries, start=sum(len(n) for n in nodes[:i]))]
                paddr = self.alloc()
                oid = paddr if tree.physical else oids(top - depth, i)
                self.blocks[paddr] = btnode(BS, oid, xid, tree, entries, depth, depth == top,
                                            len(tree.entries), nnodes)
                written.append((oid, paddr))
                ids.append(oid)
            child_ids = ids
        return child_ids[0], written

    def _omap(self, mappings: list[tuple[int, int, int]], xid: int, manual: bool,
              snaps: list[int] = ()) -> int:
        """Write an object map of (oid, xid, paddr); the omap_phys_t's paddr."""
        entries = [(struct.pack("<QQ", o, x), struct.pack("<IIQ", 0, BS, p)) for o, x, p in sorted(mappings)]
        root, _ = self._tree(_Tree(entries, _T_OMAP, True, (16, 16), 0x12, self.node_entries), xid)
        snap_root = 0
        if snaps:
            sentries = [(struct.pack("<Q", x), struct.pack("<IIQ", 0, 0, 0)) for x in sorted(snaps)]
            snap_root, _ = self._tree(_Tree(sentries, _T_OMAP_SNAP, True, (8, 16), 0x12, self.node_entries), xid)
        at = self.alloc()
        buf = bytearray(BS)
        struct.pack_into("<QQII", buf, 8, at, xid, _T_OMAP | _OBJ_PHYSICAL, 0)
        struct.pack_into("<IIIIQQQ", buf, 32, 1 if manual else 0, len(snaps), _OBJ_PHYSICAL | _T_BTREE,
                         _OBJ_PHYSICAL | _T_BTREE, root, snap_root, max(snaps, default=0))
        self.blocks[at] = seal(buf)
        return at

    def _vsb(self, vol: Volume, index: int, oid: int, xid: int, at: int, omap: int, root: int, snap_meta: int,
             physical: bool) -> bytes:
        buf = bytearray(BS)
        struct.pack_into("<QQII", buf, 8, at if physical else oid, xid, _T_FS | (_OBJ_PHYSICAL if physical else 0), 0)
        incompat = 0x8 | (0x1 if vol.case_insensitive else 0) | (0x20 if vol.sealed else 0)
        if not vol.hashed:
            incompat = 0x20 if vol.sealed else 0
        struct.pack_into("<4sIQQQ", buf, 32, b"APSB", index, 0x2, 0, incompat)
        struct.pack_into("<III", buf, 116, _T_BTREE, _OBJ_PHYSICAL | _T_BTREE, _OBJ_PHYSICAL | _T_BTREE)
        struct.pack_into("<QQQQ", buf, 128, omap, root, 0, snap_meta)
        files = sum(1 for i in vol.inodes.values() if i.mode & 0xF000 == _S_IFREG)
        dirs = sum(1 for i in vol.inodes.values() if i.mode & 0xF000 == _S_IFDIR) - 2
        struct.pack_into("<QQQQQQ", buf, 176, vol.next_id, files, dirs, 0, 0, len(vol.snapshots))
        buf[240:256] = vol.uuid.bytes
        struct.pack_into("<QQ", buf, 256, T0, 0 if vol.encrypted else 0x1)
        buf[272:272 + 6] = b"dftest"
        nb = vol.name.encode()[:255]
        buf[704:704 + len(nb)] = nb
        struct.pack_into("<IH", buf, 960, 3, vol.role)
        return seal(buf)

    def _write_volume(self, vol: Volume, index: int, oid: int) -> int:
        """Write a volume's trees and superblock; the superblock's paddr."""
        base = 1024
        mappings = []
        versions = [(xid, state, name) for name, xid, state in vol.snapshots]
        live_xid = self.xid
        versions.append((live_xid, (vol.inodes, vol.drecs, vol.extents), None))
        snaps = []
        for xid, state, name in versions:
            tree = _Tree(vol.records(state), _T_FSTREE, False, None, 0, self.node_entries)
            counter = iter(range(base, 1 << 40))
            places: dict[tuple[int, int], int] = {}

            def oids(level: int, i: int) -> int:
                return places.setdefault((level, i), next(counter))

            # Number nodes from the top, so the root keeps its oid in every version.
            for level, nodes in enumerate(reversed(tree.levels(BS))):
                for i in range(len(nodes)):
                    oids(level, i)
            root, written = self._tree(tree, xid, oids)
            mappings += [(o, xid, p) for o, p in written]
            if name is not None:
                snaps.append((name, xid, root))
        omap = self._omap(mappings, live_xid, False, [x for _, x, _ in snaps])
        snap_entries = []
        for name, xid, root in snaps:
            at = self.alloc()
            self.blocks[at] = self._vsb(vol, index, oid, xid, at, omap, root, 0, physical=True)
            nb = name.encode() + b"\0"
            snap_entries.append((jkey(xid, _J_SNAP_META), struct.pack("<QQQQQIIH", 0, at, T0 + xid, T0 + xid, 0,
                                                                      _OBJ_PHYSICAL | _T_BTREE, 0, len(nb)) + nb))
            snap_entries.append((jkey((1 << 60) - 1, _J_SNAP_NAME) + struct.pack("<H", len(nb)) + nb,
                                 struct.pack("<Q", xid)))
        snap_entries.sort(key=lambda kv: (_fs_order(kv[0], False)))
        snap_root, _ = self._tree(_Tree(snap_entries, _T_SNAPMETA, True, None, 0x52, self.node_entries), live_xid)
        at = self.alloc()
        self.blocks[at] = self._vsb(vol, index, oid, live_xid, at, omap, base, snap_root, physical=False)
        return at

    def build(self) -> bytes:
        """The container's bytes."""
        xid = self.next_xid()
        vol_maps = []
        for i, vol in enumerate(self.volumes):
            oid = 1026 + i
            vol_maps.append((oid, xid, self._write_volume(vol, i, oid)))
        nx_omap = self._omap(vol_maps, xid, True)
        total = self.next_block + 1
        nx = self._nx(xid, nx_omap, total, [o for o, _, _ in vol_maps])
        self.blocks[0] = nx
        area = 1
        # An older checkpoint, then the latest: a map block and a superblock each.
        older = bytearray(self._nx(xid - 1, nx_omap, total, [o for o, _, _ in vol_maps]))
        struct.pack_into("<Q", older, 160, 0)  # an older state this reader must not use
        self.blocks[area] = self._cpm(xid - 1, area)
        self.blocks[area + 1] = seal(older)
        self.blocks[area + 2] = self._cpm(xid, area + 2)
        self.blocks[area + 3] = nx
        if self.torn:
            torn = bytearray(self._nx(xid + 5, 0, total, []))
            struct.pack_into("<Q", torn, 0, 1)  # a bad checksum
            self.blocks[area + 4] = bytes(torn)
        out = bytearray(total * BS)
        for b, data in self.blocks.items():
            out[b * BS : (b + 1) * BS] = data
        return bytes(out)

    def _cpm(self, xid: int, at: int) -> bytes:
        buf = bytearray(BS)
        struct.pack_into("<QQII", buf, 8, at, xid, _T_CPM | _OBJ_PHYSICAL, 0)
        struct.pack_into("<II", buf, 32, 1, 0)  # CHECKPOINT_MAP_LAST, no mappings
        return seal(buf)

    def _nx(self, xid: int, omap: int, total: int, fs_oids: list[int]) -> bytes:
        buf = bytearray(BS)
        struct.pack_into("<QQII", buf, 8, 1, xid, _T_NX | _OBJ_EPHEMERAL, 0)
        incompat = 0x2 | (0x100 if self.fusion else 0)
        struct.pack_into("<4sIQQQQ", buf, 32, b"NXSB", BS, total, 0, 0, incompat)
        buf[72:88] = uuid.uuid5(uuid.NAMESPACE_URL, "deepfetch-apfs-test/container").bytes
        struct.pack_into("<QQIIQQIIIIII", buf, 88, 1 << 20, xid + 1, self.desc_blocks, 4, 1, 1 + self.desc_blocks,
                         4, 0, 2, 2, 0, 0)
        struct.pack_into("<QQQII", buf, 152, 0, omap, 0, 0, 100)
        for i, o in enumerate(fs_oids):
            struct.pack_into("<Q", buf, 184 + 8 * i, o)
        return seal(buf)


def zlib_fork(data: bytes) -> bytes:
    """A type 4 resource fork: the 256-byte resource header, the data length, a
    chunk count and (offset, size) pairs from after the length, the zlib chunks,
    then an empty resource map."""
    chunks = [zlib.compress(data[i : i + 65536]) for i in range(0, len(data), 65536)]
    table = struct.pack("<I", len(chunks))
    off = 4 + 8 * len(chunks)
    for c in chunks:
        table += struct.pack("<II", off, len(c))
        off += len(c)
    body = table + b"".join(chunks)
    data_len = len(body) + 4
    header = struct.pack(">IIII", 0x100, 0x100 + data_len, data_len, 50).ljust(0x100, b"\0")
    return header + struct.pack(">I", len(body)) + body + bytes(50)


def table_fork(chunks: list[bytes]) -> bytes:
    """A resource fork of types 8, 10, 12 and 14: little-endian offsets of each
    chunk and of the end, from the start of the fork, then the chunks."""
    off = 4 * (len(chunks) + 1)
    offs = []
    for c in chunks:
        offs.append(off)
        off += len(c)
    offs.append(off)
    return struct.pack(f"<{len(offs)}I", *offs) + b"".join(chunks)
