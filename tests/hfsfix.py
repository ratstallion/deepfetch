"""A writer of small HFS+ and HFSX volumes for test_hfs.py (Apple TN1150).

`Volume` collects folders, files, symbolic links, FIFOs, file and folder hard
links and decmpfs files, then `build` lays them out and returns the image. Each
B-tree is packed in key order. Options make what no shipped sample has: a
catalog in more than eight extents, forks past eight extents, B-tree nodes past
the header node's map record, and a stale leaf in a free catalog node.

Names on an HFS+ volume sort by a fold of ASCII case only (NUL sorts last, as in
TN1150's table), so tests give HFS+ volumes names that fold gets right. HFSX
names sort by UTF-16 code unit.
"""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass, field

HFS_EPOCH = 2082844800  # seconds from 1904-01-01 to 1970-01-01
S_IFIFO, S_IFDIR, S_IFREG, S_IFLNK = 0o010000, 0o040000, 0o100000, 0o120000
UF_COMPRESSED = 0x20
DECMPFS = "com.apple.decmpfs"
PRIVATE = "\0\0\0\0HFS+ Private Data"
PRIVATE_DIRS = ".HFS+ Private Directory Data\r"
_THREAD_EXISTS, _HAS_ATTRS, _LINK_CHAIN = 0x2, 0x4, 0x20
_BASE_TIME = 3_700_000_000  # 2021-04-01, in HFS seconds


@dataclass
class Entry:
    """One catalog file or folder record and what it holds."""

    cnid: int
    parent: int
    name: str
    folder: bool
    mode: int = 0
    uid: int = 501
    gid: int = 20
    owner_flags: int = 0
    admin_flags: int = 0
    special: int = 0
    type_creator: bytes = bytes(8)
    flags: int = _THREAD_EXISTS
    create: int = 0
    data: bytes = b""
    rsrc: bytes = b""
    data_frags: int = 1
    rsrc_frags: int = 1
    attrs: list = field(default_factory=list)  # (name, value, fragments or None for inline)
    children: int = 0

    def times(self) -> tuple[int, int, int, int]:
        """create, content mod, attribute mod and access dates."""
        c = self.create or _BASE_TIME + 100 * self.cnid
        return c, c + 1, c + 2, c + 3


def utf16(name: str) -> bytes:
    return name.encode("utf-16-be", "surrogatepass")


def _fold(name: str) -> tuple[int, ...]:
    units = struct.unpack(f">{len(utf16(name)) // 2}H", utf16(name))
    return tuple(0xFFFF if u == 0 else u + 32 if 0x41 <= u <= 0x5A else u for u in units)


def lzvn_literals(data: bytes) -> bytes:
    """`data` as an LZVN stream of literals only, then the end-of-stream opcode."""
    out = bytearray()
    for i in range(0, len(data), 271):
        piece = data[i : i + 271]
        out += bytes([0xE0 | len(piece)]) if len(piece) < 16 else bytes([0xE0, len(piece) - 16])
        out += piece
    return bytes(out + b"\x06" + bytes(7))


def _zlib(chunk: bytes) -> bytes:
    z = zlib.compress(chunk, 9)
    return z if len(z) < len(chunk) else b"\xff" + chunk


def decmpfs_header(ctype: int, size: int) -> bytes:
    return struct.pack("<IIQ", 0x636D7066, ctype, size)


def compress(ctype: int, data: bytes) -> tuple[bytes, bytes]:
    """(decmpfs attribute value, resource fork) of `data` as decmpfs type `ctype`."""
    head = decmpfs_header(ctype, len(data))
    chunks = [data[i : i + 65536] for i in range(0, len(data), 65536)]
    if ctype == 3:
        return head + _zlib(data), b""
    if ctype == 7:
        return head + lzvn_literals(data), b""
    if ctype == 9:
        return head + b"\xcc" + data, b""
    if ctype == 4:
        parts = [_zlib(c) for c in chunks]
        body = bytearray(struct.pack("<I", len(parts)))
        at = 4 + 8 * len(parts)
        for p in parts:
            body += struct.pack("<II", at, len(p))
            at += len(p)
        body += b"".join(parts)
        res = struct.pack(">I", len(body)) + body
        rmap = struct.pack(">IIII", 0x100, 0x100 + len(res), len(res), 50) + struct.pack(
            ">IHHHHH4sHHHHII", 0, 0, 0, 0x1C, 0x32, 0, b"cmpf", 0, 0xA, 0x01FF, 0xFFFF, 0, 0)
        return head, struct.pack(">IIII", 0x100, 0x100 + len(res), len(res), 50) + bytes(0xF0) + res + rmap
    if ctype in (8, 10):
        # A chunk may not pass 65537 bytes, so one LZVN does not shrink is stored
        # after an end-of-stream opcode, as Apple's encoder does.
        parts = [b"\xcc" + c if ctype == 10 else lzvn_literals(c) if len(c) < 60000 else b"\x06" + c
                 for c in chunks]
        offs = [4 * (len(parts) + 1)]
        for p in parts:
            offs.append(offs[-1] + len(p))
        return head, struct.pack(f"<{len(offs)}I", *offs) + b"".join(parts)
    raise ValueError(f"decmpfs type {ctype}")


class _Alloc:
    """Hands out runs of blocks in order, a free block between the pieces of a
    fragmented run."""

    def __init__(self, start: int):
        self.next = start
        self.used: list[tuple[int, int]] = []

    def take(self, blocks: int, frags: int = 1) -> list[tuple[int, int]]:
        if not blocks:
            return []
        frags = min(frags, blocks)
        runs = []
        for i in range(frags):
            n = blocks // frags + (1 if i < blocks % frags else 0)
            runs.append((self.next, n))
            self.used.append((self.next, n))
            self.next += n + (1 if frags > 1 else 0)
        return runs


def _node(kind: int, height: int, records: list[bytes], ns: int, flink: int = 0, blink: int = 0) -> bytes:
    buf = bytearray(ns)
    struct.pack_into(">IIbBHH", buf, 0, flink, blink, kind, height, len(records), 0)
    at, offs = 14, []
    for r in records:
        offs.append(at)
        buf[at : at + len(r)] = r
        at += len(r)
    offs.append(at)
    assert at + 2 * len(offs) <= ns, "node overflow"
    for i, o in enumerate(offs):
        struct.pack_into(">H", buf, ns - 2 * (i + 1), o)
    return bytes(buf)


def _groups(records: list[bytes], ns: int) -> list[list[bytes]]:
    out, cur, used = [], [], 16
    for r in records:
        if cur and used + len(r) + 2 > ns:
            out.append(cur)
            cur, used = [], 16
        cur.append(r)
        used += len(r) + 2
    if cur:
        out.append(cur)
    return out


class _Tree:
    """A B-tree file laid out from sorted (key, data) records. Leaves start at node
    `first`; nodes before it are free. `spare` free nodes follow the used ones."""

    def __init__(self, records: list[tuple[bytes, bytes]], ns: int, max_key: int, variable: bool,
                 compare: int = 0, first: int = 1, spare: int = 4):
        self.ns = ns
        self.records = records
        self.max_key, self.variable, self.compare = max_key, variable, compare
        leaves = _groups([k + d for k, d in records], ns)
        levels = [leaves]
        firsts = [[g[0] for g in leaves]]  # the first record of each node, per level
        while len(levels[-1]) > 1:
            index = []
            for r in firsts[-1]:
                klen = struct.unpack_from(">H", r)[0]
                key = r[: 2 + klen] if variable else struct.pack(">H", max_key) + r[2 : 2 + klen].ljust(max_key, b"\0")
                index.append(key)
            groups = _groups([k + b"\0\0\0\0" for k in index], ns)
            levels.append(groups)
            firsts.append([g[0] for g in groups])
        self.levels = levels
        self.first = first
        used = sum(len(level) for level in levels)
        self.total = first + used + spare
        bits = (ns - 256) * 8
        self.map_nodes = 0
        while self.total > bits + self.map_nodes * (ns - 20) * 8:
            self.map_nodes += 1
            self.total += 1

    def nodes(self, stale: bytes | None = None) -> bytes:
        """The tree file. `stale`, a leaf record, goes in a free node off the map."""
        ns = self.ns
        out = {}
        numbers, n = [], self.first
        for level in self.levels:
            numbers.append(list(range(n, n + len(level))))
            n += len(level)
        maps = list(range(n, n + self.map_nodes))
        for h, (level, nums) in enumerate(zip(self.levels, numbers)):
            for i, (recs, num) in enumerate(zip(level, nums)):
                if h:
                    children = numbers[h - 1]
                    base = sum(len(g) for g in level[:i])
                    recs = [r[:-4] + struct.pack(">I", children[base + j]) for j, r in enumerate(recs)]
                flink = nums[i + 1] if i + 1 < len(nums) else 0
                blink = nums[i - 1] if i else 0
                out[num] = _node(-1 if h == 0 else 0, h + 1, recs, ns, flink, blink)
        in_use = {0, *out, *maps}
        bits = bytearray((ns - 256) + self.map_nodes * (ns - 20))
        for k in in_use:
            bits[k >> 3] |= 0x80 >> (k & 7)
        depth = len(self.levels) if self.records else 0
        root = numbers[-1][0] if self.records else 0
        first_leaf, last_leaf = (numbers[0][0], numbers[0][-1]) if self.records else (0, 0)
        attrs = 6 if self.variable else 2
        head = struct.pack(">HIIIIHHIIHIBBI", depth, root, len(self.records), first_leaf, last_leaf, ns,
                           self.max_key, self.total, self.total - len(in_use), 0, ns, 0, self.compare,
                           attrs) + bytes(64)
        out[0] = _node(1, 0, [head, bytes(128), bytes(bits[: ns - 256])], ns, flink=maps[0] if maps else 0)
        at = ns - 256
        for i, m in enumerate(maps):
            out[m] = _node(2, 1, [bytes(bits[at : at + ns - 20])], ns, flink=maps[i + 1] if i + 1 < len(maps) else 0)
            at += ns - 20
        if stale is not None:
            free = next(k for k in range(self.total - 1, 0, -1) if k not in in_use)
            out[free] = _node(-1, 1, [stale], ns)
        buf = bytearray(self.total * ns)
        for k, node in out.items():
            buf[k * ns : (k + 1) * ns] = node
        return bytes(buf)


def _fork(size: int, runs: list[tuple[int, int]]) -> bytes:
    ext = b"".join(struct.pack(">II", s, c) for s, c in runs[:8]).ljust(64, b"\0")
    return struct.pack(">QII", size, 0, sum(c for _, c in runs)) + ext


class Volume:
    """An HFS+ (or, with `hfsx`, HFSX) volume to build. Paths are `/`-joined stored
    names. Node sizes are those of the catalog, extents and attributes files."""

    def __init__(self, *, hfsx: bool = False, bs: int = 4096, catalog_node: int = 4096, extents_node: int = 4096,
                 attributes_node: int = 4096, catalog_frags: int = 1, catalog_first: int = 1,
                 catalog_spare: int = 4, stale: bool = False, name: str = "deepfetch"):
        self.hfsx, self.bs = hfsx, bs
        self.ns = (catalog_node, extents_node, attributes_node)
        self.catalog_frags, self.catalog_first, self.catalog_spare = catalog_frags, catalog_first, catalog_spare
        self.stale = stale
        root = Entry(cnid=2, parent=1, name=name, folder=True, mode=S_IFDIR | 0o755)
        self.entries: list[Entry] = [root]
        self.dirs: dict[str, Entry] = {"": root}
        self.next_cnid = 16
        self.private = self.mkdir(PRIVATE, mode=S_IFDIR, admin_flags=0, owner_flags=0)
        self.private_dirs = self.mkdir(PRIVATE_DIRS, mode=S_IFDIR | 0o1555)

    def _add(self, path: str, **kw) -> Entry:
        parent_path, _, name = path.rpartition("/")
        parent = self.dirs[parent_path]
        e = Entry(cnid=self.next_cnid, parent=parent.cnid, name=name, **kw)
        self.next_cnid += 1
        parent.children += 1
        self.entries.append(e)
        if e.folder:
            self.dirs[path] = e
        return e

    def mkdir(self, path: str, **kw) -> Entry:
        kw.setdefault("mode", S_IFDIR | 0o755)
        return self._add(path, folder=True, **kw)

    def file(self, path: str, data: bytes = b"", *, frags: int = 1, **kw) -> Entry:
        kw.setdefault("mode", S_IFREG | 0o644)
        return self._add(path, folder=False, data=data, data_frags=frags, **kw)

    def symlink(self, path: str, target: str) -> Entry:
        return self._add(path, folder=False, data=target.encode(), mode=S_IFLNK | 0o755, type_creator=b"slnkrhap")

    def fifo(self, path: str) -> Entry:
        return self._add(path, folder=False, mode=S_IFIFO | 0o644)

    def hardlink(self, paths: list[str], data: bytes, **kw) -> Entry:
        """A file with several names: its iNode file in the private folder and one
        link record per path. Returns the iNode file."""
        inode = self.file(f"{PRIVATE}/iNode{self.next_cnid}", data, special=len(paths),
                          flags=_THREAD_EXISTS | _LINK_CHAIN, **kw)
        for p in paths:
            self.file(p, special=inode.cnid, type_creator=b"hlnkhfs+", flags=_THREAD_EXISTS | _LINK_CHAIN,
                      create=self.private.times()[0], mode=S_IFREG | 0o644)
        return inode

    def dirlink(self, paths: list[str]) -> str:
        """A folder with several names: its dir_ folder in the private folder of
        folder links and one link record per path. Returns the dir_ folder's path."""
        d = self.mkdir(f"{PRIVATE_DIRS}/dir_{self.next_cnid}", special=len(paths))
        for p in paths:
            self.file(p, special=d.cnid, type_creator=b"fdrpMACS", flags=_THREAD_EXISTS | _LINK_CHAIN,
                      mode=S_IFDIR | 0o755)
        return f"{PRIVATE_DIRS}/{d.name}"

    def compressed(self, path: str, data: bytes, ctype: int, *, frags: int = 1, attr_frags: int | None = None,
                   value: bytes | None = None) -> Entry:
        """A decmpfs file. `attr_frags` keeps the attribute in a fork of that many
        extents instead of inline. `value` replaces the attribute value."""
        v, rsrc = compress(ctype, data) if value is None else (value, b"")
        e = self.file(path, rsrc=rsrc, owner_flags=UF_COMPRESSED, flags=_THREAD_EXISTS | _HAS_ATTRS)
        e.rsrc_frags = frags
        e.attrs.append((DECMPFS, v, attr_frags))
        return e

    def path_of(self, e: Entry) -> str:
        by_cnid = {x.cnid: x for x in self.entries}
        parts = []
        while e.cnid != 2:
            parts.append(e.name)
            e = by_cnid[e.parent]
        return "/".join(reversed(parts))

    # Layout

    def _key(self, parent: int, name: str) -> tuple:
        units = struct.unpack(f">{len(utf16(name)) // 2}H", utf16(name))
        return parent, units if self.hfsx else _fold(name)

    def _catalog(self, forks: dict) -> list[tuple[bytes, bytes]]:
        recs = []
        for e in self.entries:
            n = utf16(e.name)
            key = struct.pack(">HIH", 6 + len(n), e.parent, len(n) // 2) + n
            create, cmod, amod, access = e.times()
            common = struct.pack(">IIIIIIIIBBHI", e.cnid, create, cmod, amod, access, 0, e.uid, e.gid, e.admin_flags,
                                 e.owner_flags, e.mode, e.special)
            if e.folder:
                data = struct.pack(">hHI", 1, e.flags, e.children) + common + bytes(40)
            else:
                (dsize, druns), (rsize, rruns) = forks[e.cnid, 0], forks[e.cnid, 0xFF]
                data = (struct.pack(">hHI", 2, e.flags, 0) + common + e.type_creator + bytes(8 + 16 + 8)
                        + _fork(dsize, druns) + _fork(rsize, rruns))
            recs.append((self._key(e.parent, e.name), key, data))
            thread = struct.pack(">hhIH", 3 if e.folder else 4, 0, e.parent, len(n) // 2) + n
            recs.append(((e.cnid, ()), struct.pack(">HIH", 6, e.cnid, 0), thread))
        recs.sort(key=lambda r: r[0])
        return [(k, d) for _, k, d in recs]

    def _attributes(self, values: dict) -> list[tuple[bytes, bytes]]:
        recs = []
        for e in self.entries:
            for name, value, frags in e.attrs:
                n = utf16(name)

                def key(start: int) -> bytes:
                    return struct.pack(">HHIIH", 12 + len(n), 0, e.cnid, start, len(n) // 2) + n

                if frags is None:
                    data = struct.pack(">IIII", 0x10, 0, 0, len(value)) + value
                    recs.append(((e.cnid, n, 0), key(0), data + b"\0" * (len(data) & 1)))
                    continue
                runs = values[e.cnid, name]
                recs.append(((e.cnid, n, 0), key(0), struct.pack(">II", 0x20, 0) + _fork(len(value), runs)))
                done = sum(c for _, c in runs[:8])
                for i in range(8, len(runs), 8):
                    more = b"".join(struct.pack(">II", s, c) for s, c in runs[i : i + 8]).ljust(64, b"\0")
                    recs.append(((e.cnid, n, done), key(done), struct.pack(">II", 0x30, 0) + more))
                    done += sum(c for _, c in runs[i : i + 8])
        recs.sort(key=lambda r: r[0])
        return [(k, d) for _, k, d in recs]

    @staticmethod
    def _overflow(forks: dict) -> list[tuple[bytes, bytes]]:
        recs = []
        for (fid, ftype), (_, runs) in forks.items():
            done = sum(c for _, c in runs[:8])
            for i in range(8, len(runs), 8):
                more = b"".join(struct.pack(">II", s, c) for s, c in runs[i : i + 8]).ljust(64, b"\0")
                recs.append(((fid, ftype, done), struct.pack(">HBBII", 10, ftype, 0, fid, done), more))
                done += sum(c for _, c in runs[i : i + 8])
        recs.sort(key=lambda r: r[0])
        return [(k, d) for _, k, d in recs]

    def _blocks(self, n: int) -> int:
        return -(-n // self.bs)

    def _layout(self, bitmap_blocks: int):
        """Place every file and fork. Returns what `build` writes."""
        bs = self.bs
        alloc = _Alloc(self._blocks(1536))
        cns, ens, ans = self.ns
        # Record sizes do not depend on where extents point, so trees are sized with
        # placeholder extents of the right counts first.
        def runs_like(blocks: int, frags: int) -> list[tuple[int, int]]:
            return [(0, 1)] * min(frags, blocks) if blocks else []

        files = [e for e in self.entries if not e.folder]
        sizes = {}
        for e in files:
            sizes[e.cnid, 0] = (len(e.data), runs_like(self._blocks(len(e.data)), e.data_frags))
            sizes[e.cnid, 0xFF] = (len(e.rsrc), runs_like(self._blocks(len(e.rsrc)), e.rsrc_frags))
        values = {(e.cnid, name): runs_like(self._blocks(len(v)), f)
                  for e in self.entries for name, v, f in e.attrs if f is not None}
        compare = 0xBC if self.hfsx else 0
        cat = _Tree(self._catalog(sizes), cns, 516, True, compare, self.catalog_first, self.catalog_spare)
        cat_runs_like = runs_like(self._blocks(cat.total * cns), self.catalog_frags)
        special = {(4, 0): (cat.total * cns, cat_runs_like)}
        ovf = _Tree(self._overflow({**special, **sizes}), ens, 10, False)
        att = _Tree(self._attributes(values), ans, 266, True)

        bitmap = alloc.take(bitmap_blocks)
        ext_runs = alloc.take(self._blocks(ovf.total * ens))
        cat_runs = alloc.take(self._blocks(cat.total * cns), self.catalog_frags)
        att_runs = alloc.take(self._blocks(att.total * ans))
        forks = {}
        for e in files:
            forks[e.cnid, 0] = (len(e.data), alloc.take(self._blocks(len(e.data)), e.data_frags))
            forks[e.cnid, 0xFF] = (len(e.rsrc), alloc.take(self._blocks(len(e.rsrc)), e.rsrc_frags))
        vruns = {}
        for e in self.entries:
            for name, v, f in e.attrs:
                if f is not None:
                    vruns[e.cnid, name] = alloc.take(self._blocks(len(v)), f)
        total = alloc.next + 4 + self._blocks(1024)
        return total, bitmap, (ext_runs, ovf), (cat_runs, cat), (att_runs, att), forks, vruns, alloc.used

    def build(self) -> bytes:
        bs = self.bs
        bitmap_blocks = 1
        while True:
            total, bitmap, (ext_runs, _), (cat_runs, _), (att_runs, _), forks, vruns, used = self._layout(bitmap_blocks)
            if bitmap_blocks * bs * 8 >= total:
                break
            bitmap_blocks = self._blocks(-(-total // 8))
        cns, ens, ans = self.ns
        compare = 0xBC if self.hfsx else 0
        cat = _Tree(self._catalog(forks), cns, 516, True, compare, self.catalog_first, self.catalog_spare)
        cat_size = cat.total * cns
        ovf = _Tree(self._overflow({(4, 0): (cat_size, cat_runs), **forks}), ens, 10, False)
        att = _Tree(self._attributes(vruns), ans, 266, True)
        img = bytearray(total * bs)

        def put(runs: list[tuple[int, int]], data: bytes) -> None:
            at = 0
            for s, c in runs:
                piece = data[at : at + c * bs]
                img[s * bs : s * bs + len(piece)] = piece
                at += c * bs
            assert at >= len(data)

        stale = None
        if self.stale:
            n = utf16("ghost")
            stale = (struct.pack(">HIH", 6 + len(n), 2, len(n) // 2) + n + struct.pack(">hHI", 2, 2, 0)
                     + struct.pack(">IIIIIIIIBBHI", 9999, 1, 1, 1, 1, 0, 0, 0, 0, 0, S_IFREG | 0o644, 0)
                     + bytes(40) + _fork(0, []) + _fork(0, []))
        put(cat_runs, cat.nodes(stale))
        put(ext_runs, ovf.nodes())
        put(att_runs, att.nodes())
        by_cnid = {e.cnid: e for e in self.entries}
        for (cnid, ftype), (_, runs) in forks.items():
            put(runs, by_cnid[cnid].data if ftype == 0 else by_cnid[cnid].rsrc)
        for (cnid, name), runs in vruns.items():
            put(runs, next(v for n, v, _ in by_cnid[cnid].attrs if n == name))
        # The allocation file: the reserved head and tail, then every run handed out.
        bits = bytearray(bitmap_blocks * bs)
        marks = [(0, self._blocks(1536)), (total - self._blocks(1024), self._blocks(1024)), *used]
        for s, c in marks:
            for b in range(s, s + c):
                bits[b >> 3] |= 0x80 >> (b & 7)
        put(bitmap, bytes(bits))
        free = total - sum(bin(x).count("1") for x in bits)
        folders = sum(1 for e in self.entries if e.folder) - 1
        sig, version = (b"HX", 5) if self.hfsx else (b"H+", 4)
        vh = struct.pack(">2sHIIIIIIIIIIIIIIIIIQ", sig, version, 0x100, 0x31302E30, 0, _BASE_TIME, _BASE_TIME,
                         0, _BASE_TIME, len(self.entries) - 1 - folders, folders, bs, total, free,
                         0, 65536, 65536, self.next_cnid, 1, 1)
        vh += bytes(32)
        vh += _fork(bitmap_blocks * bs, bitmap) + _fork(ovf.total * ens, ext_runs) + _fork(cat_size, cat_runs)
        vh += _fork(att.total * ans, att_runs) + _fork(0, [])
        assert len(vh) == 512
        img[1024:1536] = vh
        img[len(img) - 1024 : len(img) - 512] = vh
        return bytes(img)
