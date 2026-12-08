"""HFS+ and HFSX volumes (ADR 0022).

The volume header at byte 1024 holds the first eight extents of three B-tree
files: the catalog (keyed by parent folder and name), the extents overflow file
(keyed by fork type, file ID and first block) and the attributes file (keyed by
file ID, attribute name and first block). A B-tree file is read node by node
through its fork's extents. All numbers are big-endian (Apple TN1150).

`HfsContainer.scan` reads the in-use nodes of the catalog, as the header node's
map marks them, in large sequential reads. It then walks the leaf chain from the
first leaf, so records come only from live leaves and never from a free node
that still holds stale ones. Paths are joined from parent IDs, so the scan never
compares names. A volume with compressed files also has its attributes leaves
read in one pass, for the decoded sizes.

`HfsContainer.open` reads the one catalog leaf the Layer names, finds the record
by CNID, and checks the creation date, the name and the size. It then reads the
data fork, through the extents overflow file past eight extents, or decodes a
decmpfs file from its attribute or resource fork (decmpfs.py). The mount caches
B-tree header, index and map nodes, so a warm fetch costs one catalog node read
plus one read per contiguous run, and one attributes leaf for a decmpfs file.

Names are UTF-16 as stored (decomposed, never normalized), with `/` shown as `:`
as macOS shows it and NUL as U+2400, as libfshfs shows the private folder's name.
A journaled volume is read as last written back: the journal is not replayed.
Classic HFS and the HFS wrapper are not read.
"""

from __future__ import annotations

import asyncio
import struct
from bisect import bisect_right
from collections import OrderedDict, deque
from typing import AsyncIterator, Callable, NamedTuple

from . import decmpfs
from ..errors import CorruptData, InvalidArchive, MemberMismatch, ShortRead
from ..models import HfsLayer, HfsRecord, Seek
from ..source import aclose, read_exact
from ..storage.base import ByteSource
from ..times import hfs_time

VH_OFFSET = 1024  # where the volume header starts
ROOT = 2  # the root folder's CNID
_EXTENTS_ID, _CATALOG_ID, _ATTRIBUTES_ID = 3, 4, 8
_DATA, _RSRC = 0x00, 0xFF  # fork types in an extents key
_FOLDER, _FILE = 1, 2  # catalog record types; 3 and 4 are threads
_LEAF, _INDEX, _HEADER, _MAP = -1, 0, 1, 2  # node kinds
_VARIABLE_INDEX_KEYS = 0x4  # B-tree attribute: index keys take their own length
_ATTR_INLINE, _ATTR_FORK, _ATTR_EXTENTS = 0x10, 0x20, 0x30
_MAX_NODE = 32768
_MAX_DEPTH = 16  # the deepest B-tree read
_MAX_FOLDERS = 4096  # the deepest folder nesting a path follows
_NODE_CACHE = 16 << 20  # bytes of header, index and map nodes a mount keeps
_HEAD_READ = 32768  # bytes read for a header node, whose size is in the node
_SCAN_GAP = 256 << 10  # free nodes a scan reads through rather than start a new read
_LINK_LIMIT = 4096  # the longest symbolic link target a scan reads
_ATTR_LIMIT = 64 << 20  # the largest decmpfs attribute value, and the largest file it decodes to
_S_IFMT, _S_IFDIR, _S_IFREG, _S_IFLNK = 0o170000, 0o040000, 0o100000, 0o120000
_HARD_LINK = b"hlnkhfs+"  # file type and creator of a file hard link
_DIR_LINK = b"fdrpMACS"  # file type and creator of a folder hard link
_PRIVATE = "␀" * 4 + "HFS+ Private Data"  # holds the iNode<n> files of file hard links
_PRIVATE_DIRS = ".HFS+ Private Directory Data\r"  # holds the dir_<n> folders of folder hard links
_DECMPFS = decmpfs.XATTR.encode("utf-16-be")


def is_hfs(header: bytes) -> bool:
    """Whether `header`, bytes [1024, 2048) of a parent, is an HFS+ (`H+`, version
    4) or HFSX (`HX`, version 5) volume header."""
    return len(header) >= 4 and header[:4] in (b"H+\x00\x04", b"HX\x00\x05")


def _name(raw: bytes) -> str:
    """A catalog name as macOS shows it: `/` as `:`, NUL as U+2400. A lone
    surrogate stays visible as a backslash escape."""
    return raw.decode("utf-16-be", "backslashreplace").replace("/", ":").replace("\0", "␀")


class _Extents:
    """A fork: its logical `size` and its extents, (first block, block count) in
    fork order, all of them, overflow included."""

    def __init__(self, runs: list[tuple[int, int]], size: int, bs: int):
        self.runs = runs
        self.size = size
        self.bs = bs
        self.ends: list[int] = []  # the fork block after each extent
        total = 0
        for _, count in runs:
            total += count
            self.ends.append(total)
        if size > total * bs:
            raise CorruptData(f"HFS+ fork of {size} bytes has extents for {total * bs}")

    def pieces(self, start: int, end: int) -> list[tuple[int, int]]:
        """(volume offset, length) covering fork bytes [start, end), merged where
        extents follow each other on disk."""
        bs = self.bs
        out: list[tuple[int, int]] = []
        i = bisect_right(self.ends, start // bs)
        pos = start
        while pos < end:
            if i >= len(self.runs):
                raise CorruptData(f"HFS+ fork bytes [{start}, {end}) are past its extents")
            first = self.ends[i - 1] if i else 0
            block, count = self.runs[i]
            n = min(end, (first + count) * bs) - pos
            off = block * bs + pos - first * bs
            if out and out[-1][0] + out[-1][1] == off:
                out[-1] = (out[-1][0], out[-1][1] + n)
            else:
                out.append((off, n))
            pos += n
            i += 1
        return out


def _fork(buf: bytes, off: int) -> tuple[int, list[tuple[int, int]]]:
    """(logical size, extents up to the first empty one) of an HFSPlusForkData."""
    size, = struct.unpack_from(">Q", buf, off)
    return size, _runs(buf, off + 16)


def _runs(buf: bytes, off: int) -> list[tuple[int, int]]:
    """The extents of an 8-extent HFSPlusExtentRecord, up to the first empty one."""
    runs = []
    for i in range(8):
        start, count = struct.unpack_from(">II", buf, off + 8 * i)
        if not count:
            break
        runs.append((start, count))
    return runs


def _records(buf: bytes) -> list[tuple[int, int]]:
    """[start, end) of each record of a B-tree node, from the offsets at its end."""
    size = len(buf)
    n, = struct.unpack_from(">H", buf, 10)
    table = size - 2 * (n + 1)
    if table < 14:
        raise CorruptData(f"HFS+ B-tree node lists {n} records, more than its {size} bytes hold")
    offs = struct.unpack_from(f">{n + 1}H", buf, table)[::-1]
    prev = 14
    for off in offs:
        if not prev <= off <= table:
            raise CorruptData("HFS+ B-tree node record offsets are out of order or past the node")
        prev = off
    return [(offs[i], offs[i + 1]) for i in range(n)]


def _data_at(buf: bytes, s: int, e: int, key_size: int | None = None) -> int:
    """Where a record's data starts: after its key, padded to 2 bytes. `key_size`
    is the fixed size of an index key, when the tree has one."""
    if s + 2 > e:
        raise CorruptData("HFS+ B-tree record is shorter than its key length")
    klen = key_size if key_size is not None else struct.unpack_from(">H", buf, s)[0]
    at = s + ((2 + klen + 1) & ~1)
    if at > e:
        raise CorruptData(f"HFS+ B-tree key of {klen} bytes overruns its record")
    return at


def _kind(buf: bytes) -> tuple[int, int]:
    """(kind, height) of a node."""
    return struct.unpack_from(">bB", buf, 8)


def _flink(buf: bytes) -> int:
    return struct.unpack_from(">I", buf, 0)[0]


class _Tree:
    """One B-tree file. `open` reads its header node once: the root, the first
    leaf, the node size and count, and the start of the node map."""

    def __init__(self, vol: _Volume, file_id: int, size: int, runs: list[tuple[int, int]], min_key: int):
        self.vol = vol
        self.file_id = file_id
        self.min_key = min_key  # bytes a key needs, its length field included, for `find` to compare it
        self._fork = (size, runs)
        self.ext: _Extents | None = None
        self._lock = asyncio.Lock()

    async def open(self) -> _Tree:
        async with self._lock:
            if self.ext is None:
                await self._load()
        return self

    async def _load(self) -> None:
        vol, (size, runs) = self.vol, self._fork
        what = f"HFS+ B-tree file {self.file_id}"
        ext = await vol.extents(self.file_id, _DATA, size, runs)
        if size < 512:
            raise InvalidArchive(f"{what} holds {size} bytes, less than one node")
        buf = await vol.read(ext.pieces(0, min(_HEAD_READ, size)))
        ns, = struct.unpack_from(">H", buf, 32)
        if ns < 512 or ns > _MAX_NODE or ns & (ns - 1) or ns > len(buf):
            raise InvalidArchive(f"{what} has node size {ns}")
        head = bytes(buf[:ns])
        if _kind(head)[0] != _HEADER:
            raise InvalidArchive(f"{what} node 0 is not a header node")
        recs = _records(head)
        if len(recs) < 3 or recs[0][1] - recs[0][0] < 106:
            raise CorruptData(f"{what} header node lacks its header or map record")
        (depth, root, _, first_leaf, _, _, max_key, total, _, _, _, _, _,
         attrs) = struct.unpack_from(">HIIIIHHIIHIBBI", head, 14)
        if total < 1 or total * ns > size or depth > _MAX_DEPTH or root >= total or first_leaf >= total:
            raise CorruptData(f"{what} header is out of range: {total} nodes of {ns} bytes, depth {depth}, "
                              f"root {root}, first leaf {first_leaf}")
        self.node_size, self.depth, self.root, self.first_leaf, self.total = ns, depth, root, first_leaf, total
        self.index_key = None if attrs & _VARIABLE_INDEX_KEYS else max_key
        self.map = head[recs[2][0] : recs[2][1]]
        self.map_next = _flink(head)
        vol.charge(len(head))
        self.ext = ext

    async def node(self, n: int) -> bytes:
        """Node `n`. Index and map nodes are kept in the mount's cache."""
        if not 0 < n < self.total:
            raise CorruptData(f"HFS+ B-tree file {self.file_id} node {n} is outside its {self.total} nodes")
        vol = self.vol
        buf = vol.cached((self.file_id, n))
        if buf is None:
            ns = self.node_size
            buf = await vol.read(self.ext.pieces(n * ns, (n + 1) * ns))
            if _kind(buf)[0] in (_INDEX, _MAP):
                vol.keep((self.file_id, n), buf)
        return buf

    async def _map_nodes(self) -> AsyncIterator[bytes]:
        """The map record of each map node after the header's, in order."""
        n, steps = self.map_next, 0
        while n:
            steps += 1
            if steps > self.total:
                raise CorruptData(f"HFS+ B-tree file {self.file_id} map node chain loops")
            buf = await self.node(n)
            if _kind(buf)[0] != _MAP:
                raise CorruptData(f"HFS+ B-tree file {self.file_id} node {n} in the map chain is not a map node")
            recs = _records(buf)
            if not recs:
                raise CorruptData(f"HFS+ B-tree file {self.file_id} map node {n} holds no map")
            yield buf[recs[0][0] : recs[0][1]]
            n = _flink(buf)

    async def in_use(self, n: int) -> bool:
        """Whether the node map marks node `n` in use."""
        if not 0 <= n < self.total:
            return False
        bit = n
        if bit < len(self.map) * 8:
            return bool(self.map[bit >> 3] & 0x80 >> (bit & 7))
        bit -= len(self.map) * 8
        stream = self._map_nodes()
        try:
            async for m in stream:
                if bit < len(m) * 8:
                    return bool(m[bit >> 3] & 0x80 >> (bit & 7))
                bit -= len(m) * 8
        finally:
            await aclose(stream)
        return False

    async def bitmap(self) -> bytes:
        """The whole node map."""
        parts = [self.map]
        have = len(self.map) * 8
        if have < self.total:
            stream = self._map_nodes()
            try:
                async for m in stream:
                    parts.append(m)
                    have += len(m) * 8
                    if have >= self.total:
                        break
            finally:
                await aclose(stream)
        return b"".join(parts)

    async def find(self, cmp: Callable[[bytes, int], int]) -> tuple[bytes, list[tuple[int, int]], int] | None:
        """(leaf, its records, index) of the record whose key `cmp` calls equal, or
        None. `cmp(node, key start)` is negative when that key sorts before the one
        sought. One node read per level, index nodes from the cache."""
        n, level = self.root, self.depth
        if not level or not n:
            return None
        while True:
            buf = await self.node(n)
            kind, height = _kind(buf)
            if height != level or kind != (_LEAF if level == 1 else _INDEX):
                raise CorruptData(f"HFS+ B-tree file {self.file_id} node {n} is not a level {level} node")
            recs = _records(buf)
            if any(e - s < self.min_key for s, e in recs):
                raise CorruptData(f"HFS+ B-tree file {self.file_id} node {n} holds a record shorter than a key")
            if level == 1:
                for i, (s, e) in enumerate(recs):
                    c = cmp(buf, s)
                    if c == 0:
                        return buf, recs, i
                    if c > 0:
                        return None
                return None
            child = None
            for s, e in recs:
                if cmp(buf, s) > 0:
                    break
                at = _data_at(buf, s, e, self.index_key)
                if at + 4 > e:
                    raise CorruptData(f"HFS+ B-tree file {self.file_id} index record has no child pointer")
                child, = struct.unpack_from(">I", buf, at)
            if child is None:
                return None
            n, level = child, level - 1

    async def leaves(self, chunk_size: int, concurrency: int) -> AsyncIterator[tuple[int, bytes]]:
        """(node number, bytes) of every in-use leaf node, in fork order. The in-use
        nodes are read in stretches of at most `chunk_size` bytes, `concurrency`
        stretches at a time; free nodes under _SCAN_GAP between them are read
        through. Index nodes seen on the way go to the cache."""
        bits = await self.bitmap()
        ns, total = self.node_size, self.total
        cap = max(ns, chunk_size - chunk_size % ns)
        stretches: list[list[int]] = []
        for i, byte in enumerate(bits):
            if not byte:
                continue
            for k in range(8):
                n = i * 8 + k
                if byte & 0x80 >> k and 0 < n < total:
                    if stretches and (n - stretches[-1][1]) * ns <= _SCAN_GAP and (n + 1 - stretches[-1][0]) * ns <= cap:
                        stretches[-1][1] = n + 1
                    else:
                        stretches.append([n, n + 1])
        async def get(a: int, b: int) -> bytes:
            return await self.vol.read(self.ext.pieces(a * ns, b * ns))

        ahead: deque[tuple[int, int, asyncio.Future]] = deque()
        todo = iter(stretches)
        try:
            while True:
                while len(ahead) < max(1, concurrency):
                    nxt = next(todo, None)
                    if nxt is None:
                        break
                    ahead.append((nxt[0], nxt[1], asyncio.ensure_future(get(*nxt))))
                if not ahead:
                    break
                a, b, task = ahead.popleft()
                buf = await task
                for n in range(a, b):
                    if not bits[n >> 3] & 0x80 >> (n & 7):
                        continue
                    node = buf[(n - a) * ns : (n - a + 1) * ns]
                    kind, height = _kind(node)
                    if kind == _LEAF and height == 1:
                        yield n, node
                    elif kind == _INDEX and self.file_id != _CATALOG_ID:
                        self.vol.keep((self.file_id, n), node)  # a fetch never searches the catalog
        finally:
            for _, _, task in ahead:
                task.cancel()
            await asyncio.gather(*(t for _, _, t in ahead), return_exceptions=True)

    async def chain(self, chunk_size: int, concurrency: int, take: Callable[[int, bytes], object]) -> list:
        """`take(node, bytes)` of each live leaf, in key order: the leaves the chain
        from the first leaf visits. Each must be marked in use; a leaf off the chain
        holds no live records and is skipped."""
        found: dict[int, tuple[int, object]] = {}
        stream = self.leaves(chunk_size, concurrency)
        try:
            async for n, buf in stream:
                found[n] = (_flink(buf), take(n, buf))
        finally:
            await aclose(stream)
        out = []
        n = self.first_leaf if self.depth else 0
        while n:
            if n not in found:
                raise CorruptData(f"HFS+ B-tree file {self.file_id} leaf chain reaches node {n}, "
                                  "which is free, not a leaf, or already visited")
            n, result = found.pop(n)
            out.append(result)
        return out


class _Volume:
    """What mounting learns from the volume header, plus the node cache."""

    def __init__(self, parent: ByteSource, vh: bytes):
        self.parent = parent
        self.bs, self.blocks = struct.unpack_from(">II", vh, 40)
        if self.bs < 512 or self.bs > 1 << 24 or self.bs & (self.bs - 1) or not self.blocks:
            raise InvalidArchive(f"HFS+ block size {self.bs} or block count {self.blocks} is not valid")
        self.hfsx = vh[:2] == b"HX"
        self._cache: OrderedDict[tuple[int, int], bytes] = OrderedDict()
        self.nbytes = 0
        self.extents_tree = _Tree(self, _EXTENTS_ID, *_fork(vh, 0xC0), min_key=12)
        self.catalog = _Tree(self, _CATALOG_ID, *_fork(vh, 0x110), min_key=8)
        size, runs = _fork(vh, 0x160)
        self.attributes = _Tree(self, _ATTRIBUTES_ID, size, runs, min_key=14) if size else None

    def cached(self, key: tuple[int, int]) -> bytes | None:
        buf = self._cache.get(key)
        if buf is not None:
            self._cache.move_to_end(key)
        return buf

    def keep(self, key: tuple[int, int], buf: bytes) -> None:
        """Cache a node, dropping the least recently used past _NODE_CACHE bytes."""
        if key in self._cache:
            return
        self._cache[key] = buf
        self.nbytes += len(buf)
        while self.nbytes > _NODE_CACHE:
            _, old = self._cache.popitem(last=False)
            self.nbytes -= len(old)

    def charge(self, n: int) -> None:
        """Count `n` bytes held outside the cache, such as a header node."""
        self.nbytes += n

    async def read(self, pieces: list[tuple[int, int]]) -> bytes:
        """The bytes of `pieces` joined, one read each."""
        parts = [await read_exact(self.parent, off, off + n, "HFS+") for off, n in pieces]
        return parts[0] if len(parts) == 1 else b"".join(parts)

    def _check(self, runs: list[tuple[int, int]], file_id: int) -> None:
        for start, count in runs:
            if start + count > self.blocks:
                raise CorruptData(f"HFS+ file {file_id} extent [{start}, {start + count}) is past the "
                                  f"volume's {self.blocks} blocks")

    async def extents(self, file_id: int, fork_type: int, size: int, runs: list[tuple[int, int]]) -> _Extents:
        """A fork's extents: the record's eight, then the extents overflow file's
        records for (file ID, fork type, next block), the key order, until they cover
        `size`. The overflow records of one fork sit together, so they cost one leaf
        read, and one more search for each leaf they continue into."""
        self._check(runs, file_id)
        runs = list(runs)
        need = -(-size // self.bs)
        have = sum(c for _, c in runs)
        if have < need and len(runs) == 8:
            if file_id == _EXTENTS_ID:
                raise CorruptData("HFS+ extents overflow file has more than eight extents")
            tree = await self.extents_tree.open()
            while have < need:
                hit = await tree.find(_extent_cmp(file_id, fork_type, have))
                if hit is None:
                    break
                buf, recs, i = hit
                while i < len(recs) and have < need and _extent_key(buf, recs[i][0]) == (file_id, fork_type, have):
                    s, end = recs[i]
                    at = _data_at(buf, s, end)
                    if at + 64 > end:
                        raise CorruptData(f"HFS+ extents overflow record of file {file_id} is short")
                    more = _runs(buf, at)
                    if not more:
                        raise CorruptData(f"HFS+ extents overflow record of file {file_id} is empty")
                    self._check(more, file_id)
                    runs += more
                    have += sum(c for _, c in more)
                    i += 1
        if have < need:
            raise CorruptData(f"HFS+ file {file_id} fork of {size} bytes has extents for {have} blocks "
                              f"of {self.bs} bytes")
        return _Extents(runs, size, self.bs)

    async def fork_bytes(self, ext: _Extents, start: int, end: int) -> AsyncIterator[bytes]:
        """Yield fork bytes [start, end), one parent read per contiguous run."""
        end = min(end, ext.size)
        for off, n in ext.pieces(start, end) if start < end else ():
            got = 0
            stream = self.parent.read(off, off + n)
            try:
                async for chunk in stream:
                    got += len(chunk)
                    yield chunk
            finally:
                await aclose(stream)
            if got != n:
                raise ShortRead(f"HFS+: wanted {n} bytes at offset {off}, got {got}")

    async def leaf_record(self, node: int, cnid: int) -> tuple[bytes, int, int, str] | None:
        """(leaf, data start, record end, name) of the file or folder record with
        `cnid` in catalog leaf `node`, or None when the node is free, not a leaf,
        or holds no such record."""
        tree = self.catalog
        if not 0 < node < tree.total or not await tree.in_use(node):
            return None
        buf = await tree.node(node)
        if _kind(buf) != (_LEAF, 1):
            return None
        for s, e in _records(buf):
            at = _data_at(buf, s, e)
            if at + 12 > e:
                continue
            rtype, = struct.unpack_from(">h", buf, at)
            if rtype in (_FILE, _FOLDER) and struct.unpack_from(">I", buf, at + 8)[0] == cnid:
                if e - at < (248 if rtype == _FILE else 88):
                    raise CorruptData(f"HFS+ catalog record of CNID {cnid} is short")
                return buf, at, e, _key_name(buf, s)
        return None

    async def decmpfs_value(self, cnid: int) -> bytes | None:
        """The `com.apple.decmpfs` attribute of `cnid`, or None: one lookup in the
        attributes file, plus reads of the value's fork when it is not inline."""
        if self.attributes is None:
            return None
        tree = await self.attributes.open()
        hit = await tree.find(_attr_cmp(cnid, 0))
        if hit is None:
            return None
        buf, recs, i = hit
        s, end = recs[i]
        return await self._attr_value(tree, cnid, buf, _data_at(buf, s, end), end, None)

    async def _attr_value(self, tree: _Tree, cnid: int, buf: bytes, at: int, end: int,
                          limit: int | None) -> bytes:
        """An attribute record's value, or its first `limit` bytes."""
        if at + 4 > end:
            raise CorruptData(f"HFS+ attribute record of CNID {cnid} is short")
        rtype, = struct.unpack_from(">I", buf, at)
        if rtype == _ATTR_INLINE:
            if at + 16 > end:
                raise CorruptData(f"HFS+ attribute record of CNID {cnid} is short")
            size, = struct.unpack_from(">I", buf, at + 12)
            if at + 16 + size > end:
                raise CorruptData(f"HFS+ inline attribute of CNID {cnid} overruns its record")
            return bytes(buf[at + 16 : at + 16 + (size if limit is None else min(size, limit))])
        if rtype != _ATTR_FORK or at + 88 > end:
            raise CorruptData(f"HFS+ attribute record of CNID {cnid} has type {rtype:#x}")
        size, runs = _fork(buf, at + 8)
        if size > _ATTR_LIMIT:
            raise CorruptData(f"HFS+ decmpfs attribute of CNID {cnid} holds {size} bytes")
        want = size if limit is None else min(size, limit)
        self._check(runs, cnid)
        have = sum(c for _, c in runs)
        while have * self.bs < want:
            # Past eight extents, the attributes file holds extents records for the same name.
            hit = await tree.find(_attr_cmp(cnid, have))
            if hit is None:
                raise CorruptData(f"HFS+ attribute fork of CNID {cnid} has no extents record at block {have}")
            b, recs, i = hit
            e = recs[i][1]
            a = _data_at(b, recs[i][0], e)
            if a + 72 > e or struct.unpack_from(">I", b, a)[0] != _ATTR_EXTENTS:
                raise CorruptData(f"HFS+ attribute extents record of CNID {cnid} is not valid")
            more = _runs(b, a + 8)
            if not more:
                raise CorruptData(f"HFS+ attribute extents record of CNID {cnid} is empty")
            self._check(more, cnid)
            runs += more
            have += sum(c for _, c in more)
        ext = _Extents(runs, want, self.bs)
        return b"".join([c async for c in self.fork_bytes(ext, 0, want)])


def _key_name(buf: bytes, s: int) -> str:
    """The name in the catalog key at `s`."""
    klen, = struct.unpack_from(">H", buf, s)
    if klen < 6:
        raise CorruptData(f"HFS+ catalog key of {klen} bytes is too short")
    nlen, = struct.unpack_from(">H", buf, s + 6)
    if 6 + 2 * nlen > klen:
        raise CorruptData("HFS+ catalog key name overruns its key")
    return _name(buf[s + 8 : s + 8 + 2 * nlen])


def _extent_key(buf: bytes, s: int) -> tuple[int, int, int]:
    """(file ID, fork type, start block) of the extents key at `s`: its sort order."""
    kind, fid, start = struct.unpack_from(">BxII", buf, s + 2)
    return fid, kind, start


def _extent_cmp(file_id: int, fork_type: int, start: int) -> Callable[[bytes, int], int]:
    want = (file_id, fork_type, start)

    def cmp(buf: bytes, s: int) -> int:
        got = _extent_key(buf, s)
        return (got > want) - (got < want)

    return cmp


def _attr_cmp(cnid: int, start: int) -> Callable[[bytes, int], int]:
    """Compare an attributes key with (cnid, com.apple.decmpfs, start). Attribute
    names sort by UTF-16 code unit on HFS+ and HFSX alike, which big-endian
    bytes keep."""
    want = (cnid, _DECMPFS, start)

    def cmp(buf: bytes, s: int) -> int:
        fid, first, nlen = struct.unpack_from(">IIH", buf, s + 4)
        got = (fid, bytes(buf[s + 14 : s + 14 + 2 * nlen]), first)
        return (got > want) - (got < want)

    return cmp


async def mount_hfs(parent: ByteSource) -> _Volume:
    """Read and check the volume header, then the catalog's header node."""
    vh = await read_exact(parent, VH_OFFSET, VH_OFFSET + 512, "HFS+ volume header")
    if vh[:2] == b"BD":
        raise InvalidArchive("a classic HFS volume or an HFS wrapper, which deepfetch does not read")
    if not is_hfs(vh):
        raise InvalidArchive("not an HFS+ or HFSX volume: no volume header at offset 1024")
    vol = _Volume(parent, vh)
    await vol.catalog.open()
    return vol


# A catalog file or folder record as a scan keeps it, 64 bytes:
# parent, node, record type, flags, CNID, create, content mod, attribute mod and
# access dates, owner, group, admin flags, owner flags, mode, special, file type
# and creator, data fork size.
_ENTRY = struct.Struct(">IIhHIIIIIIIBBHI8sQ")
_PARENT, _NODE, _TYPE, _FLAGS, _CNID, _CREATE, _CMOD, _AMOD, _ACCESS = range(9)
_OWNER, _GROUP, _ADMIN, _OWNER_FLAGS, _MODE, _SPECIAL, _TYPE_CREATOR, _SIZE = range(9, 17)


class _Catalog:
    """Every live file and folder record of a catalog, packed in _ENTRY form."""

    def __init__(self):
        self.packed = bytearray()
        self.names: list[str] = []
        self.links: dict[int, bytes] = {}  # the record of each symbolic link, by entry index

    def __len__(self) -> int:
        return len(self.names)

    def entry(self, i: int) -> tuple:
        return _ENTRY.unpack_from(self.packed, i * _ENTRY.size)

    def take(self, node: int, buf: bytes) -> tuple[int, int]:
        """Keep the file and folder records of a leaf; (first index, end index)."""
        first = len(self.names)
        for s, e in _records(buf):
            at = _data_at(buf, s, e)
            if at + 2 > e:
                raise CorruptData(f"HFS+ catalog leaf {node} holds an empty record")
            rtype, = struct.unpack_from(">h", buf, at)
            if rtype not in (_FILE, _FOLDER):
                continue  # a thread record
            if e - at < (248 if rtype == _FILE else 88):
                raise CorruptData(f"HFS+ catalog leaf {node} holds a short record of type {rtype}")
            parent, = struct.unpack_from(">I", buf, s + 2)
            flags, cnid, create, cmod, amod, access = struct.unpack_from(">H4xIIIII", buf, at + 2)
            owner, group, admin, oflags, mode, special = struct.unpack_from(">IIBBHI", buf, at + 32)
            if rtype == _FILE:
                tc, size = bytes(buf[at + 48 : at + 56]), struct.unpack_from(">Q", buf, at + 88)[0]
                if mode & _S_IFMT == _S_IFLNK:
                    self.links[len(self.names)] = bytes(buf[at : at + 248])
            else:
                tc, size = bytes(8), 0
            self.packed += _ENTRY.pack(parent, node, rtype, flags, cnid, create, cmod, amod, access, owner, group,
                                       admin, oflags, mode, special, tc, size)
            self.names.append(_key_name(buf, s))
        return first, len(self.names)


def _file_kind(mode: int) -> str:
    fmt = mode & _S_IFMT
    if fmt == _S_IFLNK:
        return "link"
    return "file" if fmt in (0, _S_IFREG) else "other"


def _record(e: tuple, name: str, path: str, kind: str, size: int, link: str | None = None) -> HfsRecord:
    """An HfsRecord from an entry. `flags` is st_flags: owner flags in bits 0-7,
    admin flags in bits 16-23. A record whose BSD info was never set (mode 0)
    has no mode, uid or gid."""
    mode = e[_MODE]
    return HfsRecord(kind=kind, node=e[_NODE], cnid=e[_CNID], created=e[_CREATE], name=name, size=size, path=path,
                     link=link, flags=e[_OWNER_FLAGS] | e[_ADMIN] << 16, mtime=hfs_time(e[_CMOD]),
                     atime=hfs_time(e[_ACCESS]), ctime=hfs_time(e[_AMOD]), btime=hfs_time(e[_CREATE]),
                     mode=mode or None, uid=e[_OWNER] if mode else None, gid=e[_GROUP] if mode else None)


class HfsContainer:
    """A mounted HFS+ or HFSX volume (ADR 0007). The first scan or read mounts it:
    the volume header, then the catalog's header node. `nbytes` counts the cached
    header, index and map nodes."""

    def __init__(self, parent: ByteSource):
        self._parent = parent
        self._vol: _Volume | None = None
        self._lock = asyncio.Lock()

    @property
    def nbytes(self) -> int:
        return self._vol.nbytes if self._vol is not None else 0

    async def volume(self) -> _Volume:
        async with self._lock:
            if self._vol is None:
                self._vol = await mount_hfs(self._parent)
            return self._vol

    async def scan(self, *, chunk_size: int = 8 << 20, concurrency: int = 4) -> AsyncIterator[HfsRecord]:
        """Yield one HfsRecord per file, folder, symbolic link and other entry, the
        root folder excepted, in catalog key order.

        Step one reads the catalog's live leaves (see `_Tree.chain`) and keeps 64
        bytes and the name of each file and folder record. When a file has the
        UF_COMPRESSED flag, step two reads the attributes file's live leaves the same
        way for the decmpfs sizes. Step three reads the target of each symbolic
        link, `concurrency` at a time. A file hard link is listed at its own path
        with the identity, size and metadata of its iNode file; a folder hard link
        with those of its dir_ folder, whose contents are listed under the private
        folder only. A record whose parent folders do not reach the root is not
        listed."""
        vol = await self.volume()
        cat = _Catalog()
        spans = await vol.catalog.chain(chunk_size, concurrency, cat.take)
        order = [i for a, b in spans for i in range(a, b)]
        folders: dict[int, int] = {}
        compressed: set[int] = set()
        for i in order:
            e = cat.entry(i)
            if e[_TYPE] == _FOLDER:
                folders[e[_CNID]] = i
            elif e[_OWNER_FLAGS] & decmpfs.UF_COMPRESSED:
                compressed.add(e[_CNID])
        paths: dict[int, str | None] = {ROOT: ""}

        def path_of(cnid: int) -> str | None:
            chain: list[int] = []
            seen: set[int] = set()
            while cnid not in paths:
                i = folders.get(cnid)
                if i is None or len(chain) >= _MAX_FOLDERS or cnid in seen:
                    paths[cnid] = None
                    break
                chain.append(cnid)
                seen.add(cnid)
                cnid = cat.entry(i)[_PARENT]
            base = paths[cnid]
            for c in reversed(chain):
                base = None if base is None else f"{base}/{cat.names[folders[c]]}" if base else cat.names[folders[c]]
                paths[c] = base
            return base

        private = {name: next((folders[c] for c in folders if cat.entry(folders[c])[_PARENT] == ROOT
                               and cat.names[folders[c]] == name), None) for name in (_PRIVATE, _PRIVATE_DIRS)}
        inodes: dict[str, int] = {}  # "iNode<n>" and "dir_<n>" to entry index
        for name, holder in private.items():
            if holder is not None:
                pid = cat.entry(holder)[_CNID]
                for i in order:
                    if cat.entry(i)[_PARENT] == pid:
                        inodes.setdefault(cat.names[i], i)
        sizes = await _decmpfs_sizes(vol, compressed, chunk_size, concurrency) if compressed else {}

        def size_of(e: tuple) -> int:
            if e[_TYPE] == _FOLDER:
                return 0
            got = sizes.get(e[_CNID])
            return e[_SIZE] if got is None else got

        targets = await _link_targets(self, vol, cat, sizes, concurrency)
        for i in order:
            e = cat.entry(i)
            if e[_CNID] == ROOT:
                continue
            parent = path_of(e[_PARENT])
            if parent is None:
                continue
            name = cat.names[i]
            path = f"{parent}/{name}" if parent else name
            if e[_TYPE] == _FOLDER:
                yield _record(e, name, path, "dir", 0)
                continue
            target = None
            if e[_TYPE_CREATOR] == _HARD_LINK:
                target = inodes.get(f"iNode{e[_SPECIAL]}")
            elif e[_TYPE_CREATOR] == _DIR_LINK:
                target = inodes.get(f"dir_{e[_SPECIAL]}")
            if target is not None:
                t = cat.entry(target)
                kind = "dir" if t[_TYPE] == _FOLDER else _file_kind(t[_MODE])
                yield _record(t, cat.names[target], path, kind, size_of(t), targets.get(target))
                continue
            yield _record(e, name, path, _file_kind(e[_MODE]), size_of(e), targets.get(i))

    def open(self, layer: HfsLayer) -> HfsFile:
        """A ByteSource over the file's data, decoded when it is decmpfs-compressed.
        A dataless decmpfs file raises UnsupportedCompressionMethod on the first read."""
        return HfsFile(self, layer, stored=False)

    def open_stored(self, layer: HfsLayer) -> HfsFile:
        """The file's bytes as stored: for a decmpfs file, its resource fork when the
        compressed bytes are there, else the `com.apple.decmpfs` attribute's value.
        Its size is known after the first read. Any other file reads as `open`."""
        return HfsFile(self, layer, stored=True)


async def _decmpfs_sizes(vol: _Volume, wanted: set[int], chunk_size: int, concurrency: int) -> dict[int, int]:
    """The decoded size of each CNID in `wanted` whose decmpfs attribute parses,
    from one pass over the attributes file's live leaves. A value kept in a fork
    costs one more read for its header."""
    if vol.attributes is None:
        return {}
    tree = await vol.attributes.open()
    found: dict[int, tuple[bytes, int, int]] = {}

    def take(node: int, buf: bytes) -> None:
        for s, e in _records(buf):
            if s + 14 > e:
                raise CorruptData(f"HFS+ attributes leaf {node} holds a short record")
            fid, first, nlen = struct.unpack_from(">IIH", buf, s + 4)
            if fid in wanted and not first and buf[s + 14 : s + 14 + 2 * nlen] == _DECMPFS:
                at = _data_at(buf, s, e)
                found[fid] = (bytes(buf[at:e]), 0, e - at)

    await tree.chain(chunk_size, concurrency, take)
    sizes = {}
    for fid, (rec, at, end) in found.items():
        try:
            sizes[fid] = decmpfs.parse(await vol._attr_value(tree, fid, rec, at, end, 16)).size
        except (InvalidArchive, CorruptData):
            pass  # listed with its data fork's size; its fetch raises
    return sizes


async def _link_targets(container: HfsContainer, vol: _Volume, cat: _Catalog, sizes: dict[int, int],
                        concurrency: int) -> dict[int, str | None]:
    """The target of each symbolic link, by entry index: its data fork, decoded
    when compressed, read `concurrency` at a time. None past _LINK_LIMIT bytes."""
    out: dict[int, str | None] = {}
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(i: int, rec: bytes) -> None:
        e = cat.entry(i)
        size = sizes.get(e[_CNID], e[_SIZE])
        if size > _LINK_LIMIT:
            out[i] = None
            return
        async with sem:
            src = HfsFile(container, HfsLayer(node=e[_NODE], cnid=e[_CNID], created=e[_CREATE], name=cat.names[i],
                                              size=size), stored=False)
            src._view = await src._view_of(vol, rec)
            data = b"".join([c async for c in src.read(0, size)])
        out[i] = data.decode("utf-8", "backslashreplace")

    await asyncio.gather(*(one(i, rec) for i, rec in cat.links.items()))
    return out


class _View(NamedTuple):
    """How a loaded file reads: its size and a function of [start, end)."""

    size: int
    read: Callable[[int, int], AsyncIterator[bytes]]


class HfsFile:
    """The bytes of one HFS+ file (storage.base.ByteSource).

    The first read loads the catalog leaf the Layer names (one parent read) and
    finds the record by CNID. It checks the creation date, the name and the size,
    and for a decmpfs file looks up its attribute (one attributes leaf read). Each
    read then reads only the runs covering the range, or the decmpfs chunks."""

    def __init__(self, container: HfsContainer, layer: HfsLayer, stored: bool):
        self._container = container
        self._layer = layer
        self._stored = stored
        self._view: _View | None = None
        self.size: int | None = None if stored else layer.size
        self.seekable = container._parent.seekable

    async def _load(self, vol: _Volume) -> _View:
        layer = self._layer
        hit = await vol.leaf_record(layer.node, layer.cnid)
        if hit is None:
            raise MemberMismatch(f"HFS+ catalog leaf {layer.node} holds no record of CNID {layer.cnid} "
                                 f"({layer.name!r})")
        buf, at, end, name = hit
        created, = struct.unpack_from(">I", buf, at + 12)
        if created != layer.created or name != layer.name:
            raise MemberMismatch(f"HFS+ CNID {layer.cnid} is {name!r} created {created}, not {layer.name!r} "
                                 f"created {layer.created}")
        return await self._view_of(vol, bytes(buf[at:end]))

    async def _view_of(self, vol: _Volume, rec: bytes) -> _View:
        """The view of catalog file or folder record `rec`, after checking its size,
        decoded for a decmpfs file, against the Layer's."""
        layer = self._layer
        folder = struct.unpack_from(">h", rec, 0)[0] == _FOLDER
        info = value = None
        if not folder and rec[41] & decmpfs.UF_COMPRESSED:  # the BSD owner flags
            value = await vol.decmpfs_value(layer.cnid)
            if value is not None:
                info = decmpfs.parse(value)
        dsize, druns = (0, []) if folder else _fork(rec, 88)
        size = dsize if info is None else info.size
        if size != layer.size:
            raise MemberMismatch(f"HFS+ file {layer.name!r} holds {size} bytes, the Layer says {layer.size}")
        if info is None:
            ext = await vol.extents(layer.cnid, _DATA, dsize, druns)
            return _View(dsize, lambda s, e: vol.fork_bytes(ext, s, e))
        rsize, rruns = _fork(rec, 168)
        if self._stored and not info.in_fork:
            return _View(len(value), lambda s, e: _one(value[s:e]))
        if self._stored or info.in_fork:
            rsrc = await vol.extents(layer.cnid, _RSRC, rsize, rruns)
        if self._stored:
            return _View(rsize, lambda s, e: vol.fork_bytes(rsrc, s, e))
        decmpfs.check(info)
        if not info.in_fork:
            if info.type != 5 and info.size > _ATTR_LIMIT:  # type 5 streams zeros
                raise CorruptData(f"HFS+ decmpfs file {layer.name!r} claims {info.size} bytes in its attribute")
            return _View(info.size, lambda s, e: decmpfs.decmpfs_read(info, None, 0, s, e))

        def fork(s: int, e: int) -> AsyncIterator[bytes]:
            return vol.fork_bytes(rsrc, s, e)

        return _View(info.size, lambda s, e: decmpfs.decmpfs_read(info, fork, rsize, s, e))

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). `seek` and `discard_limit`
        are not used: a file's blocks and chunks are read directly."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        if self._view is None:
            self._view = await self._load(await self._container.volume())
            self.size = self._view.size
        end = min(end, self._view.size)
        if start >= end:
            return
        stream = self._view.read(start, end)
        try:
            async for chunk in stream:
                yield chunk
        finally:
            await aclose(stream)


async def _one(data: bytes) -> AsyncIterator[bytes]:
    yield data
