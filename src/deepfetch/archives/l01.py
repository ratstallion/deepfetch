"""Logical evidence files: the file entries of an L01 (EWF) or Lx01 (EWF2).

EnCase writes the collected files end to end as the media of an EWF container,
which `deepfetch.images.ewf` reads, and lists them in a file list: the `ltree` section of
an L01 or section type 0x20 of an Lx01, both UTF-16 text in the last segment. The
text holds categories (`rec`, `perm`, `srce`, `sub`, `entry`). Each is a line of
tab-separated tags and a tree of entries, every entry two lines: `<type>\\t<child
count>`, then its tab-separated values in tag order. The `entry` tree lists the
files below a root named LogicalEntries; `rec` gives the media size.

A file is one extent of the media: `be` holds the extent count, then its offset
and size in hexadecimal. A sparse entry (flag 0x4000000) stores one byte, which
repeats for the file's size, or names in `du` where an identical file's bytes lie.
`scan_l01` streams the text once, so a file list of a million entries (about a
gigabyte) is never held whole. A fetch reads only the file's extent.
"""

from __future__ import annotations

import asyncio
import codecs
import hashlib
import zlib
from typing import AsyncIterator, Iterator

from ..errors import CorruptData, InvalidArchive
from ..images.ewf import Ltree
from ..models import L01Layer, L01Record, Seek
from ..storage.base import ByteSource
from ..times import unix_time
from ..parts import Parts
from ..source import short_read

_FIRST_READ = 64 << 10  # the first file list request: enough for `rec` in one GET
_MOST_READ = 8 << 20  # file list requests double up to this
_OUT = 1 << 20  # most bytes a fill entry yields at once
# EnCase entry flags (`opr`).
_DELETED, _STREAM, _FOLDER, _SPARSE = 0x80, 0x2000, 0x2000000, 0x4000000
_CATEGORIES = frozenset(("rec", "perm", "srce", "sub", "entry"))
_DOT = "·"  # MIDDLE DOT: EnCase names a stream `file·stream`


async def _text(parts: Parts, lt: Ltree, check: bool) -> AsyncIterator[list[str]]:
    """The file list text in batches of whole lines. Requests grow from 64 KiB to
    8 MiB with the next one in flight while a batch is parsed. With `check`, the
    stored MD5 and, in an Lx01, the Adler-32 after the text are compared once
    every byte they cover is read: CorruptData on a mismatch. Text that is not
    valid UTF-16 (EnCase writes unpaired surrogates) keeps the bad bytes as
    backslash escapes."""
    md5 = hashlib.md5() if check and lt.md5 is not None else None
    adler = 1 if check and lt.version == 2 else None
    end = lt.at + (lt.hashed if check else lt.size)
    text_end = lt.at + lt.size
    pos, size = lt.at, _FIRST_READ
    nxt = asyncio.ensure_future(parts.get(pos, min(pos + size, end)))
    decoder = None
    rest, trailer = "", b""
    try:
        while nxt is not None:
            data = await nxt
            if len(data) < min(size, end - pos):
                raise InvalidArchive("the file list is cut short")
            at, pos = pos, pos + len(data)
            size = min(size * 2, _MOST_READ)
            nxt = asyncio.ensure_future(parts.get(pos, min(pos + size, end))) if pos < end else None
            if md5 is not None:
                md5.update(data)
            if adler is not None:
                trailer += data[max(0, text_end - at) : max(0, text_end + 4 - at)]
            data = data[: max(0, text_end - at)]  # drop what follows the text
            if adler is not None:
                adler = zlib.adler32(data, adler)
            if decoder is None:
                encoding = "utf-16-le"
                if lt.version == 2 and data[:2] in (b"\xff\xfe", b"\xfe\xff"):
                    encoding = "utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be"
                    data = data[2:]
                decoder = codecs.getincrementaldecoder(encoding)("backslashreplace")
            lines = (rest + decoder.decode(data, final=nxt is None)).split("\n")
            rest = lines.pop()
            yield lines
        if rest:
            yield [rest]
    finally:
        if nxt is not None:
            nxt.cancel()
            await asyncio.gather(nxt, return_exceptions=True)
    if md5 is not None and md5.digest() != lt.md5:
        raise CorruptData("the file list does not match its stored MD5")
    if adler is not None and (len(trailer) != 4 or int.from_bytes(trailer, "little") != adler):
        raise CorruptData("the file list does not match its Adler-32")


class _Level:
    """One open directory of the entry tree: entries still to come, the path its
    children start with (None at the root, which no path names), its own name,
    and the names of its children so far, to find the file a stream belongs to."""

    __slots__ = ("left", "path", "name", "names")

    def __init__(self, left: int, path: str | None, name: str):
        self.left, self.path, self.name, self.names = left, path, name, set()


class _Parser:
    """A state machine over the file list's lines. `feed` returns the records of
    the `entry` category when `entries` is set; `rec` holds the `rec` values once
    read. `media` (the media size) bounds every extent."""

    def __init__(self, entries: bool, media: int = 0):
        self.entries, self.media = entries, media
        self.rec: dict[str, str] | None = None
        self._state, self._categories, self._category = "count", 0, ""
        self.seen: set[str] = set()  # the categories read
        self._tags: dict[str, int] = {}
        self._levels: list[_Level] = []
        self._children, self._ordinal = 0, 0

    @property
    def done(self) -> bool:
        """Whether every category is read. The empty line after the last one may be missing."""
        return self._state == "done" or self._state == "blank" and not self._categories

    def feed(self, lines: list[str]) -> list[L01Record]:
        out = []
        for line in lines:
            line = line.rstrip("\r")
            state = self._state
            if state == "entry":
                self._entry(line, out)
            elif state == "head":
                self._head(line)
            elif state == "count":
                self._categories = _int(line, "category count")
                self._state = "name" if self._categories else "done"
            elif state == "name":
                if line not in _CATEGORIES or line in self.seen:
                    raise InvalidArchive(f"file list category {line[:40]!r} is unknown or repeated")
                self.seen.add(line)
                self._category, self._state = line, "tags" if line == "rec" else "roots"
            elif state == "blank":
                # One empty line ends a category. Text after the last one is ignored, as libewf does.
                if line:
                    raise InvalidArchive(f"file list category {self._category!r} ends in {line[:40]!r}, "
                                         "not an empty line")
                self._state = "name" if self._categories else "done"
            elif state == "roots":
                parts = line.split("\t")
                if len(parts) != 2:
                    raise InvalidArchive(f"file list category header {line[:40]!r} is not two values")
                self._levels = [_Level(_int(parts[1], "root count"), None, "")]
                self._state = "tags"
            elif state == "tags":
                self._tags = {t: k for k, t in enumerate(line.split("\t"))}
                if self._category == "rec":
                    self._state = "rec"
                else:
                    self._close()
            elif state == "rec":
                self.rec = dict(zip(self._tags, line.split("\t")))
                self._end_category()
            elif state == "done":
                break
        return out

    def _head(self, line: str) -> None:
        parts = line.split("\t")
        if len(parts) != 2:
            raise InvalidArchive(f"file list entry header {line[:40]!r} is not a type and a child count")
        self._children, self._state = _int(parts[1], "child count"), "entry"

    def _entry(self, line: str, out: list) -> None:
        level = self._levels[-1]
        level.left -= 1
        children, self._state = self._children, "head"
        path, name = None, ""
        if self._category == "entry" and self.entries:
            self._ordinal += 1
            path, name = self._file(line.split("\t"), level, out, children)
        if children:
            self._levels.append(_Level(children, path if level.path is not None else "", name))
        self._close()

    def _close(self) -> None:
        """Leave every directory with no entries left; end the category at the root."""
        levels = self._levels
        while levels and levels[-1].left == 0:
            levels.pop()
        if not levels:
            self._end_category()
        else:
            self._state = "head"

    def _end_category(self) -> None:
        self._categories -= 1
        self._state = "blank"

    def _file(self, values: list[str], level: _Level, out: list, children: int) -> tuple[str | None, str]:
        """Add one entry's record; return its path (None for a root) and name. An
        entry with children is a directory whatever its flags say."""
        tags = self._tags

        def get(tag: str) -> str:
            k = tags.get(tag)
            return values[k] if k is not None and k < len(values) else ""

        if level.path is None:
            return None, ""  # a root (LogicalEntries): no record, and no path segment
        id_ = get("mid") or f"#{self._ordinal}"
        name = get("n")
        flags = _int(get("opr") or "0", "flags")
        is_dir = get("p") == "1" or bool(flags & _FOLDER) or children > 0
        path = self._path(level, name or id_, bool(flags & _STREAM) and not is_dir)
        offset = size = 0
        fill = False
        md5 = None
        if not is_dir:
            size = _int(get("ls") or "0", f"size of {path!r}")
            offset, stored = _extent(get("be"), path)
            du = get("du")
            if size == 0:
                offset = 0
            elif flags & _SPARSE and du and not du.startswith("-"):  # libewf reads a negative `du` as unset
                offset = _int(du, f"duplicate data offset of {path!r}")
            elif flags & _SPARSE and stored == 1:
                fill = True
            elif stored != size:
                raise InvalidArchive(f"entry {path!r} of {size} bytes stores {stored}")
            if offset < 0 or offset + (1 if fill else size) > self.media:
                raise InvalidArchive(f"entry {path!r} lies past the media's {self.media} bytes")
            md5 = _hash(get("ha"))
        out.append(L01Record(
            kind="dir" if is_dir else "file", id=id_, name=name, offset=offset, size=size, path=path, md5=md5,
            fill=fill, sha1=None if is_dir else _hash(get("sha")), flags=flags, deleted=bool(flags & _DELETED),
            mtime=_time(get("wr")), atime=_time(get("ac")), ctime=_time(get("mo")), btime=_time(get("cr"))))
        return path, name

    @staticmethod
    def _path(level: _Level, name: str, stream: bool) -> str:
        """The entry's path. A stream `file·stream` becomes `<file's path>:stream`,
        with the file found as the longest earlier sibling or the directory itself
        whose name and a middle dot start the entry's name: a real middle dot in a
        name does not split it. With no such file, the first middle dot splits."""
        if stream and _DOT in name:
            best = None
            for k in range(len(name)):
                if name[k] == _DOT and (name[:k] in level.names or name[:k] == level.name):
                    best = k
            if best is None:
                best = name.index(_DOT)
            base = name[:best]
            if base in level.names or base != level.name:
                return f"{level.path}/{base}:{name[best + 1:]}" if level.path else f"{base}:{name[best + 1:]}"
            return f"{level.path}:{name[best + 1:]}"
        level.names.add(name)
        return f"{level.path}/{name}" if level.path else name


def _int(text: str, what: str) -> int:
    """A decimal field: ASCII digits only, as libewf reads them (no sign, space or `_`)."""
    if not (text.isascii() and text.isdigit()):
        raise InvalidArchive(f"file list {what} {text[:40]!r} is not a number")
    return int(text)


_HEX = frozenset("0123456789abcdefABCDEF")


def _extent(be: str, path: str) -> tuple[int, int]:
    """(media offset, stored size) of the one extent `be` lists. A file with more
    extents, or a typed one, raises: no sample of either exists, and libewf reads
    neither."""
    tokens = be.split()
    if tokens == ["0"] or not tokens:
        return 0, 0
    if tokens[0] == "1" and len(tokens) == 3 and all(t and _HEX.issuperset(t) for t in tokens[1:]):
        return int(tokens[1], 16), int(tokens[2], 16)
    raise InvalidArchive(f"entry {path!r} has extents deepfetch does not read: {be[:80]!r}")


def _hash(text: str) -> str | None:
    """A hex hash value in lower case, or None for an empty or all-zero one."""
    text = text.strip().lower()
    return text if text.strip("0") and all(c in "0123456789abcdef" for c in text) else None


def _time(text: str) -> str | None:
    """POSIX seconds; libewf reads 0, like an empty value, as no time."""
    return unix_time(int(text)) if text.isascii() and text.isdigit() and int(text) else None


async def media_size(parts: Parts, lt: Ltree) -> int:
    """The media size the file list's `rec` category gives (`tb`). Reads the text
    up to `rec`, which EnCase writes first: usually one request of 64 KiB."""
    parser = _Parser(entries=False)
    texts = _text(parts, lt, check=False)
    try:
        async for lines in texts:
            parser.feed(lines)
            if parser.rec is not None:
                break
    finally:
        await texts.aclose()
    tb = (parser.rec or {}).get("tb", "")
    if not (tb.isascii() and tb.isdigit()):
        raise InvalidArchive(f"the file list gives no media size: tb {tb[:40]!r}")
    return int(tb)


async def scan_l01(parts: Parts, lt: Ltree, media: int) -> AsyncIterator[L01Record]:
    """Every file and directory entry of the file list, in its order, which lists
    a directory before its contents. The stored MD5 of the text is checked when
    the last line is read, before the iterator ends."""
    parser = _Parser(entries=True, media=media)
    async for lines in _text(parts, lt, check=True):
        for record in parser.feed(lines):
            yield record
    if not parser.done:
        raise InvalidArchive("the file list ends inside a category")
    if "entry" not in parser.seen:
        raise InvalidArchive("the file list has no entry category")


class L01Container:
    """A mounted logical evidence file on its media (ADR 0007). Mounting reads nothing."""

    def __init__(self, parent: ByteSource):
        self._parent = parent

    def open(self, layer: L01Layer) -> L01Source:
        """A ByteSource over one entry's bytes. No I/O until the first read."""
        return L01Source(self._parent, layer)

    def open_stored(self, layer: L01Layer) -> L01Source:
        """The same as `open`: the media stores the bytes as they are."""
        return self.open(layer)


class L01Source:
    """The bytes of one entry (storage.base.ByteSource): its extent of the media,
    or for a fill entry one byte repeated. A read of the whole entry checks the
    MD5 the file list stored (CorruptData)."""

    def __init__(self, parent: ByteSource, layer: L01Layer):
        self._parent, self._layer = parent, layer
        self.size = layer.size
        self.seekable = True

    async def read(self, start: int, end: int, *, seek: Seek | None = None,
                   discard_limit: int | None = None) -> AsyncIterator[bytes]:
        """Yield the bytes in [start, min(end, size)). The hints do nothing."""
        if start < 0:
            raise ValueError(f"read start {start} is negative")
        layer = self._layer
        end = min(end, layer.size)
        start = min(start, end)
        md5 = hashlib.md5() if layer.md5 is not None and start == 0 and end == layer.size else None
        lo, hi = (layer.offset, layer.offset + (1 if layer.size else 0)) if layer.fill else (
            layer.offset + start, layer.offset + end)
        got, pieces = 0, _fill(start, end) if layer.fill else None
        stream = self._parent.read(lo, hi)
        try:
            async for chunk in stream:
                got += len(chunk)
                for piece in (pieces(chunk) if pieces is not None else (chunk,)):
                    if md5 is not None:
                        md5.update(piece)
                    yield piece
        finally:
            await stream.aclose()
        if got < hi - lo:
            raise short_read(self._parent, lo, hi, got, f"entry {layer.name!r}")
        if md5 is not None and md5.hexdigest() != layer.md5:
            raise CorruptData(f"entry {layer.name!r} does not match its stored MD5")


def _fill(start: int, end: int):
    """For a fill entry: the pieces of [start, end) made of the one stored byte."""

    def pieces(byte: bytes) -> Iterator[bytes]:
        for at in range(start, end, _OUT):
            yield byte[:1] * (min(end, at + _OUT) - at)

    return pieces
