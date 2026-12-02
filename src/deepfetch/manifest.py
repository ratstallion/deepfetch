"""Manifest JSON Lines writer and reader.

Line 1 is the canonical ManifestHeader, each later line one canonical record of
the header's container_type.
Both directions stream: the writer flushes about 1 MiB at a time and the reader
holds at most one input chunk plus one partial line.
"""

from __future__ import annotations

import inspect
import zlib
from typing import AsyncIterable, AsyncIterator, BinaryIO, Iterable, Iterator

from .errors import InvalidManifest
from .models import ManifestHeader, Record, canonical, decode_header, decode_record
from .storage.base import UploadSink

FLUSH_SIZE = 1 << 20
# A Member name is at most 65,535 bytes, so a real line stays far below this.
MAX_LINE = 4 << 20
_GZIP_MAGIC = b"\x1f\x8b"


class _Encoder:
    """Turns records into output pieces of about FLUSH_SIZE bytes, gzipped or not."""

    def __init__(self, header: ManifestHeader, gzip: bool) -> None:
        self._gz = zlib.compressobj(wbits=31) if gzip else None
        self._buf = bytearray(canonical(header))
        self._buf += b"\n"
        self.count = 0

    def add(self, record: Record) -> bytes | None:
        self._buf += canonical(record)
        self._buf += b"\n"
        self.count += 1
        if len(self._buf) >= FLUSH_SIZE:
            return self._take()
        return None

    def _take(self) -> bytes | None:
        data = bytes(self._buf)
        self._buf.clear()
        if self._gz is not None:
            data = self._gz.compress(data)
        return data or None

    def finish(self) -> bytes:
        data = self._take() or b""
        if self._gz is not None:
            data += self._gz.flush()
        return data


def _is_upload_sink(out: object) -> bool:
    return all(inspect.iscoroutinefunction(getattr(out, name, None)) for name in ("write", "close", "abort"))


async def write_manifest(
    header: ManifestHeader,
    records: AsyncIterable[Record] | Iterable[Record],
    out: BinaryIO | UploadSink,
    *,
    gzip: bool = False,
) -> int:
    """Write a Manifest and return the record count.

    An UploadSink is closed on success and aborted on any exception, including
    cancellation, so a partial Manifest never becomes visible. A file object is
    left open.
    """
    sink = _is_upload_sink(out)

    async def put(data: bytes | None) -> None:
        if data:
            if sink:
                await out.write(data)
            else:
                out.write(data)

    enc = _Encoder(header, gzip)
    try:
        if hasattr(records, "__aiter__"):
            async for record in records:
                await put(enc.add(record))
        else:
            for record in records:
                await put(enc.add(record))
        await put(enc.finish())
    except BaseException:
        if sink:
            await out.abort()
        raise
    if sink:
        await out.close()
    return enc.count


def write_manifest_sync(
    header: ManifestHeader, records: Iterable[Record], out: BinaryIO, *, gzip: bool = False
) -> int:
    """Write a Manifest to a binary file object and return the record count."""
    enc = _Encoder(header, gzip)
    for record in records:
        data = enc.add(record)
        if data:
            out.write(data)
    out.write(enc.finish())
    return enc.count


class _Lines:
    """Splits a byte stream into lines, un-gzipping it when it starts with 1f 8b."""

    def __init__(self) -> None:
        self._head = b""  # bytes held until the gzip check can run
        self._mode: str | None = None  # "plain" or "gzip" once known
        self._gz = None
        self._pending = bytearray()

    def feed(self, chunk: bytes) -> Iterator[bytes]:
        """Lines completed by this chunk, yielded as each decompressed piece arrives,
        so a gzip chunk that expands a lot never sits in memory all at once."""
        if self._mode is None:
            self._head += chunk
            if len(self._head) < 2:
                return
            chunk, self._head = self._head, b""
            self._mode = "gzip" if chunk[:2] == _GZIP_MAGIC else "plain"
        lines: list[bytes] = []
        if self._mode == "gzip":
            try:
                for data in self._gunzip(chunk):
                    self._split(data, lines)
                    yield from lines
                    lines.clear()
            except zlib.error as e:
                raise InvalidManifest(f"gzip Manifest does not decompress: {e}") from None
        else:
            self._split(chunk, lines)
            yield from lines

    def _gunzip(self, chunk: bytes) -> Iterator[bytes]:
        # Output per call is capped so one compressed chunk never expands unbounded.
        while chunk:
            if self._gz is None:
                self._gz = zlib.decompressobj(wbits=31)
            out = self._gz.decompress(chunk, FLUSH_SIZE)
            if out:
                yield out
            if self._gz.eof:
                chunk = self._gz.unused_data  # a concatenated gzip member follows
                self._gz = None
            else:
                chunk = self._gz.unconsumed_tail
        while self._gz is not None and not self._gz.eof:
            out = self._gz.decompress(b"", FLUSH_SIZE)
            if not out:
                break
            yield out

    def _split(self, data: bytes, lines: list[bytes]) -> None:
        if b"\n" not in data:
            self._pending += data
            if len(self._pending) > MAX_LINE:
                raise InvalidManifest(f"Manifest line longer than {MAX_LINE} bytes")
            return
        parts = data.split(b"\n")
        if self._pending:
            self._pending += parts[0]
            parts[0] = bytes(self._pending)
        self._pending = bytearray(parts.pop())
        lines.extend(parts)
        if len(self._pending) > MAX_LINE:
            raise InvalidManifest(f"Manifest line longer than {MAX_LINE} bytes")

    def end(self) -> list[bytes]:
        lines: list[bytes] = []
        if self._head:
            self._mode = "plain"
            self._split(self._head, lines)
            self._head = b""
        if self._gz is not None and not self._gz.eof:
            raise InvalidManifest("gzip Manifest is truncated")
        if self._pending:
            lines.append(bytes(self._pending))
            self._pending.clear()
        return lines


def _split_header(lines: Iterator[bytes]) -> tuple[ManifestHeader, Iterator[Record]]:
    for line in lines:
        if line:
            header = decode_header(line)
            kind = header.container_type
            return header, (decode_record(line, kind, header.format_version) for line in lines if line)
    raise InvalidManifest("Manifest is empty: no header line")


def _sync_lines(source: BinaryIO) -> Iterator[bytes]:
    lines = _Lines()
    while chunk := source.read(FLUSH_SIZE):
        yield from lines.feed(chunk)
    yield from lines.end()


def read_manifest_sync(source: BinaryIO) -> tuple[ManifestHeader, Iterator[Record]]:
    """Read the header now and return it with a lazy record iterator."""
    return _split_header(_sync_lines(source))


async def _async_lines(source: BinaryIO | AsyncIterable[bytes]) -> AsyncIterator[bytes]:
    lines = _Lines()
    if hasattr(source, "__aiter__"):
        async for chunk in source:
            for line in lines.feed(chunk):
                yield line
    else:
        while chunk := source.read(FLUSH_SIZE):
            for line in lines.feed(chunk):
                yield line
    for line in lines.end():
        yield line


async def read_manifest(source: BinaryIO | AsyncIterable[bytes]) -> tuple[ManifestHeader, AsyncIterator[Record]]:
    """Read the header now and return it with a lazy async record iterator."""
    lines = _async_lines(source)
    async for line in lines:
        if line:
            header = decode_header(line)
            break
    else:
        raise InvalidManifest("Manifest is empty: no header line")

    async def records() -> AsyncIterator[Record]:
        async for line in lines:
            if line:
                yield decode_record(line, header.container_type, header.format_version)

    return header, records()
