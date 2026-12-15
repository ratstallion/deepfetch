"""The async core: scan an Archive into Manifest records, fetch Members from pointers.

Format-neutral by design (ADR 0007): the client walks a pointer's Layers, and each
format's Container turns the bytes above it into the bytes of one Layer. Mounted
Containers are cached, so a worker reads each Container's metadata once.
"""

from __future__ import annotations

import asyncio
import os
import re
import bisect
import contextlib
import hashlib
import io
import itertools
import weakref
from collections import OrderedDict, deque
from typing import overload, TYPE_CHECKING, AsyncIterator, BinaryIO, Iterable, Mapping, Sequence

import msgspec

from . import __version__
from . import manifest as _manifest
from .codecs.decode import OUTPUT_WINDOW, CheckedDecoder, Decoder, DecoderFactory
from .destination import Destination, OpenFile, destination, write_chunks
from .errors import DeepfetchError, InvalidArchive, InvalidPointer, NotAnArchive, ObjectChanged
from .archives.gzip import MAGIC as GZIP_MAGIC
from .archives.gzip import gzip_record
from .archives.stream import stream_method, stream_record
from .images.vdisk import vdisk_kind
from .models import (
    ApfsLayer,
    ApfsVolumeLayer,
    MANIFEST_FORMAT_VERSION,
    File,
    BdeLayer,
    DmgLayer,
    DmgRecord,
    EwfLayer,
    EwfRecord,
    GzipLayer,
    HfsLayer,
    ImageFacts,
    Layer,
    ManifestHeader,
    MemberPointer,
    Record,
    Seek,
    SevenZipLayer,
    SourceObject,
    SourceSeries,
    StreamLayer,
    TarLayer,
    VdiskLayer,
    VdiskRecord,
    VssLayer,
    ZipLayer,
    make_series,
    pointer_for,
)
from .filesystems.apfs import is_apfs
from .formats import EWF_LOGICAL, EWF_SIGNATURES, SB_OFFSET, SEVENZIP_SIGNATURE, detect_format, other_format
from .formats import is_ext_head as _is_ext_head
from .formats import is_tar as _is_tar
from .formats import mount as _mount
from .source import UNBOUNDED, DecodedSource, HeldPool, HeldSource, aclose, read_all

if TYPE_CHECKING:
    from .images.bde import VolumeKey
from .storage.base import UNPINNED, ByteSource, ObjectReader, ObjectWriter, UploadSink, can_upload
from .archives.tar import scan_tar
from .archives.zip import NotZip, scan_zip
from .parts import BLOCK, WINDOWED, Parts, Window

# The default most bytes one fetch may decode and discard to reach its start
# ("Decide what a read inside compressed bytes may cost").
DISCARD_LIMIT = 64 << 20
WALK_DEPTH = 32  # most Layers a walk enters
PROBE = 2048  # first bytes a walk reads to learn a file's format
PROBE_GROUP = 8192  # most files of one solid block whose probes share one decode
MOUNT_CACHE_BYTES = 512 << 20  # most bytes the caches of mounted Containers hold together
# In a walk, a Container mounted on a compressed Member of at most HELD_MAX decoded
# bytes reads it from memory, decoded once; the client keeps up to HELD_BYTES of such
# Members, loads in flight included.
HELD_MAX, HELD_BYTES = 64 << 20, 256 << 20


class _Default:
    """The default of a per-call argument whose value the Client holds."""

    def __repr__(self) -> str:
        return "DEFAULT"


DEFAULT = _Default()


class Scan:
    """One Archive's Manifest as it streams: `header` now, records as you iterate.
    A scan and a Manifest read both give one.

    Iterate once: a second iteration raises RuntimeError. Records come out in the
    Archive's own order.
    """

    def __init__(self, header: ManifestHeader, records: AsyncIterator[Record]) -> None:
        self.header = header
        self._records = records
        self._iterated = False

    def __aiter__(self) -> AsyncIterator[Record]:
        if self._iterated:
            raise RuntimeError("a Scan iterates once; scan again, or write a Manifest and read it back")
        self._iterated = True
        return self._records

    async def __aenter__(self) -> Scan:
        return self

    async def __aexit__(self, *exc) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Stop the scan: cancels reads still in flight and aborts a checkpoint index
        upload. Call it, or use `async with`, when you stop iterating before the end."""
        await self._records.aclose()

    def pointer(self, record: Record) -> MemberPointer:
        return pointer_for(self.header, record)


class Client:
    """Scans Archives and fetches Members through one ObjectReader.

    With no reader, an ObstoreReader is built from the AWS_* environment variables,
    and `store_kwargs` go to each per-bucket S3Store, for example `endpoint=`,
    `access_key_id=`, `secret_access_key=` and `client_options={"allow_http": True}`
    for MinIO. The writer defaults to the reader when the reader can also upload.
    `discard_limit` is the default for every fetch and stream (see `fetch`).
    `decoders` maps compression method codes to decoder factories and overrides
    the built-ins (ADR 0006). `walk_block` is the block a walk reads where its
    probes lie close together: 256 KiB suits storage on your network, where
    bandwidth is the limit, and 1 MiB suits cloud S3, where each GET's latency is
    (ADR 0026). A walk keeps 64 such blocks.
    """

    def __init__(
        self,
        reader: ObjectReader | None = None,
        *,
        writer: ObjectWriter | None = None,
        decoders: Mapping[int, DecoderFactory] | None = None,
        mount_cache_size: int = 256,
        discard_limit: int | None = DISCARD_LIMIT,
        walk_block: int = BLOCK,
        **store_kwargs,
    ) -> None:
        if isinstance(walk_block, bool) or not isinstance(walk_block, int) or not 4 << 10 <= walk_block <= 16 << 20:
            raise ValueError("walk_block is a number of bytes from 4 KiB to 16 MiB")
        if reader is None:
            from .storage.obstore import ObstoreReader

            reader = ObstoreReader(**store_kwargs)
        elif store_kwargs:
            raise TypeError("store keyword arguments apply only when deepfetch builds the reader")
        self.reader = reader
        self.writer = writer if writer is not None else (reader if can_upload(reader) else None)
        self._decoders = dict(decoders or {})
        self.discard_limit = discard_limit
        self.walk_block = walk_block
        # Mounted Containers keyed by (source, Layers above, format), least recently used first.
        self._mounted: OrderedDict[tuple, object] = OrderedDict()
        self._sized: set[tuple] = set()  # keys of mounted Containers with a cache: those with `nbytes`
        # Decoded compressed Members under mounted Containers: shared by mount key, bounded by the pool.
        self._held: weakref.WeakValueDictionary[tuple, HeldSource] = weakref.WeakValueDictionary()
        self._held_pool = HeldPool(HELD_BYTES)
        self._mount_cache_size = mount_cache_size
        self._layouts: dict = {}  # EWF Image layouts from add_layout, by the root they read

    async def __aenter__(self) -> Client:
        return self

    async def __aexit__(self, *exc) -> None:
        await self.close()

    async def close(self) -> None:
        close = getattr(self.reader, "close", None)
        if close is not None:
            result = close()
            if hasattr(result, "__await__"):
                await result
        self._mounted.clear()
        self._sized.clear()
        self._held.clear()
        self._held_pool.clear()
        self._layouts.clear()

    # Scan

    async def scan(
        self,
        bucket: str,
        key: str | Sequence[str],
        *,
        version_id: str | None = None,
        chunk_size: int = 8 << 20,
        concurrency: int = 4,
        checkpoints: str | None = None,
        password: str | bytes | None = None,
        keys: Sequence[VolumeKey] = (),
        deleted: bool = False,
        snapshots: bool = False,
    ) -> Scan:
        """HEAD the Archive, detect its format, and return a Scan of its Members.

        `key` is one object, or the Parts of a split zip or raw Image in order. A key
        ending in `.001` or `.000` (any number of digits) is the first of a split set:
        the following numbers are found next to it, up to the first that is missing. A single key
        whose end record names disk N above 0 is a spanned Archive: deepfetch HEADs
        its Parts `.z01` to `.zN` next to it ("Decide how a caller names an
        Archive's Parts"). `checkpoints` is an `s3://bucket/key` for the seek
        checkpoint index of a tar inside gzip (ADR 0009). `password` decrypts a 7z
        end header packed with 7zAES; the Scan does not keep it. `deleted` also
        lists the deleted files an NTFS or FAT Filesystem still records (ADR 0017).
        `snapshots` lists the Volume Shadow Copy snapshots of an NTFS volume instead
        of its files, as a `vss` Scan, or the snapshots of an APFS volume, as an
        `apfsvol` Scan; scan_member on one lists its files. It raises ValueError when
        the object holds no NTFS or APFS volume at its top. `keys` unlocks
        BitLocker volumes (ADR 0020): every key is tried on every locked volume, and
        neither the Scan nor its pointers keep them. A locked volume with no key that
        fits raises EncryptedMember, or WrongPassword when keys were given.
        """
        self._check_checkpoints(checkpoints)
        discover = isinstance(key, str)
        if discover:
            source = (await self._head(bucket, key, version_id),)
            if version_id is None and _NUMBERED.search(key) and int(_NUMBERED.search(key).group(1)) <= 1:
                source = await self._numbered_parts(source[0])
        else:
            if version_id is not None:
                raise ValueError("version_id pins one object; it does not apply to several Parts")
            if not key:
                raise ValueError("scan needs at least one key")
            source = tuple(await asyncio.gather(*(self._head(bucket, k) for k in key)))
        scan = await self._scan(source, (), Parts(self.reader, source), discover=discover,
                                chunk_size=chunk_size, concurrency=concurrency, checkpoints=checkpoints,
                                password=_password(password), keys=_keys(keys), deleted=deleted,
                                snapshots=snapshots)
        return await _only_snapshots(scan, snapshots)

    async def files(self, bucket: str | File | MemberPointer, key: str | Sequence[str] | None = None, *,
                    nested: bool | str | tuple[str, ...] = False, concurrency: int = 64,
                    version_id: str | None = None, password: str | bytes | None = None,
                    keys: Sequence[VolumeKey] = (), deleted: bool = False, snapshots: bool = False,
                    skipped: list[tuple[str, DeepfetchError]] | None = None) -> AsyncIterator[File]:
        """Every file of an object, across its partitions and volumes, as a File
        ready to queue: path, size, pointer string, metadata. Pass a bucket and a
        key (or the keys of a split archive's parts), or pass one File, pointer
        string or MemberPointer alone to list the files inside it, with paths
        relative to it.

        `nested` is as for `walk`, except that it defaults to False: an archive inside
        the object is listed as a file, and a worker that fetches it can list it in
        turn. `concurrency`, `version_id`, `password`, `keys`, `deleted` and
        `snapshots` are as for `walk`. A container that cannot be entered raises
        once the listing ends, unless the caller passes a list as `skipped` to
        collect (path, error) pairs. A file that is not an archive raises
        NotAnArchive when listed alone."""
        if key is None:
            if not isinstance(bucket, (File, MemberPointer)) and not (
                    isinstance(bucket, str) and bucket.startswith("dfp1.")):
                raise TypeError("files() takes a bucket and a key, or one pointer (a File, a dfp1. string or a "
                                f"MemberPointer), not {bucket!r} alone")
            bucket = as_pointer(bucket)
        errors = [] if skipped is None else skipped
        records = self._discover(bucket, key, nested=nested, concurrency=concurrency, version_id=version_id,
                                 password=password, keys=keys, deleted=deleted, snapshots=snapshots, skipped=errors)
        async with contextlib.aclosing(records):
            async for path, record, pointer, expanded in records:
                if record.kind == "file":
                    meta = record.meta() if hasattr(record, "meta") else {}
                    yield File(path, record.size, str(pointer), expanded, meta)
        if skipped is None and errors:
            path, error = errors[0]
            error.add_note(f"Listing incomplete at {path!r} ({len(errors)} skipped)")
            raise error

    async def walk(self, bucket: str, key: str | Sequence[str], *, nested: bool | str | tuple[str, ...] = True,
                   concurrency: int = 64, version_id: str | None = None,
                   password: str | bytes | None = None, keys: Sequence[VolumeKey] = (),
                   deleted: bool = False, snapshots: bool = False,
                   skipped: list[tuple[str, DeepfetchError]] | None = None,
                   ) -> AsyncIterator[tuple[str, Record, MemberPointer]]:
        """Every record of an object and of what it holds, as (path, record, pointer).
        The path joins each level's record path with `/`, such as
        `partition2/Users/a/b.zip/c.txt`. A record that holds more comes before the
        records inside it.

        Partitions are always scanned. With `nested=False`, files are listed without
        looking inside them. Pass a suffix or tuple of suffixes, for example
        `nested=(".zip", ".tar.gz")`, to probe only matching files, case insensitively.
        With the default `nested=True`, each file whose first 2 KiB name
        a format deepfetch reads is scanned too, up to `concurrency` probes at a
        time. Probes of files close together share block reads of the client's
        `walk_block`, with four blocks read ahead, so a phone extraction of
        300,000 small files costs tens of thousands of GETs, not one per file.
        The walk keeps up to 64 blocks and frees them when it ends (ADR 0026). A file that turns out not to be an Archive, or that
        deepfetch cannot open (encrypted with no password, an unsupported method,
        corrupt), is yielded as a file and not entered. Nesting stops at WALK_DEPTH
        Layers, so a zip that contains itself ends. With `snapshots`, each NTFS
        volume's Volume Shadow Copy snapshots follow its files, each followed by its
        own files, at the path `@GMT-YYYY.MM.DD-HH.MM.SS` beside the volume's files.
        An APFS volume's snapshots follow the same way, at `@` and the snapshot name.
        A BitLocker volume that `keys` does not unlock is listed and not entered.

        Pass a list as `skipped` to learn what was listed and not entered: walk
        appends (path, error) for each partition or volume, and each file whose first
        bytes name a format, whose scan raised. Examples: a partition with no
        Filesystem deepfetch reads (NotAnArchive), an encrypted volume
        (EncryptedMember), a file that starts like an NTFS volume and does not mount
        (InvalidArchive). A file whose own bytes cannot be read, such as an encrypted
        zip Member with no password, is listed and not reported: its record's
        `encrypted` says so, and its fetch raises.

        A bare compressed stream stores no name, so inside another file it is walked
        at that file's path plus its name without the suffix (`a.txt.gz/a.txt`). As
        the object itself, its path is empty."""
        entries = self._discover(bucket, key, nested=nested, concurrency=concurrency, version_id=version_id,
                                 password=password, keys=keys, deleted=deleted, snapshots=snapshots, skipped=skipped)
        async with contextlib.aclosing(entries):
            async for path, record, pointer, _ in entries:
                yield path, record, pointer

    async def _discover(self, bucket, key, *, nested, concurrency=64, version_id=None, password=None,
                        keys=(), deleted=False, snapshots=False, skipped=None):
        if isinstance(nested, str):
            nested = (nested,)
        if isinstance(nested, tuple):
            nested = tuple(s.lower() for s in nested)
        keys = _keys(keys)
        if key is None:
            if version_id is not None:
                raise ValueError("a member pointer already identifies its source version")
            scan = await self.scan_member(bucket, password=password, keys=keys, deleted=deleted)
        else:
            scan = await self.scan(bucket, key, version_id=version_id, password=password, keys=keys, deleted=deleted)
        window = Window(self.walk_block)
        try:
            async with contextlib.aclosing(self._walk(scan, "", nested, max(1, concurrency), password, keys, deleted,
                                                      snapshots, skipped, window)) as items:
                async for item in items:
                    yield item
        finally:
            window.close()  # a task the walk started may keep its context, and so the Window, alive

    async def _walk(self, scan: Scan, base: str, nested: bool | tuple[str, ...], concurrency: int, password, keys: tuple,
                    deleted: bool, snapshots: bool, skipped: list | None, window: Window,
                    ) -> AsyncIterator[tuple[str, Record, MemberPointer, bool]]:
        def probed(record: Record, pointer: MemberPointer, name: str) -> str | None:
            """The name of a file the walk probes, or None for a record it does not."""
            if len(pointer.layers) >= WALK_DEPTH or record.kind != "file" or not nested or record.size == 0:
                return None
            if not name and pointer.source:
                name = _decoded_name(pointer.source[0].key)
            if isinstance(nested, tuple) and not name.lower().endswith(nested):
                return None
            return name

        async def inside(record: Record, pointer: MemberPointer, name: str,
                         heads: asyncio.Future | None = None) -> Scan | DeepfetchError | None:
            if len(pointer.layers) >= WALK_DEPTH:
                return None
            # Its own task: the probe and scan below share the walk's blocks with its other probes.
            WINDOWED.set(window)
            if record.kind == "file":
                name = probed(record, pointer, name)
                if name is None:
                    return None
                if heads is not None:
                    head = (await heads).get(id(pointer))
                    if head is None:
                        return None
                else:
                    try:
                        head = await self.fetch(pointer, first=PROBE, password=password, keys=keys)
                    except ObjectChanged:
                        raise
                    except DeepfetchError:  # a file whose bytes cannot be read is listed as a file, not reported
                        return None
                # A UDIF DMG is known by its trailer only: a file named .dmg is scanned to find it.
                if detect_format(head) is None and not name.lower().endswith(".dmg"):
                    return None
            elif record.kind != "container":
                return None
            try:
                return await _primed(await self.scan_member(pointer, password=password, keys=keys, deleted=deleted))
            except ObjectChanged:
                raise
            except DeepfetchError as e:  # NotAnArchive on a file: its first bytes only looked like an Archive
                return None if isinstance(e, NotAnArchive) and record.kind == "file" else e

        pending: deque[tuple[str, Record, MemberPointer, asyncio.Future]] = deque()
        # Files of one solid block, whose probes wait for one decode of the block.
        group: list[MemberPointer] = []
        group_block: str | None = None
        group_heads: asyncio.Future | None = None
        decodes: set[asyncio.Task] = set()
        decoding = asyncio.Semaphore(concurrency)  # block decodes at a time, like single probes

        async def heads_of(pointers: list[MemberPointer]) -> dict[int, bytes]:
            async with decoding:
                return await self._heads(pointers, password, keys)

        def flush() -> None:
            nonlocal group, group_block, group_heads
            if group:
                task = asyncio.ensure_future(heads_of(group))
                decodes.add(task)
                task.add_done_callback(_settle(group_heads, decodes))
            group, group_block, group_heads = [], None, None

        try:
            async with scan:
                async for record in scan:
                    pointer = scan.pointer(record)
                    name = record.path or (_decoded_name(base) if base else "")
                    if not name and isinstance(pointer.layers[-1], (GzipLayer, StreamLayer)):
                        # A queued pointer has no walk path. Rebuild the stream name from its parent.
                        depth = 1
                        for layer in reversed(pointer.layers[:-1]):
                            if isinstance(layer, (GzipLayer, StreamLayer)):
                                depth += 1
                                continue
                            name = getattr(layer, "name", "")
                            for _ in range(depth):
                                name = _decoded_name(name)
                            break
                    path = f"{base}/{name}" if base and name else base or name
                    if not nested and record.kind != "container" and not pending:
                        yield path, record, pointer, False
                        continue
                    heads = None
                    block = (pointer.block if isinstance(pointer.layers[-1], (TarLayer, SevenZipLayer))
                             and probed(record, pointer, name) is not None else None)
                    if block != group_block or len(group) >= PROBE_GROUP:
                        flush()
                    if block is not None:
                        if group_heads is None:
                            group_block, group_heads = block, asyncio.get_running_loop().create_future()
                        group.append(pointer)
                        heads = group_heads
                    pending.append((path, record, pointer, asyncio.ensure_future(inside(record, pointer, name, heads))))
                    # The open group's probes, last in `pending`, cannot finish before it closes:
                    # it grows past `concurrency`, and the probes before it drain.
                    while len(pending) >= concurrency and len(pending) > len(group):
                        async with contextlib.aclosing(self._walk_one(pending.popleft(), nested, concurrency,
                                                                      password, keys, deleted, snapshots, skipped, window)) as items:
                            async for item in items:
                                yield item
            flush()
            while pending:
                async with contextlib.aclosing(self._walk_one(pending.popleft(), nested, concurrency,
                                                              password, keys, deleted, snapshots, skipped, window)) as items:
                    async for item in items:
                        yield item
            if snapshots and _has_snapshots(scan.header):
                try:  # a volume whose snapshots cannot be read keeps its files listed, as in inside()
                    snaps = await _primed(await self._snapshot_scan(scan.header, password, keys))
                except ObjectChanged:
                    raise
                except DeepfetchError as e:
                    snaps = None
                    if skipped is not None:
                        skipped.append((f"{base}/@" if base else "@", e))
                if snaps is not None:
                    async with contextlib.aclosing(self._walk(snaps, base, nested, concurrency, password, keys,
                                                              deleted, snapshots, skipped, window)) as items:
                        async for item in items:
                            yield item
        finally:
            tasks = [task for *_, task in pending] + list(decodes)
            if group_heads is not None:
                group_heads.cancel()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _heads(self, pointers: list[MemberPointer], password, keys: tuple) -> dict[int, bytes]:
        """The first PROBE bytes of each file of one solid block, by id of its pointer,
        from one decode of the block as fetch_many runs it. A file whose bytes fail,
        or a decode that fails, leaves files out: they are listed and not entered."""
        from .batch import Batch, fetch_many, plan

        heads: dict[int, bytes] = {}
        for batch in plan(pointers):
            if not isinstance(batch, Batch):
                continue
            try:
                async with contextlib.aclosing(fetch_many(self, batch, stream_at=PROBE,
                                                          **self._batch_options(DEFAULT, password, keys))) as results:
                    async for given, result in results:
                        if isinstance(result, bytes):
                            heads[id(given)] = result[:PROBE]
                        elif not isinstance(result, DeepfetchError):
                            head = b""
                            async with contextlib.aclosing(result) as chunks:
                                async for chunk in chunks:
                                    head += chunk
                                    if len(head) >= PROBE:
                                        break
                            heads[id(given)] = head[:PROBE]
            except ObjectChanged:
                raise
            except DeepfetchError:
                pass
        return heads

    async def _walk_one(self, item, nested: bool | tuple[str, ...], concurrency: int, password, keys: tuple, deleted: bool,
                        snapshots: bool, skipped: list | None, window: Window):
        path, record, pointer, task = item
        inner = await task
        yield path, record, pointer, isinstance(inner, Scan)
        if isinstance(inner, DeepfetchError):
            if skipped is not None:
                skipped.append((path, inner))
        elif inner is not None:
            async with contextlib.aclosing(self._walk(inner, path, nested, concurrency, password, keys, deleted,
                                                      snapshots, skipped, window)) as subs:
                async for sub in subs:
                    yield sub

    async def scan_member(self, pointer: MemberPointer | str, *, chunk_size: int = 8 << 20, concurrency: int = 4,
                          checkpoints: str | None = None, password: str | bytes | None = None,
                          keys: Sequence[VolumeKey] = (), deleted: bool = False, snapshots: bool = False) -> Scan:
        """Scan the Archive that a Member holds ("Decide how a caller scans inside a
        Member"). The Scan's records point through the Member's Layers. `password`
        decrypts every encrypted Layer on the way; fetches of the records need it too.
        `keys`, `deleted` and `snapshots` are as for `scan`."""
        pointer = as_pointer(pointer)
        self._check_checkpoints(checkpoints)
        password, keys = _password(password), _keys(keys)
        parent = self._opened(_root(pointer), pointer.layers, password=password, keys=keys)
        if checkpoints is None:
            parent = self._hold(_root(pointer), pointer.layers, parent, password, keys)
        scan = await self._scan(pointer.source, pointer.layers, parent, discover=False, series=pointer.series,
                                chunk_size=chunk_size, concurrency=concurrency, checkpoints=checkpoints,
                                password=password, keys=keys, deleted=deleted, snapshots=snapshots)
        return await _only_snapshots(scan, snapshots)

    async def _snapshot_scan(self, header: ManifestHeader, password, keys: tuple) -> Scan:
        """The Scan of the snapshots of the volume that a Scan header names: `vss` for
        NTFS, `apfsvol` for an APFS volume."""
        root = header.series if header.series is not None else header.source
        password = _password(password)
        parent = (self._opened(root, header.prefix, password=password, keys=keys) if header.prefix
                  else self._parts(root))
        if header.container_type == "apfs":
            volume = self._apfs_volume(root, header.prefix, parent, password, keys)
            return Scan(msgspec.structs.replace(header, container_type="apfsvol", prefix=header.prefix[:-1]),
                        volume.snapshots())
        from .images.vss import scan_vss

        return Scan(msgspec.structs.replace(header, container_type="vss"), scan_vss(parent))

    def _check_checkpoints(self, checkpoints: str | None) -> None:
        """Raise now, not at the first record, when `checkpoints=` cannot be honored."""
        if checkpoints is None:
            return
        parse_s3_url(checkpoints)
        if self.writer is None:
            raise TypeError("this reader cannot upload a checkpoint index; pass writer= to Client")
        from .codecs import checkpoint

        if checkpoint.libz() is None:
            raise ValueError("building seek checkpoints needs a zlib library: the system libz on Linux and macOS, "
                             "zlib1.dll from python.org Python 3.12 or later on Windows, or a path in "
                             f"{checkpoint.ENV}; none of {checkpoint.candidates()} loads")

    async def _head(self, bucket: str, key: str, version_id: str | None = None) -> SourceObject:
        info = await self.reader.head(bucket, key, version_id)
        return SourceObject(bucket=bucket, key=key, etag=info.etag, version_id=info.version_id, size=info.size)

    async def _spanned_parts(self, last: SourceObject, disk: int) -> tuple[SourceObject, ...]:
        """The Parts of a spanned Archive whose end record, in `last`, is on `disk`."""
        if not last.key.lower().endswith(".zip"):
            raise InvalidArchive(
                f"s3://{last.bucket}/{last.key} is the last of {disk + 1} Parts but does not end in .zip; "
                "pass every Part to scan() in order")
        stem = last.key[:-4]
        names = [f"{stem}.z{n:02d}" for n in range(1, disk + 1)]
        limit = asyncio.Semaphore(16)  # a hostile disk number must not open thousands of requests at once

        async def head(k: str) -> SourceObject:
            async with limit:
                return await self._head(last.bucket, k)

        heads = await asyncio.gather(*(head(k) for k in names))
        return (*heads, last)

    async def _scan(self, source: tuple[SourceObject, ...], prefix: tuple[Layer, ...], parent: ByteSource, *,
                    discover: bool, chunk_size: int, concurrency: int, checkpoints: str | None,
                    series: SourceSeries | None = None, password: bytes | None = None, keys: tuple = (),
                    deleted: bool = False, snapshots: bool = False) -> Scan:
        """Detect the format of `parent` and scan it: zip by its end record, then by
        the first bytes 7z, gzip, tar, EWF, a virtual disk, a sparse image, NTFS,
        FAT, a partition table, HFS+ and ext, then a UDIF by its trailer.
        NotAnArchive when none matches."""
        if chunk_size < 1 or concurrency < 1:
            raise ValueError("chunk_size and concurrency must be at least 1")

        def header(container_type: str, src=source, layers=prefix, **facts) -> ManifestHeader:
            # Many objects that follow one naming rule are written as a series (ADR 0010).
            ser = series if series is not None else make_series(src)
            return ManifestHeader(format_version=MANIFEST_FORMAT_VERSION,
                                  container_type=container_type, source=() if ser is not None else src,
                                  series=ser, prefix=layers, generator=f"deepfetch {__version__}", **facts)

        async def find_parts(disk: int) -> tuple[SourceObject, ...]:
            return await self._spanned_parts(source[-1], disk)

        if prefix and isinstance(prefix[-1], ApfsVolumeLayer):
            # A volume Layer's bytes are its container's, so there is no format to detect:
            # list the volume's files, or its snapshots.
            volume = self._apfs_volume(series or make_series(source) or source, prefix, parent, password, keys)
            if snapshots:
                if prefix[-1].snapshot:
                    raise ValueError("snapshots=True: this volume is already a snapshot")
                return Scan(header("apfsvol", layers=prefix[:-1]), volume.snapshots())
            return Scan(header("apfs"), volume.scan(chunk_size=chunk_size, concurrency=concurrency))

        head = None
        zip_error: Exception | None = None
        ewf_key = not prefix and len(source) == 1 and source[0].key.lower().endswith((".e01", ".ex01", ".l01", ".lx01"))
        if prefix and not parent.seekable:
            # Each read of a compressed parent decodes from the start, so the cheap head
            # check runs before a zip scan that would decode the whole Member for its tail.
            # 2 KiB covers an ext superblock too (review 08), which lies past the 512-byte head.
            # The zip probe runs only for a head that starts like a zip or an executable
            # (a self-extracting zip), so a compressed file that is no Archive decodes once.
            ahead = await read_all(parent, 0, 2048)
            head, sb_ahead = ahead[:512], ahead[SB_OFFSET:SB_OFFSET + 1024]
            ext_ahead = _is_ext_head(ahead)
            no_zip = head[:2] not in (b"PK", b"MZ")
        else:
            ext_ahead = no_zip = False
            sb_ahead = None
        try:
            if ewf_key or no_zip or head is not None and (other_format(head) or ext_ahead):
                raise NotZip("the first bytes name another format")
            facts, records = await scan_zip(
                self.reader, source, find_parts=find_parts if discover else None,
                parent=parent if prefix else None, chunk_size=chunk_size, concurrency=concurrency)
        except Exception as e:
            # An end record signature can sit inside a tar or gzip by chance, or be the
            # last Member's. Any zip failure falls through to the other formats.
            zip_error = e
        else:
            # A tar or gzip whose last Member is a zip ends in that zip's end record, so
            # a zip found behind leading bytes is checked against the other formats.
            if facts.delta:
                head = facts.head or await read_all(parent, 0, 512)
            # A zip stored in an ext or HFS+ Filesystem starts on a block boundary past its header.
            in_fs = facts.delta >= 2048 and facts.delta % 1024 == 0 and await _is_ext_or_hfs_at(parent)
            if not facts.delta or not (other_format(head) or in_fs):
                return Scan(header("zip", src=facts.source, member_count=facts.member_count, zip64=facts.zip64,
                                   comment=facts.comment), records)
            await records.aclose()

        if head is None:
            head = await read_all(parent, 0, 512)
        root = series if series is not None else (make_series(source) or source)  # what a pointer's fetch reads
        if is_apfs(head):
            # An APFS container starts with a checksum, which can look like any magic
            # below; its own magic at byte 32 decides first.
            return await self._scan_media(root, parent, head, prefix, chunk_size, header, sb_ahead, concurrency,
                                          deleted, snapshots, keys, password)
        if head[:6] == SEVENZIP_SIGNATURE:
            from .archives.sevenzip import read_header, records as sevenzip_records

            sz = await read_header(parent, password)
            return Scan(header("7z", member_count=sz.member_count), _each(sevenzip_records(sz)))
        if head[:2] == GZIP_MAGIC:
            gz_layer = GzipLayer()
            decoded = self._container_on(root, prefix, gz_layer, parent, password, keys).open(gz_layer)
            if _is_tar(await read_all(decoded, 0, 512)):
                records = self._tar_records(decoded, chunk_size, checkpoints)
                return Scan(header("tar", layers=(*prefix, gz_layer)), records)
            return Scan(header("gzip"), _one(gzip_record(head)))
        method = stream_method(head)
        if method is not None and await _koly_at_end(parent):
            method = None  # a UDIF whose first chunk is bzip2 or LZMA: the koly check below takes it
        if method is not None:
            layer = StreamLayer(method=method)
            decoded = self._container_on(root, prefix, layer, parent, password, keys).open(layer)
            if _is_tar(await read_all(decoded, 0, 512)):
                return Scan(header("tar", layers=(*prefix, layer)), self._tar_records(decoded, chunk_size, None))
            return Scan(header("stream"), _one(stream_record(method)))
        if _is_tar(head):
            return Scan(header("tar"), self._tar_records(parent, chunk_size, checkpoints))
        if head[:8] in (*EWF_SIGNATURES, *EWF_LOGICAL):
            if not prefix and discover and len(source) == 1:
                source = await self._ewf_segments(source[0], head[:8])
            return await self._scan_ewf(source, series, chunk_size, header, deleted, snapshots, keys,
                                        prefix, parent, password)
        kind = vdisk_kind(head)
        if kind is not None:
            return await self._scan_vdisk(source, root, prefix, parent, kind, chunk_size, header, deleted, password,
                                          snapshots, keys)
        # A UDIF DMG starts with whatever its first chunk holds, which can read as a
        # disk or Filesystem when that chunk is stored raw, so its trailer is checked
        # before the media formats: one more request per scan of a seekable parent.
        from .images.dmg import TRAILER, dmg_kind, is_dmg_head

        tail = b""
        if not is_dmg_head(head) and parent.seekable and parent.size is not None and parent.size >= TRAILER:
            tail = await read_all(parent, parent.size - TRAILER, parent.size)
        kind = dmg_kind(head, tail)
        if kind is not None:
            return await self._scan_dmg(root, prefix, parent, kind, chunk_size, header, concurrency, deleted,
                                        snapshots, keys, password)
        # A compressed parent's 2 KiB head already holds the bytes at 1024 that name HFS+ and ext.
        media = await self._scan_media(root, parent, head, prefix, chunk_size, header, sb_ahead, concurrency, deleted,
                                       snapshots, keys, password)
        if media is not None:
            return media
        if zip_error is not None and not isinstance(zip_error, NotZip):
            raise zip_error
        raise NotAnArchive("no format deepfetch reads: not an archive (zip, 7z, tar, gzip, xz, bzip2, zstd, L01), "
                           "an Image (E01, Ex01, VHD, VHDX, VMDK, DMG, partition table), BitLocker, or a "
                           "Filesystem (NTFS, APFS, HFS+, ext, FAT, exFAT)")

    async def _scan_media(self, root, parent: ByteSource, head: bytes, prefix: tuple[Layer, ...], chunk_size: int,
                          header, sb: bytes | None = None, concurrency: int = 4,
                          deleted: bool = False, snapshots: bool = False, keys: tuple = (),
                          password: bytes | None = None) -> Scan | None:
        """A Scan of disk bytes: a Filesystem, a partition table, or the volume inside
        BitLocker. None for none of them. `root` is what the pointers' first Layer
        reads, so the mounted Containers are the ones a fetch finds. `password` is
        the one that opened the Layers in `prefix`, part of a mount's cache key. `snapshots`
        turns an NTFS Scan into the `vss` Scan of its snapshots. `sb` is bytes [1024, 2048)
        of `parent` when the caller already has them, where HFS+ and ext keep their headers."""
        from .images.bde import is_bde

        if is_bde(head):
            return await self._scan_bde(root, parent, prefix, chunk_size, header, concurrency, deleted, snapshots,
                                        keys, password)
        if head[3:11] == b"NTFS    ":
            from .filesystems.ntfs import scan_ntfs

            if snapshots:
                from .images.vss import scan_vss

                if any(isinstance(layer, VssLayer) for layer in prefix):
                    raise ValueError("snapshots=True: this volume is already a snapshot")
                return Scan(header("vss", layers=prefix), scan_vss(parent))

            return Scan(header("ntfs", layers=prefix), scan_ntfs(parent, chunk_size=chunk_size, deleted=deleted))
        from .filesystems.fat import is_fat, scan_fat

        if is_fat(head):
            return Scan(header("fat", layers=prefix), scan_fat(parent, chunk_size=chunk_size, deleted=deleted))
        from .filesystems.apfs import is_apfs

        if is_apfs(head):
            if snapshots:
                raise ValueError("snapshots= lists the snapshots of one APFS volume; scan_member a volume of this container")
            container = self._mount_on(root, prefix, _APFS_VOLUME, parent, password, keys)
            return Scan(header("apfsvol", layers=prefix), container.scan())
        from .images.part import is_partition_table, scan_partitions

        if is_partition_table(head):
            return Scan(header("part", layers=prefix), scan_partitions(parent))
        if sb is None:
            sb = b"" if parent.size is not None and parent.size < SB_OFFSET + 1024 else await read_all(
                parent, SB_OFFSET, SB_OFFSET + 1024)
        from .filesystems.hfs import is_hfs

        if is_hfs(sb):
            container = self._mount_on(root, prefix, _HFS_FILE, parent, password, keys)
            return Scan(header("hfs", layers=prefix), container.scan(chunk_size=chunk_size, concurrency=concurrency))
        from .filesystems.ext import is_ext, scan_ext

        if len(sb) == 1024 and is_ext(sb):

            return Scan(header("ext", layers=prefix), scan_ext(parent, chunk_size=chunk_size, concurrency=concurrency))
        return None

    async def _scan_ewf(self, source: tuple[SourceObject, ...], series, chunk_size: int, header,
                        deleted: bool, snapshots: bool, keys: tuple,
                        above, parent, password) -> Scan:
        """An EWF Image: mount its segments, then scan the media it holds, the way a
        gzip scan descends into its tar ("Decide the Image Layers and what they check")."""
        from .images.ewf import EwfContainer

        container = EwfContainer(parent if above else self._parts(series if series is not None else source))
        facts = await container.facts()
        layer = EwfLayer(size=facts.size, chunk=facts.chunk)
        root = series if series is not None else (make_series(source) or source)
        self._keep(_mount_key(root, above, layer, password, keys), container)
        media = container.open(layer)
        prefix = (*above, layer)

        image = ImageFacts(md5=facts.md5, sha1=facts.sha1, info=facts.info)

        def ewf_header(container_type: str, layers=prefix, **more):
            return header(container_type, src=source, layers=layers, image=image, **more)

        if facts.ltree is not None:  # a logical evidence file: its media is the files end to end
            from .archives.l01 import scan_l01

            if snapshots:
                raise ValueError("snapshots=True: a logical evidence file holds no volume")
            return Scan(ewf_header("l01"), scan_l01(container.parts, facts.ltree, facts.size))

        scan = await self._scan_media(root, media, await read_all(media, 0, 512), prefix, chunk_size, ewf_header,
                                      deleted=deleted, snapshots=snapshots, keys=keys, password=password)
        if scan is not None:
            return scan
        return Scan(ewf_header("ewf", layers=above), _one(EwfRecord(kind="file", size=facts.size, chunk=facts.chunk)))

    async def _scan_vdisk(self, source, root, prefix, parent: ByteSource, kind: str, chunk_size: int, header,
                          deleted: bool, password, snapshots: bool = False, keys: tuple = ()) -> Scan:
        """A virtual disk: mount it with every parent and extent it names, then scan
        the media it holds, as for an E01. Those objects are found by name next to
        the first and follow it in the pointer's source. Inside another format there
        is no storage object to find, so a disk that needs one raises InvalidArchive."""
        from .images.vdisk import VdiskContainer

        found: list[SourceObject] = []

        async def find(recorded: str, what: str) -> Parts:
            found.append(await self._vdisk_object(source[0], recorded, what))
            return Parts(self.reader, (found[-1],))

        container = VdiskContainer(parent, kind, None if prefix else find)
        layer = VdiskLayer(kind=kind, size=(await container.mapping(chain=True)).size)
        if found:
            source = (*source, *found)
            root = make_series(source) or source
            first_header = header

            def header(container_type: str, **facts) -> ManifestHeader:
                return first_header(container_type, src=source, **facts)
        self._keep(_mount_key(root, prefix, layer, password, keys), container)
        media = container.open(layer)
        layers = (*prefix, layer)
        scan = await self._scan_media(root, media, await read_all(media, 0, 512), layers, chunk_size, header,
                                      deleted=deleted, snapshots=snapshots, keys=keys, password=password)
        if scan is not None:
            return scan
        return Scan(header("vdisk"), _one(VdiskRecord(kind=kind, size=layer.size)))

    async def _vdisk_object(self, first: SourceObject, recorded: str, what: str) -> SourceObject:
        """The storage object a virtual disk names as its parent or extent: the last
        component of the `recorded` path, under the key prefix of the disk's `first`
        object, HEADed. InvalidArchive when storage has no such object."""
        name = re.split(r"[\\/]", recorded)[-1]
        key = first.key[: first.key.rfind("/") + 1] + name
        if not name:
            raise InvalidArchive(f"the virtual disk records its {what} as {recorded!r}, which names no file")
        try:
            return await self._head(first.bucket, key)
        except Exception as e:
            if not _not_found(e):
                raise
        raise InvalidArchive(f"the virtual disk's {what} {recorded!r} is not at s3://{first.bucket}/{key}")

    async def _scan_bde(self, root, parent: ByteSource, prefix: tuple[Layer, ...], chunk_size: int, header,
                        concurrency: int, deleted: bool, snapshots: bool, keys: tuple, password: bytes | None) -> Scan:
        """A BitLocker volume: unlock it with `keys`, then scan the volume inside
        through a BdeLayer named by its volume GUID (ADR 0020)."""
        from .images.bde import read_info

        info = await read_info(parent)
        layer = BdeLayer(volume=info.volume, size=info.size)
        media = self._container_on(root, prefix, layer, parent, password, keys).open(layer)
        layers = (*prefix, layer)
        scan = await self._scan_media(root, media, await read_all(media, 0, 512), layers, chunk_size, header,
                                      concurrency=concurrency, deleted=deleted, snapshots=snapshots, keys=keys,
                                      password=password)
        if scan is None:
            raise NotAnArchive(f"BitLocker volume {info.volume} holds no filesystem deepfetch reads")
        return scan

    async def _scan_dmg(self, root, prefix: tuple[Layer, ...], parent: ByteSource, kind: str, chunk_size: int,
                        header, concurrency: int, deleted: bool, snapshots: bool, keys: tuple,
                        password: bytes | None) -> Scan:
        """A DMG: mount it, then scan the media it holds, as for a virtual disk. A DMG
        whose media holds nothing deepfetch reads is one DmgRecord."""
        # The mount cache keys on the format tag, so the size is learned from the cached mount.
        container = self._container_on(root, prefix, DmgLayer(kind=kind, size=0), parent, password, keys)
        layer = DmgLayer(kind=kind, size=(await container.mapping()).size)
        media = container.open(layer)
        layers = (*prefix, layer)
        scan = await self._scan_media(root, media, await read_all(media, 0, 512), layers, chunk_size, header,
                                      concurrency=concurrency, deleted=deleted, snapshots=snapshots, keys=keys,
                                      password=password)
        if scan is not None:
            return scan
        return Scan(header("dmg"), _one(DmgRecord(kind=kind, size=layer.size)))

    async def _numbered_parts(self, first: SourceObject) -> tuple[SourceObject, ...]:
        """`first` and the objects numbered after it (`image.001`, `image.002` …),
        HEADed ahead in parallel windows of 4 doubling to 64, up to the first name
        storage does not have. Any other storage error raises: a set is never
        silently cut short."""
        from .models import series_keys

        parts, window = [first], 4
        while len(parts) < 100_000:
            names = series_keys(first.key, len(parts) + window, "num")[len(parts):]
            heads = await asyncio.gather(*(self._head(first.bucket, k) for k in names), return_exceptions=True)
            for found in heads:
                if isinstance(found, BaseException):
                    if _not_found(found):
                        return tuple(parts)
                    raise found
                parts.append(found)
            window = min(window * 2, 64)
        raise InvalidArchive(f"s3://{first.bucket}/{first.key} starts a set of more than 100,000 objects")

    async def _ewf_segments(self, first: SourceObject, signature: bytes) -> tuple[SourceObject, ...]:
        """Every segment of an EWF Image from its first (.E01, .Ex01, .L01 or .Lx01, as
        its `signature` says): each segment ends in a `next` or `done` section
        descriptor, so one GET of 76 bytes (64 for EWF2) per segment says whether another follows. After the first
        segment says `next`, the following names are looked up ahead in windows of
        4, doubling to 64, HEADs and tail GETs each in parallel, and read in order:
        the walk stops at the first `done`, and a name that a `next` promised but
        storage does not have raises its storage error."""
        from .models import series_keys

        v2 = signature in (EWF_SIGNATURES[1], EWF_LOGICAL[1])
        size, naming = (64, "ewf2") if v2 else (76, "l01" if signature == EWF_LOGICAL[0] else "ewf")
        segments = [first]
        kind = await self._segment_end(first, size, v2)
        window = 4
        while kind != b"done":
            n = len(segments)
            if n >= 14_000:
                raise InvalidArchive("an EWF Image of more than 14,000 segments")
            try:
                keys = series_keys(first.key, min(n + window, 14_000), naming)[n:]
            except ValueError:  # the naming runs out inside the window: look up the names it has
                keys = []
                for k in range(n + 1, n + window + 1):
                    try:
                        keys.append(series_keys(first.key, k, naming)[-1])
                    except ValueError as e:
                        if not keys:
                            raise InvalidArchive(f"s3://{first.bucket}/{first.key}: no name for segment {k}: "
                                                 f"{e}") from None
                        break
            heads = await asyncio.gather(*(self._head(first.bucket, k) for k in keys), return_exceptions=True)
            found = list(itertools.takewhile(lambda h: not isinstance(h, BaseException), heads))
            ends = await asyncio.gather(*(self._segment_end(o, size, v2) for o in found), return_exceptions=True)
            for obj, kind in zip(found, ends):
                if isinstance(kind, BaseException):
                    raise kind
                segments.append(obj)
                if kind == b"done":
                    break
            else:
                if len(found) < len(heads):
                    raise heads[len(found)]  # the last segment said `next`, but the next name is missing
            window = min(window * 2, 64)
        return tuple(segments)

    async def _segment_end(self, obj: SourceObject, size: int, v2: bool) -> bytes:
        """`next` or `done`: the section an EWF segment ends in. InvalidArchive for neither."""
        if obj.size < size:
            raise InvalidArchive(f"s3://{obj.bucket}/{obj.key} is too small to be an EWF segment")
        tail = await Parts(self.reader, (obj,)).get(obj.size - size, obj.size)
        kind = {13: b"next", 15: b"done"}.get(int.from_bytes(tail[:4], "little")) if v2 else tail[:16].rstrip(b"\0")
        if kind not in (b"next", b"done") and not v2:
            # Some writers append bytes after `done`; walk the section chain instead.
            from .images.ewf import last_section

            kind = await last_section(Parts(self.reader, (obj,)), obj.size)
        if kind not in (b"next", b"done"):
            raise InvalidArchive(f"s3://{obj.bucket}/{obj.key} does not end in a next or done section")
        return kind

    async def _tar_records(self, parent: ByteSource, chunk_size: int, checkpoints: str | None) -> AsyncIterator[Record]:
        """scan_tar over `parent`, building a seek checkpoint index when asked and the
        parent is a Deflate or gzip stream. A bzip2 parent that can restart gives each
        record the restart point of its block, with no index and no option."""
        if getattr(parent, "restart", None) is not None:
            from .codecs.bzip2 import Indexing

            indexing = Indexing(parent)
            records = scan_tar(indexing, chunk_size=chunk_size, restart_at=indexing.restart_at)
            async with contextlib.aclosing(records):
                async for record in records:
                    yield record
            return
        kind = getattr(parent, "kind", None)
        if checkpoints is None or kind is None:
            async for record in scan_tar(parent, chunk_size=chunk_size):
                yield record
            return
        from .codecs import checkpoint

        bucket, key = parse_s3_url(checkpoints)  # scan and scan_member checked the rest
        sink = await self.writer.open_upload(bucket, key)
        indexing = _Indexing(parent, checkpoint.IndexWriter(sink.write), bucket, key)
        try:
            async for record in scan_tar(indexing, chunk_size=chunk_size, seek_at=indexing.seek_at):
                yield record
        except BaseException:
            await sink.abort()
            raise
        await sink.close()

    async def write_manifest(self, scan: Scan, out: str | os.PathLike | BinaryIO | UploadSink, *,
                             gzip: bool = False) -> int:
        """Write a Scan as JSON Lines to `s3://bucket/key`, a local path, a file object
        or an UploadSink. Returns the record count.

        An S3 upload is aborted on any error, so a partial Manifest never becomes visible.
        """
        if isinstance(out, str) and out.startswith("s3://"):
            if self.writer is None:
                raise TypeError("this reader cannot upload; pass writer= to Client")
            bucket, key = parse_s3_url(out)
            out = await self.writer.open_upload(bucket, key)
        elif isinstance(out, (str, os.PathLike)):
            with open(out, "wb") as f:
                return await _manifest.write_manifest(scan.header, scan, f, gzip=gzip)
        return await _manifest.write_manifest(scan.header, scan, out, gzip=gzip)

    async def read_manifest(self, source: str | os.PathLike | BinaryIO) -> Scan:
        """A Manifest from `s3://bucket/key` (one HEAD, one GET), a local path or a file
        object, as a Scan: `header` now, records as you iterate."""
        if isinstance(source, str) and source.startswith("s3://"):
            bucket, key = parse_s3_url(source)
            info = await self.reader.head(bucket, key)
            obj = SourceObject(bucket=bucket, key=key, etag=info.etag, version_id=info.version_id)
            chunks = self.reader.read_range(obj, 0, info.size)
        elif isinstance(source, (str, os.PathLike)):
            chunks = _file_chunks(source)
        else:
            chunks = source
        return Scan(*await _manifest.read_manifest(chunks))

    # Fetch

    @overload
    async def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
                    discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
                    keys: Sequence[VolumeKey] = (), into: None = None) -> bytes: ...

    @overload
    async def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
                    discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
                    keys: Sequence[VolumeKey] = (), into: Destination) -> None: ...

    async def fetch(self, pointer: File | MemberPointer | str, *, first: int | None = None, raw: bool = False,
                    discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
                    keys: Sequence[VolumeKey] = (), into: Destination | None = None) -> bytes | None:
        """The Member's bytes, decoded and checked. `first=N` returns only the first N
        bytes and skips the CRC unless N covers the Member. `raw=True` returns stored
        bytes. `discard_limit` caps the bytes decoded and thrown away to reach a Member
        inside compressed bytes; None allows any amount, and the default is the Client's.
        `password` (a str is UTF-8)
        decrypts every encrypted zip Layer on the pointer's path. Raw fetch of an
        encrypted Member returns its encrypted stored bytes without it. `keys`
        unlocks every BitLocker Layer on the path, as for scan.
        With `into`, write the whole file to a path or an open binary writer instead
        of returning bytes. A path is replaced only after every check passes (see
        `destination`), and a File's `mtime` and `atime` are set on it. Discard a
        caller-owned writer on any failure."""
        chunks = self._read(pointer, first, raw, discard_limit, password, keys)
        if into is None:
            # Keep a single chunk as is. For large members, release consumed
            # chunks instead of holding them all alongside the joined result.
            first_chunk = await anext(chunks, b"")
            output = None
            async for chunk in chunks:
                if output is None:
                    output = io.BytesIO()
                    output.write(first_chunk)
                output.write(chunk)
            return bytes(first_chunk) if output is None else output.getvalue()
        if first is not None:
            raise ValueError("into requires a complete read")
        with destination(into, pointer.meta if isinstance(pointer, File) else None) as output:
            async with contextlib.aclosing(chunks):
                await write_chunks(output, chunks)
        return None

    async def write_many(self, pointers: Iterable[File | MemberPointer | str], open_file: OpenFile, *,
                         discard_limit: int | None = DEFAULT, password: str | bytes | None = None,
                         keys: Sequence[VolumeKey] = (),
                         failed: list[tuple[File | MemberPointer | str, DeepfetchError]] | None = None) -> int:
        """Fetch many files and write each where `open_file(pointer)` says: a path,
        replaced only after the file's checks pass and given a File's `mtime` and
        `atime`, or a context manager that yields a binary writer. Returns the number
        of files written.

        Reads overlap as in `fetch_many`: nearby zip Members of one archive share a
        range in any input order, each solid block decodes once, and up to eight
        reads run at a time. Paths are written alongside each other. Writers from a
        context manager are opened one at a time, so every file can go into one
        archive writer. Files that are read and wait for their writer stay in
        memory, up to 256 MiB in all. Files of 16 MiB or more stream to a path. With
        a context-manager writer they are read into memory first, so their reads
        overlap, and only a file larger than 256 MiB streams. Files are written as
        their reads finish, not in input order.

        A file whose own read or checks fail is not written, and the rest go on. With
        a list as `failed`, each such (pointer, error) is appended to it. Without
        one, the first error raises after every other file is written. A storage
        error (ObjectChanged, ShortRead, the reader's own) raises at once.
        `discard_limit`, `password` and `keys` are as for `fetch_many`."""
        from .batch import write_many

        errors = [] if failed is None else failed
        written = await write_many(self, pointers, open_file, errors,
                                   **self._batch_options(discard_limit, password, keys))
        if failed is None and errors:
            given, error = errors[0]
            error.add_note(f"{len(errors)} files not written, the first {given}")
            raise error
        return written

    def stream(self, pointer: MemberPointer | str, *, raw: bool = False, discard_limit: int | None = DEFAULT,
               password: str | bytes | None = None, keys: Sequence[VolumeKey] = ()) -> AsyncIterator[bytes]:
        """The Member's bytes in chunks of at most 1 MiB. The CRC and size checks run
        when the iterator ends, so treat the output as bad until it ends cleanly.
        Breaking out early closes the response body and drops that connection."""
        return self._read(pointer, None, raw, discard_limit, password, keys)

    async def _read(self, pointer: MemberPointer | str, first: int | None, raw: bool,
                    discard_limit: int | None, password: str | bytes | None,
                    keys: Sequence[VolumeKey]) -> AsyncIterator[bytes]:
        if first is not None and first < 0:
            raise ValueError("first must be at least 0")
        if discard_limit is DEFAULT:
            discard_limit = self.discard_limit
        pointer = as_pointer(pointer)
        # open() resolves the decoder, so EncryptedMember and UnsupportedCompressionMethod
        # raise before any GET (ADR 0006).
        src = self._opened(_root(pointer), pointer.layers, stored=raw, password=_password(password),
                           keys=_keys(keys))
        end = UNBOUNDED if first is None else first
        if src.size is not None:
            end = min(end, src.size)
        # Every fetch makes at least one GET, even for an empty Member or first=0, so the
        # pin and the wrong-target checks still run and a stale pointer never returns b"".
        chunks = src.read(0, end, discard_limit=discard_limit)
        try:
            async for chunk in chunks:
                for i in range(0, len(chunk), OUTPUT_WINDOW):
                    yield chunk[i : i + OUTPUT_WINDOW]
        finally:
            await aclose(chunks)

    async def fetch_many(self, pointers: Iterable[File | MemberPointer | str], *,
                         discard_limit: int | None = DEFAULT,
                         password: str | bytes | None = None, keys: Sequence[VolumeKey] = (),
                         ) -> AsyncIterator[tuple[MemberPointer | str, bytes | DeepfetchError]]:
        """Fetch many Members, decoding each solid block once (see MemberPointer.block).
        Yields (pointer, bytes) for each pointer given, as the pointer was given, in the
        order the bytes come out: a block's Members in archive order. A Member whose own
        check fails (CRC, size, a wrong target) is yielded with its error in place of
        bytes, and the rest go on. When a block's decode fails, each of its Members
        not yet yielded is yielded with that error, and the next block goes on. A
        storage error (ObjectChanged, ShortRead, the reader's own) raises. Each
        pointer given is yielded once per time it is given. Pointers with no block
        are fetched after the blocks, up to eight jobs at a time. Nearby Members
        of one pinned zip share a range, in whatever order they are given. Results
        arrive as they finish.
        `discard_limit` caps only the bytes decoded and thrown
        away before a block's first Member; between Members the decode goes on
        whatever the gap. `password` and `keys` are as for `fetch`."""
        from .batch import Batch, fetch_many, plan

        options = self._batch_options(discard_limit, password, keys)
        for job in plan(pointers):
            if not isinstance(job, Batch):
                yield job
                continue
            async with contextlib.aclosing(fetch_many(self, job, **options)) as items:
                async for item in items:
                    yield item

    def _batch_options(self, discard_limit, password, keys):
        if discard_limit is DEFAULT:
            discard_limit = self.discard_limit
        return dict(discard_limit=discard_limit, password=_password(password), keys=_keys(keys))

    # EWF Image layouts

    async def layout(self, pointer: MemberPointer | str) -> bytes | None:
        """The layout of the EWF Image (E01, Ex01, L01, Lx01) that `pointer` reads, as
        bytes to store and pass to `add_layout` on other clients; None when the
        pointer's first Layer is not an EWF Image. It names the Image's segments with
        their ETags and where each chunk table lies. Mounts the Image when this client
        has not, so call it on the client that scanned, which already has."""
        pointer = as_pointer(pointer)
        if not pointer.layers or not isinstance(pointer.layers[0], EwfLayer):
            return None
        from .images.ewf import encode_layout

        container = self._container(_root(pointer), (), pointer.layers[0])
        return encode_layout(_root(pointer), container.parts, await container.facts())

    def add_layout(self, layout: bytes) -> None:
        """Give this client an EWF Image's layout from `layout`: its next mount of
        that Image reads the layout in place of every segment's section chain, and
        HEADs no segment. ValueError when the bytes are not a layout this release
        reads. A layout is used only for pointers whose source or series it names
        exactly, so a layout of another Image, or of a segment set since replaced,
        is never used."""
        from .images.ewf import decode_layout

        known = decode_layout(layout)
        self._layouts[known.root] = known

    # Layers and mounted Containers

    def _opened(self, source: tuple[SourceObject, ...] | SourceSeries, layers: tuple[Layer, ...], *,
                stored: bool = False, password: bytes | None = None, keys: tuple = ()) -> ByteSource:
        """The bytes the last of `layers` addresses: decoded, or stored for raw fetch.
        `password` decrypts every encrypted zip Layer and `keys` unlocks every
        BitLocker Layer."""
        layer = layers[-1]
        container = self._container(source, layers[:-1], layer, password, keys)
        if stored:
            return container.open_stored(layer)
        if isinstance(layer, (ZipLayer, SevenZipLayer)):
            return container.open(layer, password)
        return container.open(layer)

    def _container(self, source: tuple[SourceObject, ...] | SourceSeries, above: tuple[Layer, ...], layer: Layer,
                   password: bytes | None = None, keys: tuple = ()):
        """The mounted Container that `layer` reads from, built on the Layers above it."""
        if isinstance(layer, ApfsLayer):
            # A volume lives in its container's mount, which holds the node cache and
            # counts it, so only the container takes a place in the mount cache.
            if not above or not isinstance(above[-1], ApfsVolumeLayer):
                raise InvalidPointer("an apfs Layer must follow an apfsvol Layer")
            return self._container(source, above[:-1], above[-1], password, keys).volume(above[-1])
        key = _mount_key(source, above, layer, password, keys)
        container = self._mounted.get(key)
        if container is not None:
            self._mounted.move_to_end(key)
            return container
        if above:
            parent = self._hold(source, above, self._opened(source, above, password=password, keys=keys),
                                password, keys)
        else:
            parent = self._parts(source)
        return self._container_on(source, above, layer, parent, password, keys)

    def _hold(self, source, layers: tuple[Layer, ...], parent: ByteSource, password: bytes | None, keys: tuple):
        """`parent` for a Container: a compressed Member of at most HELD_MAX bytes
        comes back as a HeldSource, shared by every Container on the same bytes."""
        if (not isinstance(parent, DecodedSource) or parent.seekable or parent.size is None
                or parent.size > HELD_MAX):
            return parent
        key = _mount_key(source, layers, layers[-1], password, keys)
        held = self._held.get(key)
        if held is None:
            held = self._held[key] = HeldSource(parent, self._held_pool)
        return held

    def _container_on(self, source, above, layer: Layer, parent: ByteSource, password: bytes | None,
                      keys: tuple):
        """Mount the Container for `layer` on `parent` and cache it."""
        key = _mount_key(source, above, layer, password, keys)
        container = _mount(layer, parent, self, keys)
        if not above and isinstance(layer, EwfLayer) and source in self._layouts:
            container.prime(self._layouts[source])
        self._keep(key, container)
        return container

    def _mount_on(self, source, above, layer: Layer, parent: ByteSource, password: bytes | None = None,
                  keys: tuple = ()):
        """The cached Container for `layer` below `above`, or one mounted on `parent`."""
        key = _mount_key(source, above, layer, password, keys)
        container = self._mounted.get(key)
        if container is None:
            return self._container_on(source, above, layer, parent, password, keys)
        self._mounted.move_to_end(key)
        return container

    def _apfs_volume(self, root, prefix: tuple[Layer, ...], parent: ByteSource, password: bytes | None, keys: tuple):
        """The mounted volume that `prefix`, ending in an ApfsVolumeLayer, names."""
        return self._mount_on(root, prefix[:-1], prefix[-1], parent, password, keys).volume(prefix[-1])

    def _keep(self, key, container) -> None:
        """Cache a mounted Container, then drop the least recently used ones past
        `mount_cache_size` Containers or MOUNT_CACHE_BYTES of their caches (an
        Image's chunk tables and decoded chunks, a FAT's pages)."""
        self._mounted[key] = container
        self._mounted.move_to_end(key)
        if hasattr(container, "nbytes"):
            self._sized.add(key)
        while len(self._mounted) > 1 and (
                len(self._mounted) > self._mount_cache_size
                or sum(getattr(self._mounted.get(k), "nbytes", 0) for k in self._sized) > MOUNT_CACHE_BYTES):
            self._sized.discard(self._mounted.popitem(last=False)[0])

    def _parts(self, source: tuple[SourceObject, ...] | SourceSeries) -> Parts:
        """The storage objects a root reads: a source tuple, or a series (ADR 0010)."""
        if isinstance(source, SourceSeries):
            return Parts(self.reader, (), source)
        return Parts(self.reader, source)

    async def _restore(self, seek: Seek, gzip: bool) -> Decoder:
        """A decoder that starts at a seek checkpoint: one GET of the index entry, CRC
        checked (ADR 0009)."""
        from .codecs.checkpoint import read_window, restore_decoder

        index = Parts(self.reader, (SourceObject(bucket=seek.bucket, key=seek.key, etag=UNPINNED),))
        entry = await index.get(seek.at, seek.at + seek.n)
        return restore_decoder(read_window(entry, seek.crc), gzip=gzip)

    async def _restore_deflate(self, seek: Seek) -> Decoder:
        return await self._restore(seek, False)

    async def _restore_gzip(self, seek: Seek) -> Decoder:
        return await self._restore(seek, True)


class _Indexing:
    """The decoded bytes of a Deflate or gzip DecodedSource, decoded through libz so
    the scan finds seek checkpoints as it reads. Each one's window goes to the index
    before the bytes after it are yielded, so `seek_at` always has it in time."""

    seekable = False

    def __init__(self, decoded: DecodedSource, index, bucket: str, key: str):
        self.size = decoded.size
        self._decoded = decoded
        self._index = index
        self._bucket, self._key = bucket, key
        self._seeks: list[Seek] = []
        self._uouts: list[int] = []

    def seek_at(self, offset: int) -> Seek | None:
        """The last checkpoint at or before decoded `offset`, if any is past 0."""
        i = bisect.bisect_right(self._uouts, offset) - 1
        return self._seeks[i] if i >= 0 and self._seeks[i].uout > 0 else None

    async def read(self, start: int, end: int, *, seek=None, discard_limit=None) -> AsyncIterator[bytes]:
        from .codecs import checkpoint
        from .codecs.checkpoint import CheckpointDecoder

        if start != 0:
            raise ValueError("an indexing scan reads from the start")
        decoder = CheckpointDecoder(gzip=self._decoded.kind == "gzip", spacing=checkpoint.SPACING)
        d = self._decoded
        whole = d.size is not None and end >= d.size
        if whole:
            checked = CheckedDecoder(lambda: decoder, d.size, d.crc32)
        elif d.size is None and end >= UNBOUNDED:
            checked = CheckedDecoder(lambda: decoder, None, None)  # checks the stream ends whole
        else:
            checked = CheckedDecoder(lambda: decoder, None, None, limit=end)
        stored_end = d.stored.size if d.stored.size is not None else 1 << 62
        async for chunk in d.stored.read(0, stored_end):
            for piece in checked.feed(chunk):
                for cp in decoder.found:
                    at, n, crc = await self._index.add(cp.window)
                    self._seeks.append(Seek(bucket=self._bucket, key=self._key, at=at, n=n, crc=crc,
                                            cin=cp.cin, uout=cp.uout))
                    self._uouts.append(cp.uout)
                decoder.found.clear()  # the index holds the windows now: 32 KiB each
                yield piece
        checked.finish()


# Stand-ins that pick a format's Container in the mount cache, whose key holds only the format tag.
_APFS_VOLUME = ApfsVolumeLayer(volume="")
_HFS_FILE = HfsLayer(node=0, cnid=0, created=0, name="", size=0)


def _mount_key(source, above: tuple[Layer, ...], layer: Layer, password: bytes | None, keys: tuple) -> tuple:
    """The mount cache key: (source, Layers above, format, mount kind, secrets). The
    kind is the vdisk or DMG `kind` the Container is built with, so a pointer with a
    wrong kind never leaves a bad mount for correct pointers to the same bytes. The
    secrets are the SHA-256 of the password when a Layer above is encrypted, and of
    the volume keys when the Layer or one above is BitLocker, so a Container mounted
    on decrypted bytes is never reused by a call with other secrets or none."""
    secret = volume = None
    if password is not None and any(_encrypted(upper) for upper in above):
        secret = hashlib.sha256(password).digest()
    if keys and (isinstance(layer, BdeLayer) or any(isinstance(upper, BdeLayer) for upper in above)):
        volume = hashlib.sha256(b"".join(k.fingerprint() for k in keys)).digest()
    kind = layer.kind if isinstance(layer, (VdiskLayer, DmgLayer)) else None
    return (source, above, layer.__struct_config__.tag, kind, secret, volume)


def _encrypted(layer: Layer) -> bool:
    return isinstance(layer, ZipLayer) and (layer.encrypted or layer.method == 99) or (
        isinstance(layer, SevenZipLayer) and layer.encrypted)


def _keys(keys: Sequence[VolumeKey]) -> tuple:
    """`keys` as a tuple of VolumeKey. A str or bytes is refused: its kind is unknown."""
    keys = tuple(keys or ())
    if not keys:
        return keys
    from .images.bde import VolumeKey

    if not all(isinstance(k, VolumeKey) for k in keys):
        raise TypeError("keys= takes VolumeKey values, such as VolumeKey.recovery(...)")
    return keys


def _password(password: str | bytes | None) -> bytes | None:
    """A password as bytes: a str is encoded as UTF-8. An error never carries the password."""
    if not isinstance(password, str):
        return password
    try:
        return password.encode("utf-8")
    except UnicodeEncodeError:
        pass  # raised below, outside the handler, so the error holds no reference to the password
    raise ValueError("password is not valid Unicode; pass bytes instead")


def _root(pointer: MemberPointer) -> tuple[SourceObject, ...] | SourceSeries:
    """What a pointer's first Layer reads: its series, or its source objects."""
    return pointer.series if pointer.series is not None else pointer.source


_NUMBERED = re.compile(r"\.(\d{3,})$")  # the first object of a split set: image.001, dump.zip.000


def _not_found(e: BaseException) -> bool:
    """Whether a storage error means the object does not exist: FileNotFoundError
    (obstore, local files), or a 404 from boto3."""
    if isinstance(e, FileNotFoundError):
        return True
    error = getattr(e, "response", None)
    code = error.get("Error", {}).get("Code") if isinstance(error, dict) else None
    return code in ("404", "NoSuchKey", "NotFound")


async def _koly_at_end(parent: ByteSource) -> bool:
    """Whether a seekable parent of known size ends in a UDIF koly trailer."""
    if not parent.seekable or parent.size is None or parent.size < 512:
        return False
    return (await read_all(parent, parent.size - 512, parent.size - 508)) == b"koly"


async def _is_ext_or_hfs_at(parent: ByteSource) -> bool:
    """Whether an ext superblock or an HFS+ volume header sits at byte 1024 of
    `parent`: one 1 KiB read, past the 512-byte head the other formats are detected by."""
    from .filesystems.ext import is_ext
    from .filesystems.hfs import is_hfs

    if parent.size is not None and parent.size < SB_OFFSET + 1024:
        return False
    sb = await read_all(parent, SB_OFFSET, SB_OFFSET + 1024)
    return is_ext(sb) or is_hfs(sb)


def _decoded_name(parent: str) -> str:
    """The walk name of a compressed stream that stores no name: its file's name
    without the compression suffix, as gunzip names it, or the whole name if it
    has none. `logs/a.txt.gz` holds `logs/a.txt.gz/a.txt`."""
    name = parent.rpartition("/")[2]
    lower = name.lower()
    if lower.endswith(".tgz") and len(name) > 4:
        return name[:-4] + ".tar"
    for suffix in (".gz", ".xz", ".bz2", ".zst", ".lz4"):
        if lower.endswith(suffix) and len(name) > len(suffix):
            return name[: -len(suffix)]
    return name


async def _one(record: Record) -> AsyncIterator[Record]:
    yield record


async def _each(records) -> AsyncIterator[Record]:
    for record in records:
        yield record


def _settle(future: asyncio.Future, tasks: set):
    """A done callback that passes a task's outcome to `future` and drops the task from `tasks`."""

    def done(task: asyncio.Task) -> None:
        tasks.discard(task)
        if future.done():
            return
        if task.cancelled():
            future.cancel()
        elif task.exception() is not None:
            future.set_exception(task.exception())
        else:
            future.set_result(task.result())

    return done


async def _primed(scan: Scan) -> Scan:
    """The same Scan with its first record already read. Most scans mount on the
    first read, so a file whose first bytes only look like a format (a copy of an
    NTFS boot sector) fails here, where walk catches it, and not partway through
    the walk."""
    records = aiter(scan)
    try:
        first = await anext(records)
    except StopAsyncIteration:
        return Scan(scan.header, _each(()))
    except BaseException:
        await records.aclose()
        raise

    async def chained() -> AsyncIterator[Record]:
        try:
            yield first
            async for record in records:
                yield record
        finally:
            await records.aclose()

    return Scan(scan.header, chained())


def as_pointer(pointer: File | MemberPointer | str | bytes) -> MemberPointer:
    if isinstance(pointer, MemberPointer):
        return pointer
    return MemberPointer.decode(pointer.pointer if isinstance(pointer, File) else pointer)


async def _file_chunks(path: str | os.PathLike) -> AsyncIterator[bytes]:
    with open(path, "rb") as f:
        while chunk := f.read(_manifest.FLUSH_SIZE):
            yield chunk


def parse_s3_url(url: str) -> tuple[str, str]:
    if not url.startswith("s3://"):
        raise ValueError(f"expected s3://bucket/key, got {url!r}")
    bucket, _, key = url[5:].partition("/")
    if not bucket or not key:
        raise ValueError(f"expected s3://bucket/key, got {url!r}")
    return bucket, key




async def _only_snapshots(scan: Scan, snapshots: bool) -> Scan:
    """`scan`, or ValueError when `snapshots` asked for a volume's snapshots and the
    scan found something else."""
    if snapshots and scan.header.container_type not in ("vss", "apfsvol"):
        await scan.aclose()
        raise ValueError("snapshots= lists the snapshots of an NTFS or APFS volume, and this holds "
                         f"{scan.header.container_type}")
    return scan


def _has_snapshots(header: ManifestHeader) -> bool:
    """Whether a Scan with this header lists a live volume that may have snapshots:
    NTFS not read through a VssLayer, or an APFS volume that is not a snapshot."""
    if header.container_type == "ntfs":
        return not any(isinstance(layer, VssLayer) for layer in header.prefix)
    if header.container_type == "apfs":
        return bool(header.prefix) and isinstance(header.prefix[-1], ApfsVolumeLayer) and not header.prefix[-1].snapshot
    return False
