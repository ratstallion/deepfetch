"""Check EWF addressing and cold mounts with 2,000 virtual segments.

Generate only requested ranges. The EWF1 sections, checksums and chunk tables
are real. The media is a linear sequence of 32 KiB chunks bearing their index.
No filesystem, network latency or storage bandwidth is modelled here.
"""

import asyncio
import hashlib
import json
import random
import struct
import zlib
from functools import lru_cache

from deepfetch import Client, MemberPointer
from deepfetch.models import EwfLayer, SourceObject, make_series, series_keys
from deepfetch.source import read_all
from deepfetch.storage.base import ObjectInfo
from ewffix import SIG, desc, raw_chunk, volume

SEGMENTS = 2000
CHUNKS = 65000
CHUNK = 32768
STORED = CHUNK + 4
MEDIA = CHUNK * CHUNKS


@lru_cache(maxsize=3)
def trailer(first, last):
    table = first + CHUNKS * STORED
    header = raw_chunk(struct.pack("<I4xQ4x", CHUNKS, 0))
    entries = struct.pack(f"<{CHUNKS}I", *range(first, table, STORED))
    body = header + raw_chunk(entries)
    end = table + 76 + len(body)
    return desc(b"table", end, end - table) + body + desc(b"done" if last else b"next", end, 76)


def sections(index):
    head = SIG + struct.pack("<BHH", 1, index + 1, 0)
    if index == 0:
        count = SEGMENTS * CHUNKS
        vol = volume(count, 64, 512, count * 64)
        head += desc(b"volume", len(head) + 76 + len(vol), 76 + len(vol)) + vol
    size = 76 + CHUNKS * STORED
    head += desc(b"sectors", len(head) + size, size)
    return head, trailer(len(head), index == SEGMENTS - 1)


class VirtualDisk:
    def __init__(self):
        self.heads = self.gets = self.transferred = 0
        self.index = {key: i for i, key in enumerate(series_keys("disk.E01", SEGMENTS, "ewf"))}

    def info(self, key):
        head, tail = sections(self.index[key])
        return ObjectInfo(size=len(head) + CHUNKS * STORED + len(tail),
                          etag=hashlib.sha256(key.encode()).hexdigest())

    async def head(self, bucket, key, version_id=None):
        self.heads += 1
        return self.info(key)

    async def read_range(self, obj, start, end):
        self.gets += 1
        index = self.index[obj.key]
        head, tail = sections(index)
        table = len(head) + CHUNKS * STORED
        end = min(end, table + len(tail))
        self.transferred += end - start
        if start < len(head):
            yield head[start:end]
            start = len(head)
        while start < min(end, table):
            n, offset = divmod(start - len(head), STORED)
            chunk = raw_chunk(struct.pack("<Q", index * CHUNKS + n) * (CHUNK // 8))
            length = min(STORED - offset, end - start)
            yield chunk[offset:offset + length]
            start += length
        if start < end:
            yield tail[start - table:end - table]


async def check():
    source = VirtualDisk()
    series = make_series(tuple(SourceObject("src", key, source.info(key).etag) for key in source.index))
    layer = EwfLayer(size=MEDIA * SEGMENTS, chunk=CHUNK)
    pointer = MemberPointer.of((), (layer,), series)
    async with Client(source) as scanner:
        blob = await scanner.layout(pointer)
    worker = VirtualDisk()
    async with Client(worker) as client:
        client.add_layout(blob)
        media = client._opened(series, (layer,))
        positions = list(range(1, SEGMENTS))
        random.Random(1).shuffle(positions)
        for i in positions + positions[:10]:
            boundary = i * MEDIA
            expected = struct.pack("<QQ", i * CHUNKS - 1, i * CHUNKS)
            if await read_all(media, boundary - 8, boundary + 8) != expected:
                raise ValueError(f"Wrong bytes at {boundary}")
        end = layer.size
        if await read_all(media, end - 8, end) != struct.pack("<Q", SEGMENTS * CHUNKS - 1):
            raise ValueError("Wrong last chunk")
    if worker.heads:
        raise ValueError("Stored layout failed to avoid worker HEADs")
    print(json.dumps(dict(media_bytes=layer.size, segments=SEGMENTS, boundaries=len(positions),
                          layout_bytes=len(blob), scanner_heads=source.heads, scanner_gets=source.gets,
                          worker_heads=worker.heads, worker_gets=worker.gets, worker_bytes=worker.transferred)))


if __name__ == "__main__":
    asyncio.run(check())
