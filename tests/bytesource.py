"""An in-memory ByteSource for tests of one format module at a time."""


class BytesSource:
    """`data` as a ByteSource. `reads` records each (start, end); bodies arrive in
    pieces of `chunk` bytes. `seekable=False` stands for a compressed parent."""

    def __init__(self, data: bytes, seekable: bool = True, chunk: int = 1 << 16):
        self.data = data
        self.size = len(data)
        self.seekable = seekable
        self.chunk = chunk
        self.reads: list[tuple[int, int]] = []

    async def read(self, start, end, *, seek=None, discard_limit=None):
        self.reads.append((start, end))
        end = min(end, len(self.data))
        for i in range(start, end, self.chunk):
            yield self.data[i : min(i + self.chunk, end)]
