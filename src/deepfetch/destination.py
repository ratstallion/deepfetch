"""Write a member to an owned path or a caller-owned binary stream."""

import os
from contextlib import contextmanager
from tempfile import TemporaryDirectory
from typing import BinaryIO

Destination = str | os.PathLike[str] | BinaryIO


@contextmanager
def destination(target: Destination):
    if not isinstance(target, (str, os.PathLike)):
        yield target
        return
    path = os.path.abspath(target)
    with TemporaryDirectory(dir=os.path.dirname(path)) as staging:
        staged = os.path.join(staging, "member")
        with open(staged, "wb") as output:
            yield output
        os.replace(staged, path)


def write_all(output: BinaryIO, chunk: bytes) -> None:
    remaining = chunk
    while remaining:
        n = output.write(remaining)
        if not n or n < 0 or n > len(remaining):
            raise OSError("destination did not accept the file bytes")
        if n == len(remaining):
            return
        remaining = memoryview(remaining)[n:]
