"""Write a member to an owned path or a caller-owned binary stream."""

import asyncio
import os
from contextlib import contextmanager
from tempfile import NamedTemporaryFile
from typing import BinaryIO, Callable, ContextManager

from .models import MemberPointer

Destination = str | os.PathLike[str] | BinaryIO
OpenFile = Callable[[MemberPointer | str], ContextManager[BinaryIO]]


@contextmanager
def batch_output(manager):
    """Let the writer clean up, but never count a suppressed failure as success."""
    with manager as output:
        try:
            yield output
        except BaseException as exc:
            failure = exc
            raise
        return
    raise failure


def direct_output(path: str) -> bool:
    """Devices, pipes and standard descriptors cannot be replaced with a regular file."""
    return (path in ("/dev/stdout", "/dev/stderr")
            or path.startswith(("/dev/fd/", "/proc/self/fd/"))
            or (os.path.exists(path) and not os.path.isfile(path)))


@contextmanager
def destination(target: Destination):
    if not isinstance(target, (str, os.PathLike)):
        yield target
        return
    path = os.path.abspath(target)
    if direct_output(path):
        with open(path, "wb") as stream:
            yield stream
        return
    staged = NamedTemporaryFile(dir=os.path.dirname(path), delete=False)
    try:
        with staged:
            yield staged
        os.replace(staged.name, path)
    except BaseException:
        try:
            os.unlink(staged.name)
        except FileNotFoundError:
            pass
        raise


async def write_chunks(output, chunks):
    async for chunk in chunks:
        # Wait for an in-flight write before returning the stream to its owner.
        task = asyncio.create_task(asyncio.to_thread(write_all, output, chunk))
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError as cancelled:
            while not task.done():
                try:
                    await asyncio.wait((task,))
                except asyncio.CancelledError:
                    continue
            if not task.cancelled() and (error := task.exception()) is not None:
                raise cancelled from error
            raise


def write_all(output: BinaryIO, chunk: bytes) -> None:
    remaining = chunk
    while remaining:
        n = output.write(remaining)
        if not n or n < 0 or n > len(remaining):
            raise OSError("destination did not accept the file bytes")
        if n == len(remaining):
            return
        remaining = memoryview(remaining)[n:]
