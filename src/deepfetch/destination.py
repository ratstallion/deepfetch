"""Write a member to a path, which only checked bytes replace, or to a caller's stream."""

import asyncio
import contextlib
import errno
import os
import secrets
import stat
from typing import BinaryIO, Callable, ContextManager

from .models import File, MemberPointer
from .times import epoch_ns

Destination = str | os.PathLike[str] | BinaryIO
# write_many's callback: a path, or a context manager that yields a binary writer.
OpenFile = Callable[[File | MemberPointer | str], str | os.PathLike[str] | ContextManager[BinaryIO]]


def direct_output(path: str) -> bool:
    """Devices, pipes and standard descriptors cannot be replaced with a regular file."""
    return (path in ("/dev/stdout", "/dev/stderr")
            or path.startswith(("/dev/fd/", "/proc/self/fd/"))
            or (os.path.exists(path) and not os.path.isfile(path)))


@contextlib.contextmanager
def destination(target: Destination, meta: dict | None = None):
    """Yield a binary writer for `target`. A caller's stream is yielded as is, and
    the caller discards it on failure. A path is written to a staging file beside
    it, which replaces the path only when the block ends without error: a link is
    followed, an existing file keeps its permission bits, and `meta`'s `mtime` and
    `atime` (a File's record times) are set on the new file. A failure leaves the
    path as it was. Devices, pipes and descriptors are written directly."""
    if not isinstance(target, (str, os.PathLike)):
        yield target
        return
    name = os.fspath(target)
    if name.endswith(("/", os.sep)):
        raise IsADirectoryError(errno.EISDIR, "a file path is needed, not a directory", name)
    if direct_output(name):
        with open(name, "wb") as stream:
            yield stream
        return
    path = os.path.realpath(name)
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        raise FileNotFoundError(errno.ENOENT, "the destination directory does not exist", name)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except FileNotFoundError:
        mode = None
    temp = os.path.join(folder, f".{os.path.basename(path)}.{secrets.token_hex(4)}.part")
    # 0o666 less the umask, as open() gives a new file.
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)
    try:
        with os.fdopen(fd, "wb") as stream:
            yield stream
        if mode is not None and os.name == "posix":
            os.chmod(temp, mode)
        os.replace(temp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temp)
        raise
    set_times(path, meta)


def set_times(path: str, meta: dict | None) -> None:
    """Set a written file's modification and access times from record times, when
    the record has an `mtime` and the filesystem takes it. The change and creation
    times cannot be set on Linux: they stay in the record's metadata only."""
    mtime = epoch_ns((meta or {}).get("mtime"))
    if mtime is None:
        return
    atime = epoch_ns(meta.get("atime"))
    try:
        if atime is None:
            atime = os.stat(path).st_atime_ns
        os.utime(path, ns=(atime, mtime))
    except (OSError, OverflowError, ValueError):
        pass  # a time the filesystem cannot hold, such as a year before 1970 on some systems


@contextlib.contextmanager
def opened(target, meta: dict | None = None):
    """write_many's destination: a path goes through `destination`, and a context
    manager yields the caller's writer. A writer that suppresses an error never
    turns a failed file into a written one."""
    if isinstance(target, (str, os.PathLike)):
        with destination(target, meta) as output:
            yield output
        return
    failure = None
    with target as output:
        try:
            yield output
        except BaseException as exc:
            failure = exc
            raise
    if failure is not None:
        raise failure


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
