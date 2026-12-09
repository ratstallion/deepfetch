"""The deepfetch error tree.

Every error deepfetch raises derives from DeepfetchError. Storage errors other
than a failed pin (412 or a changed ETag) are the reader's own exceptions and
reach the caller unwrapped.
"""

from __future__ import annotations


class DeepfetchError(Exception):
    """Base class for every error deepfetch raises."""

    def __reduce__(self):
        # Rebuilt without calling __init__, whose arguments differ per subclass, so an
        # error crosses a process pool with its message and attributes intact.
        return _rebuild, (type(self), self.args, self.__dict__)


def _rebuild(cls: type[DeepfetchError], args: tuple, state: dict) -> DeepfetchError:
    error = Exception.__new__(cls)
    error.args = args
    error.__dict__.update(state)
    return error


# Pointer and Manifest input


class InvalidPointer(DeepfetchError):
    """A pointer string or JSON form that does not decode."""


class UnsupportedPointerVersion(InvalidPointer):
    def __init__(self, version: int, supported: int) -> None:
        super().__init__(f"pointer version {version} is newer than this deepfetch reads (up to {supported})")
        self.version = version


class UnsupportedFormat(InvalidPointer):
    def __init__(self, format: str) -> None:
        super().__init__(f"unknown Layer format {format!r}")
        self.format = format


class UnsupportedNesting(DeepfetchError):
    """A pointer with more Layers than this release fetches. 0.4 fetches any depth,
    so deepfetch no longer raises it. The name stays for callers that catch it."""


class DiscardLimitExceeded(DeepfetchError):
    """Reaching a read's start inside compressed bytes would decode and discard
    more than the call's discard_limit ("Decide what a read inside compressed bytes
    may cost")."""

    def __init__(self, discard: int, limit: int) -> None:
        super().__init__(f"reaching this Member decodes and discards {discard} bytes, over the "
                         f"discard_limit of {limit}; pass discard_limit=None to allow it")
        self.discard, self.limit = discard, limit


class InvalidManifest(DeepfetchError):
    """A Manifest stream that does not decode, or has an unknown format version."""


# Storage pin


class ObjectChanged(DeepfetchError):
    """The storage object no longer matches the pinned ETag or version."""

    def __init__(self, bucket: str, key: str, expected: str, actual: str | None = None) -> None:
        got = f", storage has {actual!r}" if actual else ""
        super().__init__(f"s3://{bucket}/{key} changed: pointer pins ETag {expected!r}{got}")
        self.bucket, self.key, self.expected, self.actual = bucket, key, expected, actual


# Archive structure


class InvalidArchive(DeepfetchError):
    """The bytes are an Archive, Image or Filesystem deepfetch cannot read: a bad
    signature or checksum, a structure that overruns its bytes, an unsupported variant."""


class NotAnArchive(InvalidArchive):
    """A scan found no format deepfetch reads in the bytes. A walker that calls
    `scan_member` on every file catches this one and treats the file as a file."""


class MemberMismatch(DeepfetchError):
    """The bytes at the pointer's address belong to a different Member: the zip
    local header name, or the NTFS, ext or FAT entry, differs from the Layer."""


# Integrity


class IntegrityError(DeepfetchError):
    """Fetched bytes fail a size, CRC or length check."""


class CRCMismatch(IntegrityError):
    pass


class SizeMismatch(IntegrityError):
    pass


class ShortRead(IntegrityError):
    """A reader returned fewer bytes than the range needed."""


class CorruptData(IntegrityError):
    """A compressed stream does not decode. The decoder's own exception is the cause."""


# Decoding


class UnsupportedCompressionMethod(DeepfetchError):
    """No decoder for the method. `extra` names the deepfetch extra that adds one, if any."""

    def __init__(self, method: int, name: str | None = None, *, extra: str | None = None) -> None:
        label = f"{method} ({name})" if name else str(method)
        hint = f"; install deepfetch[{extra}] to decode it" if extra else ""
        super().__init__(f"no decoder for compression method {label}{hint}; raw fetch still works")
        self.method, self.method_name, self.extra = method, name, extra


class EncryptedMember(DeepfetchError):
    """The Member or volume is encrypted. Raw fetch still works.

    `password_helps` is True when `password=` or `keys=` can open it, and False for
    encryption deepfetch does not decrypt (PKWARE strong encryption, EFS, fscrypt,
    EnCase, encrypted APFS). `extra` names the deepfetch extra to install first, if
    one is missing."""

    def __init__(self, message: str, *, password_helps: bool = True, extra: str | None = None) -> None:
        super().__init__(message)
        self.password_helps, self.extra = password_helps, extra


class WrongPassword(EncryptedMember):
    """The password does not decrypt the Member: the AES verifier or the ZipCrypto
    check byte does not match."""


# Warnings


class ExtraUnavailableWarning(UserWarning):
    """An extra's package is installed but cannot be used, so the decoders it would
    speed up run in pure Python. Fetches still return the same bytes, more slowly.
    Emitted at most once per process per extra, at the first decode that needs it.
    `warnings.simplefilter("error", ExtraUnavailableWarning)` turns it into an
    exception raised from that fetch."""
