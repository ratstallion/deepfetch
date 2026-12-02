"""Storage protocols and adapters (ADR 0004)."""

from .base import RESUME_ATTEMPTS, ByteSource, ObjectInfo, ObjectReader, ObjectWriter, UploadSink
from .boto3 import Boto3Reader
from .check import CheckResult, check_store
from .local import LocalReader
from .obstore import ObstoreReader
from .recording import RecordingReader

__all__ = [
    "RESUME_ATTEMPTS", "ByteSource", "ObjectInfo", "ObjectReader", "ObjectWriter", "UploadSink",
    "Boto3Reader", "CheckResult", "LocalReader", "ObstoreReader", "RecordingReader", "check_store",
]
