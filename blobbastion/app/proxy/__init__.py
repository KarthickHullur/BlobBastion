"""Storage proxy clients for S3/MinIO and Azure Blob/Azurite."""

from dataclasses import dataclass
from typing import Any


class StorageObjectNotFoundError(FileNotFoundError):
    """Raised when a requested object or blob does not exist."""


class StorageBackendError(RuntimeError):
    """Raised when an upstream object storage backend call fails."""


@dataclass(frozen=True)
class ObjectPayload:
    """Normalized object payload returned by storage proxy clients."""

    text: str
    raw_bytes: bytes
    metadata: dict[str, Any]
