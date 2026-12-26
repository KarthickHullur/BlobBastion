"""Azure Blob / Azurite retrieval client powered by azure-storage-blob."""

from __future__ import annotations

from typing import Any

from azure.core.exceptions import AzureError, ResourceNotFoundError
from azure.storage.blob import BlobServiceClient

from app.config import Settings, get_settings
from app.proxy import ObjectPayload, StorageBackendError, StorageObjectNotFoundError


class BlobProxyClient:
    """Fetches blobs from Azure Blob Storage or local Azurite emulator."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._service_client = BlobServiceClient.from_connection_string(
            self.settings.azure_connection_string
        )

    def fetch_blob(self, container: str, blob_name: str) -> ObjectPayload:
        """Retrieve an Azure blob and return decoded UTF-8 text plus metadata."""
        try:
            blob_client = self._service_client.get_blob_client(
                container=container, blob=blob_name
            )
            properties = blob_client.get_blob_properties()
            raw_bytes: bytes = blob_client.download_blob().readall()
        except ResourceNotFoundError as exc:
            raise StorageObjectNotFoundError(
                f"Azure blob not found: {container}/{blob_name}"
            ) from exc
        except AzureError as exc:
            raise StorageBackendError(
                f"Azure Blob backend error for {container}/{blob_name}: {exc}"
            ) from exc

        text = raw_bytes.decode("utf-8", errors="replace")
        content_settings = getattr(properties, "content_settings", None)
        last_modified = getattr(properties, "last_modified", None)

        metadata: dict[str, Any] = {
            "backend": "azure_blob",
            "bucket_or_container": container,
            "object_key": blob_name,
            "content_type": (
                getattr(content_settings, "content_type", None)
                or "application/octet-stream"
            ),
            "content_length": getattr(properties, "size", len(raw_bytes)),
            "etag": str(getattr(properties, "etag", "") or "").strip('"'),
            "last_modified": last_modified.isoformat() if last_modified else None,
            "user_metadata": dict(getattr(properties, "metadata", None) or {}),
        }
        return ObjectPayload(text=text, raw_bytes=raw_bytes, metadata=metadata)
