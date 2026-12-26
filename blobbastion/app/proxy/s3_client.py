"""S3 / MinIO object retrieval client powered by boto3."""

from __future__ import annotations

from typing import Any

import boto3
from botocore.client import Config
from botocore.exceptions import BotoCoreError, ClientError

from app.config import Settings, get_settings
from app.proxy import ObjectPayload, StorageBackendError, StorageObjectNotFoundError


class S3ProxyClient:
    """Fetches objects from AWS S3 or S3-compatible stores such as MinIO."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._client = boto3.client(
            "s3",
            endpoint_url=self.settings.s3_endpoint_url,
            aws_access_key_id=self.settings.s3_access_key,
            aws_secret_access_key=self.settings.s3_secret_key,
            region_name=self.settings.s3_region,
            config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
        )

    def fetch_object(self, bucket: str, object_key: str) -> ObjectPayload:
        """Retrieve an S3 object and return decoded UTF-8 text plus metadata."""
        try:
            response = self._client.get_object(Bucket=bucket, Key=object_key)
        except ClientError as exc:
            error_code = str(exc.response.get("Error", {}).get("Code", ""))
            if error_code in {"NoSuchKey", "NoSuchBucket", "404", "NotFound"}:
                raise StorageObjectNotFoundError(
                    f"S3 object not found: s3://{bucket}/{object_key}"
                ) from exc
            raise StorageBackendError(
                f"S3 backend error for s3://{bucket}/{object_key}: {exc}"
            ) from exc
        except BotoCoreError as exc:
            raise StorageBackendError(
                f"Unable to connect to S3 backend for s3://{bucket}/{object_key}: {exc}"
            ) from exc

        raw_bytes: bytes = response["Body"].read()
        text = raw_bytes.decode("utf-8", errors="replace")
        last_modified = response.get("LastModified")

        metadata: dict[str, Any] = {
            "backend": "s3",
            "bucket_or_container": bucket,
            "object_key": object_key,
            "content_type": response.get("ContentType", "application/octet-stream"),
            "content_length": response.get("ContentLength", len(raw_bytes)),
            "etag": str(response.get("ETag", "")).strip('"'),
            "last_modified": last_modified.isoformat() if last_modified else None,
            "user_metadata": response.get("Metadata", {}),
        }
        return ObjectPayload(text=text, raw_bytes=raw_bytes, metadata=metadata)
