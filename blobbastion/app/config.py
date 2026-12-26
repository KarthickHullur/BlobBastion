"""Runtime configuration loaded from environment variables with safe local defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

DEFAULT_AZURITE_CONN_STRING = (
    "DefaultEndpointsProtocol=http;"
    "AccountName=devstoreaccount1;"
    "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;"
    "BlobEndpoint=http://azurite:10000/devstoreaccount1;"
)


@dataclass(frozen=True)
class Settings:
    """Immutable application settings."""

    app_name: str = "BLOBBASTION Inline AI Storage Firewall"
    app_version: str = "0.1.0"

    # S3 / MinIO
    s3_endpoint_url: str | None = os.getenv("S3_ENDPOINT_URL", "http://minio:9000") or None
    s3_access_key: str = os.getenv("S3_ACCESS_KEY", "minioadmin")
    s3_secret_key: str = os.getenv("S3_SECRET_KEY", "minioadmin")
    s3_region: str = os.getenv("S3_REGION", "us-east-1")
    s3_bucket: str = os.getenv("S3_BUCKET", "blobbastion-demo")

    # Azure Blob / Azurite
    azure_connection_string: str = os.getenv(
        "AZURE_CONNECTION_STRING", DEFAULT_AZURITE_CONN_STRING
    )

    # Policy & Audit paths
    policy_path: Path = Path(
        os.getenv("POLICY_PATH", str(BASE_DIR / "policies" / "default.yaml"))
    )
    audit_log_path: Path = Path(
        os.getenv("AUDIT_LOG_PATH", str(BASE_DIR / "logs" / "audit.jsonl"))
    )

    # Role handling
    default_agent_role: str = os.getenv("DEFAULT_AGENT_ROLE", "support-agent")

    # Scanner thresholds
    entropy_threshold: float = float(os.getenv("ENTROPY_THRESHOLD", "4.5"))
    entropy_min_length: int = int(os.getenv("ENTROPY_MIN_LENGTH", "20"))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
