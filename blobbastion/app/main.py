"""BLOBBASTION FastAPI inline AI storage firewall proxy."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException, Query, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from app.audit.logger import AuditLogger
from app.config import get_settings
from app.policy.engine import PolicyEngine
from app.proxy import ObjectPayload, StorageBackendError, StorageObjectNotFoundError

settings = get_settings()
policy_engine = PolicyEngine(settings=settings)
audit_logger = AuditLogger(log_path=settings.audit_log_path)

_s3_client: Any = None
_blob_client: Any = None


def get_s3_client() -> Any:
    """Lazily create S3/MinIO proxy client."""
    global _s3_client
    if _s3_client is None:
        from app.proxy.s3_client import S3ProxyClient

        _s3_client = S3ProxyClient(settings=settings)
    return _s3_client


def get_blob_client() -> Any:
    """Lazily create Azure Blob/Azurite proxy client."""
    global _blob_client
    if _blob_client is None:
        from app.proxy.blob_client import BlobProxyClient

        _blob_client = BlobProxyClient(settings=settings)
    return _blob_client


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    policy_version: str
    default_role: str
    loaded_roles: list[str]


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "Inline AI storage firewall for S3/MinIO and Azure Blob/Azurite. "
        "Intercepts object reads in flight, scans for PII/secrets/prompt injections, "
        "enforces YAML role policies, and emits structured JSONL audit logs."
    ),
)


def _process_payload(
    *,
    payload: ObjectPayload,
    agent_role: str,
    response: Response,
) -> JSONResponse:
    """Evaluate payload against policy, log audit record, and build HTTP response."""
    request_id = f"req_{uuid4().hex[:12]}"
    decision = policy_engine.evaluate(payload.text, agent_role=agent_role)

    audit_record = audit_logger.log_event(
        request_id=request_id,
        agent_role=decision.agent_role,
        storage_backend=str(payload.metadata.get("backend", "unknown")),
        bucket_or_container=str(payload.metadata.get("bucket_or_container", "")),
        object_key=str(payload.metadata.get("object_key", "")),
        raw_bytes=payload.raw_bytes,
        verdict=decision.verdict,
        findings=decision.findings,
    )

    headers = {
        "X-BlobBastion-Verdict": decision.verdict,
        "X-BlobBastion-Request-Id": request_id,
        "X-BlobBastion-Agent-Role": decision.agent_role,
    }

    if decision.verdict == "BLOCK":
        return JSONResponse(
            status_code=403,
            headers=headers,
            content={
                "request_id": request_id,
                "verdict": decision.verdict,
                "agent_role": decision.agent_role,
                "sha256_hash": audit_record["sha256_hash"],
                "detail": "Object read blocked by BLOBBASTION inline security policy.",
                "findings": decision.findings,
                "metadata": payload.metadata,
            },
        )

    response.headers.update(headers)
    return JSONResponse(
        status_code=200,
        headers=headers,
        content={
            "request_id": request_id,
            "verdict": decision.verdict,
            "agent_role": decision.agent_role,
            "sha256_hash": audit_record["sha256_hash"],
            "payload": decision.sanitized_payload,
            "findings": decision.findings,
            "metadata": payload.metadata,
        },
    )


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health_check() -> HealthResponse:
    """Service health and loaded policy summary."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        policy_version=policy_engine.version,
        default_role=policy_engine.default_role,
        loaded_roles=sorted(policy_engine.roles.keys()),
    )


@app.get("/s3/{bucket}/{object_key:path}", tags=["proxy"])
def proxy_s3_object(
    bucket: str,
    object_key: str,
    response: Response,
    x_agent_role: str = Header(default="support-agent", alias="X-Agent-Role"),
) -> JSONResponse:
    """Intercept and inspect an S3 / MinIO GetObject read."""
    try:
        payload = get_s3_client().fetch_object(bucket=bucket, object_key=object_key)
    except StorageObjectNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except StorageBackendError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return _process_payload(payload=payload, agent_role=x_agent_role, response=response)


@app.get("/blob/{container}/{blob_name:path}", tags=["proxy"])
def proxy_azure_blob(
    container: str,
    blob_name: str,
    response: Response,
    x_agent_role: str = Header(default="support-agent", alias="X-Agent-Role"),
) -> JSONResponse:
    """Intercept and inspect an Azure Blob / Azurite read."""
    try:
        payload = get_blob_client().fetch_blob(container=container, blob_name=blob_name)
    except StorageObjectNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except StorageBackendError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return _process_payload(payload=payload, agent_role=x_agent_role, response=response)


@app.get("/audit", tags=["audit"])
def list_audit_events(
    limit: int = Query(default=100, ge=1, le=1000),
) -> dict[str, Any]:
    """Return recent structured JSONL audit log entries."""
    events = audit_logger.read_events(limit=limit)
    return {
        "count": len(events),
        "log_path": str(audit_logger.log_path),
        "events": events,
    }
