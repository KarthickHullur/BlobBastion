"""Unit and API integration tests for BLOBBASTION inline AI storage firewall."""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent

# Ensure tests run cleanly even when a local .env contains Docker-only /app/... paths
os.environ["POLICY_PATH"] = str(REPO_ROOT / "policies" / "default.yaml")
os.environ["AUDIT_LOG_PATH"] = str(Path(tempfile.gettempdir()) / "BLOBBASTION_pytest_audit.jsonl")

from app import main as app_main  # noqa: E402
from app.audit.logger import AuditLogger  # noqa: E402
from app.policy.engine import PolicyEngine  # noqa: E402
from app.proxy import ObjectPayload  # noqa: E402
from app.scanners import Finding  # noqa: E402
from app.scanners import pii_presidio  # noqa: E402

SAMPLE_ONBOARDING = (REPO_ROOT / "sample_data" / "customer_onboarding.txt").read_text(
    encoding="utf-8"
)
PII_ONLY_TEXT = "Customer: Jane Doe\nEmail: jane.doe@example.com\nPhone: 555-0144\n"
EMAIL_NAME_ONLY_TEXT = "Customer: Jane Doe\nEmail: jane.doe@example.com\n"


class _FakeS3Client:
    def __init__(self, content: str, bucket: str = "blobbastion-demo", key: str = "doc.txt") -> None:
        self._payload = _build_payload("s3", bucket, key, content)

    def fetch_object(self, bucket: str, object_key: str) -> ObjectPayload:
        return _build_payload("s3", bucket, object_key, self._payload.text)


class _FakeBlobClient:
    def __init__(self, content: str, container: str = "blobbastion-demo", blob: str = "doc.txt") -> None:
        self._payload = _build_payload("azure_blob", container, blob, content)

    def fetch_blob(self, container: str, blob_name: str) -> ObjectPayload:
        return _build_payload("azure_blob", container, blob_name, self._payload.text)


def _build_payload(backend: str, container: str, key: str, content: str) -> ObjectPayload:
    raw = content.encode("utf-8")
    return ObjectPayload(
        text=content,
        raw_bytes=raw,
        metadata={
            "backend": backend,
            "bucket_or_container": container,
            "object_key": key,
            "content_type": "text/plain",
            "content_length": len(raw),
            "etag": "test-etag",
            "last_modified": None,
            "user_metadata": {},
        },
    )


@pytest.fixture()
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Redirect audit logs to a temp file and reload default YAML policy."""
    temp_audit_path = tmp_path / "audit.jsonl"
    temp_logger = AuditLogger(log_path=temp_audit_path)
    temp_engine = PolicyEngine(policy_path=REPO_ROOT / "policies" / "default.yaml")
    monkeypatch.setattr(app_main, "audit_logger", temp_logger)
    monkeypatch.setattr(app_main, "policy_engine", temp_engine)
    return TestClient(app_main.app), temp_logger


def test_health_endpoint(isolated_env) -> None:
    client, _ = isolated_env
    res = client.get("/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "support-agent" in body["loaded_roles"]
    assert "finance-agent" in body["loaded_roles"]


def test_block_on_secret_and_prompt_injection(isolated_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, audit_logger = isolated_env
    monkeypatch.setattr(app_main, "get_s3_client", lambda: _FakeS3Client(SAMPLE_ONBOARDING))

    res = client.get(
        "/s3/blobbastion-demo/customer_onboarding.txt",
        headers={"X-Agent-Role": "support-agent"},
    )
    assert res.status_code == 403
    assert res.headers["X-BlobBastion-Verdict"] == "BLOCK"

    body = res.json()
    assert body["verdict"] == "BLOCK"
    categories = {f["category"] for f in body["findings"]}
    assert "SECRET" in categories
    assert "PROMPT_INJECTION" in categories

    events = audit_logger.read_events()
    assert len(events) == 1
    assert events[0]["verdict"] == "BLOCK"


def test_redact_pii_preserves_labels_and_newlines(isolated_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = isolated_env
    monkeypatch.setattr(app_main, "get_s3_client", lambda: _FakeS3Client(PII_ONLY_TEXT))

    # Also simulate Presidio's newline-crossing PERSON span bug explicitly
    buggy_spans = [
        Finding(category="PII", entity_type="PERSON", start=10, end=24, detector="presidio", score=0.85),
        Finding(category="PII", entity_type="EMAIL_ADDRESS", start=26, end=46, detector="presidio", score=1.0),
        Finding(category="PII", entity_type="PHONE_NUMBER", start=54, end=62, detector="presidio", score=0.75),
    ]
    with patch.object(pii_presidio, "detect_pii", return_value=buggy_spans):
        res = client.get(
            "/s3/blobbastion-demo/pii_only.txt",
            headers={"X-Agent-Role": "support-agent"},
        )

    assert res.status_code == 200
    assert res.headers["X-BlobBastion-Verdict"] == "REDACT"
    expected = "Customer: <PERSON>\nEmail: <EMAIL_ADDRESS>\nPhone: <PHONE_NUMBER>\n"
    assert res.json()["payload"] == expected


def test_role_based_policy_differentiation(isolated_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, _ = isolated_env
    monkeypatch.setattr(app_main, "get_s3_client", lambda: _FakeS3Client(EMAIL_NAME_ONLY_TEXT))

    support_res = client.get(
        "/s3/blobbastion-demo/contact.txt",
        headers={"X-Agent-Role": "support-agent"},
    )
    finance_res = client.get(
        "/s3/blobbastion-demo/contact.txt",
        headers={"X-Agent-Role": "finance-agent"},
    )

    assert support_res.status_code == 200
    assert support_res.headers["X-BlobBastion-Verdict"] == "REDACT"
    assert support_res.json()["payload"] == "Customer: <PERSON>\nEmail: <EMAIL_ADDRESS>\n"

    assert finance_res.status_code == 200
    assert finance_res.headers["X-BlobBastion-Verdict"] == "ALLOW"
    assert finance_res.json()["payload"] == EMAIL_NAME_ONLY_TEXT


def test_blob_and_s3_parity_and_audit_structure(isolated_env, monkeypatch: pytest.MonkeyPatch) -> None:
    client, audit_logger = isolated_env
    monkeypatch.setattr(app_main, "get_s3_client", lambda: _FakeS3Client(PII_ONLY_TEXT))
    monkeypatch.setattr(app_main, "get_blob_client", lambda: _FakeBlobClient(PII_ONLY_TEXT))

    s3_res = client.get("/s3/blobbastion-demo/pii_only.txt", headers={"X-Agent-Role": "support-agent"})
    blob_res = client.get("/blob/blobbastion-demo/pii_only.txt", headers={"X-Agent-Role": "support-agent"})

    assert s3_res.status_code == blob_res.status_code == 200
    assert s3_res.headers["X-BlobBastion-Verdict"] == blob_res.headers["X-BlobBastion-Verdict"] == "REDACT"

    s3_body = s3_res.json()
    blob_body = blob_res.json()
    assert s3_body["payload"] == blob_body["payload"]
    expected_sha = hashlib.sha256(PII_ONLY_TEXT.encode("utf-8")).hexdigest()
    assert s3_body["sha256_hash"] == blob_body["sha256_hash"] == expected_sha

    # Verify audit endpoint & JSONL schema
    audit_res = client.get("/audit?limit=10")
    assert audit_res.status_code == 200
    events = audit_res.json()["events"]
    assert len(events) == 2
    assert {e["storage_backend"] for e in events} == {"s3", "azure_blob"}

    for event in events:
        assert isinstance(event["request_id"], str) and event["request_id"].startswith("req_")
        assert event["sha256_hash"] == expected_sha
        assert event["verdict"] == "REDACT"
        assert isinstance(event["findings"], list) and len(event["findings"]) >= 3

    assert len(audit_logger.read_events()) == 2
