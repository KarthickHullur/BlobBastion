"""Thread-safe JSONL audit logger capturing every inspected storage read."""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.config import get_settings

VERDICT_EVENT_NAME = "blobbastion.verdict"
_VERDICT_LOGGER_NAME = "blobbastion.audit"


class _StdoutHandler(logging.Handler):
    """Writes single-line JSON log records to the current sys.stdout."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = self.format(record)
            sys.stdout.write(msg + "\n")
            sys.stdout.flush()
        except Exception:
            self.handleError(record)


def _get_verdict_logger() -> logging.Logger:
    """Return the dedicated stdout JSON logger (idempotently configured)."""
    logger = logging.getLogger(_VERDICT_LOGGER_NAME)
    if not logger.handlers:
        handler = _StdoutHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def emit_verdict_log(
    *,
    verdict: str,
    status_code: int,
    backend: str,
    path: str,
    role: str,
    findings: list[dict[str, Any]],
    latency_ms: float,
) -> dict[str, Any]:
    """Emit a single-line structured JSON audit entry to stdout without raw data."""
    normalized_backend = "blob" if backend.lower() in {"blob", "azure_blob"} else backend.lower()
    matched_entities = sorted(
        {
            str(entity_name)
            for item in findings
            if (entity_name := item.get("type") or item.get("entity_type"))
        }
    )

    entry: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": VERDICT_EVENT_NAME,
        "verdict": verdict,
        "status_code": int(status_code),
        "backend": normalized_backend,
        "path": path,
        "role": role,
        "matched_entities": matched_entities,
        "latency_ms": round(float(latency_ms), 2),
    }
    _get_verdict_logger().info(json.dumps(entry, separators=(",", ":")))
    return entry


class AuditLogger:
    """Appends structured JSON Lines records to the configured audit log file."""

    def __init__(self, log_path: Path | None = None) -> None:
        self.log_path = log_path or get_settings().audit_log_path
        self._lock = threading.Lock()
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if not self.log_path.exists():
            self.log_path.touch()

    @staticmethod
    def sha256_hex(raw_bytes: bytes) -> str:
        """Compute lowercase SHA-256 hex digest of raw object bytes."""
        return hashlib.sha256(raw_bytes).hexdigest()

    def log_event(
        self,
        *,
        agent_role: str,
        storage_backend: str,
        bucket_or_container: str,
        object_key: str,
        raw_bytes: bytes,
        verdict: str,
        findings: list[dict[str, Any]],
        request_id: str | None = None,
    ) -> dict[str, Any]:
        """Write one JSONL audit event and return the recorded dict."""
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "request_id": request_id or f"req_{uuid4().hex[:12]}",
            "agent_role": agent_role,
            "storage_backend": storage_backend,
            "bucket_or_container": bucket_or_container,
            "object_key": object_key,
            "sha256_hash": self.sha256_hex(raw_bytes),
            "verdict": verdict,
            "findings": findings,
        }

        line = json.dumps(record, separators=(",", ":")) + "\n"
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(line)

        return record

    def read_events(self, limit: int = 100) -> list[dict[str, Any]]:
        """Read the most recent JSONL audit entries (newest last)."""
        if not self.log_path.exists():
            return []

        with self._lock:
            lines = [
                line.strip()
                for line in self.log_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

        events: list[dict[str, Any]] = []
        for line in lines[-max(1, limit) :]:
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return events
