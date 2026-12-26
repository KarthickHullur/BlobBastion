"""Thread-safe JSONL audit logger capturing every inspected storage read."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import uuid4

from app.config import get_settings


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
