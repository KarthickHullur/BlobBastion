"""Modular inline content scanners.

Each scanner exposes pure Python functions returning structured findings dicts so
hot inspection loops can later be replaced by native/Rust extensions via PyO3.
"""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Finding:
    """Normalized finding emitted by any scanner."""

    category: str  # PII | SECRET | PROMPT_INJECTION
    entity_type: str
    start: int
    end: int
    detector: str
    score: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "type": self.entity_type,
            "start": self.start,
            "end": self.end,
            "detector": self.detector,
            "score": round(self.score, 3),
        }
