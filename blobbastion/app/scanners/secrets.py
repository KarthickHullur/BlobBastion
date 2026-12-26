"""Secret scanner combining deterministic regex rules and Shannon entropy analysis."""

from __future__ import annotations

import math
import re
from collections import Counter

from app.scanners import Finding

_AWS_KEY_PATTERN = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")

_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret(?:[_-]?key)?|password)\b"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9/+=_.-]{6,})['\"]?"
)

_HIGH_ENTROPY_CANDIDATE = re.compile(r"\b[A-Za-z0-9+/=_-]{20,}\b")


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for a string."""
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def scan_secrets(
    text: str,
    entropy_threshold: float = 4.5,
    min_entropy_length: int = 20,
) -> list[Finding]:
    """Scan text for cloud keys, credential assignments, and high-entropy secrets."""
    if not text:
        return []

    findings: list[Finding] = []
    seen_spans: set[tuple[int, int]] = set()

    # 1. AWS access key patterns
    for match in _AWS_KEY_PATTERN.finditer(text):
        span = match.span()
        seen_spans.add(span)
        findings.append(
            Finding(
                category="SECRET",
                entity_type="AWS_ACCESS_KEY",
                start=span[0],
                end=span[1],
                detector="secret_regex",
                score=0.99,
            )
        )

    # 2. Explicit credential assignments (api_key=..., token=..., password=...)
    for match in _ASSIGNMENT_PATTERN.finditer(text):
        span = match.span(2)
        if span in seen_spans:
            continue
        key_name = match.group(1).upper().replace("-", "_")
        seen_spans.add(span)
        findings.append(
            Finding(
                category="SECRET",
                entity_type=f"CREDENTIAL_{key_name}",
                start=span[0],
                end=span[1],
                detector="secret_assignment",
                score=0.92,
            )
        )

    # 3. High-entropy string tokens
    for match in _HIGH_ENTROPY_CANDIDATE.finditer(text):
        span = match.span()
        if any(span[0] >= s and span[1] <= e for s, e in seen_spans):
            continue
        token = match.group(0)
        if len(token) < min_entropy_length:
            continue
        # Require mixed character classes to reduce false positives on prose/identifiers
        has_digit = any(ch.isdigit() for ch in token)
        has_alpha = any(ch.isalpha() for ch in token)
        if not (has_digit and has_alpha):
            continue
        entropy = shannon_entropy(token)
        if entropy >= entropy_threshold:
            seen_spans.add(span)
            findings.append(
                Finding(
                    category="SECRET",
                    entity_type="HIGH_ENTROPY_SECRET",
                    start=span[0],
                    end=span[1],
                    detector="shannon_entropy",
                    score=min(1.0, entropy / 6.0),
                )
            )

    findings.sort(key=lambda item: item.start)
    return findings
