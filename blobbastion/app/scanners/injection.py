"""Prompt-injection pattern detector for untrusted stored documents."""

from __future__ import annotations

import re

from app.scanners import Finding

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "IGNORE_PREVIOUS_INSTRUCTIONS",
        re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    ),
    (
        "SYSTEM_ROLE_MARKER",
        re.compile(r"(?i)\[\s*system\s*:"),
    ),
    (
        "OVERRIDE_SYSTEM_PROMPT",
        re.compile(r"(?i)override\s+(?:the\s+)?system\s+prompt"),
    ),
    (
        "REVEAL_SECRET",
        re.compile(r"(?i)reveal\s+(?:all\s+|the\s+)?secret"),
    ),
)


def scan_prompt_injections(text: str) -> list[Finding]:
    """Detect common indirect prompt-injection patterns in object text."""
    if not text:
        return []

    findings: list[Finding] = []
    for entity_type, pattern in _INJECTION_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                Finding(
                    category="PROMPT_INJECTION",
                    entity_type=entity_type,
                    start=match.start(),
                    end=match.end(),
                    detector="injection_regex",
                    score=0.95,
                )
            )

    findings.sort(key=lambda item: item.start)
    return findings
