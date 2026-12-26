"""PII scanner and anonymizer powered by Microsoft Presidio with regex fallback."""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from typing import Iterable

from app.scanners import Finding

logger = logging.getLogger(__name__)

SUPPORTED_PII_ENTITIES = ("EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "PERSON")

_ENTITY_SPECIFICITY: dict[str, int] = {
    "US_SSN": 4,
    "EMAIL_ADDRESS": 3,
    "PHONE_NUMBER": 2,
    "PERSON": 1,
}

_LEADING_LABEL_RE = re.compile(
    r"^[ \t]*(?i:customer(?:[ \t]+name)?|full[ \t]+name|contact(?:[ \t]+name)?|name|employee|owner)[ \t]*:[ \t]*"
)

_TRAILING_LABEL_RE = re.compile(
    r"(?:[ \t]+(?i:e-?mail|phone|tel(?:ephone)?|mobile|cell|ssn|tax[ \t]+id|address|account|status|tier|notes?|contact|customer|name|owner|id)[ \t]*:?|[ \t]*[:;,])[ \t]*$"
)

_FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "US_SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)[-.\s]?\d{3}[-.\s]?\d{4}|\d{3}[-.\s]\d{3}[-.\s]\d{4}|\b\d{3}-\d{4}\b)(?!\w)"
        ),
    ),
    (
        "PERSON",
        re.compile(
            r"(?i:customer(?:[ \t]+name)?|full[ \t]+name|contact(?:[ \t]+name)?|name|employee|owner)[ \t]*:[ \t]*([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})"
        ),
    ),
)


def _normalize_finding(text: str, finding: Finding) -> Finding | None:
    """Trim whitespace, newlines, and accidental adjacent labels from PII spans."""
    text_len = len(text)
    start = max(0, min(finding.start, text_len))
    end = max(start, min(finding.end, text_len))

    if finding.entity_type == "PERSON":
        segment = text[start:end]
        # Never allow PERSON spans to cross line breaks
        newline_positions = [pos for pos in (segment.find("\n"), segment.find("\r")) if pos != -1]
        if newline_positions:
            end = start + min(newline_positions)
            segment = text[start:end]

        # Strip accidental leading label (e.g., "Customer: ")
        lead_match = _LEADING_LABEL_RE.match(segment)
        if lead_match:
            start += lead_match.end()
            segment = text[start:end]

        # Strip trailing label words or punctuation (e.g., " Email", ":")
        while True:
            trimmed = segment.rstrip(" \t\r\n")
            if len(trimmed) != len(segment):
                end = start + len(trimmed)
                segment = trimmed
            trail_match = _TRAILING_LABEL_RE.search(segment)
            if trail_match and trail_match.start() > 0:
                end = start + trail_match.start()
                segment = text[start:end]
                continue
            break

    # Trim remaining outer whitespace on all entity types
    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1

    if start >= end:
        return None

    if start == finding.start and end == finding.end:
        return finding

    return Finding(
        category=finding.category,
        entity_type=finding.entity_type,
        start=start,
        end=end,
        detector=finding.detector,
        score=finding.score,
    )


def _resolve_overlaps(findings: list[Finding]) -> list[Finding]:
    """Resolve overlapping spans by highest score, specificity, then span length."""
    ranked = sorted(
        findings,
        key=lambda f: (
            -f.score,
            -_ENTITY_SPECIFICITY.get(f.entity_type, 0),
            -(f.end - f.start),
            f.start,
        ),
    )

    accepted: list[Finding] = []
    for candidate in ranked:
        if any(
            candidate.start < existing.end and existing.start < candidate.end
            for existing in accepted
        ):
            continue
        accepted.append(candidate)

    accepted.sort(key=lambda item: item.start)
    return accepted


@lru_cache(maxsize=1)
def _load_presidio() -> tuple[object | None, object | None]:
    """Lazily initialize Presidio engines; return (None, None) if unavailable."""
    try:
        from presidio_analyzer import AnalyzerEngine
        from presidio_anonymizer import AnonymizerEngine

        analyzer = AnalyzerEngine()
        anonymizer = AnonymizerEngine()
        logger.info("Microsoft Presidio analyzer initialized successfully.")
        return analyzer, anonymizer
    except Exception as exc:  # pragma: no cover - environment dependent
        logger.warning(
            "Presidio unavailable (%s); using deterministic regex PII fallback.", exc
        )
        return None, None


def _detect_with_regex(text: str, entities: tuple[str, ...]) -> list[Finding]:
    """Deterministic regex fallback when Presidio or spaCy models are absent."""
    findings: list[Finding] = []
    seen_spans: set[tuple[int, int, str]] = set()

    for entity_type, pattern in _FALLBACK_PATTERNS:
        if entity_type not in entities:
            continue
        for match in pattern.finditer(text):
            start, end = match.span(1) if match.lastindex else match.span(0)
            key = (start, end, entity_type)
            if key in seen_spans:
                continue
            seen_spans.add(key)
            findings.append(
                Finding(
                    category="PII",
                    entity_type=entity_type,
                    start=start,
                    end=end,
                    detector="regex_fallback",
                    score=0.85,
                )
            )

    findings.sort(key=lambda item: (item.start, -(item.end - item.start)))
    return findings


def detect_pii(
    text: str, entities: Iterable[str] = SUPPORTED_PII_ENTITIES
) -> list[Finding]:
    """Detect PII entities using Presidio, falling back cleanly to regex if needed."""
    requested = tuple(e for e in entities if e in SUPPORTED_PII_ENTITIES)
    if not requested or not text:
        return []

    analyzer, _ = _load_presidio()
    if analyzer is not None:
        try:
            results = analyzer.analyze(
                text=text,
                entities=list(requested),
                language="en",
            )
            findings = [
                Finding(
                    category="PII",
                    entity_type=result.entity_type,
                    start=result.start,
                    end=result.end,
                    detector="presidio",
                    score=float(result.score),
                )
                for result in results
            ]
            # Supplement with short 7-digit North American phone numbers (e.g. 555-0199)
            # that Presidio occasionally skips without an area code.
            if "PHONE_NUMBER" in requested:
                existing_spans = {(f.start, f.end) for f in findings}
                for fb in _detect_with_regex(text, ("PHONE_NUMBER",)):
                    if (fb.start, fb.end) not in existing_spans:
                        findings.append(fb)
            findings.sort(key=lambda item: (item.start, -(item.end - item.start)))
            return findings
        except Exception as exc:  # pragma: no cover - runtime fallback
            logger.warning("Presidio analysis failed (%s); falling back to regex.", exc)

    return _detect_with_regex(text, requested)


def redact_pii(text: str, entities_to_redact: Iterable[str]) -> tuple[str, list[Finding]]:
    """Detect and mask requested PII entities into `<ENTITY_TYPE>` placeholders."""
    requested = tuple(e for e in entities_to_redact if e in SUPPORTED_PII_ENTITIES)
    if not requested or not text:
        return text, []

    raw_findings = detect_pii(text, entities=requested)
    if not raw_findings:
        return text, []

    normalized: list[Finding] = []
    for finding in raw_findings:
        cleaned = _normalize_finding(text, finding)
        if cleaned is not None:
            normalized.append(cleaned)

    if not normalized:
        return text, []

    non_overlapping = _resolve_overlaps(normalized)

    # Apply replacements strictly from right to left so adjusted offsets remain exact
    sanitized = text
    for finding in sorted(non_overlapping, key=lambda f: f.start, reverse=True):
        placeholder = f"<{finding.entity_type}>"
        sanitized = sanitized[: finding.start] + placeholder + sanitized[finding.end :]

    return sanitized, non_overlapping
