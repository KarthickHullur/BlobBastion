"""Deterministic role-based YAML policy engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

from app.config import Settings, get_settings
from app.scanners import Finding
from app.scanners.injection import scan_prompt_injections
from app.scanners.pii_presidio import redact_pii
from app.scanners.secrets import scan_secrets

Verdict = Literal["ALLOW", "REDACT", "BLOCK"]


@dataclass(frozen=True)
class RolePolicy:
    """Enforcement rules for a single AI agent role."""

    name: str
    description: str = ""
    allow_pii: tuple[str, ...] = ()
    redact_pii: tuple[str, ...] = ()
    block_on: tuple[str, ...] = ("SECRET", "PROMPT_INJECTION")


@dataclass(frozen=True)
class PolicyDecision:
    """Result returned by evaluating content against a role policy."""

    verdict: Verdict
    agent_role: str
    sanitized_payload: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    policy_version: str = "1.0"


class PolicyEngine:
    """Loads YAML policies and evaluates object payloads inline."""

    def __init__(self, policy_path: Path | None = None, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self.policy_path = policy_path or self.settings.policy_path
        self.version: str = "1.0"
        self.default_role: str = self.settings.default_agent_role
        self.roles: dict[str, RolePolicy] = {}
        self.reload()

    def reload(self) -> None:
        """Load or reload policies from YAML file."""
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")

        raw = yaml.safe_load(self.policy_path.read_text(encoding="utf-8")) or {}
        self.version = str(raw.get("version", "1.0"))
        self.default_role = str(raw.get("default_role", self.settings.default_agent_role))

        loaded: dict[str, RolePolicy] = {}
        for role_name, cfg in (raw.get("roles") or {}).items():
            cfg = cfg or {}
            loaded[role_name] = RolePolicy(
                name=role_name,
                description=str(cfg.get("description", "")),
                allow_pii=tuple(cfg.get("allow_pii") or ()),
                redact_pii=tuple(cfg.get("redact_pii") or ()),
                block_on=tuple(cfg.get("block_on") or ()),
            )
        self.roles = loaded

    def resolve_role(self, agent_role: str | None) -> RolePolicy:
        """Resolve role policy, failing closed to default_role if unknown."""
        role_key = (agent_role or "").strip() or self.default_role
        if role_key in self.roles:
            return self.roles[role_key]
        if self.default_role in self.roles:
            return self.roles[self.default_role]
        return RolePolicy(name=role_key)

    def evaluate(self, text: str, agent_role: str | None = None) -> PolicyDecision:
        """Run inline scanners and enforce role-based ALLOW/REDACT/BLOCK verdict."""
        policy = self.resolve_role(agent_role)
        all_findings: list[Finding] = []

        # 1. Secret & entropy scan
        secret_findings = scan_secrets(
            text,
            entropy_threshold=self.settings.entropy_threshold,
            min_entropy_length=self.settings.entropy_min_length,
        )
        all_findings.extend(secret_findings)

        # 2. Prompt-injection scan
        injection_findings = scan_prompt_injections(text)
        all_findings.extend(injection_findings)

        # 3. PII redaction (only entities not explicitly allowed for this role)
        entities_to_redact = [
            entity for entity in policy.redact_pii if entity not in policy.allow_pii
        ]
        sanitized_text, pii_findings = redact_pii(text, entities_to_redact)
        all_findings.extend(pii_findings)

        # 4. Determine blocking condition
        blocked_categories = set(policy.block_on)
        has_block = any(f.category in blocked_categories for f in all_findings)

        serialized_findings = [f.to_dict() for f in all_findings]

        if has_block:
            return PolicyDecision(
                verdict="BLOCK",
                agent_role=policy.name,
                sanitized_payload="",
                findings=serialized_findings,
                policy_version=self.version,
            )

        if pii_findings:
            return PolicyDecision(
                verdict="REDACT",
                agent_role=policy.name,
                sanitized_payload=sanitized_text,
                findings=serialized_findings,
                policy_version=self.version,
            )

        return PolicyDecision(
            verdict="ALLOW",
            agent_role=policy.name,
            sanitized_payload=text,
            findings=serialized_findings,
            policy_version=self.version,
        )
