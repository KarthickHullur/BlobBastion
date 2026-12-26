# BlobBastion

An inline AI storage firewall for **AWS S3** and **Azure Blob Storage**. Before an AI agent reads an object, BlobBastion inspects the payload for secrets, prompt injections, and PII, then enforces role-based policies to **ALLOW**, **REDACT**, or **BLOCK** the read—while logging every decision to a JSONL audit trail.

## Why BlobBastion?

Most data scanners inspect files *after* ingestion. BlobBastion sits **inline** in the read path between your AI agents and object storage, so sensitive credentials, prompt-injection payloads, or unredacted PII never enter an agent's context window.

## Key Features

- **Dual-Backend Parity:** Unified inline proxy for S3-compatible storage (MinIO / AWS S3) and Azure Blob Storage (Azurite / Azure).
- **Multi-Layer Inspection:** Detects secrets (`secret_regex`), prompt injections (`injection_regex`), and PII (`presidio` + `regex_fallback`).
- **Role-Based Access Control (RBAC):** Per-role policies via the `X-Agent-Role` header (e.g., `support-agent`, `finance-agent`).
- **Verdict Enforcement:** Returns `ALLOW`, `REDACT` (masks PII before returning), or `BLOCK` (HTTP `403` with structured findings).
- **Tamper-Evident Audit Logging:** Appends every request, SHA-256 hash, role, verdict, and finding span to `logs/audit.jsonl`.

## Architecture

```text
AI Agent (X-Agent-Role)
        │
        ▼
┌──────────────────────────────┐
│  blobbastion-proxy (:8000)   │
│  FastAPI · Policy · Scanner  │
└───────┬──────────────┬───────┘
        │              │
        ▼              ▼
  MinIO / S3     Azurite / Azure
   (:9000)          (:10000)
        │
        ▼
  logs/audit.jsonl (bind mount)
