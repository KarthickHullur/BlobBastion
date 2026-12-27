# BLOBBASTION

**BLOBBASTION — Inline AI Storage Firewall for S3 and Azure Blob. Stop PII, secrets, and prompt injections before your LLM reads them.**

BLOBBASTION sits directly in the object-storage read path for AI agents and RAG pipelines. Every `GetObject` / Blob read is intercepted, scanned in flight, enforced against role-based YAML policies (`ALLOW`, `REDACT`, `BLOCK`), and recorded to a SHA-256 JSONL audit log before bytes enter your model context window.

## Demo

![BlobBastion REDACT and BLOCK verdicts](../Screenshot%202026-12-27%20181738.png)
![BlobBastion structured JSON audit logs](../Screenshot%202026-12-27%20181713.png)

## Architecture Flow

```text
Client / AI Agent
   │
   ▼
FastAPI Proxy  (app/main.py)
   │
   ▼
Inline Scanners  (app/scanners/)
   ├── Presidio PII        (EMAIL_ADDRESS, PHONE_NUMBER, US_SSN, PERSON + regex fallback)
   ├── Secrets             (regex + Shannon entropy)
   └── Prompt Injection    (ignore instructions, [SYSTEM:, override prompt, reveal secret)
   │
   ▼
YAML Policy Engine  (policies/default.yaml -> app/policy/engine.py)
   ├── ALLOW  -> HTTP 200 (original payload)
   ├── REDACT -> HTTP 200 (masked placeholders, X-BlobBastion-Verdict: REDACT)
   └── BLOCK  -> HTTP 403 (payload withheld, X-BlobBastion-Verdict: BLOCK)
   │
   ├── MinIO / S3 & Azurite / Azure Blob  (upstream object storage)
   └── SHA-256 JSONL Audit Log            (logs/audit.jsonl)
```

## Quick Start

```bash
docker compose up --build
```

This starts:
- **BLOBBASTION FastAPI Proxy:** `http://localhost:8000`
- **MinIO (S3 API / Console):** `http://localhost:9000` / `http://localhost:9001` (`cgr.dev/chainguard/minio:latest`)
- **Azurite (Azure Blob emulator):** `http://localhost:10000`

## Verify Endpoints with `curl`

### 1. Health Check
```bash
curl -i http://localhost:8000/health
```

### 2. `403 BLOCK` — Secret & Prompt Injection (`customer_onboarding.txt`)
```bash
curl -i -H "X-Agent-Role: support-agent" \
  http://localhost:8000/s3/blobbastion-demo/customer_onboarding.txt
```

### 3. `200 REDACT` — PII Only (`pii_only.txt`)
```bash
curl -i -H "X-Agent-Role: support-agent" \
  http://localhost:8000/s3/blobbastion-demo/pii_only.txt
```

### 4. Inspect SHA-256 Audit Lineage
```bash
curl -s http://localhost:8000/audit
```

## Benchmarks

Measured locally against the Dockerized stack (`http://localhost:8000`) using `scripts/bench_latency.py` (`role=support-agent`, 5 warmup runs, 50 measured runs per target). Numbers represent end-to-end proxy latency on a single local machine (including MinIO/Azurite reads, Presidio/regex/injection scanning, and verdict enforcement) and will vary with payload size, cold-start warmup, hardware, and network RTT in production.

| Target | Path | p50 (ms) | p95 (ms) | avg (ms) | HTTP Statuses | Verdicts |
| :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| `s3-clean` | `/s3/blobbastion-demo/clean_note.txt` | 16.70 | 37.95 | 19.52 | `200:50` | `REDACT:50` |
| `s3-pii-secret` | `/s3/blobbastion-demo/customer_onboarding.txt` | 40.60 | 61.48 | 42.86 | `403:50` | `BLOCK:50` |
| `blob-pii-secret` | `/blob/blobbastion-demo/customer_onboarding.txt` | 43.08 | 66.63 | 46.97 | `403:50` | `BLOCK:50` |

> **Note on `s3-clean`:** `clean_note.txt` still triggers `REDACT` because Presidio flags synthetic `PERSON` and `EMAIL_ADDRESS` entities in it rather than returning `ALLOW`.

Reproduce locally:

```bash
python scripts/bench_latency.py --runs 50 --warmup 5
```

## Roadmap

- **Rust Scanner Hot Path:** The modular Python scanner interfaces under `app/scanners/` are isolated so regex, entropy, and span-normalization hot loops can be offloaded to a Rust extension (e.g., via PyO3) for lower tail latency on high-throughput read workloads.
