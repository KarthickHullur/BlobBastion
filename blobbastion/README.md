# BLOBBASTION

**BLOBBASTION — Inline AI Storage Firewall for S3 and Azure Blob. Stop PII, secrets, and prompt injections before your LLM reads them.**

BLOBBASTION sits directly in the object-storage read path for AI agents and RAG pipelines. Every `GetObject` / Blob read is intercepted, scanned in flight, enforced against role-based YAML policies (`ALLOW`, `REDACT`, `BLOCK`), and recorded to a SHA-256 JSONL audit log before bytes enter your model context window.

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

Measure end-to-end read latency across 10 KB, 100 KB, and 1 MB text payloads containing synthetic PII (direct MinIO `get_object` vs. BLOBBASTION inline proxy with `X-Agent-Role: support-agent`):

```bash
python scripts/benchmark_latency.py
```

Useful flags:
- `--keep` — leave the temporary `bench_*.txt` objects in `blobbastion-demo` for inspection
- `--warmup 10 --iterations 10` — customize warmup and measured request counts
- `--minio-url http://localhost:9000 --proxy-url http://localhost:8000` — override endpoints

Record your local results below:

| Size | Raw MinIO p50 / p95 (ms) | BLOBBASTION Proxy p50 / p95 (ms) | Overhead (ms) |
| :--- | :--- | :--- | :--- |
| 10 KB | — / — | — / — | — / — |
| 100 KB | — / — | — / — | — / — |
| 1 MB | — / — | — / — | — / — |

## Roadmap

- **Rust Scanner Hot Path:** The modular Python scanner interfaces under `app/scanners/` are isolated so regex, entropy, and span-normalization hot loops can be offloaded to a Rust extension (e.g., via PyO3) for lower tail latency on high-throughput read workloads.
