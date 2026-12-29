# BlobBastion v0.2.0

An inline S3-compatible security proxy written in **Rust (Axum + Reqwest)** with an interactive policy sandbox and structured JSON audit logging.

BlobBastion sits directly in front of S3-compatible object storage (AWS S3, MinIO, Cloudflare R2, etc.) and enforces policy checks **before** requests reach your upstream bucket—blocking public ACLs, unauthenticated deletes, and ransomware-style file extensions with HTTP `403`.

---

## Live Sandbox

- **Interactive UI:** https://blobbastion.onrender.com/ui
- **Health Check:** https://blobbastion.onrender.com/healthz (`200 OK`, body `ok`)

> **Note:** The public sandbox runs on Render's free tier and sleeps after a period of inactivity. The first request after idle may take extra time to wake up before returning normally.

The hosted sandbox runs with `MOCK_UPSTREAM=true`, so allowed requests return `200` (`allow_mock`) with a synthetic JSON audit payload instead of forwarding to an external bucket.

---

## Policy Rules & Sandbox Scenarios

Toggle any of the three policy rules ON/OFF in the UI, inspect the live YAML policy preview, and re-run the corresponding scenario to see decisions switch between `403 DENY` and `200 ALLOW_MOCK`.

| Rule / Scenario | Trigger Condition | Default | Enforced Result | When Disabled |
| :--- | :--- | :---: | :--- | :--- |
| `block_public_acl` (`public_acl`) | `x-amz-acl` header containing `public` (e.g., `public-read`, `public-read-write`) | `true` | `403 DENY` (`block_public_acl`) | `200 ALLOW_MOCK` |
| `require_auth_on_delete` (`no_auth_delete`) | `DELETE` request missing or carrying a whitespace-only `Authorization` header | `true` | `403 DENY` (`require_auth_on_delete`) | `200 ALLOW_MOCK` |
| `block_ransomware_ext` (`ransomware_put`) | `PUT` path ending in `.lockbit`, `.encrypted`, `.akira`, or `.blackcat` (case-insensitive) | `true` | `403 DENY` (`block_ransomware_ext`) | `200 ALLOW_MOCK` |
| Auth `DELETE` (`auth_delete`) | `DELETE` request with a non-empty `Authorization` header | Allowed | `200 ALLOW_MOCK` (or proxied upstream status when `MOCK_UPSTREAM=false`) | — |

---

## Local Quick Start (Rust)

Requires Rust 1.88+ (compatible with `Cargo.lock`).

```bash
# Run locally in mock upstream mode (safe standalone sandbox)
MOCK_UPSTREAM=true PORT=8088 cargo run --release
```

On Windows PowerShell:

```powershell
$env:MOCK_UPSTREAM = "true"
$env:PORT = "8088"
cargo run --release
```

Open `http://127.0.0.1:8088/ui` in your browser or check `http://127.0.0.1:8088/healthz`.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `8088` | TCP port BlobBastion listens on (`0.0.0.0:$PORT`). |
| `MOCK_UPSTREAM` | `false` (set to `true` in `Dockerfile`) | When `true`, allowed requests return synthetic `200` (`allow_mock`) JSON responses without contacting `UPSTREAM_URL`. |
| `UPSTREAM_URL` | `http://127.0.0.1:9000` | Upstream S3-compatible endpoint used when `MOCK_UPSTREAM=false`. |

---

## Docker Build & Run

Build the multi-stage image (`rust:1.88-slim` builder → `debian:bookworm-slim` runtime):

```bash
docker build -t blobbastion:v0.2.0 .
```

Run in sandbox mode (`MOCK_UPSTREAM=true` is the container default):

```bash
docker run --rm -p 8088:8088 blobbastion:v0.2.0
```

---

## Self-Hosted Real-Bucket Pilot

To place BlobBastion in front of a real S3-compatible endpoint (such as local MinIO or a staging bucket):

```bash
docker run --rm -p 8088:8088 \
  -e MOCK_UPSTREAM=false \
  -e UPSTREAM_URL=http://host.docker.internal:9000 \
  -e PORT=8088 \
  blobbastion:v0.2.0
```

Point your S3 client or test requests at `http://127.0.0.1:8088/<bucket>/<object-key>`. Policy violations return `403` with a structured JSON audit event; allowed requests stream through to `UPSTREAM_URL`.

*(Note: when running against a real upstream with `MOCK_UPSTREAM=false`, test against a non-production staging bucket first and verify TLS termination and header handling for your storage provider.)*

---

## Architecture Notes

```text
Client / Browser (/ui)
        │
        ▼
┌─────────────────────────────────────────┐
│  BlobBastion (src/main.rs · Axum 0.8)   │
│  ├─ GET  / , /ui        -> ui/index.html│
│  ├─ GET  /healthz       -> "ok" (200)   │
│  ├─ POST /sandbox/run   -> policy test  │
│  └─ ANY  /{*path}       -> S3 proxy     │
└──────────────────┬──────────────────────┘
                   │
      ┌────────────┴────────────┐
      ▼                         ▼
 MOCK_UPSTREAM=true      MOCK_UPSTREAM=false
 (synthetic 200 JSON)    (Reqwest stream -> UPSTREAM_URL)
```

- **`src/main.rs`** — Axum 0.8 router, inline policy evaluation (`block_public_acl`, `require_auth_on_delete`, `block_ransomware_ext`), sandbox handler (`POST /sandbox/run`), streaming S3 proxy (`/{*path}`), and structured JSON logging via `tracing-subscriber`.
- **`ui/index.html`** — Self-contained interactive sandbox UI embedded at compile time with `include_str!("../ui/index.html")`. Includes live policy toggles, a live YAML preview, scenario runners, decision badges, and safe JSON/error rendering.
- **`Dockerfile`** — Two-stage build using `rust:1.88-slim` (with `pkg-config`, `libssl-dev`, `ca-certificates`) and a minimal `debian:bookworm-slim` runtime image (with `libssl3`, `ca-certificates`), defaulting to `ENV MOCK_UPSTREAM=true` and `EXPOSE 8088`.
