"""Latency benchmark comparing raw MinIO reads vs. BLOBBASTION inline proxy reads."""

from __future__ import annotations

import argparse
import os
import sys
import time
import urllib.error
import urllib.request
from typing import Callable

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

try:
    import httpx
except ImportError:  # pragma: no cover
    httpx = None

import boto3
from botocore.client import Config
from botocore.exceptions import ClientError

PAYLOAD_SPECS: tuple[tuple[str, int, str], ...] = (
    ("10 KB", 10 * 1024, "bench_10kb.txt"),
    ("100 KB", 100 * 1024, "bench_100kb.txt"),
    ("1 MB", 1024 * 1024, "bench_1mb.txt"),
)

_NORMAL_PARAGRAPH = (
    "Enterprise storage telemetry report: quarterly archive verification completed "
    "within SLA thresholds across replicated object tiers. Checksum validation "
    "passed for all sampled segments with zero integrity discrepancies noted.\n"
)

_PII_BLOCK = (
    "Customer: Jane Doe\n"
    "Email: jane.doe@example.com\n"
    "Phone: 555-0144\n"
    "Account Contact: John Smith\n"
    "Backup Email: john.smith@example.com\n"
)


def build_payload(target_bytes: int) -> bytes:
    """Generate a deterministic text payload of exact byte length with fake PII."""
    header = _PII_BLOCK + "\n"
    footer = "\n" + _PII_BLOCK
    overhead = len(header.encode("utf-8")) + len(footer.encode("utf-8"))
    if target_bytes <= overhead:
        return (header + footer).encode("utf-8")[:target_bytes]

    body_needed = target_bytes - overhead
    para_bytes = _NORMAL_PARAGRAPH.encode("utf-8")
    repeats, remainder = divmod(body_needed, len(para_bytes))
    body = (para_bytes * repeats) + para_bytes[:remainder]
    return header.encode("utf-8") + body + footer.encode("utf-8")


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a non-empty list of floats."""
    if not values:
        raise ValueError("Cannot compute percentile of empty sample list.")
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def ensure_bucket(s3_client, bucket: str) -> None:
    """Verify the target MinIO bucket exists, creating it if missing."""
    try:
        s3_client.head_bucket(Bucket=bucket)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if code in {"404", "NoSuchBucket", "NotFound"}:
            s3_client.create_bucket(Bucket=bucket)
        else:
            raise


def make_proxy_fetcher(base_url: str, role: str) -> tuple[Callable[[str, str], tuple[int, str]], Callable[[], None]]:
    """Create a reusable HTTP GET callable for the BLOBBASTION proxy endpoint."""
    headers = {"X-Agent-Role": role}
    base = base_url.rstrip("/")

    if httpx is not None:
        client = httpx.Client(timeout=60.0)

        def _fetch(bucket: str, key: str) -> tuple[int, str]:
            res = client.get(f"{base}/s3/{bucket}/{key}", headers=headers)
            return res.status_code, res.headers.get("X-BlobBastion-Verdict", "")

        return _fetch, client.close

    def _fetch_urllib(bucket: str, key: str) -> tuple[int, str]:
        req = urllib.request.Request(f"{base}/s3/{bucket}/{key}", headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60.0) as res:
                _ = res.read()
                return res.status, res.headers.get("X-BlobBastion-Verdict", "")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("X-BlobBastion-Verdict", "")

    return _fetch_urllib, lambda: None


def measure(fn: Callable[[], None], warmup: int, iterations: int) -> list[float]:
    """Run warmup calls, then return measured durations in milliseconds."""
    for _ in range(warmup):
        fn()

    samples: list[float] = []
    for _ in range(iterations):
        start = time.perf_counter()
        fn()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        samples.append(elapsed_ms)
    return samples


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark raw MinIO GetObject vs. BLOBBASTION inline proxy latency."
    )
    parser.add_argument(
        "--minio-url",
        default=os.getenv("BENCHMARK_S3_ENDPOINT", "http://localhost:9000"),
        help="MinIO S3 endpoint URL reachable from host (default: http://localhost:9000)",
    )
    parser.add_argument(
        "--proxy-url",
        default=os.getenv("BENCHMARK_PROXY_URL", "http://localhost:8000"),
        help="BLOBBASTION proxy base URL (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--bucket",
        default=os.getenv("S3_BUCKET", "blobbastion-demo"),
        help="Target bucket name (default: S3_BUCKET or blobbastion-demo)",
    )
    parser.add_argument(
        "--role",
        default=os.getenv("DEFAULT_AGENT_ROLE", "support-agent"),
        help="X-Agent-Role header value (default: support-agent)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=10,
        help="Warmup requests per backend and payload size (default: 10)",
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=10,
        help="Measured requests per backend and payload size (default: 10)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep temporary benchmark objects in MinIO after finishing",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    access_key = os.getenv("S3_ACCESS_KEY", "minioadmin")
    secret_key = os.getenv("S3_SECRET_KEY", "minioadmin")
    region = os.getenv("S3_REGION", "us-east-1")

    s3_client = boto3.client(
        "s3",
        endpoint_url=args.minio_url,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        region_name=region,
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
    )

    ensure_bucket(s3_client, args.bucket)
    uploaded_keys: list[str] = []
    proxy_fetch, proxy_close = make_proxy_fetcher(args.proxy_url, args.role)

    print(
        f"BLOBBASTION Latency Benchmark "
        f"(bucket={args.bucket}, role={args.role}, warmup={args.warmup}, iterations={args.iterations})\n"
    )

    rows: list[str] = []
    try:
        for label, size_bytes, key in PAYLOAD_SPECS:
            payload = build_payload(size_bytes)
            s3_client.put_object(
                Bucket=args.bucket,
                Key=key,
                Body=payload,
                ContentType="text/plain",
            )
            uploaded_keys.append(key)

            def _raw_read(object_key: str = key) -> None:
                resp = s3_client.get_object(Bucket=args.bucket, Key=object_key)
                resp["Body"].read()

            def _proxy_read(object_key: str = key) -> None:
                status, verdict = proxy_fetch(args.bucket, object_key)
                if status != 200:
                    raise RuntimeError(
                        f"Proxy returned HTTP {status} (verdict={verdict}) for {object_key}"
                    )

            raw_ms = measure(_raw_read, warmup=args.warmup, iterations=args.iterations)
            proxy_ms = measure(_proxy_read, warmup=args.warmup, iterations=args.iterations)

            raw_p50 = percentile(raw_ms, 50)
            raw_p95 = percentile(raw_ms, 95)
            proxy_p50 = percentile(proxy_ms, 50)
            proxy_p95 = percentile(proxy_ms, 95)
            overhead_p50 = proxy_p50 - raw_p50
            overhead_p95 = proxy_p95 - raw_p95

            rows.append(
                f"| {label} | {raw_p50:.2f} / {raw_p95:.2f} | "
                f"{proxy_p50:.2f} / {proxy_p95:.2f} | "
                f"+{overhead_p50:.2f} / +{overhead_p95:.2f} |"
            )

        print("| Size | Raw MinIO p50 / p95 (ms) | BLOBBASTION Proxy p50 / p95 (ms) | Overhead (ms) |")
        print("| :--- | :--- | :--- | :--- |")
        for row in rows:
            print(row)
    finally:
        proxy_close()
        if not args.keep:
            for key in uploaded_keys:
                try:
                    s3_client.delete_object(Bucket=args.bucket, Key=key)
                except ClientError as exc:
                    print(f"Warning: failed to delete {key}: {exc}", file=sys.stderr)
        elif uploaded_keys:
            print(f"\nKept benchmark objects in {args.bucket}: {', '.join(uploaded_keys)}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
