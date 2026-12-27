#!/usr/bin/env python3
"""Standard-library HTTP latency benchmark for BlobBastion inline proxy routes.

Uses only Python's standard library (time, urllib.request, urllib.error,
statistics, argparse, json) to measure live S3/MinIO and Azure Blob/Azurite
proxy endpoints including HTTP 403/451 BLOCK responses.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from typing import Any


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile from a non-empty list of floats."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1.0 - weight) + ordered[high] * weight


def send_get(url: str, headers: dict[str, str], timeout: float) -> tuple[str, str, float]:
    """Perform a single GET request and return (status_key, verdict, latency_ms)."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            _ = resp.read()
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            verdict = resp.headers.get("X-BlobBastion-Verdict", "")
            return str(resp.status), verdict, elapsed_ms
    except urllib.error.HTTPError as exc:
        # 403 / 451 are expected BLOCK outcomes; drain body cleanly for fair timing
        try:
            _ = exc.read()
        except Exception:
            pass
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        verdict = exc.headers.get("X-BlobBastion-Verdict", "") if exc.headers else ""
        return str(exc.code), verdict, elapsed_ms
    except urllib.error.URLError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return f"ERR:{exc.reason}", "", elapsed_ms
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return f"ERR:{type(exc).__name__}", "", elapsed_ms


def benchmark_target(
    *,
    name: str,
    path: str,
    base_url: str,
    headers: dict[str, str],
    warmup: int,
    runs: int,
    timeout: float,
) -> dict[str, Any]:
    """Run warmup and measured requests against a single proxy target."""
    url = f"{base_url.rstrip('/')}{path}"

    for _ in range(warmup):
        send_get(url, headers=headers, timeout=timeout)

    latencies_ms: list[float] = []
    status_counts: Counter[str] = Counter()
    verdict_counts: Counter[str] = Counter()

    for _ in range(runs):
        status_key, verdict, elapsed_ms = send_get(url, headers=headers, timeout=timeout)
        status_counts[status_key] += 1
        if verdict:
            verdict_counts[verdict] += 1
        # Record timing for valid HTTP responses (including 403/451 BLOCK)
        if not status_key.startswith("ERR:"):
            latencies_ms.append(elapsed_ms)

    avg_ms = statistics.fmean(latencies_ms) if latencies_ms else 0.0
    p50_ms = statistics.median(latencies_ms) if latencies_ms else 0.0
    p95_ms = percentile(latencies_ms, 95.0) if latencies_ms else 0.0
    min_ms = min(latencies_ms) if latencies_ms else 0.0
    max_ms = max(latencies_ms) if latencies_ms else 0.0

    return {
        "target": name,
        "path": path,
        "runs": runs,
        "warmup": warmup,
        "completed": len(latencies_ms),
        "p50_ms": round(p50_ms, 2),
        "p95_ms": round(p95_ms, 2),
        "avg_ms": round(avg_ms, 2),
        "min_ms": round(min_ms, 2),
        "max_ms": round(max_ms, 2),
        "statuses": dict(sorted(status_counts.items())),
        "verdicts": dict(sorted(verdict_counts.items())),
    }


def format_counts(counts: dict[str, int]) -> str:
    if not counts:
        return "none"
    return ", ".join(f"{k}:{v}" for k, v in counts.items())


def print_markdown_report(results: list[dict[str, Any]], meta: dict[str, Any]) -> None:
    """Print human-readable benchmark summary and paste-ready Markdown table."""
    print(
        f"BlobBastion Latency Benchmark | base_url={meta['base_url']} | "
        f"role={meta['role']} | warmup={meta['warmup']} | runs={meta['runs']}"
    )
    print()
    print("| Target | Path | p50 (ms) | p95 (ms) | avg (ms) | HTTP Statuses | Verdicts |")
    print("| :--- | :--- | ---: | ---: | ---: | :--- | :--- |")
    for r in results:
        print(
            f"| {r['target']} | `{r['path']}` | {r['p50_ms']:.2f} | "
            f"{r['p95_ms']:.2f} | {r['avg_ms']:.2f} | "
            f"{format_counts(r['statuses'])} | {format_counts(r['verdicts'])} |"
        )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Stdlib latency benchmark for BlobBastion inline AI storage firewall."
    )
    parser.add_argument(
        "--base-url",
        default="http://localhost:8000",
        help="BlobBastion proxy base URL (default: http://localhost:8000)",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=50,
        help="Measured requests per target (default: 50)",
    )
    parser.add_argument(
        "--warmup",
        type=int,
        default=5,
        help="Warmup requests per target (default: 5)",
    )
    parser.add_argument(
        "--role",
        default="support-agent",
        help="Value for X-Agent-Role header (default: support-agent)",
    )
    parser.add_argument(
        "--bucket",
        default="blobbastion-demo",
        help="S3 bucket and Azure container name (default: blobbastion-demo)",
    )
    parser.add_argument(
        "--clean-key",
        default="clean_note.txt",
        help="Clean object key in S3/MinIO (default: clean_note.txt)",
    )
    parser.add_argument(
        "--blocked-key",
        default="customer_onboarding.txt",
        help="PII/secret/injection object key in S3/MinIO (default: customer_onboarding.txt)",
    )
    parser.add_argument(
        "--blob-key",
        default="customer_onboarding.txt",
        help="Blob name in Azure Blob/Azurite (default: customer_onboarding.txt)",
    )
    parser.add_argument(
        "--skip-blob",
        action="store_true",
        help="Skip Azure Blob/Azurite benchmark target",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Per-request timeout in seconds (default: 30.0)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output benchmark results as JSON",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.runs < 1:
        print("Error: --runs must be >= 1", file=sys.stderr)
        return 2
    if args.warmup < 0:
        print("Error: --warmup must be >= 0", file=sys.stderr)
        return 2

    headers = {"X-Agent-Role": args.role}

    targets: list[tuple[str, str]] = [
        ("s3-clean", f"/s3/{args.bucket}/{args.clean_key}"),
        ("s3-pii-secret", f"/s3/{args.bucket}/{args.blocked_key}"),
    ]
    if not args.skip_blob:
        targets.append(("blob-pii-secret", f"/blob/{args.bucket}/{args.blob_key}"))

    results: list[dict[str, Any]] = []
    for name, path in targets:
        result = benchmark_target(
            name=name,
            path=path,
            base_url=args.base_url,
            headers=headers,
            warmup=args.warmup,
            runs=args.runs,
            timeout=args.timeout,
        )
        results.append(result)

    meta = {
        "base_url": args.base_url,
        "role": args.role,
        "warmup": args.warmup,
        "runs": args.runs,
        "bucket": args.bucket,
    }

    if args.json:
        print(json.dumps({"meta": meta, "results": results}, indent=2))
    else:
        print_markdown_report(results, meta)

    any_http_ok = any(r["completed"] > 0 for r in results)
    return 0 if any_http_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
