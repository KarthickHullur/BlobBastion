# Cisco / Splunk Integration Guide

BlobBastion emits structured JSON audit logs to stdout for every inspected S3 request (request_id, rule, verdict, method, path, latency_ms), making it straightforward to forward real-time S3 security events into Splunk (a Cisco company) for alerting, dashboards, and incident investigation.

## Log Pipeline Overview
Client / AI Agent -> BlobBastion (Rust Proxy) -> stdout JSON -> Fluent Bit / Splunk Universal Forwarder -> Splunk HEC

## Sample Blocked Event
{"request_id":"req-9f8a7b6c","method":"PUT","path":"/uploads/payload.locked","verdict":"BLOCK","rule":"block_ransomware_extensions","status":403}

## Splunk Alert Query (SPL)
index=blobbastion verdict="BLOCK" | stats count by rule, path, method | sort - count
