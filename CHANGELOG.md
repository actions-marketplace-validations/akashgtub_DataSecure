# Changelog

All notable changes to DataSecure will be documented in this file.

## [1.0.0] - Unreleased (Release Candidate)

### Added
- **CLI & Reporting (`datasecure`):** `scan`, `report`, and `version` commands with plain-text console, JSON, and XSS-escaped HTML outputs, secret redaction (`redact_secrets: true`), and threshold-based exit codes (`0`, `1`, `2`).
- **Dataset Scanner (`DS-DATA-000`..`DS-DATA-007`):** Streaming inspection of CSV, TSV, JSON, JSONL, and TXT datasets for credentials, PII, high-entropy strings, suspicious/Trojan Source Unicode, poisoning heuristics, malformed structure, and duplicates.
- **Source Code AST Scanner (`DS-SRC-000`..`DS-SRC-009`):** Static, zero-execution Python AST analysis with import-alias tracking, annotated assignments, LEGB class-scope handling, and hardcoded secret / dangerous API detection.
- **Model Artifact Scanner (`DS-MOD-000`..`DS-MOD-007`):** Zero-execution static inspection for Pickle, PyTorch (`.pt`, `.pth`, `.bin`, `.dat`), SafeTensors, Keras (`.keras`, `.h5`), and ONNX (`.onnx`), including symbolic memo/stack tracking and `DS-MOD-007` incomplete-scan reporting.
- **LLM Safety Scanner (`DS-LLM-000`..`DS-LLM-005`, `DS-LLM-100`..`DS-LLM-103`):** Opt-in static config/prompt scanning and SSRF-hardened, IP-pinned active canary probing for public HTTP/HTTPS endpoints.
- **GitHub Marketplace Action (`action.yml`):** Composite GitHub Action with isolated virtual environment, SHA-256 hash-pinned installation, structured outputs, and step summary reporting.
- **Governance & Supply-Chain Hardening:** MIT `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, SHA-pinned GitHub Actions (`Node 24`), split hash-pinned lockfiles (`requirements-test.lock` and `requirements-audit.lock`), `pip-audit`, CycloneDX JSON SBOM generation, and Dependabot configuration.
