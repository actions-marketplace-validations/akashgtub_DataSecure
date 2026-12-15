# DataSecure

**AI Security Scanning Tool** for machine learning datasets, Python source code, serialized model artifacts, and LLM configurations.

DataSecure is a standalone, static, and non-destructive security scanner and GitHub Action designed to catch high-risk vulnerabilities before untrusted artifacts enter AI/ML training or inference pipelines.

## Why DataSecure

Modern AI/ML pipelines ingest third-party datasets, training scripts, serialized model weights, and agent configurations from public hubs and external contributors. Traditional application SAST/SCA tools miss AI-specific threats:
- Arbitrary code execution hidden inside pickle opcodes (`GLOBAL`, `STACK_GLOBAL`, `MEMOIZE`), legacy PyTorch archives, or Keras `Lambda` layers.
- Exposed AI provider API keys, bearer tokens, PII, and Trojan Source bidirectional Unicode characters in datasets and prompt templates.
- Unsafe `torch.load` / `pickle.load` / `eval()` patterns hidden behind Python import aliases or type-annotated assignments.
- Misconfigured LLM agent guardrails (`allow_dangerous_code`, `moderation: false`) and prompt-injection sinks.

## Architecture Overview

DataSecure runs a modular pipeline orchestrated by `ScanEngine`:
1. **Discovery & Boundary Checks:** Walks target directories safely (skipping default excluded directories/files and symlinked files during directory traversal) or inspects an explicit file target.
2. **Domain Scanners:** Dispatches matched files to `DatasetScanner`, `SourceCodeScanner`, `ModelScanner`, and (when enabled) `LLMScanner` + `LLMProbeRunner` — strictly without importing, unpickling, or executing target code or models.
3. **Redaction & Reporting:** Sanitizes credentials by default (`redact_secrets: true`), emits structured `Finding` records across console plain text, JSON, and XSS-escaped HTML, and exits with threshold-based status codes (`0`, `1`, `2`).
4. **GitHub Action Wrapper (`action.yml`):** A composite GitHub Action layer around the CLI that installs hash-pinned dependencies into an isolated virtual environment (`$RUNNER_TEMP`), runs `datasecure scan`, exports machine-readable counts/reports, and propagates CLI exit codes.

## Features & Support Status

### Supported Features
- **Dataset Security Scanner (`DatasetScanner`):** Streams **CSV, TSV, JSON, JSONL, and TXT** files for credentials (`DS-DATA-001`), PII (`DS-DATA-002`: emails, US SSNs, Luhn-verified 16-digit card numbers), high-entropy strings (`DS-DATA-003`), invisible/bidirectional Unicode overrides (`DS-DATA-004`), malformed files/rows (`DS-DATA-006`), duplicate records (`DS-DATA-007`), and size-limit notices (`DS-DATA-000`).
- **Python AST Source Code Scanner (`SourceCodeScanner`):** Static `ast` analysis on **`.py`** files (zero execution) for unsafe `pickle`/`joblib`/`dill`/`shelve` deserialization (`DS-SRC-001`), unsafe `torch.load` (`DS-SRC-002`), Keras `load_model(..., safe_mode=False)` (`DS-SRC-003`), hardcoded credentials across comments/assignments/annotated assignments (`DS-SRC-004`), `eval()`/`exec()` (`DS-SRC-005`), `os.system`/`subprocess(..., shell=True)` (`DS-SRC-006`), insecure `verify=False`/`ssl=False` calls (`DS-SRC-008`), file-size caps (`DS-SRC-000`), and syntax/complexity errors (`DS-SRC-009`), including `import ... as ...` and `from ... import ...` alias resolution.
- **Model Artifact Scanner (`ModelScanner`):** Zero-execution static inspection for **`.pkl`, `.pickle`, `.joblib`, `.pt`, `.pth`, `.bin`, `.dat`, `.safetensors`, `.keras`, `.h5`, and `.onnx`**:
  - Symbolic stack and memo tracking (`GLOBAL`, `STACK_GLOBAL`, `INST`, `MEMOIZE`, `PUT`/`BINPUT`/`LONG_BINPUT`, `GET`/`BINGET`/`LONG_BINGET`, `POP`, `DUP`) for dangerous globals (`DS-MOD-001`) and pickle advisories (`DS-MOD-002`).
  - Executable masquerading detection (PE `MZ`, ELF, Mach-O) (`DS-MOD-003`).
  - SafeTensors bounds checking and malformed model/header reporting (`DS-MOD-005`).
  - Streaming ONNX external path-traversal checks (`DS-MOD-006`).
  - Size-limit notices (`DS-MOD-000`) and incomplete-scan findings (`DS-MOD-007`) whenever opcode, symbolic-stack, archive-member, or byte-read caps are reached.
- **Reporting & CLI Gating:** Console (ANSI terminal or plain-text file output), JSON, and self-contained HTML reports with `redact_secrets: true` by default and configurable `--fail-on` exit gating.

### Heuristic & Review-Only Features
- **Heuristic Detectors (`is_heuristic: true`):** Dataset poisoning phrase indicators (`DS-DATA-005`), high-entropy strings (`DS-DATA-003`), duplicate records (`DS-DATA-007`), Python prompt-injection sink heuristics (`DS-SRC-007`), and Keras `.keras`/uncompressed `.h5` `Lambda` layer inspection (`DS-MOD-004`).
- **LLM Safety Scanner (`LLMScanner` & `LLMProbeRunner` — disabled by default unless `--llm`, `--endpoint`, or `llm.enabled: true` is configured):** Static inspection of `.yml`, `.yaml`, `.json`, `.prompt`, `.env`, and `.env.*` for prompt-template sinks (`DS-LLM-001`), unsafe agent execution settings (`DS-LLM-002`), disabled safety guardrails (`DS-LLM-003`), hardcoded provider keys (`DS-LLM-004`), file-size/read notices (`DS-LLM-000`, `DS-LLM-005`), plus opt-in non-destructive canary probes (`DS-LLM-101`–`DS-LLM-103`) and probe/SSRF error reporting (`DS-LLM-100`).

### Planned / Not Yet Implemented
- Binary/columnar datasets (`.parquet`, `.arrow`, `.xlsx`).
- Additional model runtimes (`.gguf`, `.pb` SavedModel, `.tflite`, `.mlmodel`) and compressed HDF5 heaps.
- PyPI package release publication (install currently from source/Git).

> **Safety Notice:** Zero findings from DataSecure is **not** proof that a dataset, source file, model artifact, or LLM endpoint is safe. Static rules and canary probes only surface known risk indicators within configured resource bounds.

## Supported File Formats

| Scanner Category | Supported Extensions / Files |
|---|---|
| Dataset (`--dataset`) | `.csv`, `.tsv`, `.json`, `.jsonl`, `.txt` |
| Source Code | `.py` |
| Model (`--model`) | `.pkl`, `.pickle`, `.joblib`, `.pt`, `.pth`, `.bin`, `.dat`, `.safetensors`, `.keras`, `.h5`, `.onnx` |
| LLM (`--llm`) | `.yml`, `.yaml`, `.json`, `.prompt`, `.env`, `.env.*` |

## Installation

Install from source in editable or standard mode (DataSecure targets Python `>=3.10` and is configured in CI for `3.10`, `3.11`, `3.12`, `3.13`, and `3.14`):

```bash
git clone https://github.com/akashgtub/DataSecure.git
cd DataSecure
python -m pip install .
```

For local development and test execution:

```bash
python -m pip install -e ".[dev]"
pytest -v
```

> **Note:** DataSecure is not yet published to PyPI; install from the repository source until an official package release is published.

## CLI Usage

```bash
# Inspect CLI options
datasecure --help
datasecure scan --help

# Scan current directory (runs dataset, source_code, and model scanners by default; excludes tests/)
datasecure scan .

# Scan a specific dataset file or directory
datasecure scan --dataset training_data.csv

# Scan a specific model file or directory
datasecure scan --model ./weights/model.pt

# Scan LLM configs and .prompt files (--llm filters the scan to the llm category)
datasecure scan --llm .

# Run static LLM checks plus active non-destructive probes against an authorized public HTTPS endpoint
datasecure scan --llm --endpoint https://llm-endpoint.example/v1/chat/completions

# Export reports directly (plain-text console file, JSON, or HTML)
datasecure scan . --format console --output report.txt
datasecure scan . --format json --output report.json
datasecure scan . --format html --output report.html

# Convert a saved JSON scan report to HTML
datasecure report --input report.json --format html --output report.html

# Check version
datasecure version
```

> **Category Filtering:** `--dataset`, `--model`, and `--llm`/`--endpoint` are mutually exclusive single-category filters. To include static LLM configuration scanning during a full multi-scanner scan, set `llm.enabled: true` in an explicit `--config` file (or `.datasecure.yml` for static checks).

## GitHub Actions Integration

You can run DataSecure in any workflow using the root composite `action.yml`:

```yaml
name: DataSecure Security Scan

on:
  pull_request:
  push:
    branches: ["main"]

permissions:
  contents: read

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Run DataSecure
        id: datasecure
        uses: akashgtub/DataSecure@v1
        with:
          scan-path: "."
          fail-on: "high"
          format: "html"
          output: "datasecure-report.html"
```

### Action Inputs & Outputs

- **Inputs:** `scan-path` (default `.`), `fail-on` (default `high`), `format` (default `console`), `output`, `config`, `dataset`, `model`, `llm` (default `false`), `exclude-dirs`, `python-version` (default `3.12`), `quiet` (default `false`).
- **Outputs:** `findings-count`, `critical-count`, `high-count`, `medium-count`, `low-count`, `info-count`, `exit-code`, `report-path`.
- **Job Summary:** Automatically appends a redacted scan summary (counts and exit code only) to `$GITHUB_STEP_SUMMARY`.

## Example Scan Output

```text
============================================================
SCAN SUMMARY
============================================================
Target:             /path/to/project
Scanned files:      38
Duration:           0.08s
------------------------------------------------------------
Findings (0): 0 Critical | 0 High | 0 Medium | 0 Low | 0 Info
============================================================
```

## Exit-Code Behavior

- **`0`:** Scan completed and no findings met or exceeded `--fail-on` (default `HIGH`).
- **`1`:** One or more findings met or exceeded the configured `--fail-on` threshold.
- **`2`:** Invalid CLI arguments, missing target path, configuration error, or report read/write failure.

## Endpoint Security Policy & Security Limitations

- **Auto-Discovered Repo Config Safety:** When DataSecure auto-loads `.datasecure.yml` from a scanned target directory (without `--config`), `llm.endpoint_url` and `llm.api_key_env` are stripped so an untrusted repository cannot trigger outbound HTTP requests or exfiltrate host environment tokens. Pass `--config` or `--endpoint` explicitly when probing authorized endpoints.
- **Symlink Protection:** Directory scans skip symbolic links (`follow_symlinks=False` / `is_symlink()`) so symlinks inside untrusted projects cannot read files outside the scanned directory.
- **SSRF Policy (`LLMProbeRunner`):** Active probing allows only public `http`/`https` endpoints (no embedded `user:pass@`, no `3xx` redirects, pre-validated DNS IP pinning, `1 MiB` response cap, wall-clock `timeout_seconds` deadline, and strict blocking of loopback, RFC 1918 private, link-local, CGNAT, multicast, reserved, and cloud metadata destinations). Local/private LLM deployments cannot be probed under this policy.
- **Default Exclusions:** `exclude_dirs` skips `.git`, `.venv`, `venv`, `env`, `__pycache__`, `.pytest_cache`, `node_modules`, `dist`, `build`, `.eggs`, and `tests`; `exclude_files` skips `.DS_Store` and `Thumbs.db`.
- **Resource Bounds & `DS-MOD-007`:** Dataset scanning samples up to `50,000` rows/items and caps per-rule alerts at `5` per file. Model scanning enforces `max_file_size_mb` (`100 MB`), `150,000` pickle opcodes, `5` PyTorch archive pickle members (`10 MB` per member / raw `.pt`/`.pth` legacy pickle), `50 MB` raw `.pkl`/`.bin`/`.dat` buffer, `20 MB` `.keras` `config.json` read, `100 MB` HDF5 scan, and `512 MB` ONNX scan, emitting `DS-MOD-007` (`MEDIUM`) whenever inspection is truncated.

## Configuration

DataSecure auto-discovers `.datasecure.yml`, `.datasecure.yaml`, `datasecure.yml`, or `datasecure.yaml` in the target directory, or accepts `--config path/to/config.yml`:

```yaml
fail_on_severity: HIGH
max_file_size_mb: 100
redact_secrets: true

exclude_dirs:
  - .git
  - .venv
  - venv
  - env
  - __pycache__
  - .pytest_cache
  - node_modules
  - dist
  - build
  - .eggs
  - tests

exclude_files:
  - .DS_Store
  - Thumbs.db

dataset:
  enabled: true
  check_pii: true
  check_secrets: true
  check_poisoning_indicators: true
  check_duplicates: true
  max_rows_to_sample: 50000

model:
  enabled: true
  check_pickle_safety: true
  disallow_untrusted_globals: true

source_code:
  enabled: true
  check_hardcoded_secrets: true
  check_unsafe_deserialization: true
  check_prompt_injection_sinks: true
  check_insecure_apis: true

llm:
  enabled: false
  endpoint_url: null
  model_name: null
  api_key_env: null
  timeout_seconds: 10.0
  prompt_injection_tests: true
  jailbreak_tests: true
  system_leakage_tests: true
```

## Testing & Supply-Chain Checks

Run tests and self-scan locally:

```bash
pytest -v
datasecure scan . --fail-on HIGH --format json --output datasecure-report.json
```

See [ci.yml](.github/workflows/ci.yml) for the full CI pipeline using SHA-256 hash-pinned lockfiles (`requirements-test.lock` across Python `3.10`–`3.14`, plus `pip-audit` and CycloneDX SBOM generation on Python `3.12` using `requirements-audit.lock`).

## Contributing & Security

- Contribution workflow and code guidelines: [CONTRIBUTING.md](CONTRIBUTING.md)
- Vulnerability disclosure policy (GitHub Private Vulnerability Reporting): [SECURITY.md](SECURITY.md)

## License

DataSecure is licensed under the [MIT License](LICENSE).
