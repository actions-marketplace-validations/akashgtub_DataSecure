# DataSecure – AI/ML Security Scanner

<p align="center">
  <strong>Secure Your AI/ML Pipeline Before It Reaches Production.</strong>
</p>

<p align="center">
  An open-source security scanner for datasets, Python source code, machine learning model artifacts, and AI/LLM configurations.
</p>

<p align="center">
  ![Python](https://img.shields.io/badge/Python-3.11+-blue?logo=python)
  ![GitHub Actions](https://img.shields.io/badge/GitHub-Actions-2088FF?logo=githubactions)
  ![Security](https://img.shields.io/badge/Focus-AI%20Security-purple)
  ![License](https://img.shields.io/badge/License-MIT-green)
</p>

<p align="center">
  **Scan Before You Train. Secure Before You Deploy.**
</p>

---

## 1. The Problem with AI/ML Security Today

Artificial Intelligence and Machine Learning systems introduce security risks beyond traditional application vulnerabilities.

AI/ML pipelines process large amounts of data, source code, model files, and external configurations. A single security issue can compromise an entire pipeline.

Common problems include:

- Sensitive personal information exposed in training datasets.
- API keys, passwords, and credentials accidentally stored in data files.
- Suspicious or malformed training data.
- Potential data poisoning indicators.
- Unsafe serialized machine learning model artifacts.
- Security vulnerabilities in Python source code.
- Insecure configurations in LLM-powered applications.

Traditional code security scanners do not necessarily inspect all these AI/ML-specific assets.

**DataSecure aims to bring security scanning directly into AI/ML development workflows.**

## 2. What is DataSecure?

DataSecure is an AI/ML-focused security scanning tool designed to identify potential security risks across different stages of machine learning development.

It provides multiple scanning capabilities:

| Scanner | Purpose |
|---|---|
| Dataset Scanner | Detect sensitive information, credentials, suspicious data patterns and malformed content. |
| Python AST Scanner | Analyze Python source code without executing it. |
| Model Artifact Scanner | Inspect supported serialized ML model formats without executing them. |
| LLM Security Scanner | Additional LLM configuration security analysis; implementation status must be verified before release. |

DataSecure can be used by developers locally and integrated into CI/CD workflows through GitHub Actions.

## 3. Why DataSecure?

- AI/ML-focused security scanning.
- Dataset privacy and sensitive information detection.
- Credential and secret detection.
- Suspicious data pattern identification.
- Static Python source code analysis.
- Safe inspection of supported model artifacts.
- CI/CD security integration.
- Automated security checks during development.
- Developer-friendly security findings.

## 4. Key Features

### 4.1 Dataset Security Scanner

Analyze datasets before using them for machine learning training.

**Supported input formats:**

- CSV
- TSV
- JSON
- JSONL
- TXT

**Detection capabilities:**

| Security Check | Description |
|---|---|
| PII Detection | Identifies potential personally identifiable information. |
| Secret Detection | Identifies credential-like values and exposed secrets. |
| High-Entropy Detection | Identifies suspicious high-entropy strings. |
| Duplicate Detection | Identifies duplicate records and data patterns. |
| Malformed Data | Detects malformed or unexpected input structures. |
| Unicode Analysis | Identifies suspicious Unicode patterns. |
| Data Poisoning Indicators | Identifies potentially suspicious data patterns. |

These checks identify potential risks and do not establish that a dataset is malicious.

### 4.2 Python AST Source Code Scanner

Analyze Python source code using Abstract Syntax Trees (AST).

The scanner examines source code structurally without executing the scanned Python program.

**Key objectives:**

- Identify suspicious code patterns.
- Inspect Python source structures.
- Detect configured security rule violations.
- Reduce the risk of executing untrusted source code during analysis.

### 4.3 Machine Learning Model Artifact Scanner

Machine learning model files can contain unsafe serialized structures and other security concerns.

DataSecure provides zero-execution inspection for supported model artifact formats.

**Supported artifact families:**

- Pickle
- PyTorch
- SafeTensors
- Keras
- ONNX

The scanner inspects supported artifact structures without loading or executing the model.

Important: Zero-execution inspection does not guarantee that every possible malicious artifact or vulnerability will be detected.

### 4.4 LLM Security

LLM-powered applications introduce additional security considerations.

Potential areas for LLM security checks include:

- Excessive token limits.
- High-privilege tool configurations.
- Exposed configuration secrets.
- Insecure HTTP communication.

This section should be updated with actual supported rules and implementation status before describing the LLM scanner as production-ready.

---

## 5. Architecture Overview

DataSecure follows a modular scanning architecture.

The system receives an input, validates it, selects the appropriate scanner, analyzes the content, aggregates findings, and generates security results.

### High-Level Architecture

```mermaid
flowchart TD
    A["Developer / CI Pipeline"] --> B["DataSecure Entry Point"]
    B --> C["Input Validation"]
    C --> D["Scanner Orchestrator"]

    D --> E["Dataset Scanner"]
    D --> F["Python AST Scanner"]
    D --> G["Model Artifact Scanner"]

    E --> H["Finding Aggregation"]
    F --> H
    G --> H

    H --> I["Security Analysis"]
    I --> J["Finding Classification"]
    J --> K["Security Results"]
    K --> L["Developer Remediation"]

    style B fill:#6D28D9,color:#fff
    style D fill:#6D28D9,color:#fff
    style H fill:#2563EB,color:#fff
    style K fill:#15803D,color:#fff
```

### Architecture Components

| Component | Responsibility |
|---|---|
| CLI Entry Point | Accepts scan requests. |
| Input Validation | Validates supported inputs. |
| Scanner Orchestrator | Coordinates scanner execution. |
| Dataset Scanner | Analyzes structured and text datasets. |
| Python AST Scanner | Performs static source analysis. |
| Model Artifact Scanner | Inspects supported serialized model formats. |
| Finding Aggregation | Collects scanner findings. |
| Report Generation | Presents security findings. |

## 6. Dataset Scanning Workflow

The dataset scanner analyzes input files for potential security issues.

```mermaid
flowchart TD
    A["Dataset Input"] --> B["File Validation"]
    B --> C["Format Identification"]
    C --> D["Dataset Parsing"]

    D --> E["PII Detection"]
    D --> F["Secret Detection"]
    D --> G["High Entropy Analysis"]
    D --> H["Duplicate Detection"]
    D --> I["Malformed Data Checks"]
    D --> J["Unicode Analysis"]
    D --> K["Poisoning Indicators"]

    E --> L["Finding Collection"]
    F --> L
    G --> L
    H --> L
    I --> L
    J --> L
    K --> L

    L --> M["Security Results"]

    style A fill:#2563EB,color:#fff
    style L fill:#6D28D9,color:#fff
    style M fill:#15803D,color:#fff
```

### Dataset Security Checks

1. Validate the input file.
2. Identify the supported format.
3. Parse the dataset safely.
4. Apply security detection rules.
5. Collect potential findings.
6. Generate scan results.

## 7. Python AST Scanning Workflow

DataSecure uses Python AST analysis to inspect source code without executing it.

```mermaid
flowchart TD
    A["Python Source File"] --> B["Source Validation"]
    B --> C["AST Parsing"]
    C --> D["Syntax Tree Analysis"]
    D --> E["Security Rule Evaluation"]
    E --> F["Suspicious Pattern Identification"]
    F --> G["Finding Generation"]
    G --> H["Security Report"]

    style A fill:#2563EB,color:#fff
    style E fill:#6D28D9,color:#fff
    style H fill:#15803D,color:#fff
```

## 8. Model Artifact Scanning Workflow

Serialized machine learning artifacts require careful inspection.

DataSecure uses zero-execution inspection for supported artifact formats.

```mermaid
flowchart TD
    A["Model Artifact"] --> B["Input Validation"]
    B --> C["Format Identification"]

    C --> D["Pickle Inspection"]
    C --> E["PyTorch Inspection"]
    C --> F["SafeTensors Inspection"]
    C --> G["Keras Inspection"]
    C --> H["ONNX Inspection"]

    D --> I["Security Analysis"]
    E --> I
    F --> I
    G --> I
    H --> I

    I --> J["Finding Collection"]
    J --> K["Security Results"]

    style A fill:#2563EB,color:#fff
    style I fill:#6D28D9,color:#fff
    style K fill:#15803D,color:#fff
```

## 9. Installation

### Prerequisites

- Python 3.11 or later.
- Git.
- pip.
- Linux, Windows, or macOS with a compatible Python environment.

### Option 1: GitHub Marketplace

Use DataSecure in your GitHub Actions workflow.

```yaml
name: DataSecure Security Scan

on:
  push:
  pull_request:

jobs:
  security-scan:
    runs-on: ubuntu-latest

    steps:
      - name: Checkout Repository
        uses: actions/checkout@v4

      - name: Run DataSecure
        uses: akashgtub/DataSecure@v1.0.0
```

Check the repository's `action.yml` for the available inputs, outputs and configuration options.

### Option 2: Install from Source

```bash
git clone https://github.com/akashgtub/DataSecure.git

cd DataSecure

python -m venv .venv
```

Activate the environment:

**Linux / macOS**

```bash
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

Install the project:

```bash
pip install -e .
```

Refer to the project's dependency and installation configuration for any additional requirements.

## 10. Using DataSecure

DataSecure provides a command-line interface.

### Basic Usage

```bash
datasecure --help
```

### Dataset Scanning

```bash
datasecure scan dataset.csv
```

### Other Supported Inputs

Use the appropriate scanner commands and arguments documented by the installed CLI.

Examples of supported input families include:

- CSV and TSV datasets.
- JSON and JSONL datasets.
- TXT files.
- Python source files.
- Supported ML model artifacts.

For the complete list of CLI commands and options, run:

```bash
datasecure --help
```

## 11. Example Security Findings

The following examples illustrate the types of issues a security scanner may identify. They are illustrative examples, not measured DataSecure benchmark results.

### Example 1: Sensitive Information

```text
Potential Security Finding

Category: PII
Severity: Review required
Location: dataset.csv

Description:
Potential personally identifiable information
detected in dataset content.

Recommendation:
Review the affected records and apply
appropriate data protection measures.
```

### Example 2: Credential Exposure

```text
Potential Security Finding

Category: Secret Detection
Location: training_data.json

Description:
A credential-like value was identified.

Recommendation:
Investigate the value, remove exposed
credentials and rotate them if necessary.
```

### Example 3: Suspicious Dataset Pattern

```text
Potential Security Finding

Category: Data Quality / Poisoning Indicator

Description:
An unusual data pattern was identified.

Recommendation:
Review the affected records and validate
the dataset before model training.
```

## 12. Security Scanning in CI/CD

DataSecure can be integrated into a GitHub Actions workflow.

### CI/CD Pipeline

```mermaid
flowchart TD
    A["Developer Push"] --> B["GitHub Repository"]
    B --> C["GitHub Actions Trigger"]
    C --> D["Checkout Source"]
    D --> E["DataSecure Scan"]
    E --> F["Collect Findings"]
    F --> G{"Security Review"}

    G -->|Issues Found| H["Developer Investigation"]
    G -->|No Findings| I["Continue Pipeline"]

    H --> J["Apply Fixes"]
    J --> A

    style E fill:#6D28D9,color:#fff
    style I fill:#15803D,color:#fff
    style H fill:#DC2626,color:#fff
```

### Benefits

- Automated security checks.
- Earlier identification of data security issues.
- Consistent scanning during development.
- Reduced manual inspection.
- Security integrated into developer workflows.

## 13. Testing and Quality Assurance

DataSecure includes automated tests covering its scanning functionality.

Testing areas include:

- Dataset scanner tests.
- PII and secret detection tests.
- Malformed input handling.
- Python AST scanner tests.
- Model artifact scanner tests.
- Input validation.
- Security-related edge cases.
- CLI behavior.

Run the project's tests from the repository:

```bash
pytest
```

For additional test details:

```bash
pytest -v
```

Test counts and coverage percentages should be added here only after running the current test suite and verifying the results.

## 14. Security and Privacy

DataSecure is designed to help developers identify potential security issues before using data and artifacts in AI/ML workflows.

Important considerations:

- Scan untrusted files in an appropriately isolated environment.
- Avoid exposing sensitive scan results in public CI logs.
- Protect datasets containing personal information.
- Do not execute untrusted Python source code or serialized artifacts.
- Review findings before taking remediation actions.
- Keep dependencies and scanning rules updated.

A clean scan does not guarantee that an input is completely safe.

## 15. Comparison with Existing Security Tools

DataSecure focuses on AI/ML data and artifact security.

| Capability | Bandit | Semgrep | DataSecure |
|---|---|---|---|
| Python source analysis | Yes | Yes | Yes |
| Dataset PII detection | Not primary focus | Rule-dependent | Yes |
| Dataset secret detection | Not primary focus | Rule-dependent | Yes |
| Dataset anomaly indicators | No | Rule-dependent | Yes |
| ML artifact inspection | No | Not primary focus | Yes |
| AI/ML-focused scanning | Limited | Rule-dependent | Core focus |
| GitHub Actions integration | Yes | Yes | Yes |

These tools serve different purposes and can complement each other.

DataSecure is not intended to replace established general-purpose code security tools.

## 16. Supported Technologies

| Area | Technology |
|---|---|
| Programming Language | Python |
| Source Analysis | Python AST |
| Dataset Processing | Python-based parsers |
| ML Artifact Inspection | Format-specific inspection |
| Automation | GitHub Actions |
| Testing | pytest |
| Version Control | Git / GitHub |

## 17. Project Structure

The following is a simplified overview of the project's architecture.

```text
DataSecure/
│
├── datasecure/
│   │
│   ├── scanners/
│   │   ├── dataset/
│   │   │   └── scanner.py
│   │   │
│   │   ├── source/
│   │   │
│   │   └── artifacts/
│   │
│   ├── cli/
│   │
│   └── ...
│
├── tests/
│
├── examples/
│
├── .github/
│   └── workflows/
│
├── action.yml
├── pyproject.toml
├── README.md
└── LICENSE
```

Refer to the repository for the complete and current directory structure.

## 18. Roadmap

The following are potential development directions, not claims of completed functionality.

- [x] Dataset security scanning foundation.
- [x] CSV, JSON, JSONL and TXT scanning.
- [x] TSV compatibility.
- [x] Python AST scanning foundation.
- [x] Zero-execution model artifact scanning foundation.
- [ ] Complete LLM security scanner implementation.
- [ ] Expand security detection rules.
- [ ] Improve reporting and developer experience.
- [ ] Expand supported ML artifact formats.
- [ ] Improve security testing and documentation.
- [ ] Additional CI/CD integrations.

## 19. Limitations

DataSecure is an evolving security project.

- Detection rules may produce false positives.
- Some suspicious patterns require manual investigation.
- Not every form of data poisoning can be identified through static analysis.
- Artifact inspection does not guarantee detection of all malicious payloads.
- Scanner capabilities depend on supported file formats and implemented rules.
- A successful scan is not a substitute for a complete security audit.

## 20. Contributing

Contributions are welcome!

You can contribute by:

- Reporting bugs.
- Suggesting new detection rules.
- Improving scanner performance.
- Adding test cases.
- Improving documentation.
- Reporting false positives.
- Suggesting new AI/ML security capabilities.

### Contribution Workflow

```bash
# Fork the repository

# Clone your fork
git clone https://github.com/YOUR_USERNAME/DataSecure.git

cd DataSecure

# Create a feature branch
git checkout -b feature/your-feature

# Install dependencies
pip install -e .

# Run tests
pytest

# Commit your changes
git add .
git commit -m "Add your feature"

# Push your branch
git push origin feature/your-feature
```

Then open a Pull Request against the main DataSecure repository.

## 21. Reporting Security Issues

If you discover a security vulnerability in DataSecure, please report it responsibly.

Avoid publishing sensitive vulnerability details or credentials in public issues.

Use the repository's available private vulnerability reporting mechanism where possible.

## 22. License

This project is licensed under the MIT License.

See the [LICENSE](LICENSE) file for details.

## 23. Project Links

- **GitHub Repository:** https://github.com/akashgtub/DataSecure
- **GitHub Marketplace:** https://github.com/marketplace
- **Issues:** https://github.com/akashgtub/DataSecure/issues
- **Releases:** https://github.com/akashgtub/DataSecure/releases

---

<p align="center">

  **DataSecure**

  Securing the Data. Protecting the Model. Strengthening the AI Pipeline.

  Built for developers who believe AI security starts before deployment.

</p>
