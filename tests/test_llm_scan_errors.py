"""Regression tests for structured scan errors and LLM YAML parsing failures."""

import json
from pathlib import Path

from typer.testing import CliRunner

from datasecure.cli.main import app
from datasecure.configuration.config import DataSecureConfig, LLMScannerConfig
from datasecure.core.engine import ScanEngine
from datasecure.core.models import Finding, ScanError, ScanResult, Severity
from datasecure.reporting.generator import (
    generate_html_report,
    generate_json_report,
)
from datasecure.scanners.base import BaseScanner
from datasecure.scanners.llm.scanner import LLMScanner


def _llm_enabled_config() -> DataSecureConfig:
    return DataSecureConfig(llm=LLMScannerConfig(enabled=True))


def test_valid_secure_llm_yaml_zero_findings_and_zero_errors(tmp_path: Path):
    cfg_file = tmp_path / "agent.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "temperature: 0.2\n"
        "allow_dangerous_code: false\n"
        "guardrails:\n"
        "  enabled: true\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert errors == []


def test_valid_unsafe_llm_yaml_preserves_findings(tmp_path: Path):
    cfg_file = tmp_path / "agent.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "allow_dangerous_code: true\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert errors == []
    assert any(f.id == "DS-LLM-002" for f in findings)


def test_malformed_yaml_with_allow_dangerous_code_reports_scan_error(tmp_path: Path):
    cfg_file = tmp_path / "broken_agent.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "allow_dangerous_code: [unclosed\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert len(errors) == 1
    assert errors[0].category == "llm"
    assert errors[0].file_path == str(cfg_file)
    assert "Malformed YAML" in errors[0].message


def test_malformed_unrelated_yaml_ignored_without_false_finding(tmp_path: Path):
    cfg_file = tmp_path / "random.yaml"
    cfg_file.write_text(
        "foo: [unclosed\n"
        "bar: baz\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert errors == []


def test_unrelated_valid_ci_yaml_ignored(tmp_path: Path):
    ci_file = tmp_path / "ci.yml"
    ci_file.write_text(
        "name: CI\n"
        "on: [push]\n"
        "jobs:\n"
        "  test:\n"
        "    runs-on: ubuntu-latest\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(ci_file, _llm_enabled_config())
    assert findings == []
    assert errors == []


def test_malformed_json_avoids_duplicate_errors_from_llm_scanner(tmp_path: Path):
    bad_json = tmp_path / "broken.json"
    bad_json.write_text('{"model": "gpt-4o", ', encoding="utf-8")
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(bad_json, _llm_enabled_config())
    assert findings == []
    assert errors == []


def test_file_reading_error_reported_as_scan_error(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "unreadable.yaml"
    cfg_file.write_text("model: gpt-4o\n", encoding="utf-8")

    def _raise_oserror(self, *args, **kwargs):
        raise PermissionError("Permission denied")

    monkeypatch.setattr(Path, "read_text", _raise_oserror)

    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert len(errors) == 1
    assert errors[0].category == "llm"
    assert errors[0].file_path == str(cfg_file)
    assert "PermissionError" in errors[0].message
    assert "Permission denied" not in errors[0].message


def test_json_report_serialization_includes_scan_errors():
    result = ScanResult(
        project_path="/tmp/project",
        scan_errors=[
            ScanError(
                category="llm",
                file_path="/tmp/project/agent.yaml",
                message="Malformed YAML",
            )
        ],
    )
    raw = generate_json_report(result)
    data = json.loads(raw)
    assert "scan_errors" in data
    assert len(data["scan_errors"]) == 1
    assert data["scan_errors"][0]["category"] == "llm"
    assert data["scan_errors"][0]["file_path"] == "/tmp/project/agent.yaml"
    assert data["scan_errors"][0]["message"] == "Malformed YAML"


def test_old_json_report_without_scan_errors_loads_successfully(tmp_path: Path):
    old_report = tmp_path / "old_report.json"
    old_report.write_text(
        json.dumps(
            {
                "project_path": "/tmp/legacy",
                "timestamp": "2026-01-01T00:00:00Z",
                "findings": [],
                "summary": {
                    "scanned_targets": 1,
                    "total_findings": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "info_count": 0,
                    "scan_duration_seconds": 0.1,
                },
            }
        ),
        encoding="utf-8",
    )
    loaded = ScanResult.model_validate_json(old_report.read_text(encoding="utf-8"))
    assert loaded.project_path == "/tmp/legacy"
    assert loaded.scan_errors == []


def test_html_report_displays_scan_errors_safely():
    result = ScanResult(
        project_path="/tmp/project",
        scan_errors=[
            ScanError(
                category="llm",
                file_path="/tmp/<script>alert(1)</script>.yaml",
                message="Bad YAML <img src=x onerror=alert(1)>",
            )
        ],
    )
    html_out = generate_html_report(result)
    assert "Scan Errors (1)" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "<img src=x onerror=alert(1)>" not in html_out


def test_html_report_does_not_claim_clean_scan_when_errors_exist():
    result = ScanResult(
        project_path="/tmp/project",
        scan_errors=[
            ScanError(
                category="llm",
                file_path="/tmp/project/agent.yaml",
                message="Malformed YAML",
            )
        ],
    )
    html_out = generate_html_report(result)
    assert "No Security Issues Detected" not in html_out
    assert "Scan Incomplete" in html_out


def test_cli_returns_exit_code_2_for_incomplete_scans_and_writes_report(tmp_path: Path):
    cfg_file = tmp_path / "broken_agent.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "allow_dangerous_code: [unclosed\n",
        encoding="utf-8",
    )
    out_json = tmp_path / "report.json"

    runner = CliRunner()
    res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--llm", "--format", "json", "--output", str(out_json)],
    )
    assert res.exit_code == 2
    assert out_json.exists()
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert len(data["scan_errors"]) == 1


def test_cli_existing_finding_threshold_behavior_unchanged(tmp_path: Path):
    cfg_file = tmp_path / "unsafe_agent.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "allow_dangerous_code: true\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--llm", "--fail-on", "HIGH", "--quiet"],
    )
    assert res.exit_code == 1


def test_legacy_scanner_implementing_only_scan_continues_working(tmp_path: Path):
    class LegacyScanner(BaseScanner):
        @property
        def name(self) -> str:
            return "legacy"

        @property
        def category(self) -> str:
            return "config"

        def can_scan(self, path: Path) -> bool:
            return path.suffix == ".txt"

        def scan(self, path: Path, config: DataSecureConfig) -> list[Finding]:
            return [
                Finding(
                    id="DS-LEG-001",
                    name="Legacy Finding",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation="Legacy check",
                    remediation="None",
                )
            ]

    target = tmp_path / "note.txt"
    target.write_text("hello", encoding="utf-8")
    engine = ScanEngine(scanners=[LegacyScanner()])
    result = engine.scan_path(tmp_path, DataSecureConfig())
    assert len(result.findings) == 1
    assert result.findings[0].id == "DS-LEG-001"
    assert result.scan_errors == []


def test_yaml_error_does_not_leak_secret_or_source_snippet(tmp_path: Path):
    cfg_file = tmp_path / "secret_broken.yaml"
    cfg_file.write_text(
        "model: gpt-4o\n"
        "api_key: sk-supersecretvalue1234567890\n"
        "allow_dangerous_code: [unclosed\n",
        encoding="utf-8",
    )
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert len(errors) == 1
    assert "sk-supersecretvalue1234567890" not in errors[0].message
    assert "unclosed" not in errors[0].message
    assert "line" in errors[0].message and "column" in errors[0].message


def test_file_stat_failure_produces_sanitized_scan_error(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "stat_fail.yaml"
    cfg_file.write_text("model: gpt-4o\n", encoding="utf-8")

    def _raise_stat(self, *args, **kwargs):
        raise OSError("sensitive internal stat detail")

    monkeypatch.setattr(Path, "stat", _raise_stat)

    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, _llm_enabled_config())
    assert findings == []
    assert len(errors) == 1
    assert "OSError" in errors[0].message
    assert "sensitive internal stat detail" not in errors[0].message


def test_oversized_llm_file_preserves_existing_finding(tmp_path: Path):
    cfg_file = tmp_path / "huge.yaml"
    cfg_file.write_text("model: gpt-4o\n", encoding="utf-8")
    cfg = DataSecureConfig(llm=LLMScannerConfig(enabled=True), max_file_size_mb=0)
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(cfg_file, cfg)
    assert errors == []
    assert len(findings) == 1
    assert findings[0].id == "DS-LLM-000"


def test_env_and_env_variant_files_handled_correctly(tmp_path: Path):
    env_file = tmp_path / ".env.local"
    env_file.write_text("OPENAI_API_KEY=sk-1234567890abcdef1234567890abcdef\n", encoding="utf-8")
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(env_file, _llm_enabled_config())
    assert errors == []
    assert len(findings) >= 1


def test_prompt_file_security_checks_remain_functional(tmp_path: Path):
    prompt_file = tmp_path / "system.prompt"
    prompt_file.write_text("You are helpful. User input: {user_input}", encoding="utf-8")
    scanner = LLMScanner()
    findings, errors = scanner.scan_with_errors(prompt_file, _llm_enabled_config())
    assert errors == []
    assert len(findings) >= 1


def test_directory_scan_aggregates_multiple_scanner_errors_and_findings(tmp_path: Path):
    (tmp_path / "unsafe.yaml").write_text(
        "model: gpt-4o\nallow_dangerous_code: true\n", encoding="utf-8"
    )
    (tmp_path / "broken.yaml").write_text(
        "model: gpt-4o\nallow_dangerous_code: [unclosed\n", encoding="utf-8"
    )

    class ErrorScanner(BaseScanner):
        @property
        def name(self) -> str:
            return "err"

        @property
        def category(self) -> str:
            return "custom"

        def can_scan(self, path: Path) -> bool:
            return path.name == "broken.yaml"

        def scan(self, path: Path, config: DataSecureConfig) -> list[Finding]:
            return []

        def scan_with_errors(self, path: Path, config: DataSecureConfig):
            return [], [ScanError(category=self.category, file_path=str(path), message="Custom error")]

    engine = ScanEngine(scanners=[LLMScanner(), ErrorScanner()])
    result = engine.scan_path(tmp_path, _llm_enabled_config())
    assert any(f.id == "DS-LLM-002" for f in result.findings)
    assert len(result.scan_errors) == 2
    categories = {e.category for e in result.scan_errors}
    assert categories == {"llm", "custom"}


def test_empty_error_list_preserves_clean_html_report():
    result = ScanResult(project_path="/tmp/clean", findings=[], scan_errors=[])
    html_out = generate_html_report(result)
    assert "No Security Issues Detected" in html_out
    assert "Scan Errors (" not in html_out


def test_no_sensitive_exception_messages_exposed_in_cli_or_reports(tmp_path: Path, monkeypatch):
    cfg_file = tmp_path / "secret.yaml"
    cfg_file.write_text("model: gpt-4o\n", encoding="utf-8")

    def _raise_perm(self, *args, **kwargs):
        raise PermissionError("SECRET_INTERNAL_OS_PATH_LEAK")

    monkeypatch.setattr(Path, "read_text", _raise_perm)
    out_json = tmp_path / "out.json"
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["scan", str(tmp_path), "--llm", "--format", "json", "--output", str(out_json)],
    )
    assert res.exit_code == 2
    assert "SECRET_INTERNAL_OS_PATH_LEAK" not in res.stdout
    monkeypatch.undo()
    assert "SECRET_INTERNAL_OS_PATH_LEAK" not in out_json.read_text(encoding="utf-8")
