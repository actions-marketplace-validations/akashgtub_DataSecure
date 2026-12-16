"""GitHub Action wrapper around the standalone DataSecure CLI.

Reads validated action inputs from environment variables, executes the DataSecure
CLI without shell interpolation, writes GitHub Actions outputs/step summary,
and preserves DataSecure exit codes (0, 1, or 2).
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

from datasecure.configuration.loader import load_config
from datasecure.core.exceptions import ConfigurationError

VALID_FORMATS = {"console", "json", "html"}
VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}
VALID_BOOLS = {"true", "false"}


def _fail_usage(message: str, github_output: str | None = None) -> int:
    print(f"::error::{message}", file=sys.stderr)
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write("exit-code=2\n")
            fh.write("findings-count=0\n")
            fh.write("critical-count=0\n")
            fh.write("high-count=0\n")
            fh.write("medium-count=0\n")
            fh.write("low-count=0\n")
            fh.write("info-count=0\n")
            fh.write("report-path=\n")
    return 2


def _parse_bool(raw: str, name: str) -> bool | None:
    val = (raw or "false").strip().lower()
    if val not in VALID_BOOLS:
        return None
    return val == "true"


def _build_merged_config(
    scan_path: str,
    config_input: str,
    exclude_dirs_raw: str,
    temp_dir: Path,
) -> Path:
    target = Path(scan_path).resolve()
    base_dir = target if target.is_dir() else target.parent
    cfg = load_config(
        config_path=Path(config_input) if config_input else None,
        base_dir=base_dir if base_dir.exists() else None,
    )
    extra_dirs = [d.strip() for d in exclude_dirs_raw.split(",") if d.strip()]
    for entry in extra_dirs:
        if "/" in entry or "\\" in entry or entry in {".", ".."}:
            raise ValueError(f"Invalid directory name in exclude-dirs: '{entry}'")
        if entry not in cfg.exclude_dirs:
            cfg.exclude_dirs.append(entry)

    merged_path = temp_dir / "datasecure-action-config.yml"
    payload = cfg.model_dump(mode="json")
    merged_path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return merged_path


def _write_github_outputs(
    github_output: str | None,
    github_summary: str | None,
    summary: dict[str, int],
    exit_code: int,
    report_path: str,
    threshold: str,
) -> None:
    if github_output:
        if "\n" in report_path or "\r" in report_path:
            raise ValueError("Invalid report_path: newline characters are not allowed.")
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"exit-code={exit_code}\n")
            fh.write(f"findings-count={summary.get('total_findings', 0)}\n")
            fh.write(f"critical-count={summary.get('critical_count', 0)}\n")
            fh.write(f"high-count={summary.get('high_count', 0)}\n")
            fh.write(f"medium-count={summary.get('medium_count', 0)}\n")
            fh.write(f"low-count={summary.get('low_count', 0)}\n")
            fh.write(f"info-count={summary.get('info_count', 0)}\n")
            fh.write(f"report-path={report_path}\n")

    if github_summary:
        lines = [
            "### DataSecure AI Security Scan",
            "",
            f"- **Exit code:** `{exit_code}` (fail threshold: `{threshold.upper()}`)",
            f"- **Scanned targets:** {summary.get('scanned_targets', 0)}",
            f"- **Total findings:** {summary.get('total_findings', 0)}",
            (
                f"- **Severity breakdown:** "
                f"{summary.get('critical_count', 0)} Critical | "
                f"{summary.get('high_count', 0)} High | "
                f"{summary.get('medium_count', 0)} Medium | "
                f"{summary.get('low_count', 0)} Low | "
                f"{summary.get('info_count', 0)} Info"
            ),
            "",
        ]
        with open(github_summary, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines))


def main() -> int:
    github_output = os.environ.get("GITHUB_OUTPUT")
    github_summary = os.environ.get("GITHUB_STEP_SUMMARY")

    scan_path = os.environ.get("INPUT_SCAN_PATH", ".").strip() or "."
    fail_on = os.environ.get("INPUT_FAIL_ON", "high").strip().lower()
    fmt = os.environ.get("INPUT_FORMAT", "console").strip().lower()
    output_path = os.environ.get("INPUT_OUTPUT", "").strip()
    config_input = os.environ.get("INPUT_CONFIG", "").strip()
    dataset_input = os.environ.get("INPUT_DATASET", "").strip()
    model_input = os.environ.get("INPUT_MODEL", "").strip()
    exclude_dirs_raw = os.environ.get("INPUT_EXCLUDE_DIRS", "").strip()

    if "\n" in output_path or "\r" in output_path:
        return _fail_usage("Invalid 'output' path: newline characters are not allowed.", github_output)
    if output_path:
        out_candidate = Path(output_path)
        if ".." in out_candidate.parts:
            return _fail_usage("Invalid 'output' path: parent directory traversal ('..') is not allowed.", github_output)
        if out_candidate.is_symlink():
            return _fail_usage("Invalid 'output' path: symlink targets are not allowed.", github_output)

    llm_flag = _parse_bool(os.environ.get("INPUT_LLM", "false"), "llm")
    quiet_flag = _parse_bool(os.environ.get("INPUT_QUIET", "false"), "quiet")
    if llm_flag is None:
        return _fail_usage("Invalid boolean value for 'llm'; expected 'true' or 'false'.", github_output)
    if quiet_flag is None:
        return _fail_usage("Invalid boolean value for 'quiet'; expected 'true' or 'false'.", github_output)
    if fmt not in VALID_FORMATS:
        return _fail_usage(f"Unsupported format '{fmt}'; expected one of: console, json, html.", github_output)
    if fail_on not in VALID_SEVERITIES:
        return _fail_usage(
            f"Invalid fail-on threshold '{fail_on}'; expected one of: critical, high, medium, low, info.",
            github_output,
        )

    cli_exe = os.environ.get("DATASECURE_BIN") or str(Path(sys.executable).parent / "datasecure")
    if not Path(cli_exe).exists():
        return _fail_usage(f"DataSecure executable not found at '{cli_exe}'.", github_output)

    with tempfile.TemporaryDirectory(prefix="datasecure-action-") as tmp:
        tmp_dir = Path(tmp)
        temp_json = tmp_dir / "scan-result.json"

        effective_config = config_input
        if exclude_dirs_raw:
            try:
                effective_config = str(_build_merged_config(scan_path, config_input, exclude_dirs_raw, tmp_dir))
            except (ConfigurationError, OSError, ValueError, yaml.YAMLError) as exc:
                return _fail_usage(f"Configuration error: {exc}", github_output)

        base_cmd: list[str] = [cli_exe, "scan"]
        if not dataset_input and not model_input:
            base_cmd.append(scan_path)
        if dataset_input:
            base_cmd.extend(["--dataset", dataset_input])
        if model_input:
            base_cmd.extend(["--model", model_input])
        if llm_flag:
            base_cmd.append("--llm")
        if effective_config:
            base_cmd.extend(["--config", effective_config])
        base_cmd.extend(["--fail-on", fail_on])

        # Capture structured metrics via JSON output; avoid duplicate scan when stdout is structured
        if fmt in {"json", "html"} and not output_path:
            json_cmd = base_cmd + ["--format", "json", "--output", str(temp_json), "--quiet"]
            proc = subprocess.run(json_cmd, check=False)
            if proc.returncode in (0, 1) and temp_json.is_file():
                export_proc = subprocess.run(
                    [cli_exe, "report", "--input", str(temp_json), "--format", fmt],
                    check=False,
                )
                if export_proc.returncode != 0:
                    return export_proc.returncode
        else:
            scan_cmd = base_cmd + ["--format", "json", "--output", str(temp_json)]
            if quiet_flag:
                scan_cmd.append("--quiet")
            proc = subprocess.run(scan_cmd, check=False)

        resolved_report = ""
        if output_path and temp_json.is_file():
            out_file = Path(output_path)
            if fmt in {"json", "html"}:
                export_proc = subprocess.run(
                    [
                        cli_exe,
                        "report",
                        "--input",
                        str(temp_json),
                        "--format",
                        fmt,
                        "--output",
                        str(out_file),
                    ],
                    check=False,
                )
                if export_proc.returncode != 0:
                    return export_proc.returncode
                resolved_report = str(out_file)
            else:
                # Render plain-text console report to output file
                console_cmd = base_cmd + ["--format", "console", "--output", str(out_file), "--quiet"]
                export_proc = subprocess.run(console_cmd, check=False)
                if export_proc.returncode == 2:
                    return 2
                resolved_report = str(out_file)

        summary_data: dict[str, int] = {}
        if temp_json.is_file():
            try:
                parsed = json.loads(temp_json.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict) and isinstance(parsed.get("summary"), dict):
                summary_data = parsed["summary"]

        _write_github_outputs(
            github_output=github_output,
            github_summary=github_summary,
            summary=summary_data,
            exit_code=proc.returncode,
            report_path=resolved_report,
            threshold=fail_on,
        )
        return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
