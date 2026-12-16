"""Scanning engine orchestrator for DataSecure."""

import time
from pathlib import Path

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.exceptions import InvalidTargetError
from datasecure.core.models import Finding, ScanError, ScanResult, ScanSummary
from datasecure.scanners.base import BaseScanner
from datasecure.scanners.dataset.scanner import DatasetScanner
from datasecure.scanners.llm.prober import LLMProbeRunner
from datasecure.scanners.llm.scanner import LLMScanner
from datasecure.scanners.model.scanner import ModelScanner
from datasecure.scanners.source_code.scanner import SourceCodeScanner


class ScanEngine:
    """Coordinates file discovery and execution of registered security scanners."""

    def __init__(
        self,
        scanners: list[BaseScanner] | None = None,
        llm_prober: LLMProbeRunner | None = None,
    ):
        self.scanners: list[BaseScanner] = (
            scanners
            if scanners is not None
            else [
                DatasetScanner(),
                SourceCodeScanner(),
                ModelScanner(),
                LLMScanner(),
            ]
        )
        self.llm_prober = llm_prober if llm_prober is not None else LLMProbeRunner()

    def register_scanner(self, scanner: BaseScanner) -> None:
        """Register a new scanner with the engine."""
        self.scanners.append(scanner)

    def scan_path(
        self,
        target_path: Path,
        config: DataSecureConfig,
        category: str | None = None,
    ) -> ScanResult:
        """Scan a file or directory using registered scanners."""
        start_time = time.time()
        findings: list[Finding] = []
        scan_errors: list[ScanError] = []
        scanned_count = 0

        target = Path(target_path).resolve()
        if not target.exists():
            raise InvalidTargetError(f"Target path does not exist: {target_path}")

        active_scanners = [
            s for s in self.scanners if (category is None or s.category == category)
        ]

        if target.is_file():
            matched = False
            for scanner in active_scanners:
                if scanner.can_scan(target):
                    scanner_findings, scanner_errors = scanner.scan_with_errors(target, config)
                    findings.extend(scanner_findings)
                    scan_errors.extend(scanner_errors)
                    matched = True
            if matched:
                scanned_count = 1
        elif target.is_dir():
            walk_iter = (
                target.walk(follow_symlinks=False)
                if hasattr(target, "walk")
                else self._walk_compat(target)
            )
            for root_dir, dirs, files in walk_iter:
                # Filter out excluded directories and symlinked directories in-place
                dirs[:] = [
                    d
                    for d in dirs
                    if d not in config.exclude_dirs and not (Path(root_dir) / d).is_symlink()
                ]

                for fname in files:
                    if fname in config.exclude_files:
                        continue
                    file_path = Path(root_dir) / fname
                    if file_path.is_symlink():
                        continue
                    matched = False
                    for scanner in active_scanners:
                        if scanner.can_scan(file_path):
                            scanner_findings, scanner_errors = scanner.scan_with_errors(file_path, config)
                            findings.extend(scanner_findings)
                            scan_errors.extend(scanner_errors)
                            matched = True
                    if matched:
                        scanned_count += 1

        if (category is None or category == "llm") and config.llm.enabled and config.llm.endpoint_url:
            findings.extend(self.llm_prober.run_probes(config))
            scanned_count += 1

        duration = time.time() - start_time
        summary = ScanSummary.from_findings(findings, scanned_targets=scanned_count, duration=duration)
        return ScanResult(
            project_path=str(target),
            findings=findings,
            scan_errors=scan_errors,
            summary=summary,
        )

    def _walk_compat(self, path: Path):
        """Fallback directory walk for Python < 3.12."""
        import os
        for root, dirs, files in os.walk(str(path), followlinks=False):
            yield Path(root), dirs, files

