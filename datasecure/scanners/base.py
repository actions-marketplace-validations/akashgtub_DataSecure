"""Base interface for all DataSecure scanners."""

from abc import ABC, abstractmethod
from pathlib import Path

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, ScanError


class BaseScanner(ABC):
    """Abstract Base Class for DataSecure security scanners."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the scanner."""

    @property
    @abstractmethod
    def category(self) -> str:
        """Category string: dataset, model, source_code, or llm."""

    @abstractmethod
    def can_scan(self, path: Path) -> bool:
        """Determine if this scanner can inspect the specified file path."""

    @abstractmethod
    def scan(self, path: Path, config: DataSecureConfig) -> list[Finding]:
        """Inspect the target file and return security findings.

        Must NEVER execute untrusted code or load untrusted objects.
        """

    def scan_with_errors(
        self, path: Path, config: DataSecureConfig
    ) -> tuple[list[Finding], list[ScanError]]:
        """Inspect the target file and return both findings and scan errors.

        Default implementation delegates to scan() for backward compatibility.
        """
        return self.scan(path, config), []

    def is_file_size_safe(self, path: Path, max_mb: int = 100) -> bool:
        """Check if file size is within acceptable threshold."""
        try:
            size_mb = path.stat().st_size / (1024 * 1024)
            return size_mb <= max_mb
        except OSError:
            return False

