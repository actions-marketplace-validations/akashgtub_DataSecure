"""Static AST-based Source Code Security Scanner for AI/ML projects."""

import ast
import io
import stat
import tokenize
from pathlib import Path

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.base import BaseScanner
from datasecure.scanners.source_code.rules import SourceCodeSecurityVisitor


class SourceCodeScanner(BaseScanner):
    """Static security scanner for Python source code in AI/ML applications."""

    SUPPORTED_EXTENSIONS = frozenset({".py"})

    @property
    def name(self) -> str:
        return "SourceCodeScanner"

    @property
    def category(self) -> str:
        return "source_code"

    def can_scan(self, path: Path) -> bool:
        return path.is_file() and path.suffix.lower() in self.SUPPORTED_EXTENSIONS

    def scan(self, path: Path, config: DataSecureConfig) -> list[Finding]:
        """Perform static analysis on Python source file without executing it."""
        if not config.source_code.enabled:
            return []

        try:
            st = path.stat()
        except OSError:
            return []

        if not stat.S_ISREG(st.st_mode):
            return []

        # Enforce file size boundary check
        max_bytes = config.max_file_size_mb * 1024 * 1024
        if st.st_size > max_bytes:
            return [
                Finding(
                    id="DS-SRC-000",
                    name="Oversized Source Code File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=(
                        f"Source file size ({st.st_size / (1024*1024):.1f} MB) exceeds "
                        f"configured limit of {config.max_file_size_mb} MB."
                    ),
                    remediation="Increase max_file_size_mb or inspect file manually.",
                    is_heuristic=True,
                )
            ]

        try:
            raw_bytes = path.read_bytes()
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw_bytes).readline)
            source_code = raw_bytes.decode(encoding, errors="replace")
        except (OSError, UnicodeDecodeError, SyntaxError) as e:
            return [
                Finding(
                    id="DS-SRC-009",
                    name="Error Reading Source File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=f"Could not read Python source file: {e}",
                    remediation="Verify file permissions and encoding.",
                    is_heuristic=False,
                )
            ]

        source_lines = source_code.splitlines()

        # Parse AST and run visitor without executing any code
        try:
            tree = ast.parse(raw_bytes, filename=str(path))
            visitor = SourceCodeSecurityVisitor(path, source_lines, config)
            visitor.scan_line_based_secrets()
            visitor.visit(tree)
            return visitor.findings
        except SyntaxError as e:
            return [
                Finding(
                    id="DS-SRC-009",
                    name="Syntax Error in Python Source",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    line_number=e.lineno,
                    evidence=f"SyntaxError: {e.msg} at line {e.lineno}",
                    explanation="File contains invalid Python syntax and cannot be statically analyzed.",
                    remediation="Fix syntax error to enable static security scanning.",
                    is_heuristic=False,
                )
            ]
        except (RecursionError, ValueError) as e:
            return [
                Finding(
                    id="DS-SRC-009",
                    name="AST Complexity Limit Exceeded in Python Source",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=f"Could not complete AST inspection due to structural complexity: {e}",
                    remediation="Simplify deeply nested expressions or inspect the file manually.",
                    is_heuristic=True,
                )
            ]

