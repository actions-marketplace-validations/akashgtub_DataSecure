"""Static Model Security Scanner for AI/ML model artifacts."""

import stat
import zipfile
from pathlib import Path
from typing import ClassVar

from datasecure.configuration.config import DataSecureConfig
from datasecure.core.models import Finding, Severity
from datasecure.scanners.base import BaseScanner
from datasecure.scanners.model.inspectors import (
    check_executable_masquerading,
    incomplete_scan_finding,
    inspect_keras_model,
    inspect_onnx_model,
    inspect_pickle_stream,
    inspect_pytorch_model,
    inspect_safetensors_file,
)


class ModelScanner(BaseScanner):
    """Static security scanner for AI/ML model files.

    Strict zero-execution guarantee: models are never imported, loaded, or executed.
    """

    SUPPORTED_EXTENSIONS: ClassVar[set[str]] = {
        ".pkl",
        ".pickle",
        ".pt",
        ".pth",
        ".bin",
        ".joblib",
        ".dat",
        ".safetensors",
        ".keras",
        ".h5",
        ".onnx",
    }

    @property
    def name(self) -> str:
        return "ModelScanner"

    @property
    def category(self) -> str:
        return "model"

    def can_scan(self, path: Path) -> bool:
        return path.is_file() and path.suffix.lower() in self.SUPPORTED_EXTENSIONS

    def scan(self, path: Path, config: DataSecureConfig) -> list[Finding]:
        if not config.model.enabled:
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
                    id="DS-MOD-000",
                    name="Oversized Model File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=(
                        f"Model file size ({st.st_size / (1024*1024):.1f} MB) exceeds "
                        f"configured limit of {config.max_file_size_mb} MB."
                    ),
                    remediation="Increase max_file_size_mb or inspect model in an isolated environment.",
                    is_heuristic=True,
                )
            ]

        # Initial signature check (detecting executables masquerading as model weights)
        try:
            with open(path, "rb") as f:
                head_sample = f.read(512)
        except (OSError, ValueError, RuntimeError, TypeError, EOFError) as e:
            return [
                Finding(
                    id="DS-MOD-005",
                    name="Error Reading Model File",
                    severity=Severity.LOW,
                    category=self.category,
                    file_path=str(path),
                    explanation=f"Could not read model file: {e}",
                    remediation="Check file readability and permissions.",
                    is_heuristic=False,
                )
            ]

        masquerade = check_executable_masquerading(head_sample, path)
        if masquerade:
            return [masquerade]

        suffix = path.suffix.lower()

        # 1. SafeTensors validation
        if suffix == ".safetensors":
            return inspect_safetensors_file(path)

        # 2. PyTorch models (.pt, .pth)
        if suffix in {".pt", ".pth"}:
            return inspect_pytorch_model(path, check_pickle_safety=config.model.check_pickle_safety)

        # 3. Keras & HDF5 models (.keras, .h5)
        if suffix in {".keras", ".h5"}:
            return inspect_keras_model(path)

        # 4. ONNX models (.onnx)
        if suffix == ".onnx":
            return inspect_onnx_model(path)

        # 5. Dedicated Pickle artifacts (.pkl, .pickle, .joblib)
        if suffix in {".pkl", ".pickle", ".joblib"}:
            if not config.model.check_pickle_safety:
                return []
            try:
                return self._scan_bounded_pickle(path)
            except (OSError, ValueError, RuntimeError, TypeError, EOFError) as e:
                return [
                    Finding(
                        id="DS-MOD-005",
                        name="Error Reading Pickle Model",
                        severity=Severity.LOW,
                        category=self.category,
                        file_path=str(path),
                        explanation=f"Error reading pickle file: {e}",
                        remediation="Verify file integrity.",
                        is_heuristic=False,
                    )
                ]

        # 6. Ambiguous artifacts (.bin, .dat)
        if suffix in {".bin", ".dat"}:
            # Check if PyTorch ZIP container
            if zipfile.is_zipfile(path):
                return inspect_pytorch_model(path, check_pickle_safety=config.model.check_pickle_safety)

            # Check if pickle stream (protocol 2-5 \x80, or protocol 0/1 '(' or GLOBAL 'c<mod>\n')
            is_pickle_header = head_sample.startswith((b"\x80", b"(")) or (
                head_sample.startswith(b"c") and b"\n" in head_sample[:128]
            )
            if is_pickle_header:
                if not config.model.check_pickle_safety:
                    return []
                try:
                    return self._scan_bounded_pickle(path)
                except (OSError, ValueError, RuntimeError, TypeError, EOFError) as e:
                    return [
                        Finding(
                            id="DS-MOD-005",
                            name="Error Reading Pickle Model",
                            severity=Severity.LOW,
                            category=self.category,
                            file_path=str(path),
                            explanation=f"Error reading binary pickle model: {e}",
                            remediation="Verify file integrity.",
                            is_heuristic=False,
                        )
                    ]

            # Ambiguous format that is not recognized as pickle or zip: return clean (no false alarms)
            return []

        return []

    def _scan_bounded_pickle(self, path: Path, max_bytes: int = 50 * 1024 * 1024) -> list[Finding]:
        """Inspect a raw pickle artifact up to max_bytes and report DS-MOD-007 if truncated."""
        with open(path, "rb") as f:
            raw_data = f.read(max_bytes + 1)
        truncated = len(raw_data) > max_bytes
        findings = inspect_pickle_stream(raw_data[:max_bytes], path, is_archive_member=False)
        if truncated:
            findings.append(
                incomplete_scan_finding(
                    path,
                    f"pickle file exceeded {max_bytes // (1024 * 1024)} MB inspection buffer",
                    f"Read capped at {max_bytes} bytes",
                )
            )
        return findings

