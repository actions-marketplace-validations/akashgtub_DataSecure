"""Custom exceptions for DataSecure."""


class DataSecureError(Exception):
    """Base exception for all DataSecure errors."""


class ConfigurationError(DataSecureError):
    """Raised when there is an issue loading or validating configuration."""


class ScanExecutionError(DataSecureError):
    """Raised when a scanner fails unexpectedly during execution."""


class InvalidTargetError(DataSecureError):
    """Raised when the specified scan target path is invalid or inaccessible."""

