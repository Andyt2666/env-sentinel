"""env-sentinel: Zero-dependency .env schema validator, drift auditor, and secret scanner."""

from .models import (
    AuditReport,
    CodeRef,
    DiffResult,
    EnvEntry,
    EnvFile,
    Finding,
    SchemaRule,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "AuditReport",
    "CodeRef",
    "DiffResult",
    "EnvEntry",
    "EnvFile",
    "Finding",
    "SchemaRule",
    "Severity",
    "__version__",
]
