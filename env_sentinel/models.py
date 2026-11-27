"""Core data structures for env-sentinel."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class Severity(str, Enum):
    """Severity level for audit findings."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {Severity.INFO: 0, Severity.WARNING: 1, Severity.ERROR: 2}[self]


@dataclass(slots=True)
class SchemaRule:
    """Validation and documentation rule for a single environment variable."""

    name: str
    var_type: str = "str"
    required: bool = False
    secret: bool = False
    default: str | None = None
    description: str = ""
    enum: tuple[str, ...] = ()
    pattern: str | None = None
    min_val: float | None = None
    max_val: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    deprecated: bool = False
    replaced_by: str | None = None
    allow_empty: bool = False
    source: str = ""


@dataclass(slots=True)
class EnvEntry:
    """A parsed key-value entry from a .env file."""

    key: str
    value: str
    raw_value: str
    line: int
    file_path: str
    quote_style: str = "none"  # "none", "single", "double"
    exported: bool = False
    comment: str = ""
    annotations: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class EnvFile:
    """Represents a parsed .env file including duplicate-key records."""

    path: Path
    entries: dict[str, EnvEntry] = field(default_factory=dict)
    ordered_keys: list[str] = field(default_factory=list)
    duplicates: list[tuple[str, int, int]] = field(default_factory=list)  # (key, first_line, dup_line)
    parse_warnings: list[tuple[int, str]] = field(default_factory=list)


@dataclass(slots=True)
class CodeRef:
    """A reference to an environment variable discovered in source code."""

    name: str
    file_path: str
    line: int
    language: str
    expression: str
    has_default: bool = False
    default_value: str | None = None


@dataclass(slots=True)
class Finding:
    """A single diagnostic produced by auditing, scanning, or validation."""

    rule_id: str
    severity: Severity
    message: str
    file_path: str = ""
    line: int = 1
    variable: str = ""
    suggestion: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "file_path": self.file_path,
            "line": self.line,
            "variable": self.variable,
            "suggestion": self.suggestion,
        }


@dataclass(slots=True)
class DiffRow:
    """Comparison status of one variable across multiple environment files."""

    key: str
    statuses: dict[str, str]  # file_label -> masked value or "<MISSING>"
    has_drift: bool
    missing_in: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DiffResult:
    """Comparison matrix across multiple .env files."""

    files: list[str]
    rows: list[DiffRow] = field(default_factory=list)

    @property
    def drift_count(self) -> int:
        return sum(1 for row in self.rows if row.has_drift)

    def to_dict(self) -> dict[str, Any]:
        return {
            "files": self.files,
            "drift_count": self.drift_count,
            "rows": [
                {
                    "key": r.key,
                    "statuses": r.statuses,
                    "has_drift": r.has_drift,
                    "missing_in": r.missing_in,
                }
                for r in self.rows
            ],
        }


@dataclass(slots=True)
class AuditReport:
    """Aggregated result of an env-sentinel audit."""

    root: str
    env_files_checked: list[str] = field(default_factory=list)
    schema_source: str = ""
    code_refs_count: int = 0
    unique_code_vars: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO)

    def exit_code(self, strict: bool = False) -> int:
        if self.error_count > 0:
            return 2
        if strict and self.warning_count > 0:
            return 1
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "env_files_checked": self.env_files_checked,
            "schema_source": self.schema_source,
            "code_refs_count": self.code_refs_count,
            "unique_code_vars": self.unique_code_vars,
            "summary": {
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
            },
            "findings": [f.to_dict() for f in self.findings],
        }
