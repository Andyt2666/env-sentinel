"""Output formatters (Terminal text, JSON, Markdown, and SARIF 2.1.0) for env-sentinel."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from . import __version__
from .models import AuditReport, CodeRef, DiffResult, Severity


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_audit_report(report: AuditReport, fmt: str = "text", color: bool | None = None) -> str:
    """Format an AuditReport into text, json, markdown, or sarif."""
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
    if fmt_lower == "markdown":
        return _format_audit_markdown(report)
    if fmt_lower == "sarif":
        return _format_audit_sarif(report)
    if fmt_lower == "text":
        use_color = _supports_color() if color is None else color
        return _format_audit_text(report, use_color=use_color)
    raise ValueError(f"Unsupported output format: {fmt}")


def _format_audit_text(report: AuditReport, use_color: bool) -> str:
    lines: list[str] = []
    header = _paint("env-sentinel audit", "1;36", use_color)
    lines.append(f"{header}  root={report.root}")
    if report.env_files_checked:
        lines.append(f"  Files checked : {', '.join(report.env_files_checked)}")
    if report.schema_source:
        lines.append(f"  Schema source : {report.schema_source}")
    lines.append(
        f"  Code refs     : {report.code_refs_count} references ({len(report.unique_code_vars)} unique variables)"
    )
    lines.append("")

    if not report.findings:
        lines.append(_paint("PASS: No issues detected.", "1;32", use_color))
        return "\n".join(lines)

    sev_colors = {
        Severity.ERROR: "1;31",
        Severity.WARNING: "1;33",
        Severity.INFO: "1;34",
    }
    for f in report.findings:
        badge = _paint(f"[{f.severity.value.upper():7s}]", sev_colors[f.severity], use_color)
        loc = f"{f.file_path}:{f.line}" if f.file_path else "<global>"
        lines.append(f"{badge} {f.rule_id}  {loc}  {f.message}")
        if f.suggestion:
            lines.append(f"          -> {f.suggestion}")

    lines.append("")
    summary = (
        f"Summary: {report.error_count} error(s), "
        f"{report.warning_count} warning(s), "
        f"{report.info_count} info"
    )
    lines.append(_paint(summary, "1;31" if report.error_count else "1;33" if report.warning_count else "1;32", use_color))
    return "\n".join(lines)


def _format_audit_markdown(report: AuditReport) -> str:
    lines = [
        "# env-sentinel Audit Report",
        "",
        f"- **Root**: `{report.root}`",
        f"- **Files checked**: {', '.join(f'`{f}`' for f in report.env_files_checked) or 'None'}",
        f"- **Schema source**: `{report.schema_source or 'None'}`",
        f"- **Code references**: {report.code_refs_count} ({len(report.unique_code_vars)} unique variables)",
        f"- **Summary**: **{report.error_count}** error(s), **{report.warning_count}** warning(s), **{report.info_count}** info",
        "",
    ]
    if not report.findings:
        lines.append("All checks passed with zero findings.")
        return "\n".join(lines)

    lines.extend(
        [
            "| Severity | Rule | Location | Variable | Message |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for f in report.findings:
        loc = f"`{f.file_path}:{f.line}`" if f.file_path else "-"
        var = f"`{f.variable}`" if f.variable else "-"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {f.severity.value.upper()} | `{f.rule_id}` | {loc} | {var} | {msg} |")
    return "\n".join(lines)


def _format_audit_sarif(report: AuditReport) -> str:
    sarif_level = {
        Severity.ERROR: "error",
        Severity.WARNING: "warning",
        Severity.INFO: "note",
    }
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.rule_id},
            }
        uri = f.file_path.replace("\\", "/") if f.file_path else ".env"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sarif_level[f.severity],
                "message": {"text": f"{f.message} {f.suggestion}".strip()},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "env-sentinel",
                        "version": __version__,
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False)


def format_diff_result(diff: DiffResult, fmt: str = "text", only_drift: bool = False) -> str:
    """Format a DiffResult as a table or JSON."""
    if fmt.lower() == "json":
        return json.dumps(diff.to_dict(), indent=2, ensure_ascii=False)

    rows = [r for r in diff.rows if (r.has_drift or not only_drift)]
    if not rows:
        return "No configuration drift detected."

    headers = ["VARIABLE", *diff.files, "STATUS"]
    table_rows: list[list[str]] = []
    for r in rows:
        status = "DRIFT" if r.has_drift else "OK"
        table_rows.append([r.key, *(r.statuses[f] for f in diff.files), status])

    widths = [max(len(h), *(len(row[i]) for row in table_rows)) for i, h in enumerate(headers)]

    def _fmt_row(cols: list[str]) -> str:
        return " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols))

    sep = "-+-".join("-" * w for w in widths)
    out = [_fmt_row(headers), sep]
    out.extend(_fmt_row(r) for r in table_rows)
    out.append("")
    out.append(f"Total keys: {len(diff.rows)}, drifting keys: {diff.drift_count}")
    return "\n".join(out)


def format_scan_refs(refs: list[CodeRef], fmt: str = "text") -> str:
    """Format discovered codebase variable references."""
    if fmt.lower() == "json":
        payload = [
            {
                "name": r.name,
                "file_path": r.file_path,
                "line": r.line,
                "language": r.language,
                "has_default": r.has_default,
                "default_value": r.default_value,
            }
            for r in refs
        ]
        return json.dumps(payload, indent=2, ensure_ascii=False)

    if not refs:
        return "No environment variable references found in codebase."

    grouped: dict[str, list[CodeRef]] = {}
    for ref in refs:
        grouped.setdefault(ref.name, []).append(ref)

    lines = [f"Discovered {len(grouped)} unique environment variable(s) across {len(refs)} reference(s):", ""]
    for name in sorted(grouped):
        items = grouped[name]
        req_tag = "optional/defaulted" if all(r.has_default for r in items) else "required-in-code"
        lines.append(f"  {name}  [{req_tag}]")
        for r in items:
            lines.append(f"    - {r.file_path}:{r.line} ({r.language})")
    return "\n".join(lines)
