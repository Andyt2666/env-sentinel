"""Core audit, cross-environment diff, and .env.example sync engine."""

from __future__ import annotations

from pathlib import Path

from .models import (
    AuditReport,
    CodeRef,
    DiffResult,
    DiffRow,
    EnvFile,
    Finding,
    SchemaRule,
    Severity,
)
from .parser import load_schema_file, merge_schemas, parse_env_file, schema_from_env_file
from .scanner import scan_codebase
from .secrets import detect_secret_in_value, is_placeholder, is_sensitive_key_name, mask_value
from .validators import validate_value


def _check_env_file_syntax(env_file: EnvFile, label_path: str) -> list[Finding]:
    findings: list[Finding] = []
    for key, first_line, dup_line in env_file.duplicates:
        findings.append(
            Finding(
                rule_id="ENV003",
                severity=Severity.WARNING,
                message=f"Duplicate key '{key}' (previously defined on line {first_line}).",
                file_path=label_path,
                line=dup_line,
                variable=key,
                suggestion=f"Remove or merge the duplicate definition of '{key}'.",
            )
        )
    for line_no, msg in env_file.parse_warnings:
        findings.append(
            Finding(
                rule_id="ENV004",
                severity=Severity.WARNING,
                message=msg,
                file_path=label_path,
                line=line_no,
            )
        )
    return findings


def _discover_project_files(
    root: Path,
    env_paths: list[Path] | None,
    template_path: Path | None,
    schema_path: Path | None,
) -> tuple[list[Path], Path | None, Path | None]:
    resolved_envs: list[Path] = []
    if env_paths:
        resolved_envs = [p if p.is_absolute() else root / p for p in env_paths]
    else:
        default_env = root / ".env"
        if default_env.is_file():
            resolved_envs.append(default_env)

    resolved_template = template_path
    if resolved_template is None:
        candidate = root / ".env.example"
        if candidate.is_file():
            resolved_template = candidate
    elif not resolved_template.is_absolute():
        resolved_template = root / resolved_template

    resolved_schema = schema_path
    if resolved_schema is None:
        for name in ("env-sentinel.toml", ".env.schema.json"):
            candidate = root / name
            if candidate.is_file():
                resolved_schema = candidate
                break
    elif not resolved_schema.is_absolute():
        resolved_schema = root / resolved_schema

    return resolved_envs, resolved_template, resolved_schema


def run_audit(
    root: str | Path,
    env_paths: list[Path] | None = None,
    template_path: Path | None = None,
    schema_path: Path | None = None,
    scan_code: bool = True,
    check_secrets: bool = True,
    extra_ignores: list[str] | None = None,
) -> AuditReport:
    """Run a comprehensive audit across .env files, templates, schema rules, and source code."""
    root_path = Path(root).resolve()
    env_files_paths, tpl_path, sch_path = _discover_project_files(root_path, env_paths, template_path, schema_path)

    report = AuditReport(root=str(root_path))
    findings: list[Finding] = []

    template_env: EnvFile | None = None
    template_rules: dict[str, SchemaRule] = {}
    if tpl_path and tpl_path.is_file():
        template_env = parse_env_file(tpl_path)
        tpl_rel = _rel(tpl_path, root_path)
        report.env_files_checked.append(tpl_rel)
        findings.extend(_check_env_file_syntax(template_env, tpl_rel))
        template_rules = schema_from_env_file(template_env)

        # Ensure no real secrets were committed to .env.example
        if check_secrets:
            for key in template_env.ordered_keys:
                entry = template_env.entries[key]
                sig = detect_secret_in_value(entry.value)
                if sig:
                    findings.append(
                        Finding(
                            rule_id="SEC001",
                            severity=Severity.ERROR,
                            message=f"Potential real secret ({sig}) committed in template for '{key}'.",
                            file_path=tpl_rel,
                            line=entry.line,
                            variable=key,
                            suggestion="Replace with a safe placeholder such as 'your_api_key_here' or leave empty.",
                        )
                    )

    file_rules: dict[str, SchemaRule] = {}
    if sch_path and sch_path.is_file():
        file_rules = load_schema_file(sch_path)
        report.schema_source = _rel(sch_path, root_path)
    elif tpl_path and tpl_path.is_file():
        report.schema_source = _rel(tpl_path, root_path)

    schema = merge_schemas(template_rules, file_rules)

    # Scan codebase for variable references and hardcoded secrets
    code_refs: list[CodeRef] = []
    if scan_code:
        code_refs, code_findings = scan_codebase(root_path, extra_ignores=extra_ignores)
        if check_secrets:
            findings.extend(code_findings)
        report.code_refs_count = len(code_refs)

    code_vars_map: dict[str, list[CodeRef]] = {}
    for ref in code_refs:
        code_vars_map.setdefault(ref.name, []).append(ref)
    report.unique_code_vars = sorted(code_vars_map.keys())

    # Validate each target .env file against schema
    parsed_envs: list[tuple[str, EnvFile]] = []
    for env_p in env_files_paths:
        if not env_p.is_file():
            findings.append(
                Finding(
                    rule_id="ENV000",
                    severity=Severity.ERROR,
                    message=f"Specified env file does not exist: {env_p}",
                    file_path=str(env_p),
                )
            )
            continue
        env_obj = parse_env_file(env_p)
        rel_env = _rel(env_p, root_path)
        parsed_envs.append((rel_env, env_obj))
        report.env_files_checked.append(rel_env)
        findings.extend(_check_env_file_syntax(env_obj, rel_env))

        for var_name, rule in schema.items():
            if var_name not in env_obj.entries:
                if rule.required:
                    findings.append(
                        Finding(
                            rule_id="ENV001",
                            severity=Severity.ERROR,
                            message=f"Missing required variable '{var_name}'.",
                            file_path=rel_env,
                            line=1,
                            variable=var_name,
                            suggestion=f"Add {var_name}=... to {rel_env}.",
                        )
                    )
                continue

            entry = env_obj.entries[var_name]
            if rule.deprecated:
                hint = f" Use '{rule.replaced_by}' instead." if rule.replaced_by else ""
                findings.append(
                    Finding(
                        rule_id="ENV005",
                        severity=Severity.WARNING,
                        message=f"Variable '{var_name}' is deprecated.{hint}",
                        file_path=rel_env,
                        line=entry.line,
                        variable=var_name,
                        suggestion=f"Migrate '{var_name}' to '{rule.replaced_by}'." if rule.replaced_by else "",
                    )
                )

            if rule.secret and rule.required and entry.value and is_placeholder(entry.value):
                findings.append(
                    Finding(
                        rule_id="ENV009",
                        severity=Severity.WARNING,
                        message=f"Required secret '{var_name}' appears to still use a placeholder value.",
                        file_path=rel_env,
                        line=entry.line,
                        variable=var_name,
                        suggestion=f"Set a real secret value for '{var_name}' in {rel_env}.",
                    )
                )

            for val_err in validate_value(entry.value, rule):
                findings.append(
                    Finding(
                        rule_id="ENV002",
                        severity=Severity.ERROR,
                        message=val_err,
                        file_path=rel_env,
                        line=entry.line,
                        variable=var_name,
                    )
                )

        # Extra keys in .env not present in schema
        if schema:
            for key in env_obj.ordered_keys:
                if key not in schema:
                    findings.append(
                        Finding(
                            rule_id="ENV007",
                            severity=Severity.INFO,
                            message=f"Variable '{key}' in {rel_env} is not documented in schema/template.",
                            file_path=rel_env,
                            line=env_obj.entries[key].line,
                            variable=key,
                            suggestion="Document it in .env.example or remove if unused.",
                        )
                    )

    # Codebase vs template/schema cross-checks
    known_declared = set(schema.keys())
    for _, env_obj in parsed_envs:
        known_declared.update(env_obj.entries.keys())

    if scan_code and (template_env is not None or file_rules):
        documented_vars = set(schema.keys())
        for var_name, refs in sorted(code_vars_map.items()):
            if var_name not in documented_vars:
                first_ref = refs[0]
                all_have_default = all(r.has_default for r in refs)
                sev = Severity.INFO if all_have_default else Severity.WARNING
                findings.append(
                    Finding(
                        rule_id="ENV006",
                        severity=sev,
                        message=(
                            f"Variable '{var_name}' is referenced in code ({first_ref.file_path}:{first_ref.line}) "
                            f"but missing from template/schema."
                        ),
                        file_path=first_ref.file_path,
                        line=first_ref.line,
                        variable=var_name,
                        suggestion=f"Add '{var_name}' to .env.example (run `env-sentinel sync`).",
                    )
                )

        for var_name in sorted(documented_vars):
            if var_name not in code_vars_map:
                line_no = template_env.entries[var_name].line if template_env and var_name in template_env.entries else 1
                file_lbl = report.schema_source or ".env.example"
                findings.append(
                    Finding(
                        rule_id="ENV008",
                        severity=Severity.INFO,
                        message=f"Declared variable '{var_name}' has no detected references in source code.",
                        file_path=file_lbl,
                        line=line_no,
                        variable=var_name,
                        suggestion="Verify whether this variable is consumed externally or is stale.",
                    )
                )

    findings.sort(key=lambda f: (-f.severity.rank, f.file_path, f.line, f.rule_id))
    report.findings = findings
    return report


def diff_env_files(paths: list[str | Path], mask_secrets: bool = True) -> DiffResult:
    """Compare two or more .env files and report missing keys or value drift."""
    parsed: list[tuple[str, EnvFile]] = []
    all_keys: list[str] = []
    seen: set[str] = set()

    for p in paths:
        path_obj = Path(p)
        env_obj = parse_env_file(path_obj)
        label = str(p)
        parsed.append((label, env_obj))
        for k in env_obj.ordered_keys:
            if k not in seen:
                seen.add(k)
                all_keys.append(k)

    rows: list[DiffRow] = []
    for key in sorted(all_keys):
        statuses: dict[str, str] = {}
        raw_values: list[str | None] = []
        missing_in: list[str] = []
        sensitive = is_sensitive_key_name(key)

        for label, env_obj in parsed:
            if key in env_obj.entries:
                val = env_obj.entries[key].value
                raw_values.append(val)
                if mask_secrets and (sensitive or detect_secret_in_value(val) is not None):
                    statuses[label] = mask_value(val, sensitive=True)
                else:
                    statuses[label] = val if val != "" else "<EMPTY>"
            else:
                raw_values.append(None)
                statuses[label] = "<MISSING>"
                missing_in.append(label)

        has_drift = len(set(raw_values)) > 1
        rows.append(DiffRow(key=key, statuses=statuses, has_drift=has_drift, missing_in=missing_in))

    return DiffResult(files=[lbl for lbl, _ in parsed], rows=rows)


def generate_synced_template(
    env_path: str | Path | None = None,
    code_refs: list[CodeRef] | None = None,
    existing_template_path: str | Path | None = None,
) -> str:
    """Generate a clean, secret-redacted .env.example combining existing template, .env, and code refs."""
    existing: EnvFile | None = None
    if existing_template_path and Path(existing_template_path).is_file():
        existing = parse_env_file(existing_template_path, resolve_interpolation=False)

    source_env: EnvFile | None = None
    if env_path and Path(env_path).is_file():
        source_env = parse_env_file(env_path, resolve_interpolation=False)

    keys: list[str] = []
    seen: set[str] = set()
    for collection in (existing, source_env):
        if collection:
            for k in collection.ordered_keys:
                if k not in seen:
                    seen.add(k)
                    keys.append(k)

    code_defaults: dict[str, str | None] = {}
    code_required: dict[str, bool] = {}
    if code_refs:
        for ref in code_refs:
            if ref.name not in seen:
                seen.add(ref.name)
                keys.append(ref.name)
            if not ref.has_default:
                code_required[ref.name] = True
            elif ref.name not in code_required:
                code_required[ref.name] = False
            if ref.default_value is not None and ref.name not in code_defaults:
                code_defaults[ref.name] = ref.default_value

    lines: list[str] = [
        "# Generated/synced by env-sentinel",
        "# Safe to commit: secret values are automatically redacted.",
        "",
    ]

    for key in keys:
        ex_entry = existing.entries.get(key) if existing else None
        src_entry = source_env.entries.get(key) if source_env else None
        sensitive = is_sensitive_key_name(key) or (ex_entry is not None and bool(ex_entry.annotations.get("secret")))

        # Preserve annotation/comment header
        if ex_entry and (ex_entry.annotations or ex_entry.comment):
            ann_parts = []
            for a_key, a_val in ex_entry.annotations.items():
                if a_val is True:
                    ann_parts.append(f"@{a_key}")
                else:
                    ann_parts.append(f"@{a_key} {a_val}")
            comment_line = " ".join(part for part in [ex_entry.comment, " ".join(ann_parts)] if part).strip()
            if comment_line:
                lines.append(f"# {comment_line}")
        else:
            tags: list[str] = []
            if code_required.get(key):
                tags.append("@required")
            if sensitive:
                tags.append("@secret")
            if tags:
                lines.append(f"# {' '.join(tags)}")

        if ex_entry is not None:
            val = ex_entry.value
        elif src_entry is not None:
            val = src_entry.value
        else:
            val = code_defaults.get(key) or ""

        if sensitive or detect_secret_in_value(val) is not None:
            safe_val = val if (val and is_placeholder(val)) else (f"your_{key.lower()}_here" if val else "")
        else:
            safe_val = val

        lines.append(f"{key}={safe_val}")

    return "\n".join(lines).rstrip() + "\n"


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)
