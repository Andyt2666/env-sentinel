"""Command-line interface for env-sentinel."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Sequence

from . import __version__
from .auditor import diff_env_files, generate_synced_template, run_audit
from .reporters import format_audit_report, format_diff_result, format_scan_refs
from .scanner import scan_codebase


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="env-sentinel",
        description="Zero-dependency .env schema validator, codebase scanner, secret-leak detector, and drift auditor.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Audit .env files, template, schema, and codebase references.")
    p_audit.add_argument("root", nargs="?", default=".", help="Project root directory (default: .)")
    p_audit.add_argument("--env", action="append", dest="env_files", help="Target .env file(s) to validate.")
    p_audit.add_argument("--template", help="Path to .env.example template file.")
    p_audit.add_argument("--schema", help="Path to TOML or JSON schema file.")
    p_audit.add_argument("--no-code-scan", action="store_true", help="Skip scanning source code for env references.")
    p_audit.add_argument("--no-secrets", action="store_true", help="Skip secret-leak detection.")
    p_audit.add_argument("--strict", action="store_true", help="Return exit code 1 on warnings.")
    p_audit.add_argument("--ignore", action="append", default=[], help="Additional glob pattern(s) to ignore.")
    p_audit.add_argument(
        "--format",
        choices=("text", "json", "markdown", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    p_audit.add_argument("--output", "-o", help="Write report output to a file.")

    # diff
    p_diff = sub.add_parser("diff", help="Compare two or more .env files for missing keys and drift.")
    p_diff.add_argument("files", nargs="+", help="Two or more .env files to compare.")
    p_diff.add_argument("--only-drift", action="store_true", help="Show only keys that differ across files.")
    p_diff.add_argument("--show-secrets", action="store_true", help="Display raw values instead of masking secrets.")
    p_diff.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    # scan
    p_scan = sub.add_parser("scan", help="Scan source code for environment variable references.")
    p_scan.add_argument("root", nargs="?", default=".", help="Project root directory (default: .)")
    p_scan.add_argument("--ignore", action="append", default=[], help="Additional glob pattern(s) to ignore.")
    p_scan.add_argument("--format", choices=("text", "json"), default="text", help="Output format.")

    # sync
    p_sync = sub.add_parser("sync", help="Generate or update a redacted .env.example from .env and source code.")
    p_sync.add_argument("root", nargs="?", default=".", help="Project root directory (default: .)")
    p_sync.add_argument("--env", default=".env", help="Source .env file (default: .env).")
    p_sync.add_argument("--template", default=".env.example", help="Existing template to preserve (default: .env.example).")
    p_sync.add_argument("--output", "-o", help="Output file path (prints to stdout if omitted).")
    p_sync.add_argument("--write", action="store_true", help="Write directly to the template path.")
    p_sync.add_argument("--no-code-scan", action="store_true", help="Do not scan codebase for extra variables.")

    # init
    p_init = sub.add_parser("init", help="Create a starter env-sentinel.toml schema file.")
    p_init.add_argument("root", nargs="?", default=".", help="Project root directory (default: .)")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing env-sentinel.toml.")

    return parser


def _write_or_print(text: str, output_path: str | None) -> None:
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
    else:
        print(text)


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "audit":
        report = run_audit(
            root=args.root,
            env_paths=[Path(p) for p in args.env_files] if args.env_files else None,
            template_path=Path(args.template) if args.template else None,
            schema_path=Path(args.schema) if args.schema else None,
            scan_code=not args.no_code_scan,
            check_secrets=not args.no_secrets,
            extra_ignores=args.ignore,
        )
        rendered = format_audit_report(report, fmt=args.format)
        _write_or_print(rendered, args.output)
        return report.exit_code(strict=args.strict)

    if args.command == "diff":
        if len(args.files) < 2:
            parser.error("diff requires at least 2 .env files.")
        diff_res = diff_env_files(args.files, mask_secrets=not args.show_secrets)
        print(format_diff_result(diff_res, fmt=args.format, only_drift=args.only_drift))
        return 1 if diff_res.drift_count > 0 else 0

    if args.command == "scan":
        refs, findings = scan_codebase(args.root, extra_ignores=args.ignore)
        print(format_scan_refs(refs, fmt=args.format))
        if findings and args.format == "text":
            print("")
            for f in findings:
                print(f"[{f.severity.value.upper()}] {f.rule_id} {f.file_path}:{f.line} {f.message}")
        return 2 if findings else 0

    if args.command == "sync":
        root = Path(args.root).resolve()
        env_p = Path(args.env) if Path(args.env).is_absolute() else root / args.env
        tpl_p = Path(args.template) if Path(args.template).is_absolute() else root / args.template
        refs = [] if args.no_code_scan else scan_codebase(root)[0]
        content = generate_synced_template(env_path=env_p, code_refs=refs, existing_template_path=tpl_p)
        target_out = str(tpl_p) if args.write else args.output
        _write_or_print(content, target_out)
        return 0

    if args.command == "init":
        root = Path(args.root).resolve()
        target = root / "env-sentinel.toml"
        if target.exists() and not args.force:
            print(f"{target} already exists. Use --force to overwrite.")
            return 1
        starter = (
            "# env-sentinel schema configuration\n"
            "[variables.APP_ENV]\n"
            'type = "enum"\n'
            'enum = ["development", "staging", "production"]\n'
            "required = true\n"
            'description = "Application runtime environment"\n\n'
            "[variables.PORT]\n"
            'type = "port"\n'
            "required = true\n"
            'default = "8000"\n\n'
            "[variables.DATABASE_URL]\n"
            'type = "url"\n'
            "required = true\n"
            "secret = true\n"
        )
        target.write_text(starter, encoding="utf-8")
        print(f"Created {target}")
        return 0

    return 0
