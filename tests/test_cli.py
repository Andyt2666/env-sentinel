"""Tests for env_sentinel.reporters and CLI."""

from __future__ import annotations

import json
from pathlib import Path

from env_sentinel.auditor import run_audit
from env_sentinel.cli import main
from env_sentinel.reporters import format_audit_report


def test_json_markdown_and_sarif_formats(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("# @required @type int\nWORKERS=4\n", encoding="utf-8")
    (tmp_path / ".env").write_text("WORKERS=abc\n", encoding="utf-8")

    report = run_audit(tmp_path, scan_code=False)

    parsed_json = json.loads(format_audit_report(report, fmt="json"))
    assert parsed_json["summary"]["errors"] == 1

    md = format_audit_report(report, fmt="markdown")
    assert "# env-sentinel Audit Report" in md
    assert "`ENV002`" in md

    sarif = json.loads(format_audit_report(report, fmt="sarif"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "env-sentinel"
    assert len(sarif["runs"][0]["results"]) == 1


def test_cli_init_sync_diff_scan_audit(tmp_path: Path, capsys) -> None:
    assert main(["init", str(tmp_path)]) == 0
    assert (tmp_path / "env-sentinel.toml").is_file()

    (tmp_path / ".env").write_text("APP_ENV=development\nPORT=8000\nDATABASE_URL=postgres://user:pass@localhost:5432/db\n", encoding="utf-8")
    (tmp_path / ".env.prod").write_text("APP_ENV=production\nPORT=8080\n", encoding="utf-8")
    (tmp_path / "app.py").write_text('import os\nos.getenv("APP_ENV")\nos.getenv("PORT")\nos.getenv("DATABASE_URL")\n', encoding="utf-8")

    assert main(["sync", str(tmp_path), "--write"]) == 0
    assert (tmp_path / ".env.example").is_file()

    assert main(["audit", str(tmp_path), "--format", "json"]) == 0
    out = capsys.readouterr().out
    assert '"errors": 0' in out

    diff_exit = main(["diff", str(tmp_path / ".env"), str(tmp_path / ".env.prod")])
    assert diff_exit == 1

    scan_exit = main(["scan", str(tmp_path)])
    assert scan_exit == 0
