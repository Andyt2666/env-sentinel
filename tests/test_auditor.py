"""Tests for env_sentinel.auditor."""

from __future__ import annotations

from pathlib import Path

from env_sentinel.auditor import diff_env_files, generate_synced_template, run_audit
from env_sentinel.models import Severity
from env_sentinel.scanner import scan_codebase


def test_full_audit_catches_missing_invalid_undocumented_and_leaks(tmp_path: Path) -> None:
    synthetic_gh = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4"
    (tmp_path / ".env.example").write_text(
        "# @required @type port\n"
        "PORT=8000\n"
        "# @required @secret\n"
        f"LEAKED_TOKEN={synthetic_gh}\n"
        "# @required\n"
        "MISSING_REQUIRED=\n"
        "ORPHAN_VAR=unused\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "PORT=not_a_port\n"
        "LEAKED_TOKEN=your_token_here\n",
        encoding="utf-8",
    )
    (tmp_path / "main.py").write_text(
        'import os\n'
        'port = os.getenv("PORT", "8000")\n'
        'undoc = os.environ["UNDOCUMENTED_VAR"]\n',
        encoding="utf-8",
    )

    report = run_audit(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert "ENV001" in rule_ids  # MISSING_REQUIRED missing from .env
    assert "ENV002" in rule_ids  # PORT=not_a_port invalid port
    assert "ENV006" in rule_ids  # UNDOCUMENTED_VAR in main.py
    assert "ENV008" in rule_ids  # ORPHAN_VAR never used
    assert "ENV009" in rule_ids  # LEAKED_TOKEN still placeholder in .env
    assert "SEC001" in rule_ids  # synthetic_gh leaked in .env.example
    assert report.exit_code(strict=True) == 2


def test_clean_audit_passes(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text(
        "# @required @type port\nPORT=8000\n# @required @secret\nAPI_TOKEN=your_token_here\n",
        encoding="utf-8",
    )
    (tmp_path / ".env").write_text(
        "PORT=8080\nAPI_TOKEN=local-dev-secret-value-9911\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text(
        'import os\nPORT = os.getenv("PORT")\nTOKEN = os.environ["API_TOKEN"]\n',
        encoding="utf-8",
    )
    report = run_audit(tmp_path)
    assert report.error_count == 0
    assert report.warning_count == 0
    assert report.exit_code(strict=True) == 0


def test_diff_masks_secrets(tmp_path: Path) -> None:
    e1 = tmp_path / ".env.dev"
    e2 = tmp_path / ".env.prod"
    e1.write_text("PORT=8000\nJWT_SECRET=dev_secret_123456\n", encoding="utf-8")
    e2.write_text("PORT=9000\nJWT_SECRET=prod_secret_987654\nEXTRA=1\n", encoding="utf-8")

    diff = diff_env_files([e1, e2], mask_secrets=True)
    assert diff.drift_count == 3
    by_key = {r.key: r for r in diff.rows}
    assert "dev_secret_123456" not in by_key["JWT_SECRET"].statuses[str(e1)]
    assert "*" in by_key["JWT_SECRET"].statuses[str(e1)]
    assert by_key["EXTRA"].statuses[str(e1)] == "<MISSING>"


def test_sync_redacts_secrets_and_adds_code_vars(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(
        "PORT=8080\nJWT_SECRET=super_confidential_value_12345\n",
        encoding="utf-8",
    )
    (tmp_path / "server.py").write_text(
        'import os\nos.environ["REDIS_HOST"]\n',
        encoding="utf-8",
    )
    refs, _ = scan_codebase(tmp_path)
    synced = generate_synced_template(env_path=tmp_path / ".env", code_refs=refs)
    assert "PORT=8080" in synced
    assert "super_confidential_value_12345" not in synced
    assert "JWT_SECRET=your_jwt_secret_here" in synced
    assert "REDIS_HOST=" in synced
