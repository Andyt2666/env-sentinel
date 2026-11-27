"""Tests for env_sentinel.scanner."""

from __future__ import annotations

from pathlib import Path

from env_sentinel.scanner import scan_codebase


def test_scan_python_js_docker_and_yaml(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        'import os\n'
        'from os import environ\n'
        'PORT = os.getenv("PORT", "8000")\n'
        'SECRET = os.environ["JWT_SECRET"]\n'
        'DEBUG = environ.get("DEBUG", "false")\n',
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        'const apiUrl = process.env.API_URL ?? "http://localhost";\n'
        'const viteFlag = import.meta.env.VITE_ENABLE_LOGS;\n',
        encoding="utf-8",
    )
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  web:\n"
        "    environment:\n"
        "      - REDIS_URL=${REDIS_URL:-redis://localhost:6379}\n"
        "      - WORKER_CONCURRENCY\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.13-slim\n"
        "ARG BUILD_SHA\n"
        "ENV APP_ENV=production\n",
        encoding="utf-8",
    )

    refs, findings = scan_codebase(tmp_path)
    names = {r.name for r in refs}
    assert {"PORT", "JWT_SECRET", "DEBUG", "API_URL", "VITE_ENABLE_LOGS", "REDIS_URL", "WORKER_CONCURRENCY", "BUILD_SHA", "APP_ENV"} <= names
    assert findings == []

    by_name = {r.name: r for r in refs}
    assert by_name["PORT"].has_default is True
    assert by_name["PORT"].default_value == "8000"
    assert by_name["JWT_SECRET"].has_default is False


def test_scan_detects_hardcoded_secret_in_python(tmp_path: Path) -> None:
    synthetic_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    (tmp_path / "leak.py").write_text(
        f'AWS_ACCESS_KEY_ID = "{synthetic_aws}"\n',
        encoding="utf-8",
    )
    _, findings = scan_codebase(tmp_path)
    assert len(findings) == 1
    assert findings[0].rule_id == "SEC002"
    assert "AWS Access Key ID" in findings[0].message


def test_scan_respects_gitignore(tmp_path: Path) -> None:
    (tmp_path / ".gitignore").write_text("ignored_dir/\n", encoding="utf-8")
    ignored = tmp_path / "ignored_dir"
    ignored.mkdir()
    (ignored / "secret.py").write_text('import os\nX = os.environ["SHOULD_BE_IGNORED"]\n', encoding="utf-8")
    refs, _ = scan_codebase(tmp_path)
    assert all(r.name != "SHOULD_BE_IGNORED" for r in refs)
