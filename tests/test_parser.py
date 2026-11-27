"""Tests for env_sentinel.parser."""

from __future__ import annotations

from pathlib import Path

from env_sentinel.parser import load_schema_file, parse_env_text, schema_from_env_file


def test_parse_basic_quotes_and_escapes() -> None:
    content = (
        "# App host\n"
        "APP_HOST=localhost # inline comment\n"
        'GREETING="hello\\nworld"\n'
        "LITERAL='keep\\nliteral'\n"
        "export PORT=8080\n"
    )
    env = parse_env_text(content)
    assert env.entries["APP_HOST"].value == "localhost"
    assert env.entries["APP_HOST"].comment == "App host"
    assert env.entries["GREETING"].value == "hello\nworld"
    assert env.entries["LITERAL"].value == "keep\\nliteral"
    assert env.entries["PORT"].exported is True
    assert env.entries["PORT"].value == "8080"


def test_parse_multiline_and_interpolation() -> None:
    content = (
        'HOST="api.example.com"\n'
        'BASE_URL="https://${HOST}:${PORT:-8443}"\n'
        'CERT_DESC="line1\n'
        'line2"\n'
    )
    env = parse_env_text(content)
    assert env.entries["BASE_URL"].value == "https://api.example.com:8443"
    assert env.entries["CERT_DESC"].value == "line1\nline2"


def test_parse_duplicates_and_warnings() -> None:
    content = (
        "FOO=1\n"
        "INVALID_LINE_WITHOUT_EQUALS\n"
        "FOO=2\n"
    )
    env = parse_env_text(content)
    assert env.entries["FOO"].value == "2"
    assert env.duplicates == [("FOO", 1, 3)]
    assert len(env.parse_warnings) == 1
    assert env.parse_warnings[0][0] == 2


def test_parse_annotations_into_schema() -> None:
    content = (
        "# HTTP server port\n"
        "# @required @type port @min 1024 @max 65535\n"
        "PORT=8080\n"
        "# @type enum(dev,staging,prod)\n"
        "APP_ENV=dev\n"
        "# @deprecated NEW_API_KEY @secret\n"
        "OLD_API_KEY=\n"
    )
    env = parse_env_text(content)
    rules = schema_from_env_file(env)

    assert rules["PORT"].required is True
    assert rules["PORT"].var_type == "port"
    assert rules["PORT"].min_val == 1024.0
    assert rules["PORT"].max_val == 65535.0
    assert "HTTP server port" in rules["PORT"].description

    assert rules["APP_ENV"].var_type == "enum"
    assert rules["APP_ENV"].enum == ("dev", "staging", "prod")

    assert rules["OLD_API_KEY"].deprecated is True
    assert rules["OLD_API_KEY"].replaced_by == "NEW_API_KEY"
    assert rules["OLD_API_KEY"].secret is True


def test_load_toml_and_json_schema(tmp_path: Path) -> None:
    toml_file = tmp_path / "env-sentinel.toml"
    toml_file.write_text(
        '[variables.DB_PORT]\ntype = "port"\nrequired = true\n',
        encoding="utf-8",
    )
    toml_rules = load_schema_file(toml_file)
    assert toml_rules["DB_PORT"].var_type == "port"
    assert toml_rules["DB_PORT"].required is True

    json_file = tmp_path / ".env.schema.json"
    json_file.write_text(
        '{"variables": {"LOG_LEVEL": {"type": "enum", "enum": ["DEBUG", "INFO"], "required": false}}}',
        encoding="utf-8",
    )
    json_rules = load_schema_file(json_file)
    assert json_rules["LOG_LEVEL"].enum == ("DEBUG", "INFO")
