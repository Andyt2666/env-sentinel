"""Tests for env_sentinel.validators."""

from __future__ import annotations

from env_sentinel.models import SchemaRule
from env_sentinel.validators import validate_value


def test_numeric_and_port_validation() -> None:
    port_rule = SchemaRule(name="PORT", var_type="port", required=True)
    assert validate_value("8080", port_rule) == []
    assert len(validate_value("70000", port_rule)) == 1
    assert len(validate_value("abc", port_rule)) == 1

    int_rule = SchemaRule(name="WORKERS", var_type="int", min_val=1, max_val=16)
    assert validate_value("4", int_rule) == []
    assert len(validate_value("0", int_rule)) == 1
    assert len(validate_value("32", int_rule)) == 1


def test_bool_url_email_ip_json_enum_regex() -> None:
    assert validate_value("true", SchemaRule(name="DEBUG", var_type="bool")) == []
    assert len(validate_value("maybe", SchemaRule(name="DEBUG", var_type="bool"))) == 1

    assert validate_value("https://example.com/api", SchemaRule(name="API_URL", var_type="url")) == []
    assert len(validate_value("not-a-url", SchemaRule(name="API_URL", var_type="url"))) == 1

    assert validate_value("ops@example.com", SchemaRule(name="ADMIN_EMAIL", var_type="email")) == []
    assert len(validate_value("invalid-email", SchemaRule(name="ADMIN_EMAIL", var_type="email"))) == 1

    assert validate_value("127.0.0.1", SchemaRule(name="BIND_IP", var_type="ip")) == []
    assert len(validate_value("999.999.1.1", SchemaRule(name="BIND_IP", var_type="ip"))) == 1

    assert validate_value('{"k": 1}', SchemaRule(name="EXTRA_CFG", var_type="json")) == []
    assert len(validate_value("{bad json", SchemaRule(name="EXTRA_CFG", var_type="json"))) == 1

    enum_rule = SchemaRule(name="ENV", var_type="enum", enum=("dev", "prod"))
    assert validate_value("dev", enum_rule) == []
    assert len(validate_value("qa", enum_rule)) == 1

    len_pat_rule = SchemaRule(name="KEY", var_type="str", min_length=6, max_length=12, pattern=r"^[a-z0-9_]+$")
    assert validate_value("abc_123", len_pat_rule) == []
    assert len(validate_value("ab", len_pat_rule)) == 1
    assert len(validate_value("INVALID!", len_pat_rule)) == 1
