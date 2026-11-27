"""Tests for env_sentinel.secrets."""

from __future__ import annotations

from env_sentinel.secrets import (
    detect_secret_in_value,
    is_placeholder,
    is_sensitive_key_name,
    mask_value,
    shannon_entropy,
)


def test_placeholder_detection() -> None:
    assert is_placeholder("") is True
    assert is_placeholder("changeme") is True
    assert is_placeholder("your_api_key_here") is True
    assert is_placeholder("<SECRET_TOKEN>") is True
    assert is_placeholder("${OTHER_VAR}") is True
    assert is_placeholder("postgres://user:pass@localhost:5432/app") is True
    assert is_placeholder("prod-real-host.internal") is False


def test_secret_signatures_synthetic() -> None:
    aws_key = "AKIA" + "1234567890ABCDEF"
    gh_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    stripe_key = "sk_live_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
    db_url = "postgres://admin:" + "S3cr3tPass!" + "@db.prod.internal:5432/main"

    assert detect_secret_in_value(aws_key) == "AWS Access Key ID"
    assert detect_secret_in_value(gh_token) == "GitHub Token"
    assert detect_secret_in_value(stripe_key) == "Stripe Live Key"
    assert detect_secret_in_value(db_url) == "URL with Embedded Credentials"
    assert detect_secret_in_value("your_api_key_here") is None


def test_entropy_and_masking() -> None:
    low = shannon_entropy("aaaaaaaaaaaa")
    high = shannon_entropy("aB9$xK2!mQ7#zP4@vL8&nR5*")
    assert high > low

    assert mask_value("my_super_secret_token_1234") == "my********34"
    assert mask_value("abc") == "****"
    assert mask_value("public_value", sensitive=False) == "public_value"
    assert is_sensitive_key_name("JWT_SECRET") is True
    assert is_sensitive_key_name("APP_PORT") is False
