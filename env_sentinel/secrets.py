"""Secret pattern detection, Shannon entropy scoring, and safe value masking."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

_PLACEHOLDER_PATTERNS = (
    re.compile(r"^\s*$"),
    re.compile(r"^(?:changeme|change[_-]?me|replace[_-]?me|placeholder|example|sample|dummy|test|todo|tbd|none|null)$", re.I),
    re.compile(r"^your[_-].*?(?:here|key|token|secret|password)?$", re.I),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^\$\{[^}]+\}$"),
    re.compile(r"^[xX*._-]{4,}$"),
)


@dataclass(frozen=True, slots=True)
class SecretSignature:
    """Signature for detecting known secret/credential formats."""

    name: str
    pattern: re.Pattern[str]


_SIGNATURES: tuple[SecretSignature, ...] = (
    SecretSignature("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretSignature("GitHub Token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    SecretSignature("GitHub Fine-Grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    SecretSignature("OpenAI / Anthropic API Key", re.compile(r"\bsk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_-]{24,}\b")),
    SecretSignature("Stripe Live Key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\b")),
    SecretSignature("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    SecretSignature("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    SecretSignature("PEM Private Key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    SecretSignature(
        "JSON Web Token (JWT)",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    SecretSignature(
        "URL with Embedded Credentials",
        re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^:\s/@]+:[^@\s/]{4,}@[^\s/]+"),
    ),
)

_HIGH_ENTROPY_MIN_LEN = 20
_HIGH_ENTROPY_THRESHOLD = 3.85


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy (bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return entropy


def is_placeholder(value: str) -> bool:
    """Return True if value looks like an intentional template placeholder rather than a real credential."""
    stripped = value.strip()
    if any(pat.match(stripped) for pat in _PLACEHOLDER_PATTERNS):
        return True
    # Localhost/example DB URLs with dummy credentials
    lower = stripped.lower()
    if "://user:pass@" in lower or "://postgres:postgres@" in lower or "://root:root@" in lower:
        if "localhost" in lower or "127.0.0.1" in lower or "example" in lower:
            return True
    return False


def detect_secret_in_value(value: str, check_entropy: bool = True) -> str | None:
    """Return the matched secret signature name (or high-entropy label), or None if clean."""
    if not value or is_placeholder(value):
        return None

    for sig in _SIGNATURES:
        if sig.pattern.search(value):
            return sig.name

    # Skip entropy check for normal URLs/paths/spaces unless they matched a signature above
    if check_entropy and len(value) >= _HIGH_ENTROPY_MIN_LEN and " " not in value:
        if not value.startswith(("http://", "https://", "/", "./")):
            entropy = shannon_entropy(value)
            if entropy >= _HIGH_ENTROPY_THRESHOLD:
                return f"High-entropy string (entropy={entropy:.2f})"
    return None


def is_sensitive_key_name(key: str) -> bool:
    """Heuristic check whether a variable name likely stores sensitive credentials."""
    upper = key.upper()
    return any(
        tok in upper
        for tok in ("SECRET", "PASSWORD", "PASSWD", "TOKEN", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "AUTH_KEY", "DSN")
    )


def mask_value(value: str, sensitive: bool = True) -> str:
    """Mask a secret value for safe display in diffs and terminal reports."""
    if value == "":
        return "<EMPTY>"
    if not sensitive:
        return value
    if is_placeholder(value):
        return value
    if len(value) <= 4:
        return "****"
    return f"{value[:2]}{'*' * min(8, len(value) - 4)}{value[-2:]}"
