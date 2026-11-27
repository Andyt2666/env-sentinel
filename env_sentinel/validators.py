"""Type and constraint validators for environment variable values."""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlparse

from .models import SchemaRule

_BOOL_TRUE = {"1", "true", "yes", "on", "y"}
_BOOL_FALSE = {"0", "false", "no", "off", "n"}
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_value(value: str, rule: SchemaRule) -> list[str]:
    """Validate a single variable value against its SchemaRule. Returns a list of error messages."""
    errors: list[str] = []

    if value == "":
        if rule.required and not rule.allow_empty:
            errors.append(f"Variable '{rule.name}' is required and cannot be empty.")
        return errors

    var_type = rule.var_type.lower()

    if var_type == "int":
        try:
            num = int(value)
            errors.extend(_check_numeric_bounds(float(num), rule))
        except ValueError:
            errors.append(f"Expected integer for '{rule.name}', got {value!r}.")
    elif var_type == "float":
        try:
            num = float(value)
            errors.extend(_check_numeric_bounds(num, rule))
        except ValueError:
            errors.append(f"Expected float for '{rule.name}', got {value!r}.")
    elif var_type == "port":
        try:
            port = int(value)
            if not (1 <= port <= 65535):
                errors.append(f"Port '{rule.name}' must be between 1 and 65535, got {port}.")
            else:
                errors.extend(_check_numeric_bounds(float(port), rule))
        except ValueError:
            errors.append(f"Expected valid TCP/UDP port integer for '{rule.name}', got {value!r}.")
    elif var_type == "bool":
        if value.strip().lower() not in (_BOOL_TRUE | _BOOL_FALSE):
            errors.append(f"Expected boolean (true/false/1/0/yes/no) for '{rule.name}', got {value!r}.")
    elif var_type == "url":
        parsed = urlparse(value)
        if not parsed.scheme or not parsed.netloc:
            errors.append(f"Expected valid URL with scheme and host for '{rule.name}', got {value!r}.")
    elif var_type == "email":
        if not _EMAIL_RE.match(value):
            errors.append(f"Expected valid email address for '{rule.name}', got {value!r}.")
    elif var_type == "ip":
        try:
            ipaddress.ip_address(value)
        except ValueError:
            errors.append(f"Expected valid IPv4/IPv6 address for '{rule.name}', got {value!r}.")
    elif var_type == "json":
        try:
            json.loads(value)
        except json.JSONDecodeError as exc:
            errors.append(f"Expected valid JSON for '{rule.name}': {exc.msg}.")
    elif var_type == "enum":
        if rule.enum and value not in rule.enum:
            allowed = ", ".join(rule.enum)
            errors.append(f"Value {value!r} for '{rule.name}' must be one of [{allowed}].")
    elif var_type in {"str", "string", "path", "regex"}:
        pass
    else:
        errors.append(f"Unknown schema type '{rule.var_type}' for '{rule.name}'.")

    if rule.enum and var_type != "enum" and value not in rule.enum:
        allowed = ", ".join(rule.enum)
        errors.append(f"Value {value!r} for '{rule.name}' must be one of [{allowed}].")

    if rule.pattern:
        try:
            if not re.search(rule.pattern, value):
                errors.append(f"Value for '{rule.name}' does not match pattern /{rule.pattern}/.")
        except re.error as exc:
            errors.append(f"Invalid regex pattern for '{rule.name}': {exc}.")

    if rule.min_length is not None and len(value) < rule.min_length:
        errors.append(
            f"Length of '{rule.name}' is {len(value)}, below minimum length {rule.min_length}."
        )
    if rule.max_length is not None and len(value) > rule.max_length:
        errors.append(
            f"Length of '{rule.name}' is {len(value)}, exceeds maximum length {rule.max_length}."
        )

    return errors


def _check_numeric_bounds(num: float, rule: SchemaRule) -> list[str]:
    errs: list[str] = []
    if rule.min_val is not None and num < rule.min_val:
        errs.append(f"Value {num:g} for '{rule.name}' is below minimum {rule.min_val:g}.")
    if rule.max_val is not None and num > rule.max_val:
        errs.append(f"Value {num:g} for '{rule.name}' exceeds maximum {rule.max_val:g}.")
    return errs
