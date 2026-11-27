"""Parser for .env files, inline schema annotations, TOML, and JSON schemas."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from .models import EnvEntry, EnvFile, SchemaRule

_KEY_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
_INTERP_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")
_ANNOTATION_TOKEN_RE = re.compile(
    r"@([a-zA-Z][a-zA-Z0-9_-]*)(?:\(([^)]*)\)|(?:\s+(\"[^\"]*\"|'[^']*'|[^\s@]+)))?"
)

_NO_ARG_FLAGS = {"required", "optional", "secret", "allow-empty", "allow_empty"}


def _strip_wrapping_quotes(text: str) -> str:
    if len(text) >= 2 and ((text[0] == '"' and text[-1] == '"') or (text[0] == "'" and text[-1] == "'")):
        return text[1:-1]
    return text


def _unescape_double_quoted(text: str) -> str:
    replacements = {
        r"\n": "\n",
        r"\r": "\r",
        r"\t": "\t",
        r"\"": '"',
        r"\\": "\\",
    }
    out: list[str] = []
    i = 0
    while i < len(text):
        two = text[i : i + 2]
        if two in replacements:
            out.append(replacements[two])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _strip_unquoted_comment(raw: str) -> tuple[str, str]:
    """Strip inline `# comment` from an unquoted value (only when `#` follows whitespace)."""
    for idx, ch in enumerate(raw):
        if ch == "#" and (idx == 0 or raw[idx - 1].isspace()):
            return raw[:idx].strip(), raw[idx + 1 :].strip()
    return raw.strip(), ""


def _parse_annotations(comment_lines: list[str]) -> tuple[dict[str, Any], str]:
    """Extract `@tag` annotations and human description from preceding comment lines."""
    annotations: dict[str, Any] = {}
    desc_parts: list[str] = []

    for line in comment_lines:
        clean = line.lstrip("#").strip()
        if not clean:
            continue
        if "@" not in clean:
            desc_parts.append(clean)
            continue

        # Parse `@flag` and `@key value` or `@key(value)` tokens cleanly.
        pos = 0
        non_tag_segments: list[str] = []
        tokens = re.finditer(r"@([a-zA-Z][a-zA-Z0-9_-]*)", clean)
        matches = list(tokens)
        for i, m in enumerate(matches):
            if m.start() > pos:
                seg = clean[pos : m.start()].strip()
                if seg:
                    non_tag_segments.append(seg)
            tag = m.group(1).lower()
            next_start = matches[i + 1].start() if i + 1 < len(matches) else len(clean)
            rest = clean[m.end() : next_start].strip()

            if rest.startswith("(") and ")" in rest:
                close_idx = rest.find(")")
                arg = rest[1:close_idx].strip()
                trailing = rest[close_idx + 1 :].strip()
                if trailing:
                    non_tag_segments.append(trailing)
                annotations[tag] = _strip_wrapping_quotes(arg)
            elif tag in _NO_ARG_FLAGS:
                annotations[tag] = True
                if rest:
                    non_tag_segments.append(rest)
            elif tag == "deprecated":
                if rest:
                    annotations[tag] = _strip_wrapping_quotes(rest.split()[0])
                    leftover = " ".join(rest.split()[1:]).strip()
                    if leftover:
                        non_tag_segments.append(leftover)
                else:
                    annotations[tag] = True
            elif rest:
                # Quoted argument or single whitespace-delimited token
                if rest[0] in ('"', "'"):
                    q = rest[0]
                    end_q = rest.find(q, 1)
                    if end_q != -1:
                        annotations[tag] = rest[1:end_q]
                        leftover = rest[end_q + 1 :].strip()
                        if leftover:
                            non_tag_segments.append(leftover)
                    else:
                        annotations[tag] = rest[1:]
                else:
                    parts = rest.split(None, 1)
                    annotations[tag] = parts[0]
                    if len(parts) > 1:
                        non_tag_segments.append(parts[1])
            else:
                annotations[tag] = True
            pos = next_start

        if non_tag_segments:
            desc_parts.append(" ".join(non_tag_segments))

    return annotations, " ".join(desc_parts).strip()


def _interpolate(value: str, env_map: dict[str, str]) -> str:
    def _replace(match: re.Match[str]) -> str:
        var_name = match.group(1)
        default_val = match.group(2)
        if var_name in env_map:
            return env_map[var_name]
        return default_val if default_val is not None else match.group(0)

    return _INTERP_RE.sub(_replace, value)


def parse_env_text(text: str, path: str | Path = "<memory>", resolve_interpolation: bool = True) -> EnvFile:
    """Parse raw .env content into an EnvFile model."""
    env_path = Path(path)
    result = EnvFile(path=env_path)
    lines = text.splitlines()
    comment_buffer: list[str] = []
    resolved_map: dict[str, str] = {}

    i = 0
    while i < len(lines):
        raw_line = lines[i]
        stripped = raw_line.strip()
        line_no = i + 1

        if not stripped:
            comment_buffer.clear()
            i += 1
            continue

        if stripped.startswith("#"):
            comment_buffer.append(stripped)
            i += 1
            continue

        match = _KEY_RE.match(stripped)
        if not match:
            result.parse_warnings.append((line_no, f"Unrecognized syntax: {stripped[:60]}"))
            comment_buffer.clear()
            i += 1
            continue

        exported = stripped.startswith("export ")
        key = match.group(1)
        rhs = match.group(2).lstrip()
        inline_comment = ""
        quote_style = "none"
        raw_value = rhs

        if rhs.startswith(('"', "'")):
            quote_char = rhs[0]
            quote_style = "double" if quote_char == '"' else "single"
            buf = [rhs[1:]]
            closed = False
            # Scan for closing unescaped quote across lines if needed
            while True:
                segment = buf[-1]
                close_pos = -1
                idx = 0
                while idx < len(segment):
                    ch = segment[idx]
                    if quote_char == '"' and ch == "\\":
                        idx += 2
                        continue
                    if ch == quote_char:
                        close_pos = idx
                        break
                    idx += 1
                if close_pos != -1:
                    trailing = segment[close_pos + 1 :].strip()
                    buf[-1] = segment[:close_pos]
                    if trailing.startswith("#"):
                        inline_comment = trailing[1:].strip()
                    closed = True
                    break
                i += 1
                if i >= len(lines):
                    result.parse_warnings.append((line_no, f"Unterminated quoted value for key '{key}'"))
                    break
                buf.append(lines[i])

            raw_inner = "\n".join(buf)
            if not closed:
                raw_inner = raw_inner.rstrip()
            if quote_style == "double":
                value = _unescape_double_quoted(raw_inner)
                if resolve_interpolation:
                    value = _interpolate(value, resolved_map)
            else:
                value = raw_inner
            raw_value = f"{quote_char}{raw_inner}{quote_char if closed else ''}"
        else:
            value, inline_comment = _strip_unquoted_comment(rhs)
            if resolve_interpolation:
                value = _interpolate(value, resolved_map)

        annotations, desc = _parse_annotations(comment_buffer)
        comment_buffer.clear()
        full_comment = desc or inline_comment

        if key in result.entries:
            first_line = result.entries[key].line
            result.duplicates.append((key, first_line, line_no))

        entry = EnvEntry(
            key=key,
            value=value,
            raw_value=raw_value,
            line=line_no,
            file_path=str(env_path),
            quote_style=quote_style,
            exported=exported,
            comment=full_comment,
            annotations=annotations,
        )
        result.entries[key] = entry
        if key not in result.ordered_keys:
            result.ordered_keys.append(key)
        resolved_map[key] = value
        i += 1

    return result


def parse_env_file(path: str | Path, resolve_interpolation: bool = True) -> EnvFile:
    """Read and parse a .env file from disk."""
    file_path = Path(path)
    content = file_path.read_text(encoding="utf-8-sig")
    return parse_env_text(content, path=file_path, resolve_interpolation=resolve_interpolation)


def _rule_from_dict(name: str, data: dict[str, Any], source: str) -> SchemaRule:
    var_type = str(data.get("type", "str")).strip()
    enum_raw = data.get("enum", ())
    enum_tuple = tuple(str(v).strip() for v in enum_raw) if isinstance(enum_raw, (list, tuple)) else ()

    # Support enum(a,b,c) shorthand in type field
    if var_type.lower().startswith("enum(") and var_type.endswith(")"):
        inner = var_type[5:-1]
        enum_tuple = tuple(item.strip() for item in inner.split(",") if item.strip())
        var_type = "enum"

    pattern = data.get("pattern")
    if var_type.lower().startswith("regex(") and var_type.endswith(")"):
        pattern = var_type[6:-1]
        var_type = "regex"

    deprecated_val = data.get("deprecated", False)
    replaced_by = data.get("replaced_by")
    if isinstance(deprecated_val, str) and deprecated_val.lower() not in {"true", "false"}:
        replaced_by = deprecated_val
        deprecated_bool = True
    else:
        deprecated_bool = bool(deprecated_val)

    def _to_float(val: Any) -> float | None:
        if val is None or val == "":
            return None
        return float(val)

    def _to_int(val: Any) -> int | None:
        if val is None or val == "":
            return None
        return int(val)

    required = bool(data.get("required", False))
    if data.get("optional"):
        required = False

    return SchemaRule(
        name=name,
        var_type=var_type.lower(),
        required=required,
        secret=bool(data.get("secret", False)),
        default=str(data["default"]) if "default" in data and data["default"] is not None else None,
        description=str(data.get("description") or data.get("desc") or ""),
        enum=enum_tuple,
        pattern=str(pattern) if pattern is not None else None,
        min_val=_to_float(data.get("min")),
        max_val=_to_float(data.get("max")),
        min_length=_to_int(data.get("min_length", data.get("min-length"))),
        max_length=_to_int(data.get("max_length", data.get("max-length"))),
        deprecated=deprecated_bool,
        replaced_by=str(replaced_by) if replaced_by else None,
        allow_empty=bool(data.get("allow_empty", data.get("allow-empty", False))),
        source=source,
    )


def schema_from_env_file(env_file: EnvFile) -> dict[str, SchemaRule]:
    """Derive SchemaRule definitions from an annotated .env.example / template EnvFile."""
    rules: dict[str, SchemaRule] = {}
    for key in env_file.ordered_keys:
        entry = env_file.entries[key]
        ann = dict(entry.annotations)
        if entry.comment and "description" not in ann and "desc" not in ann:
            ann["description"] = entry.comment
        if "enum" in ann and isinstance(ann["enum"], str):
            ann["enum"] = [item.strip() for item in ann["enum"].split(",") if item.strip()]
        if "secret" not in ann and _looks_like_secret_key(key):
            ann["secret"] = True
        if entry.value and "default" not in ann and not ann.get("secret"):
            ann["default"] = entry.value
        rules[key] = _rule_from_dict(key, ann, source=str(env_file.path))
    return rules


def _looks_like_secret_key(name: str) -> bool:
    upper = name.upper()
    return any(
        token in upper
        for token in ("SECRET", "PASSWORD", "PASSWD", "TOKEN", "API_KEY", "PRIVATE_KEY", "ACCESS_KEY", "CREDENTIAL")
    )


def load_schema_file(path: str | Path) -> dict[str, SchemaRule]:
    """Load schema rules from a TOML (env-sentinel.toml) or JSON (.env.schema.json) file."""
    schema_path = Path(path)
    suffix = schema_path.suffix.lower()
    if suffix == ".toml":
        data = tomllib.loads(schema_path.read_text(encoding="utf-8"))
        vars_section = data.get("variables") or data.get("vars") or data.get("env") or {}
    elif suffix == ".json":
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        vars_section = data.get("variables", data) if isinstance(data, dict) else {}
    else:
        raise ValueError(f"Unsupported schema file format: {schema_path}")

    if not isinstance(vars_section, dict):
        raise ValueError(f"Expected mapping of variables in schema file: {schema_path}")

    return {
        str(name): _rule_from_dict(str(name), cfg if isinstance(cfg, dict) else {}, source=str(schema_path))
        for name, cfg in vars_section.items()
    }


def merge_schemas(*rule_maps: dict[str, SchemaRule]) -> dict[str, SchemaRule]:
    """Merge multiple schema rule dictionaries; later maps override earlier ones."""
    merged: dict[str, SchemaRule] = {}
    for rule_map in rule_maps:
        merged.update(rule_map)
    return merged
