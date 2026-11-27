"""Codebase scanner for environment variable references and hardcoded secrets."""

from __future__ import annotations

import ast
import fnmatch
import re
from pathlib import Path

from .models import CodeRef, Finding, Severity
from .secrets import detect_secret_in_value, is_sensitive_key_name

DEFAULT_IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "coverage",
    "htmlcov",
    ".tox",
}

_JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
_YAML_EXTS = {".yml", ".yaml"}
_SHELL_EXTS = {".sh", ".bash", ".zsh"}

_JS_ENV_RE = re.compile(
    r"(?:process\.env|import\.meta\.env)(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]\s*\])"
)
_JS_ASSIGN_STR_RE = re.compile(
    r"(?:const|let|var|export\s+const)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"
)
_INTERP_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?[-+?]=?([^}]*))?\}")
_DOCKER_ENV_ARG_RE = re.compile(r"^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)(?:=(.*))?$", re.I)
_YAML_KV_RE = re.compile(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(.+?)\s*$")
_GITHUB_EXPR_RE = re.compile(r"\$\{\{\s*(?:secrets|vars|env)\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def _load_gitignore_patterns(root: Path) -> list[str]:
    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        return []
    patterns: list[str] = []
    for line in gitignore.read_text(encoding="utf-8", errors="ignore").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("!"):
            continue
        patterns.append(stripped.rstrip("/"))
    return patterns


def _is_ignored(rel_path: Path, ignore_patterns: list[str]) -> bool:
    parts = rel_path.parts
    if any(part in DEFAULT_IGNORE_DIRS for part in parts):
        return True
    rel_posix = rel_path.as_posix()
    for pat in ignore_patterns:
        if fnmatch.fnmatch(rel_posix, pat) or any(fnmatch.fnmatch(part, pat) for part in parts):
            return True
    return False


def _scan_python_source(text: str, file_path: str) -> tuple[list[CodeRef], list[Finding]]:
    refs: list[CodeRef] = []
    findings: list[Finding] = []
    try:
        tree = ast.parse(text, filename=file_path)
    except SyntaxError:
        return refs, findings

    lines = text.splitlines()

    def _snippet(node: ast.AST) -> str:
        ln = getattr(node, "lineno", 1)
        if 1 <= ln <= len(lines):
            return lines[ln - 1].strip()
        return ""

    for node in ast.walk(tree):
        # os.getenv("KEY", default) / os.environ.get("KEY", default) / environ.get(...)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr_name = node.func.attr
            is_getenv = attr_name == "getenv" and _is_os_ref(node.func.value)
            is_environ_get = attr_name == "get" and _is_environ_ref(node.func.value)
            if (is_getenv or is_environ_get) and node.args:
                first = node.args[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    has_default = len(node.args) >= 2 or any(kw.arg == "default" for kw in node.keywords)
                    default_val = None
                    if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                        default_val = str(node.args[1].value) if node.args[1].value is not None else None
                    else:
                        for kw in node.keywords:
                            if kw.arg == "default" and isinstance(kw.value, ast.Constant):
                                default_val = str(kw.value.value) if kw.value.value is not None else None
                    refs.append(
                        CodeRef(
                            name=first.value,
                            file_path=file_path,
                            line=node.lineno,
                            language="python",
                            expression=_snippet(node),
                            has_default=has_default,
                            default_value=default_val,
                        )
                    )

        # os.environ["KEY"] / environ["KEY"]
        elif isinstance(node, ast.Subscript) and _is_environ_ref(node.value):
            slice_node = node.slice
            if isinstance(slice_node, ast.Constant) and isinstance(slice_node.value, str):
                refs.append(
                    CodeRef(
                        name=slice_node.value,
                        file_path=file_path,
                        line=node.lineno,
                        language="python",
                        expression=_snippet(node),
                        has_default=False,
                    )
                )

        # Hardcoded secret literals in assignments
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value
            target_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            _check_literal_secret(val, target_names, file_path, node.lineno, findings)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            _check_literal_secret(node.value.value, [node.target.id], file_path, node.lineno, findings)

    return refs, findings


def _check_literal_secret(
    value: str, target_names: list[str], file_path: str, line: int, findings: list[Finding]
) -> None:
    # Skip high-entropy heuristics on non-sensitive variable names to avoid noisy false positives on long URLs/SQL
    sensitive_target = any(is_sensitive_key_name(n) for n in target_names)
    match_name = detect_secret_in_value(value, check_entropy=sensitive_target)
    if match_name:
        var_label = ", ".join(target_names) if target_names else "<literal>"
        findings.append(
            Finding(
                rule_id="SEC002",
                severity=Severity.ERROR,
                message=f"Potential hardcoded secret ({match_name}) in source code assignment '{var_label}'.",
                file_path=file_path,
                line=line,
                variable=var_label,
                suggestion="Move credentials into environment variables and load them via os.getenv/process.env.",
            )
        )


def _is_os_ref(node: ast.AST) -> bool:
    return isinstance(node, ast.Name) and node.id == "os"


def _is_environ_ref(node: ast.AST) -> bool:
    if isinstance(node, ast.Name) and node.id == "environ":
        return True
    return isinstance(node, ast.Attribute) and node.attr == "environ" and _is_os_ref(node.value)


def _scan_js_source(text: str, file_path: str) -> tuple[list[CodeRef], list[Finding]]:
    refs: list[CodeRef] = []
    findings: list[Finding] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        for match in _JS_ENV_RE.finditer(line):
            var_name = match.group(1) or match.group(2)
            has_default = "??" in line[match.end() :] or "||" in line[match.end() :]
            refs.append(
                CodeRef(
                    name=var_name,
                    file_path=file_path,
                    line=line_no,
                    language="javascript",
                    expression=stripped,
                    has_default=has_default,
                )
            )
        for assign_match in _JS_ASSIGN_STR_RE.finditer(line):
            var_name, val = assign_match.group(1), assign_match.group(2)
            _check_literal_secret(val, [var_name], file_path, line_no, findings)
    return refs, findings


def _scan_yaml_or_docker(text: str, file_path: str, is_dockerfile: bool) -> tuple[list[CodeRef], list[Finding]]:
    refs: list[CodeRef] = []
    findings: list[Finding] = []
    in_env_block = False
    env_indent = -1

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        if is_dockerfile:
            m = _DOCKER_ENV_ARG_RE.match(line)
            if m:
                var_name = m.group(1)
                default_raw = (m.group(2) or "").strip().strip("'\"")
                refs.append(
                    CodeRef(
                        name=var_name,
                        file_path=file_path,
                        line=line_no,
                        language="dockerfile",
                        expression=stripped,
                        has_default=bool(default_raw),
                        default_value=default_raw or None,
                    )
                )
                if default_raw:
                    _check_literal_secret(default_raw, [var_name], file_path, line_no, findings)
        else:
            indent = len(line) - len(line.lstrip())
            if re.match(r"^\s*environment\s*:\s*$", line):
                in_env_block = True
                env_indent = indent
                continue
            if in_env_block and indent <= env_indent and not stripped.startswith("-"):
                in_env_block = False

            if in_env_block:
                if stripped.startswith("- ") and "=" not in stripped and ":" not in stripped:
                    candidate = stripped[2:].strip()
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", candidate):
                        refs.append(
                            CodeRef(
                                name=candidate,
                                file_path=file_path,
                                line=line_no,
                                language="yaml",
                                expression=stripped,
                                has_default=False,
                            )
                        )
                else:
                    kv = _YAML_KV_RE.match(line)
                    if kv:
                        key, raw_val = kv.group(1), kv.group(2).strip().strip("'\"")
                        if not raw_val.startswith("${"):
                            _check_literal_secret(raw_val, [key], file_path, line_no, findings)
                        refs.append(
                            CodeRef(
                                name=key,
                                file_path=file_path,
                                line=line_no,
                                language="yaml",
                                expression=stripped,
                                has_default=bool(raw_val),
                                default_value=raw_val or None,
                            )
                        )

        for interp in _INTERP_VAR_RE.finditer(line):
            var_name = interp.group(1)
            default_val = interp.group(2)
            refs.append(
                CodeRef(
                    name=var_name,
                    file_path=file_path,
                    line=line_no,
                    language="dockerfile" if is_dockerfile else "yaml",
                    expression=stripped,
                    has_default=default_val is not None,
                    default_value=default_val,
                )
            )
        for gh_expr in _GITHUB_EXPR_RE.finditer(line):
            refs.append(
                CodeRef(
                    name=gh_expr.group(1),
                    file_path=file_path,
                    line=line_no,
                    language="yaml",
                    expression=stripped,
                    has_default=False,
                )
            )

    return refs, findings


def _scan_shell(text: str, file_path: str) -> list[CodeRef]:
    refs: list[CodeRef] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for interp in _INTERP_VAR_RE.finditer(line):
            var_name = interp.group(1)
            if var_name.isupper():
                refs.append(
                    CodeRef(
                        name=var_name,
                        file_path=file_path,
                        line=line_no,
                        language="shell",
                        expression=stripped,
                        has_default=interp.group(2) is not None,
                        default_value=interp.group(2),
                    )
                )
    return refs


def scan_codebase(
    root: str | Path,
    extra_ignores: list[str] | None = None,
) -> tuple[list[CodeRef], list[Finding]]:
    """Scan a project directory for environment variable references and hardcoded secrets."""
    root_path = Path(root).resolve()
    ignore_patterns = _load_gitignore_patterns(root_path)
    if extra_ignores:
        ignore_patterns.extend(extra_ignores)

    all_refs: list[CodeRef] = []
    all_findings: list[Finding] = []

    for path in sorted(root_path.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root_path)
        if _is_ignored(rel, ignore_patterns):
            continue
        if path.name.startswith(".env"):
            continue

        suffix = path.suffix.lower()
        is_dockerfile = path.name == "Dockerfile" or path.name.startswith("Dockerfile.")
        if suffix not in {".py"} | _JS_EXTS | _YAML_EXTS | _SHELL_EXTS and not is_dockerfile:
            continue

        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue

        rel_str = rel.as_posix()
        if suffix == ".py":
            refs, findings = _scan_python_source(text, rel_str)
            all_refs.extend(refs)
            all_findings.extend(findings)
        elif suffix in _JS_EXTS:
            refs, findings = _scan_js_source(text, rel_str)
            all_refs.extend(refs)
            all_findings.extend(findings)
        elif suffix in _YAML_EXTS or is_dockerfile:
            refs, findings = _scan_yaml_or_docker(text, rel_str, is_dockerfile=is_dockerfile)
            all_refs.extend(refs)
            all_findings.extend(findings)
        elif suffix in _SHELL_EXTS:
            all_refs.extend(_scan_shell(text, rel_str))

    return all_refs, all_findings
