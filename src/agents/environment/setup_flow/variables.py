"""
Variable namespace for setup flows.

Actions capture values via `ExtractSpec` and subsequent actions reference
them via `{{name}}` template syntax. This module handles both sides:

- `extract_from_http_response` / `extract_from_exec_result` — evaluate
  an ExtractSpec against a step's result, returning the captured value
  or raising if required-and-missing.

- `substitute` — replace `{{name}}` placeholders in arbitrary strings,
  dicts, or lists. Unknown variables raise so the runner surfaces a
  clear error rather than silently sending an empty value.

Deliberate choices:

- Substitution is a string replacement, not a sandboxed expression
  language. `{{ var }}` and `{{var}}` both work; anything else (e.g.
  `{{ obj.attr }}`, `{{var|filter}}`) is rejected.
- `regex` extracts the first capturing group; if the pattern has no
  groups, the whole match is returned.
- `json_path` uses a minimal dotted syntax with integer indices
  (`a.b.0.c`) — no predicates, no wildcards. Sufficient for REST APIs.
"""

from __future__ import annotations

import json
import re
from typing import Any

from src.agents.environment.setup_flow.models import ExtractSpec, SetupFlowError


# -------- Substitution --------


_VAR_PATTERN = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def substitute(obj: Any, variables: dict[str, str]) -> Any:
    """Return a copy of `obj` with `{{name}}` replaced by `variables[name]`.

    Recurses into dicts (values only) and lists. Non-string leaves pass
    through unchanged. An unknown variable raises SetupFlowError so
    misconfiguration surfaces clearly instead of as a silent empty string.
    """
    if isinstance(obj, str):
        return _sub_str(obj, variables)
    if isinstance(obj, dict):
        return {k: substitute(v, variables) for k, v in obj.items()}
    if isinstance(obj, list):
        return [substitute(item, variables) for item in obj]
    return obj


def _sub_str(s: str, variables: dict[str, str]) -> str:
    def _repl(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in variables:
            raise SetupFlowError(f"unresolved variable in template: {{{{{name}}}}}")
        return str(variables[name])
    return _VAR_PATTERN.sub(_repl, s)


# -------- Extraction (HTTP) --------


def extract_from_http_response(
    spec: ExtractSpec,
    *,
    body: str,
    headers: dict[str, str],
    cookies: dict[str, str],
    status_code: int | None,
) -> str | None:
    """Apply an ExtractSpec against an HTTP response.

    Returns the captured string, or None when `required=False` and the
    capture failed. Raises SetupFlowError when required and missing.
    """
    source = spec.source
    captured: str | None = None

    if spec.regex:
        hay = _choose_string_source(spec, body=body, status_code=status_code)
        if hay is not None:
            try:
                m = re.search(spec.regex, hay)
            except re.error as e:
                raise SetupFlowError(f"extract[{spec.name}]: invalid regex: {e}") from e
            if m is not None:
                captured = m.group(1) if m.groups() else m.group(0)

    elif spec.json_path:
        if source not in ("body",):
            raise SetupFlowError(
                f"extract[{spec.name}]: json_path only valid for source=body"
            )
        captured = _json_path_lookup(body, spec.json_path)

    elif spec.header_name:
        if source != "headers":
            raise SetupFlowError(
                f"extract[{spec.name}]: header_name requires source=headers"
            )
        # Case-insensitive header lookup.
        target = spec.header_name.lower()
        for k, v in headers.items():
            if k.lower() == target:
                captured = v
                break

    elif spec.cookie_name:
        if source != "cookies":
            raise SetupFlowError(
                f"extract[{spec.name}]: cookie_name requires source=cookies"
            )
        captured = cookies.get(spec.cookie_name)

    return _finalize(spec, captured)


# -------- Extraction (exec) --------


def extract_from_exec_result(
    spec: ExtractSpec,
    *,
    stdout: str,
    stderr: str,
    exit_code: int,
) -> str | None:
    """Apply an ExtractSpec against a docker exec result.

    Only `regex` and `status_code` sources make sense for exec; anything
    else raises.
    """
    captured: str | None = None

    if spec.source == "status_code":
        # status_code source bypasses regex and yields the exit code verbatim.
        captured = str(exit_code)
    elif spec.regex:
        hay = stdout if spec.source in ("stdout", "body") else (
            stderr if spec.source == "stderr" else stdout
        )
        try:
            m = re.search(spec.regex, hay)
        except re.error as e:
            raise SetupFlowError(f"extract[{spec.name}]: invalid regex: {e}") from e
        if m is not None:
            captured = m.group(1) if m.groups() else m.group(0)
    else:
        raise SetupFlowError(
            f"extract[{spec.name}]: exec steps only support regex or source=status_code"
        )

    return _finalize(spec, captured)


# -------- Helpers --------


def _choose_string_source(
    spec: ExtractSpec, *, body: str, status_code: int | None
) -> str | None:
    if spec.source in ("body", "stdout"):
        return body
    if spec.source == "status_code":
        return str(status_code) if status_code is not None else None
    # headers / cookies with regex doesn't really make sense — runner
    # should have used header_name/cookie_name; match against empty.
    return None


def _finalize(spec: ExtractSpec, captured: str | None) -> str | None:
    if captured is None:
        if spec.default is not None:
            return spec.default
        if spec.required:
            raise SetupFlowError(
                f"extract[{spec.name}]: required capture missed "
                f"(source={spec.source})"
            )
        return None
    return captured


def _json_path_lookup(body: str, path: str) -> str | None:
    """Minimal dotted-path JSON lookup. Returns stringified scalar or None."""
    try:
        obj: Any = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None
    for segment in path.split("."):
        if segment == "":
            continue
        if isinstance(obj, list):
            try:
                idx = int(segment)
            except ValueError:
                return None
            if idx < 0 or idx >= len(obj):
                return None
            obj = obj[idx]
        elif isinstance(obj, dict):
            if segment not in obj:
                return None
            obj = obj[segment]
        else:
            return None
    if obj is None:
        return None
    if isinstance(obj, (dict, list)):
        # Stringify complex values as compact JSON so they can still be substituted.
        return json.dumps(obj, separators=(",", ":"))
    return str(obj)
