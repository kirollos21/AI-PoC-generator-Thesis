"""
Parse + validate raw LLM JSON into typed SetupAction instances.

The LLM produces something of the shape::

    {
      "actions": [
        {"kind": "http_request", "method": "POST", "path": "/web/database/create", ...},
        {"kind": "docker_exec",  "service": "odoo", "cmd": ["odoo", "-d", "mydb", ...]},
        ...
      ],
      "probe_overrides": {...}
    }

`parse_action_list` is the only legal path from raw dict → SetupAction.
Any shape that doesn't match is rejected with SetupFlowError and NEVER
reaches the runner. In particular:

- Unknown `kind` values are rejected (no silent skip).
- Required fields are enforced per action.
- Types are coerced where unambiguous (str → int for ports, etc.), but a
  value that can't be coerced raises.
- `Sleep.seconds` is clamped to <= 30; durations above ask for `WaitFor*`.
- Valid HTTP methods are enforced.
- `ExtractSpec` requires exactly one of {regex, json_path, header_name, cookie_name}.

The runner relies on these invariants; don't loosen them without
updating the runner's assumptions.
"""

from __future__ import annotations

from typing import Any, Iterable, Union

from src.agents.environment.setup_flow.models import (
    DockerExec,
    ExtractSpec,
    HttpRequest,
    SetupAction,
    SetupFlowError,
    Sleep,
    StoreCredential,
    WaitForExec,
    WaitForHttp,
    WriteFile,
)


_VALID_HTTP_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD"}
_VALID_EXTRACT_SOURCES = {"body", "headers", "stdout", "cookies", "status_code"}
_KIND_ALIASES: dict[str, str] = {
    # Accept a few common variants the LLM might emit.
    "http": "http_request",
    "http_get": "http_request",
    "http_post": "http_request",
    "request": "http_request",
    "exec": "docker_exec",
    "shell": "docker_exec",
    "wait_http": "wait_for_http",
    "wait_for_http_status": "wait_for_http",
    "wait_exec": "wait_for_exec",
    "store_cred": "store_credential",
    "credential": "store_credential",
    "file_write": "write_file",
    "write": "write_file",
    "create_file": "write_file",
}


# -------- Public API --------


def parse_action_list(raw: Any, *, allowed_services: set[str] | None = None) -> list[SetupAction]:
    """
    Parse a raw list of action dicts into a list of typed SetupAction.

    Args:
        raw: raw deserialized JSON — either a list of action dicts, or a
             dict with an `"actions"` key.
        allowed_services: if provided, `DockerExec.service` and
             `WaitForExec.service` must be members of this set (usually
             the parsed compose's service names).

    Raises:
        SetupFlowError: on any validation failure. The first offending
        step's index is attached via `SetupFlowError.step_index`.
    """
    if isinstance(raw, dict):
        raw = raw.get("actions", raw.get("steps", raw))
    if not isinstance(raw, list):
        raise SetupFlowError(f"expected list of actions, got {type(raw).__name__}")

    out: list[SetupAction] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise SetupFlowError(f"step[{i}]: expected object, got {type(item).__name__}", step_index=i)
        try:
            out.append(_parse_action(item, allowed_services=allowed_services))
        except SetupFlowError as e:
            # Preserve original step_index if set deeper; else set to i.
            if e.step_index is None:
                e.step_index = i
            raise
    return out


def parse_probe_overrides(raw: Any) -> dict[str, Any]:
    """Extract + sanitize the optional `probe_overrides` sibling block."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    # Only forward keys the probe actually reads; drop everything else.
    for key in (
        "protocol",
        "version_check_url",
        "version_check_pattern",
        "surface_check_url",
        "surface_check_expected_status",
        "config_check_cmd",
        "config_check_expected_output",
    ):
        if key in raw and raw[key] is not None:
            out[key] = raw[key]
    return out


# -------- Action dispatch --------


def _parse_action(d: dict[str, Any], *, allowed_services: set[str] | None) -> SetupAction:
    kind_raw = d.get("kind") or d.get("type") or d.get("action")
    if not isinstance(kind_raw, str):
        raise SetupFlowError("missing 'kind' field")
    kind = _KIND_ALIASES.get(kind_raw.lower().strip(), kind_raw.lower().strip())

    if kind == "http_request":
        return _parse_http_request(d)
    if kind == "docker_exec":
        return _parse_docker_exec(d, allowed_services)
    if kind == "wait_for_http":
        return _parse_wait_for_http(d)
    if kind == "wait_for_exec":
        return _parse_wait_for_exec(d, allowed_services)
    if kind == "sleep":
        return _parse_sleep(d)
    if kind == "store_credential":
        return _parse_store_credential(d)
    if kind == "write_file":
        return _parse_write_file(d, allowed_services)
    raise SetupFlowError(f"unknown action kind: {kind_raw!r}")


# -------- Per-action parsers --------


def _parse_http_request(d: dict[str, Any]) -> HttpRequest:
    method = str(d.get("method", "GET")).upper()
    if method not in _VALID_HTTP_METHODS:
        raise SetupFlowError(f"http_request: invalid method {method!r}")

    body_form = d.get("body_form")
    body_json = d.get("body_json")
    body_raw = d.get("body_raw")
    body_count = sum(1 for b in (body_form, body_json, body_raw) if b is not None)
    if body_count > 1:
        raise SetupFlowError("http_request: at most one of body_form, body_json, body_raw may be set")
    if body_form is not None and not isinstance(body_form, dict):
        raise SetupFlowError("http_request: body_form must be an object")
    if body_raw is not None and not isinstance(body_raw, str):
        raise SetupFlowError("http_request: body_raw must be a string")

    expect_status = _coerce_expect_status(d.get("expect_status"))

    return HttpRequest(
        method=method,
        host=_opt_str(d.get("host")),
        port=_opt_int(d.get("port"), field="port"),
        path=str(d.get("path", "/")),
        headers=_str_str_dict(d.get("headers"), field="headers"),
        body_form={str(k): str(v) for k, v in body_form.items()} if body_form else None,
        body_json=body_json,
        body_raw=body_raw,
        expect_status=expect_status,
        expect_body_regex=_opt_str(d.get("expect_body_regex")),
        follow_redirects=bool(d.get("follow_redirects", True)),
        timeout_seconds=_coerce_timeout(d.get("timeout_seconds", 30.0), field="timeout_seconds"),
        max_retries=max(0, int(d.get("max_retries", 2))),
        retry_delay_seconds=max(0.0, float(d.get("retry_delay_seconds", 2.0))),
        extract=_parse_extracts(d.get("extract")),
        label=_opt_str(d.get("label")),
    )


def _parse_docker_exec(d: dict[str, Any], allowed_services: set[str] | None) -> DockerExec:
    service = _require_str(d, "service")
    _check_service_allowed(service, allowed_services)
    cmd = d.get("cmd") if "cmd" in d else d.get("command")
    if not isinstance(cmd, list):
        raise SetupFlowError("docker_exec: 'cmd' must be a list of strings")
    if not cmd:
        raise SetupFlowError("docker_exec: 'cmd' cannot be empty")
    if not all(isinstance(x, str) for x in cmd):
        raise SetupFlowError("docker_exec: 'cmd' entries must be strings")

    return DockerExec(
        service=service,
        cmd=list(cmd),
        timeout_seconds=_coerce_timeout(d.get("timeout_seconds", 60.0), field="timeout_seconds"),
        expect_exit_code=int(d.get("expect_exit_code", 0)),
        expect_stdout_regex=_opt_str(d.get("expect_stdout_regex")),
        extract=_parse_extracts(d.get("extract")),
        workdir=_opt_str(d.get("workdir")),
        env=_str_str_dict(d.get("env"), field="env"),
        user=_opt_str(d.get("user")),
        label=_opt_str(d.get("label")),
    )


def _parse_wait_for_http(d: dict[str, Any]) -> WaitForHttp:
    expect_status = _coerce_expect_status(d.get("expect_status", 200))
    return WaitForHttp(
        host=_opt_str(d.get("host")),
        port=_opt_int(d.get("port"), field="port"),
        path=str(d.get("path", "/")),
        expect_status=expect_status,
        expect_body_regex=_opt_str(d.get("expect_body_regex")),
        timeout_seconds=_coerce_timeout(d.get("timeout_seconds", 240.0), field="timeout_seconds"),
        poll_interval_seconds=max(0.5, float(d.get("poll_interval_seconds", 3.0))),
        label=_opt_str(d.get("label")),
    )


def _parse_wait_for_exec(d: dict[str, Any], allowed_services: set[str] | None) -> WaitForExec:
    service = _require_str(d, "service")
    _check_service_allowed(service, allowed_services)
    cmd = d.get("cmd") or d.get("command")
    if not isinstance(cmd, list) or not all(isinstance(x, str) for x in cmd):
        raise SetupFlowError("wait_for_exec: 'cmd' must be a list of strings")
    if not cmd:
        raise SetupFlowError("wait_for_exec: 'cmd' cannot be empty")

    return WaitForExec(
        service=service,
        cmd=list(cmd),
        expect_exit_code=int(d.get("expect_exit_code", 0)),
        expect_stdout_regex=_opt_str(d.get("expect_stdout_regex")),
        timeout_seconds=_coerce_timeout(d.get("timeout_seconds", 120.0), field="timeout_seconds"),
        poll_interval_seconds=max(0.5, float(d.get("poll_interval_seconds", 3.0))),
        label=_opt_str(d.get("label")),
    )


def _parse_sleep(d: dict[str, Any]) -> Sleep:
    seconds = float(d.get("seconds", 0.0))
    if seconds < 0:
        raise SetupFlowError("sleep: 'seconds' must be non-negative")
    if seconds > 30.0:
        # Clamp; the runner has WaitFor* for longer waits.
        seconds = 30.0
    return Sleep(seconds=seconds, label=_opt_str(d.get("label")))


def _parse_write_file(d: dict[str, Any], allowed_services: set[str] | None) -> WriteFile:
    service = _require_str(d, "service")
    _check_service_allowed(service, allowed_services)
    path = _require_str(d, "path")
    if not path.startswith("/"):
        raise SetupFlowError("write_file: 'path' must be an absolute path inside the container")
    content = d.get("content")
    if content is None:
        raise SetupFlowError("write_file: 'content' is required")
    return WriteFile(
        service=service,
        path=path,
        content=str(content),
        timeout_seconds=_coerce_timeout(d.get("timeout_seconds", 30.0), field="timeout_seconds"),
        label=_opt_str(d.get("label")),
    )


def _parse_store_credential(d: dict[str, Any]) -> StoreCredential:
    key = _require_str(d, "key")
    value = d.get("value")
    if value is None:
        raise SetupFlowError("store_credential: 'value' is required")
    return StoreCredential(key=key, value=str(value), label=_opt_str(d.get("label")))


# -------- Small helpers --------


def _parse_extracts(raw: Any) -> list[ExtractSpec]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise SetupFlowError("'extract' must be a list")
    out: list[ExtractSpec] = []
    for i, item in enumerate(raw):
        if not isinstance(item, dict):
            raise SetupFlowError(f"extract[{i}]: expected object")
        name = _require_str(item, "name")
        source = str(item.get("source", "body")).lower()
        if source not in _VALID_EXTRACT_SOURCES:
            raise SetupFlowError(f"extract[{i}]: invalid source {source!r}")
        modes = [
            item.get("regex"),
            item.get("json_path"),
            item.get("header_name"),
            item.get("cookie_name"),
        ]
        if sum(1 for m in modes if m) != 1:
            raise SetupFlowError(
                f"extract[{i}]: exactly one of regex, json_path, header_name, cookie_name must be set"
            )
        out.append(ExtractSpec(
            name=name,
            source=source,
            regex=_opt_str(item.get("regex")),
            json_path=_opt_str(item.get("json_path")),
            header_name=_opt_str(item.get("header_name")),
            cookie_name=_opt_str(item.get("cookie_name")),
            required=bool(item.get("required", True)),
            default=_opt_str(item.get("default")),
        ))
    return out


def _coerce_expect_status(v: Any) -> Union[int, list[int], None]:
    if v is None:
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError as e:
            raise SetupFlowError(f"expect_status: cannot parse {v!r}") from e
    if isinstance(v, list):
        try:
            return [int(x) for x in v]
        except (TypeError, ValueError) as e:
            raise SetupFlowError(f"expect_status list contains non-int: {v!r}") from e
    raise SetupFlowError(f"expect_status: unsupported type {type(v).__name__}")


def _coerce_timeout(v: Any, *, field: str) -> float:
    try:
        f = float(v)
    except (TypeError, ValueError) as e:
        raise SetupFlowError(f"{field}: expected number, got {v!r}") from e
    if f <= 0:
        raise SetupFlowError(f"{field}: must be > 0")
    return f


def _opt_int(v: Any, *, field: str) -> int | None:
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError) as e:
        raise SetupFlowError(f"{field}: expected integer, got {v!r}") from e


def _opt_str(v: Any) -> str | None:
    if v is None:
        return None
    return str(v)


def _require_str(d: dict[str, Any], field: str) -> str:
    v = d.get(field)
    if not isinstance(v, str) or not v.strip():
        raise SetupFlowError(f"'{field}' is required and must be a non-empty string")
    return v


def _str_str_dict(v: Any, *, field: str) -> dict[str, str]:
    if v is None:
        return {}
    if not isinstance(v, dict):
        raise SetupFlowError(f"{field}: expected object, got {type(v).__name__}")
    out: dict[str, str] = {}
    for k, val in v.items():
        out[str(k)] = str(val)
    return out


def _check_service_allowed(service: str, allowed: set[str] | None) -> None:
    if allowed is not None and service not in allowed:
        raise SetupFlowError(
            f"service {service!r} is not in the workflow compose "
            f"(allowed: {sorted(allowed)})"
        )
