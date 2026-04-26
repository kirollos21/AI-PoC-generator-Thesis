"""Tests for setup_flow.variables — extraction + {{var}} substitution."""

import pytest

from src.agents.environment.setup_flow.models import ExtractSpec, SetupFlowError
from src.agents.environment.setup_flow.variables import (
    extract_from_exec_result,
    extract_from_http_response,
    substitute,
)


class TestSubstitute:
    def test_replaces_single_variable(self) -> None:
        assert substitute("hello {{name}}", {"name": "world"}) == "hello world"

    def test_accepts_whitespace_inside_braces(self) -> None:
        assert substitute("hello {{ name }}", {"name": "world"}) == "hello world"

    def test_replaces_inside_dict_values_and_lists(self) -> None:
        obj = {"a": "x-{{id}}", "b": ["y/{{id}}", {"c": "{{id}}"}]}
        assert substitute(obj, {"id": "42"}) == {
            "a": "x-42", "b": ["y/42", {"c": "42"}]
        }

    def test_unknown_variable_raises(self) -> None:
        with pytest.raises(SetupFlowError, match="unresolved variable"):
            substitute("{{missing}}", {"other": "x"})

    def test_passes_through_non_strings(self) -> None:
        assert substitute(42, {"x": "1"}) == 42
        assert substitute(None, {}) is None

    def test_rejects_expression_syntax(self) -> None:
        # Our regex only matches identifiers; obj.attr won't be captured at all,
        # so it stays literally in the output — which is the safe default.
        assert substitute("{{obj.attr}}", {"obj": "x"}) == "{{obj.attr}}"


class TestExtractFromHttp:
    def test_regex_with_capture_group(self) -> None:
        spec = ExtractSpec(name="t", source="body", regex=r"token=(\w+)")
        got = extract_from_http_response(
            spec, body="ok token=abc123 end", headers={}, cookies={}, status_code=200
        )
        assert got == "abc123"

    def test_regex_without_groups_returns_whole_match(self) -> None:
        spec = ExtractSpec(name="t", source="body", regex=r"odoo/\d+\.\d+")
        got = extract_from_http_response(
            spec, body="powered by odoo/17.0 running", headers={}, cookies={},
            status_code=200,
        )
        assert got == "odoo/17.0"

    def test_json_path_lookup(self) -> None:
        spec = ExtractSpec(name="uid", source="body", json_path="result.user.id")
        body = '{"result": {"user": {"id": "7", "name": "alice"}}}'
        got = extract_from_http_response(
            spec, body=body, headers={}, cookies={}, status_code=200
        )
        assert got == "7"

    def test_json_path_into_array(self) -> None:
        spec = ExtractSpec(name="first", source="body", json_path="items.0.id")
        body = '{"items": [{"id": "a"}, {"id": "b"}]}'
        got = extract_from_http_response(
            spec, body=body, headers={}, cookies={}, status_code=200
        )
        assert got == "a"

    def test_header_name_case_insensitive(self) -> None:
        spec = ExtractSpec(name="srv", source="headers", header_name="x-Powered-By")
        got = extract_from_http_response(
            spec, body="", headers={"X-POWERED-BY": "Odoo"}, cookies={},
            status_code=200,
        )
        assert got == "Odoo"

    def test_cookie_by_name(self) -> None:
        spec = ExtractSpec(name="sid", source="cookies", cookie_name="session_id")
        got = extract_from_http_response(
            spec, body="", headers={}, cookies={"session_id": "abc"}, status_code=200
        )
        assert got == "abc"

    def test_required_miss_raises(self) -> None:
        spec = ExtractSpec(name="t", source="body", regex=r"NOPE")
        with pytest.raises(SetupFlowError, match="required capture missed"):
            extract_from_http_response(
                spec, body="hello", headers={}, cookies={}, status_code=200
            )

    def test_optional_miss_returns_default(self) -> None:
        spec = ExtractSpec(
            name="t", source="body", regex=r"NOPE", required=False, default="fallback"
        )
        got = extract_from_http_response(
            spec, body="hello", headers={}, cookies={}, status_code=200
        )
        assert got == "fallback"

    def test_optional_miss_without_default_returns_none(self) -> None:
        spec = ExtractSpec(name="t", source="body", regex=r"NOPE", required=False)
        got = extract_from_http_response(
            spec, body="hello", headers={}, cookies={}, status_code=200
        )
        assert got is None

    def test_invalid_regex_raises(self) -> None:
        spec = ExtractSpec(name="t", source="body", regex=r"(")
        with pytest.raises(SetupFlowError, match="invalid regex"):
            extract_from_http_response(
                spec, body="x", headers={}, cookies={}, status_code=200
            )

    def test_header_spec_requires_headers_source(self) -> None:
        spec = ExtractSpec(name="x", source="body", header_name="X-Test")
        with pytest.raises(SetupFlowError, match="requires source=headers"):
            extract_from_http_response(
                spec, body="", headers={"X-Test": "1"}, cookies={}, status_code=200
            )


class TestExtractFromExec:
    def test_regex_on_stdout(self) -> None:
        spec = ExtractSpec(name="ver", source="stdout", regex=r"redis_version:(\S+)")
        got = extract_from_exec_result(
            spec, stdout="redis_version:6.0.16\r\n", stderr="", exit_code=0
        )
        assert got == "6.0.16"

    def test_status_code_source(self) -> None:
        spec = ExtractSpec(name="rc", source="status_code", regex=r"\d+")
        got = extract_from_exec_result(
            spec, stdout="", stderr="", exit_code=137
        )
        assert got == "137"

    def test_rejects_json_path_on_exec(self) -> None:
        spec = ExtractSpec(name="x", source="stdout", json_path="a.b")
        with pytest.raises(SetupFlowError, match="only support"):
            extract_from_exec_result(spec, stdout="", stderr="", exit_code=0)
