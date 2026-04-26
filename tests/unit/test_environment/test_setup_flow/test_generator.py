"""Tests for setup_flow.generator — LLM → validated SetupAction list."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.agents.environment.setup_flow.generator import (
    SetupFlowGenerator,
    _extract_json_object,
)
from src.agents.environment.setup_flow.models import (
    DockerExec,
    HttpRequest,
    SetupFlowError,
    WaitForHttp,
)


def _mock_llm_client(
    response_text: str | Exception,
    *,
    provider: str = "anthropic",
    initialize: bool = True,
) -> MagicMock:
    """Build a mocked ExploitLLMClient with a canned response."""
    client = MagicMock()
    client.initialize = MagicMock(return_value=initialize)
    client.config = SimpleNamespace(
        provider=provider, model="stub", temperature=0.1, max_tokens=1024,
    )
    if isinstance(response_text, Exception):
        if provider == "anthropic":
            client.client = MagicMock()
            client.client.messages.create = MagicMock(side_effect=response_text)
        else:
            client.client = MagicMock()
            client.client.chat.completions.create = MagicMock(side_effect=response_text)
        return client

    if provider == "anthropic":
        client.client = MagicMock()
        client.client.messages.create = MagicMock(
            return_value=SimpleNamespace(content=[SimpleNamespace(text=response_text)])
        )
    else:
        client.client = MagicMock()
        client.client.chat.completions.create = MagicMock(
            return_value=SimpleNamespace(
                choices=[SimpleNamespace(
                    message=SimpleNamespace(content=response_text)
                )]
            )
        )
    return client


class TestExtractJsonObject:
    def test_plain_json(self) -> None:
        assert _extract_json_object('{"a": 1}') == {"a": 1}

    def test_with_fences(self) -> None:
        txt = "```json\n{\"a\": 1}\n```"
        assert _extract_json_object(txt) == {"a": 1}

    def test_with_leading_commentary(self) -> None:
        txt = "Here you go:\n{\"actions\": []}"
        assert _extract_json_object(txt) == {"actions": []}

    def test_not_json_returns_empty(self) -> None:
        assert _extract_json_object("") == {}
        assert _extract_json_object("nope no braces") == {}

    def test_array_returns_empty(self) -> None:
        # The generator only accepts a top-level object.
        assert _extract_json_object("[1, 2, 3]") == {}

    def test_malformed_returns_empty(self) -> None:
        assert _extract_json_object("{not valid}") == {}


class TestHappyPath:
    def test_returns_parsed_actions(self) -> None:
        payload = json.dumps({
            "actions": [
                {"kind": "wait_for_http", "path": "/web/login", "expect_status": 200},
                {
                    "kind": "http_request", "method": "POST",
                    "path": "/web/database/create",
                    "body_form": {"master_pwd": "admin", "name": "{{db_name}}"},
                    "expect_status": 303,
                },
                {
                    "kind": "docker_exec", "service": "odoo",
                    "cmd": ["odoo", "-d", "{{db_name}}", "-i", "website",
                            "--stop-after-init"],
                },
            ],
            "notes": "Odoo install wizard + module install",
        })
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(payload))
        result = gen.generate(
            cve_id="CVE-2024-12345",
            intel_json={"component": {"product": "odoo"}},
            compose_services=["odoo", "postgres"],
            workflow_id="wf-1",
            primary_service="odoo",
            primary_port=8069,
        )
        assert len(result.actions) == 3
        assert isinstance(result.actions[0], WaitForHttp)
        assert isinstance(result.actions[1], HttpRequest)
        assert isinstance(result.actions[2], DockerExec)
        assert result.actions[2].service == "odoo"
        assert "Odoo" in result.notes

    def test_accepts_openai_provider(self) -> None:
        payload = json.dumps({"actions": [{"kind": "sleep", "seconds": 1}]})
        gen = SetupFlowGenerator(
            llm_client=_mock_llm_client(payload, provider="openai")
        )
        result = gen.generate(
            cve_id="CVE-X", intel_json={},
            compose_services=["a"], workflow_id="wf",
        )
        assert len(result.actions) == 1


class TestBudgetCallback:
    def test_budget_callback_is_invoked_before_call(self) -> None:
        payload = json.dumps({"actions": []})
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(payload))
        calls: list[int] = []

        def cb() -> None:
            calls.append(1)

        gen.generate(
            cve_id="CVE-1", intel_json={}, compose_services=["x"],
            workflow_id="wf", budget_llm_call_cb=cb,
        )
        assert calls == [1]

    def test_budget_callback_errors_are_swallowed(self) -> None:
        payload = json.dumps({"actions": []})
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(payload))

        def cb() -> None:
            raise RuntimeError("budget broken")

        # Should NOT raise; budget callback errors must not derail generation.
        result = gen.generate(
            cve_id="CVE-1", intel_json={}, compose_services=["x"],
            workflow_id="wf", budget_llm_call_cb=cb,
        )
        assert result.actions == []


class TestFailureModes:
    def test_llm_unavailable_raises(self) -> None:
        client = _mock_llm_client('{"actions": []}', initialize=False)
        gen = SetupFlowGenerator(llm_client=client)
        with pytest.raises(SetupFlowError, match="LLM unavailable"):
            gen.generate(
                cve_id="CVE-1", intel_json={}, compose_services=[],
                workflow_id="wf",
            )

    def test_llm_call_exception_wrapped(self) -> None:
        client = _mock_llm_client(RuntimeError("503 upstream"))
        gen = SetupFlowGenerator(llm_client=client)
        with pytest.raises(SetupFlowError, match="LLM call failed"):
            gen.generate(
                cve_id="CVE-1", intel_json={}, compose_services=[],
                workflow_id="wf",
            )

    def test_empty_response_raises(self) -> None:
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(""))
        with pytest.raises(SetupFlowError, match="no JSON object"):
            gen.generate(
                cve_id="CVE-1", intel_json={}, compose_services=[],
                workflow_id="wf",
            )

    def test_schema_rejection_propagates(self) -> None:
        # docker_exec pointing to a service not in the compose is rejected.
        payload = json.dumps({
            "actions": [
                {"kind": "docker_exec", "service": "evil", "cmd": ["sh"]},
            ],
        })
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(payload))
        with pytest.raises(SetupFlowError, match="not in the workflow compose"):
            gen.generate(
                cve_id="CVE-1", intel_json={},
                compose_services=["odoo", "postgres"],
                workflow_id="wf",
            )

    def test_unknown_kind_rejected(self) -> None:
        payload = json.dumps({
            "actions": [{"kind": "download_and_run", "url": "http://x/y"}],
        })
        gen = SetupFlowGenerator(llm_client=_mock_llm_client(payload))
        with pytest.raises(SetupFlowError, match="unknown action kind"):
            gen.generate(
                cve_id="CVE-1", intel_json={}, compose_services=[],
                workflow_id="wf",
            )


class TestRefinement:
    def test_refinement_context_reaches_user_prompt(self) -> None:
        payload = json.dumps({"actions": []})
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        gen.generate(
            cve_id="CVE-2024-0001",
            intel_json={"component": {"product": "odoo"}},
            compose_services=["odoo", "postgres"],
            workflow_id="wf-1",
            refinement_context={
                "failed_step_index": 1,
                "error_message": "303 expected, got 500",
                "steps": [
                    {"index": 0, "kind": "WaitForHttp", "status": "success"},
                    {"index": 1, "kind": "HttpRequest", "status": "failed",
                     "error_message": "500 ISE on /web/database/create"},
                ],
                "variables": {"db_name": "prod"},
            },
        )
        # Verify the LLM saw a refinement user prompt.
        call = client.client.messages.create.call_args
        user_content = call.kwargs["messages"][0]["content"]
        assert "refinement requested" in user_content
        assert "303 expected, got 500" in user_content
        assert "db_name" in user_content

    def test_prior_attempts_rendered_into_user_prompt(self) -> None:
        """Cross-attempt failure tails must reach the LLM so it stops
        re-proposing actions that have already failed in earlier rounds.
        """
        payload = json.dumps({"actions": []})
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        gen.generate(
            cve_id="CVE-2024-0002",
            intel_json={},
            compose_services=["app"],
            workflow_id="wf-2",
            refinement_context={
                "failed_step_index": 0,
                "error_message": "latest failure",
                "steps": [],
                "variables": {},
                "prior_attempts": [
                    {
                        "strategy": "vulhub",
                        "failed_step_index": 1,
                        "failed_step_kind": "HttpRequest",
                        "error_message": "earlier run: 500 on /web/database/create",
                    }
                ],
            },
        )
        call = client.client.messages.create.call_args
        user_content = call.kwargs["messages"][0]["content"]
        assert "Prior provisioning attempts" in user_content
        assert "500 on /web/database/create" in user_content


class TestRefinementTranscript:
    """The refinement prompt must include the failed step's full
    request/response transcript so the LLM can correct shape mismatches
    (form vs JSON, wrong path, missing CSRF) without churning."""

    def test_failed_step_transcript_renders_request_and_response(self) -> None:
        payload = json.dumps({"actions": []})
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        gen.generate(
            cve_id="CVE-2024-9999",
            intel_json={},
            compose_services=["ghost"],
            workflow_id="wf-ghost",
            primary_service="ghost",
            primary_port=2368,
            refinement_context={
                "failed_step_index": 1,
                "error_message": "status_mismatch: got 415, expected 200",
                "steps": [
                    {
                        "index": 0, "kind": "WaitForHttp", "status": "success",
                        "http_status_code": 200,
                    },
                    {
                        "index": 1, "kind": "HttpRequest", "status": "failed",
                        "label": "ghost setup",
                        "http_status_code": 415,
                        "http_request_method": "POST",
                        "http_request_url": "http://ghost:2368/ghost/api/admin/authentication/setup/",
                        "http_request_headers": {
                            "Content-Type": "application/x-www-form-urlencoded",
                        },
                        "http_request_body_excerpt": "name=admin&email=a@b.c",
                        "http_response_headers": {
                            "content-type": "application/json",
                            "WWW-Authenticate": "Ghost",
                        },
                        "http_response_excerpt": '{"errors":[{"type":"UnsupportedMediaTypeError"}]}',
                        "error_message": "status_mismatch: got 415, expected 200",
                    },
                ],
                "variables": {},
            },
        )
        call = client.client.messages.create.call_args
        user = call.kwargs["messages"][0]["content"]

        # Transcript header is present
        assert "Failed step transcript" in user
        # Request line surfaces the method + final URL
        assert "POST http://ghost:2368/ghost/api/admin/authentication/setup/" in user
        # Request body excerpt is included so the LLM sees the wrong shape
        assert "name=admin&email=a@b.c" in user
        # Response status + diagnostic headers reach the prompt
        assert "HTTP 415" in user
        assert "application/json" in user
        # Response body excerpt (JSON validation error) is included
        assert "UnsupportedMediaTypeError" in user

    def test_prior_attempts_render_http_status(self) -> None:
        payload = json.dumps({"actions": []})
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        gen.generate(
            cve_id="CVE-2024-1111",
            intel_json={},
            compose_services=["app"],
            workflow_id="wf-x",
            refinement_context={
                "failed_step_index": 0,
                "error_message": "x",
                "steps": [],
                "variables": {},
                "prior_attempts": [
                    {
                        "strategy": "vulhub",
                        "failed_step_index": 1,
                        "failed_step_kind": "HttpRequest",
                        "failed_http_status": 404,
                        "error_message": "404 on /setup",
                    }
                ],
            },
        )
        call = client.client.messages.create.call_args
        user = call.kwargs["messages"][0]["content"]
        assert "http=404" in user


class TestProbeOverrides:
    def test_probe_overrides_captured_and_filtered(self) -> None:
        payload = json.dumps({
            "actions": [],
            "probe_overrides": {
                "version_check_url": "/web/login",
                "version_check_pattern": "Odoo 16",
                "bogus_key": "dropped",
            },
        })
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        result = gen.generate(
            cve_id="CVE-2024-0003",
            intel_json={},
            compose_services=["app"],
            workflow_id="wf-3",
        )

        assert result.probe_overrides["version_check_url"] == "/web/login"
        assert result.probe_overrides["version_check_pattern"] == "Odoo 16"
        # Unknown keys are dropped by parse_probe_overrides.
        assert "bogus_key" not in result.probe_overrides

    def test_probe_overrides_absent_yields_empty_dict(self) -> None:
        payload = json.dumps({"actions": []})
        client = _mock_llm_client(payload)
        gen = SetupFlowGenerator(llm_client=client)

        result = gen.generate(
            cve_id="CVE-2024-0004",
            intel_json={},
            compose_services=["app"],
            workflow_id="wf-4",
        )
        assert result.probe_overrides == {}
