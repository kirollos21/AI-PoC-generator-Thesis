"""End-to-end tests for SetupFlowRunner with mocked clients.

The runner is the orchestrator that:
  - substitutes {{vars}} into each action before execution,
  - dispatches to HTTP or exec client,
  - applies ExtractSpec captures into a shared variable namespace,
  - populates StoreCredential actions into the credentials dict,
  - stops on first failure and reports failed_step_index,
  - honors total timeout and budget callbacks.
"""

from __future__ import annotations

from typing import Iterable
from unittest.mock import MagicMock

import pytest

from src.agents.environment.setup_flow.exec_client import ExecStepResult
from src.agents.environment.setup_flow.http_client import HttpStepResult
from src.agents.environment.setup_flow.models import (
    DockerExec,
    ExtractSpec,
    HttpRequest,
    Sleep,
    StepStatus,
    StoreCredential,
    WaitForExec,
    WaitForHttp,
)
from src.agents.environment.setup_flow.runner import SetupFlowRunner


def _mock_http_client(results: Iterable[HttpStepResult]) -> MagicMock:
    mock = MagicMock()
    mock.execute = MagicMock(side_effect=list(results))
    mock.cookie_jar = {}
    return mock


def _mock_exec_client(once_results: Iterable[ExecStepResult] | None = None,
                     wait_results: Iterable[ExecStepResult] | None = None) -> MagicMock:
    mock = MagicMock()
    mock.execute_once = MagicMock(side_effect=list(once_results or []))
    mock.wait_for = MagicMock(side_effect=list(wait_results or []))
    return mock


def _runner(http: MagicMock, execr: MagicMock, *, timeout: float = 30.0,
            budget_check=None) -> SetupFlowRunner:
    return SetupFlowRunner(
        http_client=http,
        exec_client=execr,
        total_timeout_seconds=timeout,
        budget_check=budget_check,
    )


class TestHappyPath:
    def test_odoo_style_flow_completes(self) -> None:
        """wait → POST db/create (extracts session_id) → store_cred → exec module install."""
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body="Odoo landing"),
            HttpStepResult(
                ok=True, status_code=303, body="",
                cookies={"session_id": "sess-abc"},
                headers={"Set-Cookie": "session_id=sess-abc"},
            ),
        ])
        execr = _mock_exec_client(once_results=[
            ExecStepResult(ok=True, exit_code=0, stdout="Module website installed\n", stderr=""),
        ])

        actions = [
            WaitForHttp(path="/web/login", expect_status=200),
            HttpRequest(
                method="POST", path="/web/database/create",
                body_form={"master_pwd": "admin", "name": "{{db_name}}"},
                expect_status=303,
                extract=[
                    ExtractSpec(name="sid", source="cookies", cookie_name="session_id"),
                ],
            ),
            StoreCredential(key="session_cookie", value="session_id={{sid}}"),
            DockerExec(
                service="odoo",
                cmd=["odoo", "-d", "{{db_name}}", "-i", "website", "--stop-after-init"],
                expect_stdout_regex=r"installed",
            ),
        ]

        result = _runner(http, execr).run(
            actions, initial_variables={"db_name": "prod"},
        )

        assert result.completed is True
        assert result.failed_step_index is None
        assert len(result.steps) == 4
        assert all(s.status == StepStatus.SUCCESS for s in result.steps)

        # Variable captured from HTTP cookie propagated into credentials via template
        assert result.variables["sid"] == "sess-abc"
        assert result.credentials["session_cookie"] == "session_id=sess-abc"

        # Substitution reached the exec step: the docker exec saw the real db name.
        call = execr.execute_once.call_args_list[0]
        substituted_action: DockerExec = call.args[0]
        assert "prod" in substituted_action.cmd


class TestFailureSemantics:
    def test_stops_on_first_http_failure(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200),
            HttpStepResult(ok=False, status_code=500, error_message="bang"),
        ])
        execr = _mock_exec_client()
        actions = [
            HttpRequest(path="/a"),
            HttpRequest(path="/b"),
            HttpRequest(path="/c"),
        ]
        result = _runner(http, execr).run(actions)
        assert result.completed is False
        assert result.failed_step_index == 1
        # Third step never attempted.
        assert len(result.steps) == 2
        assert result.steps[-1].status == StepStatus.FAILED
        assert "bang" in (result.error_message or "")

    def test_exec_failure_stops_flow(self) -> None:
        http = _mock_http_client([HttpStepResult(ok=True, status_code=200)])
        execr = _mock_exec_client(once_results=[
            ExecStepResult(ok=False, exit_code=1, stderr="permission denied",
                           error_message="exit_code 1 != expected 0"),
        ])
        result = _runner(http, execr).run([
            HttpRequest(path="/"),
            DockerExec(service="x", cmd=["rm", "/"]),
        ])
        assert result.completed is False
        assert result.failed_step_index == 1
        assert "exit_code 1" in (result.error_message or "")


class TestExtractionErrors:
    def test_required_extraction_miss_fails_step(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body="no token here"),
        ])
        execr = _mock_exec_client()
        actions = [
            HttpRequest(path="/", extract=[
                ExtractSpec(name="t", source="body", regex=r"token=(\w+)"),
            ]),
        ]
        result = _runner(http, execr).run(actions)
        # Extraction failure bubbles up as a failed step.
        assert result.completed is False
        assert "required capture missed" in (result.error_message or "")

    def test_optional_extraction_miss_continues(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body="no token here"),
            HttpStepResult(ok=True, status_code=200, body="ok"),
        ])
        execr = _mock_exec_client()
        actions = [
            HttpRequest(path="/", extract=[
                ExtractSpec(name="t", source="body", regex=r"token=(\w+)",
                            required=False, default="anon"),
            ]),
            HttpRequest(path="/{{t}}"),  # default value must still substitute
        ]
        result = _runner(http, execr).run(actions)
        assert result.completed is True
        assert result.variables["t"] == "anon"


class TestSubstitution:
    def test_unresolved_variable_fails_step_not_entire_runner(self) -> None:
        http = _mock_http_client([])  # first step never actually runs
        execr = _mock_exec_client()
        actions = [HttpRequest(path="/{{never_set}}")]
        result = _runner(http, execr).run(actions)
        assert result.completed is False
        assert result.failed_step_index == 0
        assert "unresolved variable" in (result.error_message or "")

    def test_substitutes_into_headers_and_body(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body=""),
        ])
        execr = _mock_exec_client()
        actions = [HttpRequest(
            method="POST", path="/api",
            headers={"Authorization": "Bearer {{token}}"},
            body_json={"sid": "{{token}}"},
        )]
        _runner(http, execr).run(actions, initial_variables={"token": "xyz"})
        sent: HttpRequest = http.execute.call_args.args[0]
        assert sent.headers == {"Authorization": "Bearer xyz"}
        assert sent.body_json == {"sid": "xyz"}


class TestBudgetAndTimeout:
    def test_budget_block_skips_remaining(self) -> None:
        http = _mock_http_client([])
        execr = _mock_exec_client()
        # Budget blocks before any step runs.
        def budget():
            return False, "attempt cap reached"

        actions = [HttpRequest(path="/a"), HttpRequest(path="/b")]
        result = _runner(http, execr, budget_check=budget).run(actions)
        assert result.completed is False
        assert result.steps[0].status == StepStatus.SKIPPED
        assert "budget exhausted" in (result.error_message or "")

    def test_total_timeout_aborts_and_marks_remaining_skipped(self, monkeypatch) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body="", duration_seconds=0.0),
        ])
        execr = _mock_exec_client()

        # Force time.time() to leap past the budget after the first step.
        calls = {"n": 0}
        base = [0.0, 0.0, 0.0, 9999.0, 9999.0]

        def fake_time():
            calls["n"] += 1
            return base[min(calls["n"] - 1, len(base) - 1)]

        monkeypatch.setattr(
            "src.agents.environment.setup_flow.runner.time.time", fake_time
        )

        actions = [HttpRequest(path="/a"), HttpRequest(path="/b"), HttpRequest(path="/c")]
        result = _runner(http, execr, timeout=1.0).run(actions)
        assert result.completed is False
        # Step 0 ran; step 1 hit timeout; step 2 skipped.
        assert result.steps[0].status == StepStatus.SUCCESS
        assert any(s.status == StepStatus.TIMEOUT for s in result.steps)
        assert any(s.status == StepStatus.SKIPPED for s in result.steps)


class TestResume:
    def test_start_at_index_skips_earlier_steps(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body=""),
        ])
        execr = _mock_exec_client()
        actions = [
            HttpRequest(path="/done-1"),
            HttpRequest(path="/done-2"),
            HttpRequest(path="/new"),
        ]
        result = _runner(http, execr).run(
            actions, initial_variables={}, start_at_index=2
        )
        assert result.completed is True
        # Only 1 real HTTP call made (the third step); first two skipped.
        assert http.execute.call_count == 1
        assert [s.status for s in result.steps] == [
            StepStatus.SKIPPED, StepStatus.SKIPPED, StepStatus.SUCCESS,
        ]


class TestHttpStepTranscript:
    """Step outcomes must carry the request that was actually sent +
    the response headers, so the refinement prompt can show the LLM
    what to fix instead of just an opaque error message."""

    def test_failed_http_step_records_request_and_response_headers(self) -> None:
        http = _mock_http_client([
            HttpStepResult(
                ok=False, status_code=415, body='{"error":"unsupported"}',
                headers={"content-type": "application/json", "Allow": "POST"},
                final_url="http://app:80/setup",
                error_message="status_mismatch: got 415, expected 200",
            ),
        ])
        execr = _mock_exec_client()
        actions = [
            HttpRequest(
                method="POST", path="/setup",
                host="app", port=80,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                body_form={"name": "alice", "password": "p"},
                expect_status=200,
            ),
        ]
        result = _runner(http, execr).run(actions)
        s = result.steps[0]
        assert s.status == StepStatus.FAILED
        assert s.http_status_code == 415
        assert s.http_request_method == "POST"
        # final_url from the response wins; fall-back URL builder is exercised
        # in test_failed_http_step_uses_action_url_when_no_final_url below.
        assert s.http_request_url == "http://app:80/setup"
        # Request body excerpt is the urlencoded form (not the dict repr).
        assert s.http_request_body_excerpt == "name=alice&password=p"
        # Selected response headers preserved (case-insensitive selection).
        assert s.http_response_headers_excerpt is not None
        assert any(
            k.lower() == "content-type" for k in s.http_response_headers_excerpt
        )

    def test_failed_http_step_uses_action_url_when_no_final_url(self) -> None:
        http = _mock_http_client([
            HttpStepResult(
                ok=False, status_code=None, body="",
                headers={}, final_url=None,
                error_message="URLError: name resolution failed",
            ),
        ])
        actions = [HttpRequest(method="GET", path="/whatever",
                               host="app", port=80)]
        result = _runner(http, _mock_exec_client()).run(actions)
        s = result.steps[0]
        assert s.http_request_url == "http://app:80/whatever"

    def test_json_body_is_serialized_in_excerpt(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=False, status_code=400,
                           body='{"errors":[{"field":"email"}]}',
                           headers={"content-type": "application/json"}),
        ])
        actions = [HttpRequest(
            method="POST", path="/api/setup", host="app", port=80,
            body_json={"setup": [{"email": "a@b.c"}]},
            expect_status=200,
        )]
        result = _runner(http, _mock_exec_client()).run(actions)
        excerpt = result.steps[0].http_request_body_excerpt or ""
        assert "setup" in excerpt and "email" in excerpt

    def test_authorization_header_is_redacted(self) -> None:
        http = _mock_http_client([
            HttpStepResult(ok=False, status_code=401, body="",
                           headers={"www-authenticate": "Bearer realm=admin"}),
        ])
        long_token = "x" * 200
        actions = [HttpRequest(
            method="GET", path="/api/me", host="app", port=80,
            headers={"Authorization": f"Bearer {long_token}"},
            expect_status=200,
        )]
        result = _runner(http, _mock_exec_client()).run(actions)
        sent_headers = result.steps[0].http_request_headers_excerpt or {}
        # Sensitive header value is redacted (length preserved as evidence).
        assert "redacted" in sent_headers["Authorization"]
        assert long_token not in sent_headers["Authorization"]
        # WWW-Authenticate response header is forwarded for the LLM.
        assert any(
            k.lower() == "www-authenticate"
            for k in (result.steps[0].http_response_headers_excerpt or {})
        )

    def test_success_step_keeps_smaller_body_excerpt(self) -> None:
        big_body = "A" * 5000
        http = _mock_http_client([
            HttpStepResult(ok=True, status_code=200, body=big_body),
        ])
        result = _runner(http, _mock_exec_client()).run(
            [HttpRequest(path="/", host="app", port=80)],
        )
        # success cap is tighter than failure cap (3000 vs 500).
        assert len(result.steps[0].http_response_excerpt or "") <= 500


class TestSleepAndStoreCredential:
    def test_sleep_and_store_credential_are_dispatched_without_clients(self) -> None:
        http = _mock_http_client([])
        execr = _mock_exec_client()
        actions = [
            Sleep(seconds=0.0),  # effectively no-op
            StoreCredential(key="admin_password", value="root"),
        ]
        result = _runner(http, execr).run(actions)
        assert result.completed is True
        assert result.credentials["admin_password"] == "root"
        http.execute.assert_not_called()
        execr.execute_once.assert_not_called()
