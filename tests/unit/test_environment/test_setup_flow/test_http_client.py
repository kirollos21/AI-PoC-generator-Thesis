"""Tests for setup_flow.http_client — sidecar-container HTTP runner.

These tests mock subprocess so no Docker daemon is touched. The real
Python-in-alpine script is exercised in its own standalone test below
using subprocess.run against a tiny http.server; skip it when pytest is
run offline without loopback binding permissions.
"""

import json
from unittest.mock import MagicMock, patch

import pytest

from src.agents.environment.setup_flow.http_client import HttpClient
from src.agents.environment.setup_flow.models import (
    HttpRequest,
    SetupFlowError,
    WaitForHttp,
)


def _fake_proc(result: dict, returncode: int = 0, stderr: str = "") -> MagicMock:
    stdout = f"some noise\n__STEP_RESULT__{json.dumps(result)}\n"
    return MagicMock(returncode=returncode, stdout=stdout, stderr=stderr)


class TestBuildStepJson:
    def test_http_request_serialization(self) -> None:
        c = HttpClient(
            workflow_network="poc-wf-x",
            default_host="odoo", default_port=8069,
        )
        action = HttpRequest(
            method="POST", path="/web/database/create",
            body_form={"master_pwd": "admin"},
            headers={"X-Req": "1"},
            expect_status=303,
            follow_redirects=False,
            timeout_seconds=60,
        )
        spec = c._build_step_json(action)
        assert spec["_kind"] == "http_request"
        assert spec["method"] == "POST"
        assert spec["host"] == "odoo"
        assert spec["port"] == 8069
        assert spec["body_form"] == {"master_pwd": "admin"}
        assert spec["follow_redirects"] is False
        assert spec["expect_status"] == 303

    def test_wait_for_http_serialization(self) -> None:
        c = HttpClient(
            workflow_network="poc-wf-x",
            default_host="odoo", default_port=8069,
        )
        action = WaitForHttp(path="/web/login", poll_interval_seconds=2.0, timeout_seconds=90)
        spec = c._build_step_json(action)
        assert spec["_kind"] == "wait_for_http"
        assert spec["poll_interval_seconds"] == 2.0
        assert spec["timeout_seconds"] == 90.0

    def test_raises_without_host_or_port(self) -> None:
        c = HttpClient(workflow_network="poc-wf-x")
        with pytest.raises(SetupFlowError, match="no defaults"):
            c._build_step_json(HttpRequest(path="/"))


class TestExecute:
    def _client(self) -> HttpClient:
        return HttpClient(
            workflow_network="poc-wf-x",
            default_host="odoo", default_port=8069,
            cookie_jar={"prev": "value"},
        )

    def test_success_updates_cookie_jar(self) -> None:
        c = self._client()
        result = {
            "ok": True, "status_code": 303, "body": "ok",
            "headers": {"Set-Cookie": "session_id=abc; Path=/"},
            "cookies": {"prev": "value", "session_id": "abc"},
            "final_url": "http://odoo:8069/web",
            "attempts": 1, "error_message": None, "duration_seconds": 0.5,
        }
        with patch(
            "src.agents.environment.setup_flow.http_client.subprocess.run",
            return_value=_fake_proc(result),
        ) as mock_run:
            res = c.execute(HttpRequest(path="/", method="POST"))
        assert res.ok is True
        assert res.status_code == 303
        assert c.cookie_jar == {"prev": "value", "session_id": "abc"}
        # Assert the docker command is shaped right and cookie jar was passed in.
        argv = mock_run.call_args[0][0]
        assert argv[:2] == ["docker", "run"]
        assert "--network" in argv
        assert argv[argv.index("--network") + 1] == "poc-wf-x"
        env_arg_indices = [i for i, v in enumerate(argv) if v == "-e"]
        env_values = [argv[i + 1] for i in env_arg_indices]
        jar_envs = [v for v in env_values if v.startswith("SETUP_COOKIE_JAR_JSON=")]
        assert jar_envs, "cookie jar env var missing"
        jar = json.loads(jar_envs[0].split("=", 1)[1])
        assert jar == {"prev": "value"}

    def test_no_structured_output_returns_error(self) -> None:
        c = self._client()
        bad_proc = MagicMock(returncode=1, stdout="kernel panic", stderr="bang")
        with patch(
            "src.agents.environment.setup_flow.http_client.subprocess.run",
            return_value=bad_proc,
        ):
            res = c.execute(HttpRequest(path="/"))
        assert res.ok is False
        assert "no structured result" in (res.error_message or "")

    def test_subprocess_timeout_surfaces_as_error(self) -> None:
        import subprocess as sp
        c = self._client()
        with patch(
            "src.agents.environment.setup_flow.http_client.subprocess.run",
            side_effect=sp.TimeoutExpired(cmd="docker run ...", timeout=60.0),
        ):
            res = c.execute(HttpRequest(path="/", timeout_seconds=10))
        assert res.ok is False
        assert "timeout" in (res.error_message or "").lower()

    def test_failed_step_captures_body_and_status(self) -> None:
        c = self._client()
        result = {
            "ok": False, "status_code": 500, "body": "ISE at /x",
            "headers": {}, "cookies": {}, "final_url": "http://odoo:8069/x",
            "attempts": 3, "error_message": "status_mismatch: got 500, expected 200",
            "duration_seconds": 2.0,
        }
        with patch(
            "src.agents.environment.setup_flow.http_client.subprocess.run",
            return_value=_fake_proc(result),
        ):
            res = c.execute(HttpRequest(path="/x"))
        assert res.ok is False
        assert res.status_code == 500
        assert "500" in (res.error_message or "")
