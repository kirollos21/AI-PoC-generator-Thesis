"""Tests for setup_flow.exec_client — host-side docker exec runner."""

import subprocess as sp
from unittest.mock import MagicMock, patch

import pytest

from src.agents.environment.setup_flow.exec_client import ExecClient
from src.agents.environment.setup_flow.models import (
    DockerExec,
    SetupFlowError,
    WaitForExec,
)


def _client() -> ExecClient:
    return ExecClient(workflow_id="wf-1", allowed_services={"odoo", "postgres"})


class TestAllowedServices:
    def test_refuses_unknown_service_in_exec(self) -> None:
        c = _client()
        with pytest.raises(SetupFlowError, match="not in compose"):
            c.execute_once(DockerExec(service="evil", cmd=["id"]))

    def test_refuses_unknown_service_in_wait(self) -> None:
        c = _client()
        with pytest.raises(SetupFlowError, match="not in compose"):
            c.wait_for(WaitForExec(service="evil", cmd=["id"]))

    def test_refuses_empty_allowed_services(self) -> None:
        with pytest.raises(SetupFlowError, match="non-empty"):
            ExecClient(workflow_id="wf", allowed_services=set())


class TestExecuteOnce:
    def test_builds_workflow_scoped_argv(self) -> None:
        c = _client()
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="ok\n", stderr=""),
        ) as mock_run:
            res = c.execute_once(DockerExec(
                service="odoo",
                cmd=["odoo", "-d", "prod", "-i", "web"],
                env={"PGHOST": "postgres"},
                user="odoo",
                workdir="/var/lib/odoo",
            ))
        assert res.ok is True
        argv = mock_run.call_args[0][0]
        # docker exec -e PGHOST=postgres -w /var/lib/odoo -u odoo poc-wf-wf-1-odoo odoo -d prod -i web
        assert argv[0:2] == ["docker", "exec"]
        assert "-e" in argv and "PGHOST=postgres" in argv
        assert "-w" in argv and "/var/lib/odoo" in argv
        assert "-u" in argv and "odoo" in argv[:-5]
        assert "poc-wf-wf-1-odoo" in argv
        assert argv[-5:] == ["odoo", "-d", "prod", "-i", "web"]

    def test_non_zero_exit_marks_failure(self) -> None:
        c = _client()
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            return_value=MagicMock(returncode=2, stdout="", stderr="boom"),
        ):
            res = c.execute_once(DockerExec(service="odoo", cmd=["false"]))
        assert res.ok is False
        assert res.exit_code == 2
        assert "exit_code 2" in (res.error_message or "")

    def test_stdout_regex_must_match(self) -> None:
        c = _client()
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="irrelevant\n", stderr=""),
        ):
            res = c.execute_once(DockerExec(
                service="odoo", cmd=["echo", "hi"],
                expect_stdout_regex=r"accepting connections",
            ))
        assert res.ok is False
        assert "did not match" in (res.error_message or "")

    def test_timeout_returns_timeout_error(self) -> None:
        c = _client()
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            side_effect=sp.TimeoutExpired(cmd="docker exec ...", timeout=5.0),
        ):
            res = c.execute_once(DockerExec(
                service="odoo", cmd=["sleep", "999"], timeout_seconds=5,
            ))
        assert res.ok is False
        assert "timeout" in (res.error_message or "").lower()


class TestWaitFor:
    def test_retries_until_match(self) -> None:
        c = _client()
        responses = [
            MagicMock(returncode=1, stdout="", stderr="not ready"),
            MagicMock(returncode=1, stdout="", stderr="starting"),
            MagicMock(returncode=0, stdout="accepting connections\n", stderr=""),
        ]
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            side_effect=responses,
        ), patch(
            "src.agents.environment.setup_flow.exec_client.time.sleep",
            return_value=None,
        ):
            res = c.wait_for(WaitForExec(
                service="postgres", cmd=["pg_isready"],
                expect_stdout_regex="accepting",
                timeout_seconds=30, poll_interval_seconds=0.5,
            ))
        assert res.ok is True
        assert res.attempts == 3

    def test_eventual_timeout_returns_last_error(self) -> None:
        c = _client()
        # Always fails, but deadline expires first. Force time() to jump
        # past the deadline on the second iteration so we don't spin forever.
        times = iter([0.0, 0.0, 999.0, 999.0, 999.0])
        with patch(
            "src.agents.environment.setup_flow.exec_client.subprocess.run",
            return_value=MagicMock(returncode=1, stdout="", stderr="nope"),
        ), patch(
            "src.agents.environment.setup_flow.exec_client.time.sleep",
            return_value=None,
        ), patch(
            "src.agents.environment.setup_flow.exec_client.time.time",
            side_effect=lambda: next(times),
        ):
            res = c.wait_for(WaitForExec(
                service="postgres", cmd=["pg_isready"],
                timeout_seconds=5, poll_interval_seconds=0.1,
            ))
        assert res.ok is False
        assert "timeout" in (res.error_message or "").lower()
