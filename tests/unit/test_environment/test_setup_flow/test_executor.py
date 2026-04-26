"""Tests for setup_flow.executor — generator + runner glue.

The executor takes intel + compose topology, asks the generator for
actions, and runs them through SetupFlowRunner. These tests mock both
collaborators so nothing hits the LLM or Docker.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.agents.environment.setup_flow.executor import (
    ExecuteArgs,
    ExecutionReport,
    SetupFlowExecutor,
)
from src.agents.environment.setup_flow.generator import GeneratorResult
from src.agents.environment.setup_flow.models import (
    HttpRequest,
    SetupFlowError,
    SetupFlowResult,
    StepOutcome,
    StepStatus,
)


def _mock_generator(
    actions: list | None = None,
    *,
    error: Exception | None = None,
    notes: str = "",
) -> MagicMock:
    gen = MagicMock()
    if error is not None:
        gen.generate = MagicMock(side_effect=error)
    else:
        gen.generate = MagicMock(return_value=GeneratorResult(
            actions=list(actions or []),
            notes=notes,
        ))
    return gen


def _mock_http_factory() -> MagicMock:
    return MagicMock(return_value=MagicMock(name="HttpClient"))


def _mock_exec_factory() -> MagicMock:
    return MagicMock(return_value=MagicMock(name="ExecClient"))


def _args(**overrides) -> ExecuteArgs:
    base = dict(
        cve_id="CVE-2024-0001",
        workflow_id="wf-1",
        workflow_network="poc-wf-wf-1",
        compose_services=["odoo", "postgres"],
        primary_service="odoo",
        primary_port=8069,
        intel_json={"setup_flow": ["create db", "install module"]},
    )
    base.update(overrides)
    return ExecuteArgs(**base)


class TestGating:
    def test_skips_without_setup_hints_or_refinement(self) -> None:
        gen = _mock_generator([])
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        args = _args(intel_json={})  # no setup_flow, no scaffolds
        report = exe.run(args)
        assert report.ran is False
        assert report.skip_reason == "no_setup_hints"
        gen.generate.assert_not_called()

    def test_skips_without_compose_services(self) -> None:
        gen = _mock_generator([])
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args(compose_services=[]))
        assert report.skip_reason == "no_compose_services"
        gen.generate.assert_not_called()

    def test_skips_without_network(self) -> None:
        gen = _mock_generator([])
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args(workflow_network=""))
        assert report.skip_reason == "no_workflow_network"

    def test_runs_when_refinement_context_present(self) -> None:
        gen = _mock_generator([HttpRequest(path="/")])
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        args = _args(
            intel_json={},  # no hints
            refinement_context={"failed_step_index": 0},
        )
        # With refinement context present, we do attempt generation even
        # if there are no hints.
        # Generator is mocked so we just check it was called.
        exe.run(args)
        gen.generate.assert_called_once()

    def test_runs_when_scaffolds_present(self) -> None:
        gen = _mock_generator([HttpRequest(path="/")])
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        args = _args(intel_json={
            "setup_flow": [],
            "public_poc_scaffolds": [{"source_url": "https://example/x"}],
        })
        exe.run(args)
        gen.generate.assert_called_once()


class TestGenerationFailure:
    def test_generator_error_becomes_report(self) -> None:
        gen = _mock_generator(error=SetupFlowError("LLM unavailable"))
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args())
        assert report.ran is False
        assert report.skip_reason == "generation_failed"
        assert "LLM unavailable" in (report.error_message or "")

    def test_empty_action_list_does_not_start_runner(self) -> None:
        gen = _mock_generator([])
        http_factory = _mock_http_factory()
        exec_factory = _mock_exec_factory()
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=http_factory,
            exec_client_factory=exec_factory,
        )
        report = exe.run(_args())
        assert report.ran is False
        assert report.skip_reason == "empty_action_list"
        http_factory.assert_not_called()
        exec_factory.assert_not_called()


class TestExecutionPath:
    def test_runs_actions_and_returns_credentials(self, monkeypatch) -> None:
        gen = _mock_generator([HttpRequest(path="/setup")])

        # Patch the runner the executor imports so we don't touch real clients.
        from src.agents.environment.setup_flow import executor as exe_mod

        fake_result = SetupFlowResult(
            completed=True,
            steps=[StepOutcome(index=0, kind="HttpRequest",
                               status=StepStatus.SUCCESS)],
            credentials={"admin": "rootpw"},
            variables={"sid": "abc"},
        )
        fake_runner = MagicMock()
        fake_runner.run = MagicMock(return_value=fake_result)
        monkeypatch.setattr(
            exe_mod, "SetupFlowRunner", MagicMock(return_value=fake_runner),
        )

        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args())

        assert report.ran is True
        assert report.completed is True
        assert report.credentials == {"admin": "rootpw"}
        assert report.variables == {"sid": "abc"}
        assert report.error_message is None

    def test_failed_flow_reports_error_message(self, monkeypatch) -> None:
        gen = _mock_generator([HttpRequest(path="/setup")])
        from src.agents.environment.setup_flow import executor as exe_mod

        failed_result = SetupFlowResult(
            completed=False,
            steps=[StepOutcome(index=0, kind="HttpRequest",
                               status=StepStatus.FAILED,
                               error_message="500 ISE")],
            error_message="step 0 failed: 500 ISE",
            failed_step_index=0,
        )
        fake_runner = MagicMock()
        fake_runner.run = MagicMock(return_value=failed_result)
        monkeypatch.setattr(
            exe_mod, "SetupFlowRunner", MagicMock(return_value=fake_runner),
        )

        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args())
        assert report.ran is True
        assert report.completed is False
        assert "500 ISE" in (report.error_message or "")

    def test_runner_receives_initial_variables_and_timeout(self, monkeypatch) -> None:
        gen = _mock_generator([HttpRequest(path="/")])
        from src.agents.environment.setup_flow import executor as exe_mod

        fake_result = SetupFlowResult(completed=True)
        fake_runner = MagicMock()
        fake_runner.run = MagicMock(return_value=fake_result)
        runner_ctor = MagicMock(return_value=fake_runner)
        monkeypatch.setattr(exe_mod, "SetupFlowRunner", runner_ctor)

        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        args = _args(
            total_timeout_seconds=42.0,
            initial_variables={"db_name": "prod"},
        )
        exe.run(args)

        # Runner constructor got our timeout.
        ctor_kwargs = runner_ctor.call_args.kwargs
        assert ctor_kwargs["total_timeout_seconds"] == 42.0

        # Runner.run got the initial variables.
        run_kwargs = fake_runner.run.call_args.kwargs
        assert run_kwargs["initial_variables"] == {"db_name": "prod"}


class TestFactoryWiring:
    def test_http_and_exec_factories_invoked_with_right_args(
        self, monkeypatch
    ) -> None:
        gen = _mock_generator([HttpRequest(path="/")])
        from src.agents.environment.setup_flow import executor as exe_mod

        fake_runner = MagicMock()
        fake_runner.run = MagicMock(return_value=SetupFlowResult(completed=True))
        monkeypatch.setattr(
            exe_mod, "SetupFlowRunner", MagicMock(return_value=fake_runner),
        )

        http_factory = _mock_http_factory()
        exec_factory = _mock_exec_factory()
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=http_factory,
            exec_client_factory=exec_factory,
        )
        exe.run(_args())

        http_kwargs = http_factory.call_args.kwargs
        assert http_kwargs["workflow_network"] == "poc-wf-wf-1"
        assert http_kwargs["default_host"] == "odoo"
        assert http_kwargs["default_port"] == 8069

        exec_kwargs = exec_factory.call_args.kwargs
        assert exec_kwargs["workflow_id"] == "wf-1"
        assert exec_kwargs["allowed_services"] == {"odoo", "postgres"}


class TestProbeOverridesSurface:
    def _gen_with_overrides(
        self, overrides: dict, *, actions: list | None = None
    ) -> MagicMock:
        gen = MagicMock()
        gen.generate = MagicMock(return_value=GeneratorResult(
            actions=list(actions or []),
            notes="",
            probe_overrides=dict(overrides),
        ))
        return gen

    def test_overrides_surface_when_flow_runs(self, monkeypatch) -> None:
        gen = self._gen_with_overrides(
            {"version_check_url": "/post", "version_check_pattern": "Odoo 16"},
            actions=[HttpRequest(path="/")],
        )
        from src.agents.environment.setup_flow import executor as exe_mod
        fake_runner = MagicMock()
        fake_runner.run = MagicMock(return_value=SetupFlowResult(completed=True))
        monkeypatch.setattr(
            exe_mod, "SetupFlowRunner", MagicMock(return_value=fake_runner),
        )

        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args())

        assert report.ran is True
        assert report.probe_overrides == {
            "version_check_url": "/post",
            "version_check_pattern": "Odoo 16",
        }

    def test_overrides_surface_even_on_empty_action_list(self) -> None:
        gen = self._gen_with_overrides(
            {"surface_check_url": "/admin"}, actions=[],
        )
        exe = SetupFlowExecutor(
            generator=gen,
            http_client_factory=_mock_http_factory(),
            exec_client_factory=_mock_exec_factory(),
        )
        report = exe.run(_args())

        assert report.ran is False
        assert report.skip_reason == "empty_action_list"
        assert report.probe_overrides == {"surface_check_url": "/admin"}
