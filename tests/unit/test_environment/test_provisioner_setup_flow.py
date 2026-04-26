"""Tests for the provisioner's setup_flow integration.

Verifies the hook fires between containers-up and probe, its outputs
propagate into AttemptOutcome + EnvironmentHandle, and a disabled or
misbehaving executor never crashes the provisioning attempt.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.agents.environment.compose_runtime import ComposeRunResult
from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    PrimaryTarget,
    ProbeResult,
    ProvisionBudget,
    ProvisionStatus,
    StrategyName,
)
from src.agents.environment.provisioner import Provisioner
from src.agents.environment.setup_flow import (
    ExecutionReport,
    GeneratorResult,
    SetupFlowResult,
    StepOutcome,
    StepStatus,
)


COMPOSE_YAML = """\
services:
  odoo:
    image: odoo:16
  postgres:
    image: postgres:15
"""


class _StubStrategy:
    def __init__(self, name: StrategyName, spec_builder):
        self.name = name
        self._spec_builder = spec_builder

    def build(self, intel, ctx):
        return self._spec_builder(intel, ctx)


def _make_spec(cve_id: str, workflow_id: str, tmp_path) -> EnvironmentSpec:
    return EnvironmentSpec(
        cve_id=cve_id,
        strategy=StrategyName.VULHUB,
        workflow_id=workflow_id,
        workflow_dir=str(tmp_path),
        compose_yaml=COMPOSE_YAML,
        primary_target=PrimaryTarget(
            service_name="odoo", container_port=8069, protocol="http"
        ),
        source_description="vulhub/odoo-16",
    )


def _good_compose_result() -> ComposeRunResult:
    return ComposeRunResult(
        success=True,
        duration_seconds=1.0,
        stdout="",
        stderr="",
        exit_code=0,
        container_names=["odoo", "postgres"],
        container_ids=["id-odoo", "id-postgres"],
        container_exit_codes={},
        container_logs={"odoo": "ok", "postgres": "ok"},
        primary_host_port=18069,
    )


def _build_provisioner(
    *,
    intel: CVEEnvIntel,
    spec_builder,
    setup_flow_executor,
    probe_result: ProbeResult,
    compose_result: ComposeRunResult | None = None,
) -> Provisioner:
    intel_gatherer = MagicMock()
    intel_gatherer.gather.return_value = intel

    compose_runtime = MagicMock()
    compose_runtime.ensure_network.return_value = None
    compose_runtime.compose_up.return_value = compose_result or _good_compose_result()

    probe_runner = MagicMock()
    probe_runner.run.return_value = probe_result

    p = Provisioner(
        intel_gatherer=intel_gatherer,
        compose_runtime=compose_runtime,
        probe_runner=probe_runner,
        diagnoser=MagicMock(),
        setup_flow_executor=setup_flow_executor,
    )

    strategies = {
        StrategyName.VULHUB: _StubStrategy(StrategyName.VULHUB, spec_builder),
    }
    p._strategies = strategies  # type: ignore[assignment]
    # Force strategy order to exactly the keys we registered.
    p._resolve_strategy_order = lambda intel: list(strategies.keys())  # type: ignore
    return p


def _budget() -> ProvisionBudget:
    return ProvisionBudget(
        max_wallclock_seconds=60,
        max_attempts=2,
        max_llm_calls=10,
        plateau_window=2,
        min_progress_improvement=0.1,
    )


def _good_probe() -> ProbeResult:
    return ProbeResult(
        passed=True, reachability_ok=True, version_ok=True,
        surface_ok=True, config_ok=True,
    )


def _success_report() -> ExecutionReport:
    flow = SetupFlowResult(
        completed=True,
        steps=[
            StepOutcome(index=0, kind="HttpRequest", status=StepStatus.SUCCESS,
                        label="create-db"),
        ],
        credentials={"admin": "adminpw"},
        variables={"session_id": "sid-123"},
    )
    return ExecutionReport(
        ran=True,
        generator_result=GeneratorResult(actions=[], notes="llm notes"),
        flow_result=flow,
        credentials={"admin": "adminpw"},
        variables={"session_id": "sid-123"},
    )


class TestHookFires:
    def test_executor_invoked_with_correct_args(self, tmp_path) -> None:
        cve_id = "CVE-SF-1"
        wf_id = "wf-sf-1"
        intel = CVEEnvIntel(cve_id=cve_id)
        executor = MagicMock()
        executor.run.return_value = _success_report()

        p = _build_provisioner(
            intel=intel,
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        assert handle.status == ProvisionStatus.READY
        executor.run.assert_called_once()
        args = executor.run.call_args.args[0]
        assert args.cve_id == cve_id
        assert args.workflow_id == wf_id
        assert args.workflow_network.endswith(wf_id)
        assert set(args.compose_services) == {"odoo", "postgres"}
        assert args.primary_service == "odoo"
        assert args.primary_port == 8069
        assert args.intel_json.get("cve_id") == cve_id
        # Budget callbacks wired up.
        assert callable(args.budget_check)
        assert callable(args.budget_llm_call_cb)
        # Non-zero timeout, respecting configured cap.
        assert args.total_timeout_seconds > 0


class TestOutcomePropagation:
    def test_success_fields_populate_outcome_and_handle(self, tmp_path) -> None:
        cve_id = "CVE-SF-2"
        wf_id = "wf-sf-2"
        executor = MagicMock()
        executor.run.return_value = _success_report()

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        assert handle.status == ProvisionStatus.READY
        # Credentials from setup_flow propagate into the handle.
        assert handle.credentials == {"admin": "adminpw"}

        # Serialized attempt in diagnostics has the setup_flow annotations.
        assert handle.attempt_history, "expected at least one attempt recorded"
        last = handle.attempt_history[-1]
        assert last["setup_flow_ran"] is True
        assert last["setup_flow_completed"] is True
        assert last["setup_flow_skip_reason"] is None
        assert last["setup_flow_error"] is None
        assert last["setup_flow_steps"] == [{
            "index": 0,
            "kind": "HttpRequest",
            "status": "success",
            "error_message": None,
            "label": "create-db",
        }]

    def test_failed_flow_does_not_abort_attempt(self, tmp_path) -> None:
        cve_id = "CVE-SF-3"
        wf_id = "wf-sf-3"
        failed = ExecutionReport(
            ran=True,
            generator_result=GeneratorResult(actions=[], notes=""),
            flow_result=SetupFlowResult(
                completed=False,
                steps=[StepOutcome(
                    index=0, kind="HttpRequest",
                    status=StepStatus.FAILED, error_message="500",
                )],
                error_message="step 0 failed: 500",
                failed_step_index=0,
            ),
            error_message="step 0 failed: 500",
        )
        executor = MagicMock()
        executor.run.return_value = failed

        # Probe still passes — setup_flow failure must not short-circuit.
        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        # Probe ran and passed → READY even though setup_flow didn't complete.
        assert handle.status == ProvisionStatus.READY
        last = handle.attempt_history[-1]
        assert last["setup_flow_ran"] is True
        assert last["setup_flow_completed"] is False
        assert "500" in (last["setup_flow_error"] or "")

    def test_executor_exception_recorded_and_probe_still_runs(
        self, tmp_path,
    ) -> None:
        cve_id = "CVE-SF-4"
        wf_id = "wf-sf-4"
        executor = MagicMock()
        executor.run.side_effect = RuntimeError("boom")

        probe_runner_result = _good_probe()
        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=probe_runner_result,
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        # Probe still ran and passed → provision succeeded.
        assert handle.status == ProvisionStatus.READY
        last = handle.attempt_history[-1]
        assert last["setup_flow_ran"] is False
        assert last["setup_flow_skip_reason"] is not None
        assert "executor_exception" in last["setup_flow_skip_reason"]
        assert "RuntimeError" in last["setup_flow_skip_reason"]


class TestDisabled:
    def test_disabled_flag_skips_executor(self, tmp_path) -> None:
        cve_id = "CVE-SF-5"
        wf_id = "wf-sf-5"
        executor = MagicMock()
        executor.run.return_value = _success_report()

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )
        # Disable on the live env_settings instance.
        p.env_settings.enable_setup_flow = False

        try:
            with patch("src.agents.environment.provisioner.app_settings") as s:
                s.base_dir = tmp_path
                s.env_provisioning = p.env_settings
                handle = p.provision(
                    cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
                )
        finally:
            p.env_settings.enable_setup_flow = True

        executor.run.assert_not_called()
        assert handle.status == ProvisionStatus.READY
        # Credentials stay empty when the flow didn't run.
        assert handle.credentials == {}


class TestGating:
    def test_skipped_when_compose_up_fails(self, tmp_path) -> None:
        cve_id = "CVE-SF-6"
        wf_id = "wf-sf-6"
        executor = MagicMock()
        executor.run.return_value = _success_report()

        failed_compose = ComposeRunResult(
            success=False,
            duration_seconds=1.0,
            stdout="",
            stderr="boom",
            exit_code=1,
            container_names=[],
            container_ids=[],
            container_exit_codes={},
            container_logs={},
        )

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
            compose_result=failed_compose,
        )
        # Diagnoser must return a usable diagnosis so the loop exits cleanly.
        diagnosis = MagicMock()
        diagnosis.failure_type.value = "hard_failure"
        diagnosis.should_escalate_strategy = True
        diagnosis.next_strategy = None
        diagnosis.error_summary = "compose up failed"
        diagnosis.root_cause_hypothesis = ""
        diagnosis.suggested_refinements = []
        p.diagnoser.diagnose.return_value = diagnosis

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        # Containers never came up → setup_flow must not fire.
        executor.run.assert_not_called()


def _failing_report(
    index: int, kind: str = "HttpRequest", *, http_status: int | None = None,
) -> ExecutionReport:
    """Build an incomplete ExecutionReport stuck at the given step index."""
    steps = [
        StepOutcome(index=i, kind=kind, status=StepStatus.SUCCESS)
        for i in range(index)
    ] + [
        StepOutcome(
            index=index, kind=kind, status=StepStatus.FAILED,
            error_message=f"step {index} failed",
            http_status_code=http_status,
        )
    ]
    return ExecutionReport(
        ran=True,
        generator_result=GeneratorResult(actions=[], notes=""),
        flow_result=SetupFlowResult(
            completed=False,
            steps=steps,
            failed_step_index=index,
            error_message=f"step {index} failed",
        ),
        error_message=f"step {index} failed",
    )


class TestRefinementLoop:
    def test_refinement_converges(self, tmp_path) -> None:
        """Inner loop: incomplete → incomplete → complete.

        Executor called 3×; the final outcome records 2 refinements and
        completed=True, plus three entries in the flow history.
        """
        cve_id = "CVE-SF-R1"
        wf_id = "wf-sf-r1"
        executor = MagicMock()
        executor.run.side_effect = [
            _failing_report(0),
            _failing_report(1),
            _success_report(),
        ]

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        assert handle.status == ProvisionStatus.READY
        assert executor.run.call_count == 3
        # Refinement calls carry refinement_context.
        for call in executor.run.call_args_list[1:]:
            args = call.args[0]
            assert args.refinement_context is not None
            assert "failed_step_index" in args.refinement_context
        last = handle.attempt_history[-1]
        assert last["setup_flow_refinements"] == 2
        assert last["setup_flow_completed"] is True
        assert len(last["setup_flow_flow_history"]) == 3

    def test_refinement_plateau_exit(self, tmp_path) -> None:
        """Three consecutive rounds stuck at the same step → loop exits
        before hitting the hard cap; probe still runs."""
        cve_id = "CVE-SF-R2"
        wf_id = "wf-sf-r2"
        executor = MagicMock()
        # 3 identical failures (index 2, HttpRequest) → plateau window = 3.
        executor.run.side_effect = [
            _failing_report(2),
            _failing_report(2),
            _failing_report(2),
            # Would-be 4th call should never fire.
            _failing_report(2),
        ]

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )
        p.env_settings.setup_flow_max_refinements = 10
        p.env_settings.setup_flow_plateau_window = 3

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        # Probe still ran.
        assert p.probe_runner.run.called
        assert executor.run.call_count == 3
        last = handle.attempt_history[-1]
        assert len(last["setup_flow_flow_history"]) == 3
        # Plateau: all three rounds failed at index 2 on HttpRequest.
        for entry in last["setup_flow_flow_history"]:
            assert entry["failed_step_index"] == 2
            assert entry["failed_step_kind"] == "HttpRequest"

    def test_refinement_hard_cap(self, tmp_path) -> None:
        """Deeper step each round → no plateau; loop stops at the
        configured refinement cap and probe still runs."""
        cve_id = "CVE-SF-R3"
        wf_id = "wf-sf-r3"
        executor = MagicMock()
        # Each round reaches a deeper step: 0, 1, 2, 3 — strictly
        # increasing. With max_refinements=2, we expect 1 initial + 2
        # refinements = 3 calls total, and the 4th is never made.
        executor.run.side_effect = [
            _failing_report(0),
            _failing_report(1),
            _failing_report(2),
            _failing_report(3),
        ]

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )
        p.env_settings.setup_flow_max_refinements = 2
        p.env_settings.setup_flow_plateau_window = 5  # never plateau

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            handle = p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        assert executor.run.call_count == 3
        last = handle.attempt_history[-1]
        assert last["setup_flow_refinements"] == 2
        # Indices increase across the history → was converging.
        indices = [
            r["failed_step_index"] for r in last["setup_flow_flow_history"]
        ]
        assert indices == [0, 1, 2]

    def test_plateau_does_not_trigger_when_status_changes(self, tmp_path) -> None:
        """Same step index but different HTTP status across rounds means
        the LLM is making progress (e.g. 404 → 415 → 401) — the plateau
        detector must not cut the loop short."""
        cve_id = "CVE-SF-R5"
        wf_id = "wf-sf-r5"
        executor = MagicMock()
        # Three rounds at index=2 but the response status keeps changing.
        # Plateau window is 3 — pre-fix this would terminate; with the
        # status-aware check the loop should keep refining and hit
        # max_refinements instead.
        executor.run.side_effect = [
            _failing_report(2, http_status=404),
            _failing_report(2, http_status=415),
            _failing_report(2, http_status=401),
            _failing_report(2, http_status=401),
        ]

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )
        p.env_settings.setup_flow_max_refinements = 3
        p.env_settings.setup_flow_plateau_window = 3

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            p.provision(cve_id=cve_id, workflow_id=wf_id, budget=_budget())

        # 4 rounds (1 initial + 3 refinements) — the plateau detector
        # would have cut at 3 if it didn't account for status_code.
        assert executor.run.call_count == 4

    def test_probe_overrides_merged_into_spec(self, tmp_path) -> None:
        """When the report carries probe_overrides, they must be merged
        onto spec.probe_overrides before the probe runs."""
        cve_id = "CVE-SF-R4"
        wf_id = "wf-sf-r4"
        success = _success_report()
        success.probe_overrides = {
            "version_check_url": "/setup/confirm",
            "version_check_pattern": "Odoo 16",
        }
        executor = MagicMock()
        executor.run.return_value = success

        p = _build_provisioner(
            intel=CVEEnvIntel(cve_id=cve_id),
            spec_builder=lambda intel, ctx: _make_spec(cve_id, wf_id, tmp_path),
            setup_flow_executor=executor,
            probe_result=_good_probe(),
        )

        with patch("src.agents.environment.provisioner.app_settings") as s:
            s.base_dir = tmp_path
            s.env_provisioning = p.env_settings
            p.provision(
                cve_id=cve_id, workflow_id=wf_id, budget=_budget(),
            )

        # probe_runner.run was called with a spec that now carries the
        # setup-flow overrides.
        probe_call = p.probe_runner.run.call_args
        spec_used = probe_call.kwargs.get("spec") or probe_call.args[0]
        assert spec_used.probe_overrides.get("version_check_url") == "/setup/confirm"
        assert spec_used.probe_overrides.get("version_check_pattern") == "Odoo 16"
