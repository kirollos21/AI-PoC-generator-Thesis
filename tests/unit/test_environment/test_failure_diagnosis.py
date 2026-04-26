"""Unit tests for FailureDiagnoser heuristic path + guess_failure_type.

LLM paths are exercised via integration; here we verify heuristics and
that the diagnoser does not invoke the LLM when the heuristic is decisive.
"""

from unittest.mock import MagicMock

import pytest

from src.agents.environment.diagnoser import FailureDiagnoser
from src.agents.environment.models import (
    AttemptOutcome,
    CVEEnvIntel,
    EnvFailureType,
    EnvironmentSpec,
    PrimaryTarget,
    ProbeResult,
    StrategyName,
)
from src.agents.environment.prompts import guess_failure_type


def _make_spec() -> EnvironmentSpec:
    return EnvironmentSpec(
        cve_id="CVE-X",
        strategy=StrategyName.REGISTRY_IMAGE,
        workflow_id="wf-test",
        workflow_dir="/tmp/wf-test",
        compose_yaml="services: {}\n",
        primary_target=PrimaryTarget(service_name="app", container_port=80),
    )


def _make_outcome(
    *,
    hard_stderr: str = "",
    hard_stdout: str = "",
    container_logs: dict = None,
    probe_result: ProbeResult = None,
) -> AttemptOutcome:
    return AttemptOutcome(
        attempt_id="att-1",
        strategy=StrategyName.REGISTRY_IMAGE,
        spec=_make_spec(),
        hard_stderr=hard_stderr,
        hard_stdout=hard_stdout,
        container_logs=container_logs or {},
        probe_attempted=probe_result is not None,
        probe_result=probe_result,
    )


def _intel() -> CVEEnvIntel:
    return CVEEnvIntel(cve_id="CVE-X")


# ---------- guess_failure_type ----------


def test_guess_image_not_found() -> None:
    assert guess_failure_type("", "manifest unknown for repo", "") == "image_not_found"
    assert guess_failure_type("no such image: foo:bar", "", "") == "image_not_found"


def test_guess_port_not_listening() -> None:
    assert guess_failure_type("", "dial tcp: connection refused", "") == "port_not_listening"


def test_guess_endpoint_404() -> None:
    assert guess_failure_type("", "", "404 not found") == "endpoint_404"


def test_guess_returns_none_for_unknown() -> None:
    assert guess_failure_type("everything is fine", "", "") is None


# ---------- FailureDiagnoser heuristic path ----------


def _stub_llm_client_not_ready():
    """LLM client that reports initialize() == False so we force heuristic path."""
    client = MagicMock()
    client.initialize.return_value = False
    client.config = MagicMock(provider="anthropic", model="test", max_tokens=100, temperature=0.1)
    return client


def test_heuristic_image_not_found_yields_escalate_suggestion() -> None:
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    outcome = _make_outcome(hard_stderr="manifest unknown for repo\n")
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.IMAGE_NOT_FOUND
    assert any("tag" in s.lower() for s in d.suggested_refinements)


def test_heuristic_port_not_listening_via_probe_result() -> None:
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    probe = ProbeResult(passed=False, reachability_ok=False)
    outcome = _make_outcome(probe_result=probe)
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.PORT_NOT_LISTENING


def test_heuristic_endpoint_404_via_probe_result() -> None:
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    probe = ProbeResult(
        passed=False,
        reachability_ok=True,
        surface_ok=False,
        surface_status_code=404,
    )
    outcome = _make_outcome(probe_result=probe)
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.ENDPOINT_404


def test_heuristic_endpoint_5xx_via_probe_result() -> None:
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    probe = ProbeResult(
        passed=False,
        reachability_ok=True,
        surface_ok=False,
        surface_status_code=503,
    )
    outcome = _make_outcome(probe_result=probe)
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.ENDPOINT_5XX


def test_unknown_heuristic_still_returns_diagnosis_no_llm() -> None:
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    outcome = _make_outcome(hard_stderr="something totally weird broke")
    d = diag.diagnose(outcome=outcome, intel=_intel())

    # When heuristic cannot classify and LLM not ready, UNKNOWN is the result
    assert d.failure_type == EnvFailureType.UNKNOWN
    assert d.confidence < 0.5


# ---------- Setup-flow awareness ----------


def _outcome_with_flow_history(
    *, history: list[dict], completed: bool = False,
) -> AttemptOutcome:
    out = _make_outcome(
        probe_result=ProbeResult(
            passed=False, reachability_ok=True, surface_ok=False,
            surface_status_code=404,
        ),
    )
    out.setup_flow_ran = True
    out.setup_flow_completed = completed
    out.setup_flow_flow_history = history
    out.setup_flow_error = history[-1].get("error_message") if history else None
    return out


def test_setup_flow_in_progress_when_converging() -> None:
    """Deeper failed_step_index each round → SETUP_FLOW_IN_PROGRESS;
    diagnoser must NOT recommend escalating strategy."""
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    outcome = _outcome_with_flow_history(history=[
        {"failed_step_kind": "HttpRequest", "failed_step_index": 1,
         "completed": False, "error_message": "step 1 failed"},
        {"failed_step_kind": "HttpRequest", "failed_step_index": 2,
         "completed": False, "error_message": "step 2 failed"},
        {"failed_step_kind": "DockerExec", "failed_step_index": 3,
         "completed": False, "error_message": "step 3 failed"},
    ])
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.SETUP_FLOW_IN_PROGRESS
    assert d.should_escalate_strategy is False


def test_setup_flow_failed_when_stuck_at_same_step() -> None:
    """Same (kind, index) across ≥3 refinements → SETUP_FLOW_FAILED;
    diagnoser recommends escalating to LLM_SYNTH."""
    diag = FailureDiagnoser(llm_client=_stub_llm_client_not_ready())
    outcome = _outcome_with_flow_history(history=[
        {"failed_step_kind": "HttpRequest", "failed_step_index": 2,
         "completed": False, "error_message": "step 2 failed"},
        {"failed_step_kind": "HttpRequest", "failed_step_index": 2,
         "completed": False, "error_message": "step 2 failed"},
        {"failed_step_kind": "HttpRequest", "failed_step_index": 2,
         "completed": False, "error_message": "step 2 failed"},
    ])
    d = diag.diagnose(outcome=outcome, intel=_intel())

    assert d.failure_type == EnvFailureType.SETUP_FLOW_FAILED
    assert d.should_escalate_strategy is True
    assert d.next_strategy == StrategyName.LLM_SYNTH
