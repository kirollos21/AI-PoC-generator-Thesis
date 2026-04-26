"""
Setup-flow executor: glue between generator + runner.

Given an EnvironmentSpec + CVEEnvIntel for a freshly-booted target, this
class:

- Decides whether a setup flow is needed (avoid wasting an LLM call when
  the intel clearly says the target is already exploitable).
- Generates a validated SetupAction list via `SetupFlowGenerator`.
- Constructs an `HttpClient` pinned to the workflow network and an
  `ExecClient` whitelisted to the compose services.
- Runs the flow and returns the `SetupFlowResult` alongside any captured
  credentials.

The executor is intentionally side-effect-light: it never mutates the
passed-in spec or intel. Callers (the provisioner) can merge credentials
into the eventual `EnvironmentHandle` themselves.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import structlog

from src.agents.environment.setup_flow.exec_client import ExecClient
from src.agents.environment.setup_flow.generator import (
    GeneratorResult,
    SetupFlowGenerator,
)
from src.agents.environment.setup_flow.http_client import HttpClient
from src.agents.environment.setup_flow.models import (
    SetupAction,
    SetupFlowError,
    SetupFlowResult,
)
from src.agents.environment.setup_flow.runner import SetupFlowRunner


logger = structlog.get_logger()


@dataclass
class ExecuteArgs:
    """What the executor needs to run one flow — kept as a dataclass so
    the provisioner's call site stays readable."""

    cve_id: str
    workflow_id: str
    workflow_network: str
    compose_services: list[str]
    primary_service: Optional[str] = None
    primary_port: Optional[int] = None
    intel_json: dict[str, Any] = field(default_factory=dict)
    initial_variables: dict[str, str] = field(default_factory=dict)
    refinement_context: Optional[dict[str, Any]] = None
    # The strategy that produced the spec being set up. Used to bypass the
    # "no_setup_hints" gate for synthesized environments (llm_synth,
    # source_build) that almost always need post-boot initialization even
    # when the intel didn't carry explicit setup_flow hints.
    strategy: Optional[str] = None
    # Safety caps (provisioner passes remaining wallclock budget):
    total_timeout_seconds: float = 600.0
    budget_check: Optional[Callable[[], tuple[bool, Optional[str]]]] = None
    budget_llm_call_cb: Optional[Callable[[], None]] = None


@dataclass
class ExecutionReport:
    """Combined generator + runner output for a single attempt."""

    ran: bool
    skip_reason: Optional[str] = None
    generator_result: Optional[GeneratorResult] = None
    flow_result: Optional[SetupFlowResult] = None
    # Convenience views so the provisioner doesn't have to rummage:
    credentials: dict[str, str] = field(default_factory=dict)
    variables: dict[str, str] = field(default_factory=dict)
    error_message: Optional[str] = None
    # Probe overrides the generator asked the provisioner to merge into
    # ``spec.probe_overrides`` before the readiness probe runs. Populated
    # whenever the generator succeeded (even if the flow later failed or
    # the action list was empty), so a well-timed override isn't lost
    # just because one action misbehaved.
    probe_overrides: dict[str, Any] = field(default_factory=dict)

    @property
    def completed(self) -> bool:
        return bool(self.flow_result and self.flow_result.completed)


class SetupFlowExecutor:
    """Runs one LLM-generated setup flow against a booted environment."""

    def __init__(
        self,
        *,
        generator: Optional[SetupFlowGenerator] = None,
        http_client_factory: Optional[Callable[..., HttpClient]] = None,
        exec_client_factory: Optional[Callable[..., ExecClient]] = None,
    ):
        self.generator = generator or SetupFlowGenerator()
        # Factories let tests inject mocked clients without importing docker.
        self._make_http = http_client_factory or _default_http_factory
        self._make_exec = exec_client_factory or _default_exec_factory
        self.logger = logger.bind(component="setup_flow_executor")

    # -------- Public API --------

    def run(self, args: ExecuteArgs) -> ExecutionReport:
        """Generate and execute a setup flow.

        Never raises — every failure is reflected in the ExecutionReport.
        The provisioner decides whether a failure is terminal for the
        attempt or whether to probe anyway.
        """
        skip_reason = self._should_skip(args)
        if skip_reason is not None:
            self.logger.info(
                "setup_flow_skipped",
                cve_id=args.cve_id, reason=skip_reason,
            )
            return ExecutionReport(ran=False, skip_reason=skip_reason)

        try:
            gen = self.generator.generate(
                cve_id=args.cve_id,
                intel_json=args.intel_json or {},
                compose_services=args.compose_services,
                workflow_id=args.workflow_id,
                primary_service=args.primary_service,
                primary_port=args.primary_port,
                refinement_context=args.refinement_context,
                budget_llm_call_cb=args.budget_llm_call_cb,
            )
        except SetupFlowError as e:
            self.logger.warning(
                "setup_flow_generate_failed",
                cve_id=args.cve_id, error=str(e),
            )
            return ExecutionReport(
                ran=False,
                skip_reason="generation_failed",
                error_message=str(e),
            )

        if not gen.actions:
            return ExecutionReport(
                ran=False,
                skip_reason="empty_action_list",
                generator_result=gen,
                probe_overrides=dict(getattr(gen, "probe_overrides", None) or {}),
            )

        runner = self._build_runner(args)
        flow = runner.run(
            gen.actions,
            initial_variables=args.initial_variables,
        )

        report = ExecutionReport(
            ran=True,
            generator_result=gen,
            flow_result=flow,
            credentials=dict(flow.credentials),
            variables=dict(flow.variables),
            error_message=flow.error_message,
            probe_overrides=dict(getattr(gen, "probe_overrides", None) or {}),
        )
        self.logger.info(
            "setup_flow_completed" if flow.completed else "setup_flow_failed",
            cve_id=args.cve_id,
            steps=len(flow.steps),
            failed_step=flow.failed_step_index,
            duration_s=round(flow.duration_seconds, 2),
        )
        return report

    # -------- Gating --------

    def _should_skip(self, args: ExecuteArgs) -> Optional[str]:
        """Return a reason if we should skip, else None."""
        if not args.compose_services:
            return "no_compose_services"
        if not args.workflow_network:
            return "no_workflow_network"
        # Synthesized strategies (llm_synth, source_build) always run the
        # setup flow: the compose was generated from scratch without any
        # knowledge of what post-boot initialization the app needs, so
        # skipping on the first attempt burns a probe cycle on a likely-
        # uninitialized surface.
        _ALWAYS_RUN = {"llm_synth", "source_build"}
        if args.strategy and args.strategy in _ALWAYS_RUN:
            return None
        # For other strategies: skip when there are no intel hints, no
        # public PoC scaffolds, and no refinement context. Those cases
        # typically deploy a prebuilt image that's already exploitable.
        intel = args.intel_json or {}
        hints = intel.get("setup_flow") or []
        scaffolds = intel.get("public_poc_scaffolds") or []
        if not hints and not scaffolds and not args.refinement_context:
            return "no_setup_hints"
        return None

    # -------- Runner assembly --------

    def _build_runner(self, args: ExecuteArgs) -> SetupFlowRunner:
        http = self._make_http(
            workflow_network=args.workflow_network,
            default_host=args.primary_service,
            default_port=args.primary_port,
        )
        execr = self._make_exec(
            workflow_id=args.workflow_id,
            allowed_services=set(args.compose_services),
        )
        return SetupFlowRunner(
            http_client=http,
            exec_client=execr,
            total_timeout_seconds=args.total_timeout_seconds,
            budget_check=args.budget_check,
        )


# -------- Default factories --------


def _default_http_factory(
    *, workflow_network: str, default_host: Optional[str], default_port: Optional[int]
) -> HttpClient:
    return HttpClient(
        workflow_network=workflow_network,
        default_host=default_host,
        default_port=default_port,
    )


def _default_exec_factory(
    *, workflow_id: str, allowed_services: set[str]
) -> ExecClient:
    return ExecClient(
        workflow_id=workflow_id,
        allowed_services=allowed_services,
    )


# Keep import-time list clean.
__all__ = ["ExecuteArgs", "ExecutionReport", "SetupFlowExecutor"]
