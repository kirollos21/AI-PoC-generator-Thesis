"""
Provisioner — the closed-loop repair engine.

Mirrors `IterativeExploitGenerator.generate_with_feedback()` but for
environments. Given a CVE and intel, tries strategies in order, probes
each result, and on failure either refines the current strategy or
escalates to the next one, within a budget.
"""

import time
import uuid
from pathlib import Path
from typing import Optional

import structlog

from src.agents.environment.compose_runtime import ComposeRuntime, ComposeRunResult
from src.agents.environment.diagnoser import FailureDiagnoser
from src.agents.environment.intel import IntelGatherer
from src.agents.environment.models import (
    AttemptOutcome,
    CVEEnvIntel,
    EnvFailureDiagnosis,
    EnvFailureType,
    EnvironmentHandle,
    EnvironmentSpec,
    ProbeResult,
    ProvisionBudget,
    ProvisionStatus,
    StrategyName,
)
from src.agents.environment.probe import ProbeRunner
from src.agents.environment.setup_flow import (
    ExecuteArgs as SetupFlowExecuteArgs,
    SetupFlowExecutor,
)
from src.agents.environment.strategies import (
    LLMSynthStrategy,
    OverrideStrategy,
    PoCImportStrategy,
    RegistryImageStrategy,
    SourceBuildStrategy,
    VulhubStrategy,
)
from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.topology import workflow_network_name
from src.agents.environment.vulhub_index import VulhubIndex
from src.config.settings import settings as app_settings

logger = structlog.get_logger()


class Provisioner:
    """Closed-loop environment provisioner."""

    def __init__(
        self,
        *,
        intel_gatherer: Optional[IntelGatherer] = None,
        vulhub_index: Optional[VulhubIndex] = None,
        compose_runtime: Optional[ComposeRuntime] = None,
        probe_runner: Optional[ProbeRunner] = None,
        diagnoser: Optional[FailureDiagnoser] = None,
        setup_flow_executor: Optional[SetupFlowExecutor] = None,
        project_root: Optional[Path] = None,
    ):
        env_settings = app_settings.env_provisioning
        self.env_settings = env_settings

        root = project_root or app_settings.base_dir
        vulhub_root = root / env_settings.vulhub_root

        self.intel_gatherer = intel_gatherer or IntelGatherer()
        self.vulhub_index = vulhub_index or VulhubIndex(
            vulhub_root=vulhub_root,
            index_file=env_settings.vulhub_index_file,
        )
        self.compose_runtime = compose_runtime or ComposeRuntime()
        self.probe_runner = probe_runner or ProbeRunner()
        self.diagnoser = diagnoser or FailureDiagnoser()
        self.setup_flow_executor = setup_flow_executor or SetupFlowExecutor()

        # Build strategy registry lazily-by-name so the provisioner can
        # escalate or revisit a strategy by looking it up.
        self._strategies: dict[StrategyName, Strategy] = {
            StrategyName.OVERRIDE: OverrideStrategy(),
            StrategyName.VULHUB: VulhubStrategy(self.vulhub_index),
            StrategyName.POC_IMPORT: PoCImportStrategy(),
            StrategyName.REGISTRY_IMAGE: RegistryImageStrategy(),
            StrategyName.SOURCE_BUILD: SourceBuildStrategy(),
            StrategyName.LLM_SYNTH: LLMSynthStrategy(),
        }

        self.logger = logger.bind(component="provisioner")

    # ============ Public API ============

    def provision(
        self,
        *,
        cve_id: str,
        workflow_id: str,
        nvd_data: Optional[dict] = None,
        analysis: Optional[dict] = None,
        scraping: Optional[dict] = None,
        budget: Optional[ProvisionBudget] = None,
        progress_cb=None,
    ) -> EnvironmentHandle:
        """
        Provision an environment for the given CVE.

        Returns an EnvironmentHandle with status READY on success or
        FAILED/BUDGET_EXHAUSTED on failure, always with diagnostics.
        """
        budget = budget or self._build_budget()
        started_at = budget.started_at
        _emit = progress_cb or (lambda *a, **kw: None)

        self.logger.info(
            "provisioning_started",
            cve_id=cve_id,
            workflow_id=workflow_id,
            max_wallclock=budget.max_wallclock_seconds,
            max_attempts=budget.max_attempts,
            max_llm_calls=budget.max_llm_calls,
        )

        # Workflow dir holds all strategy attempts' compose files.
        workflow_dir = app_settings.base_dir / "outputs" / "env" / f"{workflow_id}"
        workflow_dir.mkdir(parents=True, exist_ok=True)

        labels = {
            self.env_settings.label_workflow: workflow_id,
            self.env_settings.label_cve: cve_id,
        }
        network = workflow_network_name(
            workflow_id, prefix=self.env_settings.workflow_network_prefix
        )
        self.compose_runtime.ensure_network(network, labels=labels)

        # 1. Gather intel (counts 1 LLM call if LLM available).
        _emit("Gathering CVE environment intel...", "info")

        def _tick_llm():
            budget.record_llm_call()

        intel = self.intel_gatherer.gather(
            cve_id=cve_id,
            nvd_data=nvd_data,
            analysis=analysis,
            scraping=scraping,
            budget_llm_call_cb=_tick_llm,
        )

        # 2. Strategy order
        strategy_order = self._resolve_strategy_order(intel)
        strategy_names = [s.value for s in strategy_order]
        _emit(f"Strategy order: {' → '.join(strategy_names)}", "info")

        history: list[AttemptOutcome] = []
        skipped_strategies: list[dict] = []  # strategies that produced no spec; each {strategy, reason}
        last_diagnosis: Optional[EnvFailureDiagnosis] = None
        current_strategy_idx = 0

        while True:
            allowed, reason = budget.can_attempt()
            if not allowed:
                self.logger.warning("provisioning_budget_exhausted", reason=reason)
                return self._failure_handle(
                    cve_id=cve_id,
                    workflow_id=workflow_id,
                    network=network,
                    budget=budget,
                    history=history,
                    skipped_strategies=skipped_strategies,
                    last_diagnosis=last_diagnosis,
                    status=ProvisionStatus.BUDGET_EXHAUSTED,
                    budget_reason=reason,
                )

            if budget.detect_plateau():
                self.logger.info("provisioning_plateau_detected", attempts=budget.attempts_made)
                # On plateau: escalate to next strategy if available.
                if current_strategy_idx + 1 < len(strategy_order):
                    current_strategy_idx += 1
                    self.logger.info(
                        "plateau_escalating_strategy",
                        next=strategy_order[current_strategy_idx].value,
                    )
                    # Reset progress scores so plateau re-arms
                    budget.progress_scores = []
                else:
                    return self._failure_handle(
                        cve_id=cve_id,
                        workflow_id=workflow_id,
                        network=network,
                        budget=budget,
                        history=history,
                        skipped_strategies=skipped_strategies,
                        last_diagnosis=last_diagnosis,
                        status=ProvisionStatus.FAILED,
                        budget_reason="plateau with no strategies remaining",
                    )

            if current_strategy_idx >= len(strategy_order):
                return self._failure_handle(
                    cve_id=cve_id,
                    workflow_id=workflow_id,
                    network=network,
                    budget=budget,
                    history=history,
                    skipped_strategies=skipped_strategies,
                    last_diagnosis=last_diagnosis,
                    status=ProvisionStatus.FAILED,
                    budget_reason="strategy portfolio exhausted",
                )

            strategy_name = strategy_order[current_strategy_idx]
            strategy = self._strategies.get(strategy_name)
            if not strategy:
                current_strategy_idx += 1
                continue

            attempt_num = budget.attempts_made + 1
            _emit(
                f"[Attempt {attempt_num}] Trying strategy: {strategy_name.value}",
                "info",
            )

            # Build (or refine) spec
            previous_spec = history[-1].spec if history else None
            previous_logs = history[-1].container_logs if history else {}

            failed_inventory = _build_failed_artifact_inventory(history)
            prior_examples = _collect_prior_examples(history)

            ctx = StrategyContext(
                cve_id=cve_id,
                workflow_id=workflow_id,
                workflow_dir=workflow_dir,
                network_prefix=self.env_settings.workflow_network_prefix,
                inject_host_docker_internal=self.env_settings.inject_host_docker_internal,
                labels=labels,
                override_compose_path=self.env_settings.override_compose_path,
                previous_spec=previous_spec if previous_spec and previous_spec.strategy == strategy_name else None,
                previous_diagnosis=last_diagnosis if last_diagnosis and last_diagnosis.failure_type != EnvFailureType.UNKNOWN else None,
                previous_logs=previous_logs,
                budget_llm_call_cb=_tick_llm,
                failed_artifact_inventory=failed_inventory,
                prior_examples=prior_examples,
            )

            skip_reason: Optional[str] = None
            try:
                spec = strategy.build(intel, ctx)
            except Exception as e:
                self.logger.warning(
                    "strategy_build_failed",
                    strategy=strategy_name.value,
                    error=str(e),
                )
                spec = None
                skip_reason = f"exception: {type(e).__name__}: {str(e)[:200]}"

            if spec is None:
                if skip_reason is None:
                    skip_reason = "build_returned_none"
                skipped_strategies.append({
                    "strategy": strategy_name.value,
                    "reason": skip_reason,
                })
                self.logger.info(
                    "strategy_skipped",
                    strategy=strategy_name.value,
                    cve_id=cve_id,
                    reason=skip_reason,
                )
                _emit(
                    f"Strategy {strategy_name.value} skipped: {skip_reason}",
                    "warning",
                )
                current_strategy_idx += 1
                continue

            # 3. Compose up + probe
            outcome = self._execute_attempt(
                spec=spec,
                intel=intel,
                network=network,
                budget=budget,
                prior_attempts=history,
                progress_cb=progress_cb,
            )
            history.append(outcome)

            if outcome.probe_success:
                budget.record_attempt(outcome.progress_score)
                self.logger.info(
                    "provisioning_succeeded",
                    cve_id=cve_id,
                    strategy=strategy_name.value,
                    attempt=budget.attempts_made,
                    wallclock=round(budget.wallclock_elapsed(), 1),
                )
                _emit(
                    f"Environment ready via {strategy_name.value} "
                    f"(took {round(budget.wallclock_elapsed(), 0):.0f}s)",
                    "success",
                )
                self._maybe_commit_artifact_cache(spec=spec, labels=labels)
                return self._success_handle(
                    cve_id=cve_id,
                    workflow_id=workflow_id,
                    network=network,
                    spec=spec,
                    outcome=outcome,
                    budget=budget,
                    history=history,
                    skipped_strategies=skipped_strategies,
                )

            # 4. Diagnose and decide next step
            diagnosis = self.diagnoser.diagnose(
                outcome=outcome,
                intel=intel,
                prior_attempts=history[:-1],
                budget_llm_call_cb=_tick_llm,
                do_not_propose_images=[
                    item["image"] for item in failed_inventory if item.get("image")
                ],
            )
            last_diagnosis = diagnosis

            # setup_flow_in_progress means the flow was converging but hit the
            # inner refinement cap — it carries accumulated history and needs more
            # outer attempts. Track it against a separate continuation budget so
            # it doesn't burn slots meant for fresh strategy attempts.
            if diagnosis.failure_type == EnvFailureType.SETUP_FLOW_IN_PROGRESS:
                budget.record_setup_flow_continuation(outcome.progress_score)
            else:
                budget.record_attempt(outcome.progress_score)

            self.logger.info(
                "attempt_failed",
                cve_id=cve_id,
                strategy=strategy_name.value,
                attempt=budget.attempts_made,
                failure_type=diagnosis.failure_type.value,
                escalate=diagnosis.should_escalate_strategy,
            )
            _emit(
                f"Attempt failed ({diagnosis.failure_type.value})"
                + (f": {diagnosis.error_summary[:120]}" if diagnosis.error_summary else ""),
                "warning",
            )

            # Tear down the failed compose so we don't leak containers.
            try:
                self.compose_runtime.compose_down(spec)
            except Exception:
                pass

            # Escalation: jump to the diagnosis' suggested next strategy (if known)
            if diagnosis.should_escalate_strategy:
                if diagnosis.next_strategy and diagnosis.next_strategy in self._strategies:
                    if diagnosis.next_strategy not in strategy_order:
                        strategy_order.append(diagnosis.next_strategy)
                    current_strategy_idx = strategy_order.index(diagnosis.next_strategy)
                    _emit(f"Escalating to strategy: {diagnosis.next_strategy.value}", "info")
                else:
                    current_strategy_idx += 1
                budget.progress_scores = []  # re-arm plateau detection
            else:
                _emit(f"Refining {strategy_name.value} based on diagnosis", "info")

            # else: stay on the same strategy with refinement context

    # ============ Execution ============

    def _execute_attempt(
        self,
        *,
        spec: EnvironmentSpec,
        intel: CVEEnvIntel,
        network: str,
        budget: ProvisionBudget,
        prior_attempts: Optional[list[AttemptOutcome]] = None,
        progress_cb=None,
    ) -> AttemptOutcome:
        _emit = progress_cb or (lambda *a, **kw: None)
        attempt_id = uuid.uuid4().hex[:12]

        outcome = AttemptOutcome(
            attempt_id=attempt_id,
            strategy=spec.strategy,
            spec=spec,
        )

        # Compose up
        up_timeout = min(
            self.env_settings.image_build_timeout + self.env_settings.container_boot_timeout,
            int(budget.wallclock_remaining()),
        )
        up_timeout = max(up_timeout, 60)

        _emit("Starting containers (docker compose up)...", "info")
        try:
            run_result = self.compose_runtime.compose_up(
                spec=spec,
                timeout_seconds=up_timeout,
            )
        except Exception as e:
            _emit(f"Container startup exception: {e}", "warning")
            outcome.hard_stderr = f"compose_up exception: {e}"
            outcome.progress_score = 0.0
            return outcome

        outcome.hard_success = run_result.success
        outcome.hard_duration_seconds = run_result.duration_seconds
        outcome.hard_stdout = run_result.stdout
        outcome.hard_stderr = run_result.stderr
        outcome.hard_exit_code = run_result.exit_code
        outcome.containers_up = run_result.container_ids
        outcome.container_logs = run_result.container_logs
        outcome.container_exit_codes = run_result.container_exit_codes

        if not run_result.success or not run_result.container_ids:
            _emit(
                f"Container startup failed (exit {run_result.exit_code})",
                "warning",
            )
            outcome.progress_score = 0.25 if run_result.container_ids else 0.0
            return outcome

        container_count = len(run_result.container_ids)
        _emit(
            f"Container{'s' if container_count != 1 else ''} started "
            f"({container_count} service{'s' if container_count != 1 else ''}, "
            f"{run_result.duration_seconds:.0f}s)",
            "info",
        )

        # Setup flow (optional, LLM-driven). Runs between containers-up and
        # probe so the vulnerable surface actually exists when the probe
        # fires. Failures don't abort the attempt — probe can still prove
        # exploitability for CVEs that don't need setup.
        self._maybe_run_setup_flow(
            outcome=outcome, spec=spec, intel=intel, network=network,
            budget=budget, prior_attempts=prior_attempts or [],
            progress_cb=progress_cb,
        )

        # Probe
        outcome.probe_attempted = True
        _emit("Probing target surface...", "info")

        def _tick_llm():
            budget.record_llm_call()

        try:
            probe = self.probe_runner.run(
                spec=spec,
                intel=intel,
                workflow_network=network,
                timeout_seconds=self.env_settings.probe_timeout,
                budget_llm_call_cb=_tick_llm,
            )
        except Exception as e:
            probe = ProbeResult(passed=False, error_message=f"probe exception: {e}")

        outcome.probe_result = probe
        outcome.probe_success = probe.passed
        outcome.progress_score = self._compute_progress_score(run_result, probe)

        if probe.passed:
            _emit("Probe passed — target surface confirmed vulnerable", "success")
        else:
            details = probe.error_message or ""
            reachability = "unreachable" if not probe.reachability_ok else (
                "surface check failed" if not probe.surface_ok else "version mismatch"
            )
            _emit(
                f"Probe failed ({reachability})"
                + (f": {details[:120]}" if details else ""),
                "warning",
            )

        # Attach host port if we got one
        if run_result.primary_host_port:
            outcome.container_logs.setdefault(
                "__meta__", f"primary_host_port={run_result.primary_host_port}"
            )
        return outcome

    def _maybe_run_setup_flow(
        self,
        *,
        outcome: AttemptOutcome,
        spec: EnvironmentSpec,
        intel: CVEEnvIntel,
        network: str,
        budget: ProvisionBudget,
        prior_attempts: list[AttemptOutcome],
        progress_cb=None,
    ) -> None:
        """Run the LLM-driven setup flow (best-effort) and annotate the outcome.

        Runs an inner refinement loop: the generator produces a flow, the
        runner executes it, and on failure a refined flow is requested with
        the prior failure attached. The loop exits on success, on plateau
        (same failed step across the configured window), when the refinement
        cap is reached, or when the wall-clock / LLM budget cannot fund
        another round. Exceptions are swallowed — a broken setup flow must
        not crash the provisioner; the probe can still decide readiness.
        """
        _emit = progress_cb or (lambda *a, **kw: None)

        if not getattr(self.env_settings, "enable_setup_flow", True):
            return

        try:
            services = _extract_service_names(spec.compose_yaml)
        except Exception as e:
            outcome.setup_flow_skip_reason = f"compose_parse_error: {e}"
            return
        if not services:
            outcome.setup_flow_skip_reason = "no_compose_services"
            return

        _emit("Running application setup flow...", "info")
        intel_json = _intel_to_dict(intel)

        def _tick_llm():
            budget.record_llm_call()

        def _budget_gate():
            allowed, reason = budget.can_attempt()
            return allowed, reason

        wall_cap = float(
            getattr(self.env_settings, "setup_flow_timeout_seconds", 600.0)
        )
        max_refinements = int(
            getattr(self.env_settings, "setup_flow_max_refinements", 5)
        )
        plateau_window = int(
            getattr(self.env_settings, "setup_flow_plateau_window", 3)
        )

        # Cross-attempt history: failure tails from earlier outer-loop
        # attempts on the same CVE so the LLM doesn't re-propose a step
        # we've already watched fail in a prior run.
        cross_attempt_fail_tails = _collect_prior_flow_failures(prior_attempts)

        loop_started = time.time()
        last_report = None
        rounds = 0  # total executor invocations (1 initial + N refinements)

        while True:
            elapsed = time.time() - loop_started
            remaining = max(0.0, wall_cap - elapsed)
            if remaining < 60.0 and rounds > 0:
                break
            allowed, _ = budget.can_attempt()
            if not allowed and rounds > 0:
                break
            if rounds > max_refinements:  # rounds = 0 initial + up to max_refinements
                break

            refinement_ctx = self._build_setup_flow_refinement_ctx(
                last_report=last_report,
                prior_attempt_failures=cross_attempt_fail_tails,
            )

            per_call_timeout = min(
                wall_cap,
                max(60.0, budget.wallclock_remaining()),
                max(60.0, remaining) if rounds > 0 else wall_cap,
            )

            args = SetupFlowExecuteArgs(
                cve_id=spec.cve_id,
                workflow_id=spec.workflow_id,
                workflow_network=network,
                compose_services=services,
                primary_service=spec.primary_target.service_name,
                primary_port=spec.primary_target.container_port,
                intel_json=intel_json,
                refinement_context=refinement_ctx,
                strategy=spec.strategy.value if spec.strategy else None,
                total_timeout_seconds=per_call_timeout,
                budget_check=_budget_gate,
                budget_llm_call_cb=_tick_llm,
            )

            round_label = "initial" if rounds == 0 else f"refinement {rounds}"
            _emit(f"Setup flow {round_label} running...", "info")
            try:
                report = self.setup_flow_executor.run(args)
            except Exception as e:
                if rounds == 0:
                    outcome.setup_flow_skip_reason = (
                        f"executor_exception: {type(e).__name__}: {e}"
                    )
                    _emit(f"Setup flow skipped: {type(e).__name__}", "warning")
                    return
                # Later rounds: bail out of the refinement loop but keep
                # whatever we captured so far.
                outcome.setup_flow_error = (
                    f"executor_exception_on_refinement: {type(e).__name__}: {e}"
                )
                break

            rounds += 1
            summary = _summarize_report_for_history(report)
            outcome.setup_flow_flow_history.append(summary)
            last_report = report

            # Generator chose to skip (no hints, no network, empty actions,
            # generator failure) — nothing for us to refine.
            if not report.ran:
                _emit("Setup flow skipped (no applicable steps)", "info")
                break
            # Flow completed end-to-end.
            if report.completed:
                step_count = summary.get("steps_total", "?")
                _emit(f"Setup flow completed ({step_count} steps)", "success")
                break
            # Plateau: same failed step kind + index across the window.
            if _stuck_at_same_step(outcome.setup_flow_flow_history, plateau_window):
                failed_kind = summary.get("failed_step_kind", "unknown")
                _emit(
                    f"Setup flow plateau — stuck at step {summary.get('failed_step_index', '?')} "
                    f"({failed_kind})",
                    "warning",
                )
                break
            failed_kind = summary.get("failed_step_kind", "unknown")
            failed_idx = summary.get("failed_step_index", "?")
            _emit(
                f"Setup flow step {failed_idx} failed ({failed_kind}) — will refine",
                "warning",
            )

        outcome.setup_flow_refinements = max(0, rounds - 1)

        # Populate the final-report view on the outcome from the last report,
        # regardless of whether it was a success or failure.
        if last_report is not None:
            outcome.setup_flow_ran = last_report.ran
            outcome.setup_flow_skip_reason = last_report.skip_reason
            if last_report.error_message:
                outcome.setup_flow_error = last_report.error_message
            outcome.setup_flow_credentials = dict(last_report.credentials or {})
            outcome.setup_flow_variables = dict(last_report.variables or {})
            if last_report.flow_result is not None:
                outcome.setup_flow_completed = last_report.flow_result.completed
                outcome.setup_flow_step_summary = [
                    {
                        "index": s.index,
                        "kind": s.kind,
                        "status": s.status.value if hasattr(s.status, "value") else str(s.status),
                        "error_message": s.error_message,
                        "label": s.label,
                    }
                    for s in last_report.flow_result.steps
                ]
            # Phase E: probe overrides proposed by the setup-flow generator
            # are merged on top of any strategy-supplied overrides so the
            # probe targets the post-setup surface.
            overrides = getattr(last_report, "probe_overrides", None) or {}
            if overrides:
                merged = dict(spec.probe_overrides or {})
                merged.update(overrides)
                spec.probe_overrides = merged

    def _build_setup_flow_refinement_ctx(
        self,
        *,
        last_report,
        prior_attempt_failures: list[dict],
    ) -> Optional[dict]:
        """Compose the ``refinement_context`` dict consumed by the generator.

        ``None`` on the very first round unless we have cross-attempt
        failures to seed the generator with. The dict must match what
        ``setup_flow/prompts.build_user_prompt`` reads under keys:
        ``failed_step_index, error_message, steps, variables,
        prior_attempts``.
        """
        if last_report is None and not prior_attempt_failures:
            return None
        ctx: dict = {}
        if last_report is not None and last_report.flow_result is not None:
            fr = last_report.flow_result
            ctx["failed_step_index"] = fr.failed_step_index
            ctx["error_message"] = fr.error_message
            ctx["steps"] = [
                {
                    "index": s.index,
                    "kind": s.kind,
                    "status": (
                        s.status.value if hasattr(s.status, "value") else str(s.status)
                    ),
                    "error_message": s.error_message,
                    "label": s.label,
                    # HTTP transcript: enough for the LLM to spot
                    # form-vs-JSON, wrong path, missing CSRF/cookie, or
                    # an unexpected redirect target.
                    "http_status_code": s.http_status_code,
                    "http_request_method": s.http_request_method,
                    "http_request_url": s.http_request_url,
                    "http_request_headers": s.http_request_headers_excerpt,
                    "http_request_body_excerpt": s.http_request_body_excerpt,
                    "http_response_headers": s.http_response_headers_excerpt,
                    "http_response_excerpt": s.http_response_excerpt,
                    "exec_stderr_excerpt": s.exec_stderr_excerpt,
                    "exec_exit_code": s.exec_exit_code,
                }
                for s in (fr.steps or [])[:20]
            ]
            ctx["variables"] = dict(fr.variables or {})
        elif last_report is not None:
            # Generator failure / no flow ran: still give the LLM the error
            # so it can try a different shape.
            ctx["error_message"] = last_report.error_message
            ctx["failed_step_index"] = None
            ctx["steps"] = []
            ctx["variables"] = {}
        if prior_attempt_failures:
            ctx["prior_attempts"] = prior_attempt_failures
        return ctx or None

    def _compute_progress_score(
        self,
        run: ComposeRunResult,
        probe: ProbeResult,
    ) -> float:
        """0.0 nothing, 0.25 containers up, 0.5 reachable, 0.75 surface ok, 1.0 all ok."""
        if not run.success or not run.container_ids:
            return 0.0
        if not probe or (not probe.reachability_ok and not probe.surface_ok):
            return 0.25
        score = 0.25
        if probe.reachability_ok:
            score = 0.5
        if probe.surface_ok:
            score = 0.75
        if probe.passed:
            score = 1.0
        return score

    # ============ Strategy selection ============

    def _resolve_strategy_order(self, intel: CVEEnvIntel) -> list[StrategyName]:
        """
        Translate configured strategy_order (strings) into StrategyName, and
        drop strategies that have no chance of applying for this intel.
        """
        order: list[StrategyName] = []
        for name in self.env_settings.strategy_order:
            try:
                order.append(StrategyName(name))
            except ValueError:
                continue

        # If an override compose is configured, ensure OVERRIDE is tried
        # first — otherwise drop it so we don't waste an attempt slot.
        has_override = bool(self.env_settings.override_compose_path)
        if has_override:
            if StrategyName.OVERRIDE not in order:
                order.insert(0, StrategyName.OVERRIDE)
            else:
                order = [StrategyName.OVERRIDE] + [
                    s for s in order if s != StrategyName.OVERRIDE
                ]
        else:
            order = [s for s in order if s != StrategyName.OVERRIDE]

        # Drop registry_image if intel has no candidate images
        if not intel.candidate_images and StrategyName.REGISTRY_IMAGE in order:
            order.remove(StrategyName.REGISTRY_IMAGE)

        # Drop vulhub if no entry on disk
        if StrategyName.VULHUB in order and not self.vulhub_index.find_existing(intel.cve_id):
            order.remove(StrategyName.VULHUB)

        # Drop poc_import if no scaffolds advertised
        if StrategyName.POC_IMPORT in order and not (
            intel.public_poc_scaffolds or []
        ):
            order.remove(StrategyName.POC_IMPORT)

        # Drop source_build if we have no repo hint *and* no candidate images
        # (source_build.pick_repo_url can recover from candidate image notes).
        if StrategyName.SOURCE_BUILD in order:
            has_repo_hint = bool(
                (intel.public_poc_scaffolds or [])
                or (intel.component.vendor and intel.component.product)
                or (intel.candidate_images or [])
            )
            if not has_repo_hint:
                order.remove(StrategyName.SOURCE_BUILD)

        # Always ensure LLM synth is last-resort if available.
        if StrategyName.LLM_SYNTH not in order:
            order.append(StrategyName.LLM_SYNTH)

        return order

    # ============ Artifact cache ============

    def _maybe_commit_artifact_cache(
        self,
        *,
        spec: EnvironmentSpec,
        labels: dict[str, str],
    ) -> None:
        """
        Snapshot the live primary container into a reusable image.

        Runs only when `ENV_ENABLE_ARTIFACT_CACHE=true` (default). Failures
        are swallowed — caching is best-effort.
        """
        if not self.env_settings.enable_artifact_cache:
            return
        try:
            cache_tag = self.compose_runtime.artifact_cache_tag(
                spec.cve_id, spec.spec_hash()
            )
            if self.compose_runtime.artifact_cache_exists(cache_tag):
                self.logger.debug(
                    "artifact_cache_already_exists",
                    cve_id=spec.cve_id,
                    tag=cache_tag,
                )
                return
            cache_labels = {
                **labels,
                self.env_settings.label_component: "artifact_cache",
            }
            self.compose_runtime.commit_primary_container(
                spec=spec,
                cache_tag=cache_tag,
                labels=cache_labels,
            )
        except Exception as e:
            self.logger.warning(
                "artifact_cache_commit_error",
                cve_id=spec.cve_id,
                error=str(e),
            )

    # ============ Budget / handles ============

    def _build_budget(self) -> ProvisionBudget:
        s = self.env_settings
        return ProvisionBudget(
            max_wallclock_seconds=s.max_wallclock_seconds,
            max_attempts=s.max_attempts,
            max_setup_flow_continuations=getattr(s, "max_setup_flow_continuations", 4),
            max_llm_calls=s.max_llm_calls,
            plateau_window=s.plateau_window,
            min_progress_improvement=s.min_progress_improvement,
        )

    def _success_handle(
        self,
        *,
        cve_id: str,
        workflow_id: str,
        network: str,
        spec: EnvironmentSpec,
        outcome: AttemptOutcome,
        budget: ProvisionBudget,
        history: list[AttemptOutcome],
        skipped_strategies: Optional[list[dict]] = None,
    ) -> EnvironmentHandle:
        primary = spec.primary_target
        container_host = primary.service_name
        # Coerce unexpected protocols (the LLM sometimes emits "other", "tcp",
        # "rpc") back to http, since that's what 90%+ of vuln surfaces use and
        # what downstream exploit code expects.
        scheme = (primary.protocol or "http").lower()
        if scheme not in ("http", "https"):
            scheme = "http"
        url_internal = f"{scheme}://{container_host}:{primary.container_port}"

        url_external = None
        host_port = None
        meta_line = (outcome.container_logs or {}).get("__meta__", "")
        if "primary_host_port=" in meta_line:
            try:
                host_port = int(meta_line.split("=", 1)[1].strip())
                url_external = f"http://localhost:{host_port}"
            except (ValueError, IndexError):
                pass

        return EnvironmentHandle(
            workflow_id=workflow_id,
            cve_id=cve_id,
            status=ProvisionStatus.READY,
            target_url_internal=url_internal,
            target_url_external=url_external,
            workflow_network_name=network,
            callback_host="host.docker.internal" if self.env_settings.inject_host_docker_internal else None,
            credentials=dict(outcome.setup_flow_credentials or {}),
            setup_hints=[spec.source_description] if spec.source_description else [],
            readiness_proof=outcome.probe_result,
            primary_service_name=primary.service_name,
            primary_container_port=primary.container_port,
            strategy_used=spec.strategy,
            attempts_made=budget.attempts_made,
            wallclock_seconds=round(budget.wallclock_elapsed(), 2),
            llm_calls_made=budget.llm_calls_made,
            attempt_history=[_serialize_attempt(a) for a in history],
            diagnostics={"strategies_skipped": list(skipped_strategies or [])},
        )

    def _failure_handle(
        self,
        *,
        cve_id: str,
        workflow_id: str,
        network: str,
        budget: ProvisionBudget,
        history: list[AttemptOutcome],
        last_diagnosis: Optional[EnvFailureDiagnosis],
        status: ProvisionStatus,
        budget_reason: Optional[str],
        skipped_strategies: Optional[list[dict]] = None,
    ) -> EnvironmentHandle:
        strategies_tried = sorted({a.strategy.value for a in history})
        last = history[-1] if history else None
        last_spec_yaml = last.spec.compose_yaml[:4000] if last else ""

        diagnostics = {
            "reason": budget_reason or "exhausted",
            "strategies_tried": strategies_tried,
            "strategies_skipped": list(skipped_strategies or []),
            "final_failure_type": last_diagnosis.failure_type.value if last_diagnosis else "unknown",
            "final_error_summary": last_diagnosis.error_summary if last_diagnosis else "",
            "final_root_cause": last_diagnosis.root_cause_hypothesis if last_diagnosis else "",
            "final_suggested_refinements": (last_diagnosis.suggested_refinements if last_diagnosis else []),
            "last_compose_excerpt": last_spec_yaml,
        }

        return EnvironmentHandle(
            workflow_id=workflow_id,
            cve_id=cve_id,
            status=status,
            workflow_network_name=network,
            attempts_made=budget.attempts_made,
            wallclock_seconds=round(budget.wallclock_elapsed(), 2),
            llm_calls_made=budget.llm_calls_made,
            attempt_history=[_serialize_attempt(a) for a in history],
            diagnostics=diagnostics,
            strategy_used=last.strategy if last else None,
        )

    def teardown(self, handle: EnvironmentHandle) -> None:
        """Remove all containers and network for a workflow."""
        try:
            self.compose_runtime.reap_by_label(
                self.env_settings.label_workflow, handle.workflow_id
            )
        except Exception as e:
            self.logger.warning("teardown_failed", workflow_id=handle.workflow_id, error=str(e))


def _serialize_attempt(a: AttemptOutcome) -> dict:
    """Minimal dict form for inclusion in diagnostics (logs truncated)."""
    return {
        "attempt_id": a.attempt_id,
        "strategy": a.strategy.value,
        "hard_success": a.hard_success,
        "hard_exit_code": a.hard_exit_code,
        "hard_stdout_tail": (a.hard_stdout or "")[-800:],
        "hard_stderr_tail": (a.hard_stderr or "")[-800:],
        "container_logs_tail": {
            name: (tail or "")[-500:] for name, tail in (a.container_logs or {}).items()
        },
        "progress_score": a.progress_score,
        "probe_attempted": a.probe_attempted,
        "probe_success": a.probe_success,
        "probe_error": a.probe_result.error_message if a.probe_result else None,
        "probe_status_code": a.probe_result.surface_status_code if a.probe_result else None,
        "setup_flow_ran": a.setup_flow_ran,
        "setup_flow_completed": a.setup_flow_completed,
        "setup_flow_skip_reason": a.setup_flow_skip_reason,
        "setup_flow_error": a.setup_flow_error,
        "setup_flow_steps": a.setup_flow_step_summary,
        "setup_flow_refinements": a.setup_flow_refinements,
        "setup_flow_flow_history": list(a.setup_flow_flow_history or []),
    }


def _summarize_report_for_history(report) -> dict:
    """One-line dict per inner-loop executor call.

    Used by the diagnoser (to tell "stuck" from "converging") and the
    reporter (to render the refinement trajectory).

    Also carries the failing step's HTTP status code (when applicable)
    so cross-attempt evidence and plateau detection can distinguish
    "tried different shapes, all 404" from "made progress to a 401".
    """
    fr = getattr(report, "flow_result", None)
    failed_index = getattr(fr, "failed_step_index", None) if fr else None
    completed = bool(getattr(report, "completed", False))
    steps = (getattr(fr, "steps", None) or []) if fr else []
    failed_kind: Optional[str] = None
    failed_step = None
    if failed_index is not None and 0 <= failed_index < len(steps):
        failed_step = steps[failed_index]
        failed_kind = failed_step.kind
    elif fr and not completed and steps:
        # Fall back to the last non-SUCCESS step.
        for s in reversed(steps):
            status = (
                s.status.value if hasattr(s.status, "value") else str(s.status)
            )
            if status != "success":
                failed_step = s
                failed_kind = s.kind
                if failed_index is None:
                    failed_index = s.index
                break
    failed_status_code = (
        getattr(failed_step, "http_status_code", None) if failed_step else None
    )
    return {
        "ran": bool(getattr(report, "ran", False)),
        "completed": completed,
        "skip_reason": getattr(report, "skip_reason", None),
        "failed_step_index": failed_index,
        "failed_step_kind": failed_kind,
        "failed_http_status": failed_status_code,
        "error_message": getattr(report, "error_message", None),
        "duration_seconds": round(
            float(getattr(fr, "duration_seconds", 0.0)) if fr else 0.0, 2
        ),
        "steps_total": len(steps),
    }


def _stuck_at_same_step(history: list[dict], window: int) -> bool:
    """Plateau detector: True when the last ``window`` rounds failed at
    the same ``(failed_step_kind, failed_step_index, failed_http_status)``.

    Including the HTTP status code lets a flow that's actually making
    progress (e.g. 404 → 401 → success after a wizard step) keep going
    even when the failure happens at a structurally similar action.
    A None ``failed_step_index`` is treated as "no forward progress"
    and still matches itself.
    """
    if window < 2 or len(history) < window:
        return False
    recent = history[-window:]
    # If any recent round completed, we aren't stuck.
    if any(r.get("completed") for r in recent):
        return False
    def _key(r: dict) -> tuple:
        return (
            r.get("failed_step_kind"),
            r.get("failed_step_index"),
            r.get("failed_http_status"),
        )
    first = _key(recent[0])
    return all(_key(r) == first for r in recent[1:])


def _collect_prior_flow_failures(
    prior_attempts: list[AttemptOutcome],
) -> list[dict]:
    """Distill the failure tails of earlier attempts' flow histories.

    Trimmed to the last 6 entries across all prior attempts so the
    refinement prompt doesn't blow past token limits.
    """
    if not prior_attempts:
        return []
    out: list[dict] = []
    for a in prior_attempts:
        hist = a.setup_flow_flow_history or []
        for round_summary in hist:
            if round_summary.get("completed"):
                continue
            out.append(
                {
                    "attempt_id": a.attempt_id,
                    "strategy": a.strategy.value,
                    "failed_step_index": round_summary.get("failed_step_index"),
                    "failed_step_kind": round_summary.get("failed_step_kind"),
                    "failed_http_status": round_summary.get("failed_http_status"),
                    "error_message": (round_summary.get("error_message") or "")[
                        :240
                    ],
                }
            )
    return out[-6:]


def _extract_service_names(compose_yaml: str) -> list[str]:
    """Parse a compose YAML and return the declared service names.

    Empty/non-dict input returns []. Parse errors propagate so the caller
    can record a skip reason.
    """
    if not compose_yaml:
        return []
    import yaml
    parsed = yaml.safe_load(compose_yaml) or {}
    if not isinstance(parsed, dict):
        return []
    services = parsed.get("services") or {}
    if not isinstance(services, dict):
        return []
    return [str(k) for k in services.keys()]


def _intel_to_dict(intel: CVEEnvIntel) -> dict:
    """Serialize CVEEnvIntel into the shape the setup_flow generator expects.

    We keep this local so setup_flow stays independent of CVEEnvIntel.
    """
    from dataclasses import asdict
    try:
        return asdict(intel)
    except Exception:
        return {}


def _build_failed_artifact_inventory(
    history: list[AttemptOutcome],
) -> list[dict]:
    """Cross-strategy memory of every image:tag we've already tried.

    Each entry: ``{"image": "wp:5.0", "strategy": "registry_image",
    "failure_type": "image_not_found"}``. Deduped on (image, strategy)
    so the same tag appearing in compose-up of two strategies shows up
    twice with their respective failures.
    """
    import yaml as _yaml

    out: list[dict] = []
    seen: set[tuple] = set()
    for attempt in history:
        if attempt.probe_success:
            continue  # don't blocklist images that actually worked
        try:
            parsed = _yaml.safe_load(attempt.spec.compose_yaml or "") or {}
        except Exception:
            continue
        services = parsed.get("services") if isinstance(parsed, dict) else None
        if not isinstance(services, dict):
            continue
        # Inferred failure type from the diagnoser is not on AttemptOutcome
        # directly; we record the hard outcome shape instead so the LLM can
        # tell "image existed but container died" from "image 404".
        failure_hint = "container_exited"
        if not attempt.hard_success:
            stderr_low = (attempt.hard_stderr or "").lower()
            if "manifest unknown" in stderr_low or "no such image" in stderr_low:
                failure_hint = "image_not_found"
            elif "pull access denied" in stderr_low:
                failure_hint = "image_pull_denied"
            elif "failed to solve" in stderr_low:
                failure_hint = "build_error"
            else:
                failure_hint = "compose_up_failed"
        elif attempt.probe_attempted and attempt.probe_result:
            pr = attempt.probe_result
            if not pr.reachability_ok:
                failure_hint = "port_not_listening"
            elif not pr.surface_ok:
                failure_hint = "endpoint_failed"
            elif not pr.version_ok:
                failure_hint = "version_mismatch"
        for svc in services.values():
            if not isinstance(svc, dict):
                continue
            img = svc.get("image")
            if not isinstance(img, str) or not img.strip():
                continue
            key = (img, attempt.strategy.value)
            if key in seen:
                continue
            seen.add(key)
            out.append(
                {
                    "image": img,
                    "strategy": attempt.strategy.value,
                    "failure_type": failure_hint,
                }
            )
    return out


def _collect_prior_examples(history: list[AttemptOutcome]) -> list[dict]:
    """Surface compose / Dockerfile artifacts from prior strategies that
    didn't pass the probe but produced grounded shapes.

    Bias toward poc_import + source_build (both work from real upstream
    artifacts). Skip strategies where the artifact came from llm_synth
    itself — synth doesn't need to study its own past output.
    """
    out: list[dict] = []
    interesting = {"poc_import", "source_build", "vulhub"}
    for attempt in history:
        if attempt.strategy.value not in interesting:
            continue
        if attempt.probe_success:
            continue  # passing artifacts won't be re-synthesized
        spec = attempt.spec
        compose_yaml = spec.compose_yaml or ""
        dockerfile = ""
        for cand in ("Dockerfile", "dockerfile"):
            df = (spec.extra_files or {}).get(cand)
            if isinstance(df, str) and df.strip():
                dockerfile = df
                break
        if not compose_yaml and not dockerfile:
            continue
        out.append(
            {
                "strategy": attempt.strategy.value,
                "label": f"{attempt.strategy.value} attempt {attempt.attempt_id[:6]}",
                "compose_yaml": compose_yaml,
                "dockerfile": dockerfile,
            }
        )
    return out[-3:]  # cap so the prompt stays bounded
