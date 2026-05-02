"""
Failure diagnosis — heuristic first, LLM as a fallback.

Mirrors the FailureAnalyzer pattern from the exploit feedback loop, but
with env-specific regex sets (Docker CLI errors, compose errors, probe
HTTP bodies). Produces an EnvFailureDiagnosis that drives refinement.
"""

import json
from typing import Optional

import structlog

from src.agents.environment.models import (
    AttemptOutcome,
    CVEEnvIntel,
    EnvFailureDiagnosis,
    EnvFailureType,
    StrategyName,
)
from src.agents.environment.prompts import (
    DIAGNOSE_SYSTEM,
    build_diagnose_user_prompt,
    guess_failure_type,
)
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)

logger = structlog.get_logger()


class FailureDiagnoser:
    """Turn an AttemptOutcome into an EnvFailureDiagnosis."""

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self.logger = logger.bind(component="env_diagnoser")

    def diagnose(
        self,
        *,
        outcome: AttemptOutcome,
        intel: CVEEnvIntel,
        prior_attempts: Optional[list[AttemptOutcome]] = None,
        budget_llm_call_cb=None,
        do_not_propose_images: Optional[list[str]] = None,
    ) -> EnvFailureDiagnosis:
        """
        Classify the failure and propose refinements.

        Uses heuristics first; escalates to LLM only if the heuristic is
        inconclusive or if we're on a repeated failure with no progress.
        """
        stderr = outcome.hard_stderr or ""
        stdout = outcome.hard_stdout or ""
        logs = "\n".join(outcome.container_logs.values()) if outcome.container_logs else ""

        heuristic_ft = guess_failure_type(stdout, stderr, logs)

        # Setup-flow outcome dominates probe-phase classification: if the
        # LLM-generated install flow didn't complete, the probe is almost
        # certainly seeing an un-initialized app, and the correct signal
        # for the outer loop is whether that flow was converging or stuck.
        if outcome.setup_flow_ran and not outcome.setup_flow_completed:
            if _flow_was_making_progress(outcome.setup_flow_flow_history or []):
                heuristic_ft = EnvFailureType.SETUP_FLOW_IN_PROGRESS.value
            else:
                heuristic_ft = EnvFailureType.SETUP_FLOW_FAILED.value
        else:
            # Probe-phase failures override the hard heuristic (only when
            # setup-flow didn't already own the classification).
            if outcome.probe_attempted and outcome.probe_result:
                pr = outcome.probe_result
                if not pr.reachability_ok:
                    heuristic_ft = EnvFailureType.PORT_NOT_LISTENING.value
                elif not pr.surface_ok and pr.surface_status_code == 404:
                    heuristic_ft = EnvFailureType.ENDPOINT_404.value
                elif not pr.surface_ok and pr.surface_status_code and pr.surface_status_code >= 500:
                    heuristic_ft = EnvFailureType.ENDPOINT_5XX.value
                elif not pr.version_ok:
                    heuristic_ft = EnvFailureType.VERSION_MISMATCH.value

        # LLM-first: heuristic provides a starting classification, but for
        # context-dependent failures we always defer to the LLM when it's
        # available. The heuristic-only path is reserved for failures whose
        # evidence is unambiguous in stderr (image not found, pull denied,
        # Dockerfile build error), where the LLM adds no useful context and
        # would just burn budget.
        if self._heuristic_is_definitive(heuristic_ft):
            return self._heuristic_diagnosis(
                outcome=outcome,
                heuristic_ft=heuristic_ft,
                intel=intel,
            )

        if self.llm_client.initialize():
            if budget_llm_call_cb:
                budget_llm_call_cb()
            try:
                diagnosis = self._llm_diagnose(
                    outcome=outcome,
                    intel=intel,
                    prior_attempts=prior_attempts,
                    do_not_propose_images=do_not_propose_images,
                )
                if diagnosis is not None:
                    return diagnosis
            except Exception as e:
                self.logger.warning("llm_diagnose_failed", error=str(e))

        return self._heuristic_diagnosis(
            outcome=outcome,
            heuristic_ft=heuristic_ft,
            intel=intel,
        )

    # ------ LLM-backed ------

    # Failure types where heuristic evidence (stderr lines) is unambiguous
    # and the LLM would add no useful context. Kept short on purpose —
    # everything else benefits from LLM judgement.
    _DEFINITIVE_HEURISTIC_TYPES = {
        EnvFailureType.IMAGE_NOT_FOUND.value,
        EnvFailureType.IMAGE_PULL_DENIED.value,
        EnvFailureType.BUILD_ERROR.value,
    }

    def _heuristic_is_definitive(self, heuristic_ft: Optional[str]) -> bool:
        """True when the heuristic classification is clear from stderr alone."""
        return bool(heuristic_ft) and heuristic_ft in self._DEFINITIVE_HEURISTIC_TYPES

    def _cheap_classify(self, outcome: AttemptOutcome) -> Optional[str]:
        stderr = outcome.hard_stderr or ""
        stdout = outcome.hard_stdout or ""
        logs = "\n".join(outcome.container_logs.values()) if outcome.container_logs else ""
        return guess_failure_type(stdout, stderr, logs)

    def _llm_diagnose(
        self,
        *,
        outcome: AttemptOutcome,
        intel: CVEEnvIntel,
        prior_attempts: Optional[list[AttemptOutcome]],
        do_not_propose_images: Optional[list[str]] = None,
    ) -> Optional[EnvFailureDiagnosis]:
        prior_summary = None
        if prior_attempts:
            prior_summary = "; ".join(
                f"#{i+1}: strategy={a.strategy.value} "
                f"failure={getattr(a, 'failure_type', None) or guess_failure_type(a.hard_stdout or '', a.hard_stderr or '', '') or 'unknown'} "
                f"progress={a.progress_score:.2f}"
                for i, a in enumerate(prior_attempts[-5:])
            )

        user_prompt = build_diagnose_user_prompt(
            cve_id=intel.cve_id,
            strategy=outcome.strategy.value,
            compose_yaml=outcome.spec.compose_yaml,
            hard_stdout=outcome.hard_stdout,
            hard_stderr=outcome.hard_stderr,
            container_logs=outcome.container_logs,
            probe_result=(
                {
                    "passed": outcome.probe_result.passed,
                    "reachability_ok": outcome.probe_result.reachability_ok,
                    "version_ok": outcome.probe_result.version_ok,
                    "surface_ok": outcome.probe_result.surface_ok,
                    "surface_status_code": outcome.probe_result.surface_status_code,
                    "version_observed": outcome.probe_result.version_observed,
                    "raw_response_excerpt": outcome.probe_result.raw_response_excerpt,
                    "error_message": outcome.probe_result.error_message,
                }
                if outcome.probe_result
                else None
            ),
            prior_attempt_summary=prior_summary,
            extra_files=outcome.spec.extra_files or None,
            do_not_propose_images=do_not_propose_images,
        )

        from src.agents.environment.intel import (
            _anthropic_call_with_cache,
            _extract_json_object,
        )

        cfg = self.llm_client.config
        if cfg.provider == "anthropic":
            text = _anthropic_call_with_cache(
                client=self.llm_client.client,
                model=cfg.model,
                max_tokens=cfg.max_tokens,
                temperature=cfg.temperature,
                system=DIAGNOSE_SYSTEM,
                user=user_prompt,
            )
        else:
            response = self.llm_client.client.chat.completions.create(
                model=cfg.model,
                max_tokens=cfg.max_tokens,
                temperature=cfg.temperature,
                messages=[
                    {"role": "system", "content": DIAGNOSE_SYSTEM},
                    {"role": "user", "content": user_prompt},
                ],
            )
            text = response.choices[0].message.content

        raw = _extract_json_object(text)
        if not raw:
            return None

        ft_str = str(raw.get("failure_type") or EnvFailureType.UNKNOWN.value).lower()
        try:
            ft = EnvFailureType(ft_str)
        except ValueError:
            ft = EnvFailureType.UNKNOWN

        next_strategy = None
        if raw.get("next_strategy"):
            try:
                next_strategy = StrategyName(str(raw["next_strategy"]).lower())
            except ValueError:
                next_strategy = None

        # Preserve typed-action dicts so strategies can deterministically
        # parse swap_image / add_service / fix_dockerfile_step etc.
        # Free-form strings pass through untouched.
        refinements: list = []
        for entry in raw.get("suggested_refinements") or []:
            if isinstance(entry, (str, dict)):
                refinements.append(entry)

        return EnvFailureDiagnosis(
            attempt_id=outcome.attempt_id,
            failure_type=ft,
            error_summary=str(raw.get("error_summary") or "failure"),
            root_cause_hypothesis=str(raw.get("root_cause_hypothesis") or ""),
            evidence=list(raw.get("evidence") or []),
            suggested_refinements=refinements,
            should_escalate_strategy=bool(raw.get("should_escalate_strategy") or False),
            next_strategy=next_strategy,
            confidence=float(raw.get("confidence") or 0.5),
        )

    # ------ Heuristic ------

    def _heuristic_diagnosis(
        self,
        *,
        outcome: AttemptOutcome,
        heuristic_ft: Optional[str],
        intel: CVEEnvIntel,
    ) -> EnvFailureDiagnosis:
        ft = EnvFailureType(heuristic_ft) if heuristic_ft else EnvFailureType.UNKNOWN

        evidence: list[str] = []
        if outcome.hard_stderr:
            evidence.append(outcome.hard_stderr.strip().splitlines()[-1][:300])
        for name, log_tail in (outcome.container_logs or {}).items():
            tail = log_tail.strip().splitlines()[-1:] or [""]
            evidence.append(f"{name}: {tail[0][:200]}")

        suggestions, escalate, next_strategy = self._refinement_hints(ft, outcome)

        return EnvFailureDiagnosis(
            attempt_id=outcome.attempt_id,
            failure_type=ft,
            error_summary=_summarize(outcome, ft),
            root_cause_hypothesis=self._root_cause_hypothesis(ft),
            evidence=evidence,
            suggested_refinements=suggestions,
            should_escalate_strategy=escalate,
            next_strategy=next_strategy,
            confidence=0.55 if ft != EnvFailureType.UNKNOWN else 0.3,
        )

    def _refinement_hints(
        self,
        ft: EnvFailureType,
        outcome: AttemptOutcome,
    ) -> tuple[list[str], bool, Optional[StrategyName]]:
        """Return (suggestions, escalate_flag, next_strategy_hint)."""
        logs = "\n".join(outcome.container_logs.values()) if outcome.container_logs else ""
        if ft == EnvFailureType.IMAGE_NOT_FOUND:
            return (
                [
                    "Try a different tag (nearby patch level or a vulhub-prefixed tag).",
                    "Fall back to the LLM synth strategy and build from source if needed.",
                ],
                True,
                StrategyName.LLM_SYNTH,
            )
        if ft == EnvFailureType.IMAGE_PULL_DENIED:
            return (
                ["Use a different registry path (docker.io/library/... or ghcr.io/vendor/...)."],
                True,
                StrategyName.LLM_SYNTH,
            )
        if ft == EnvFailureType.BUILD_ERROR:
            return (
                ["Fix the Dockerfile: missing apt package, bad COPY path, or wrong base image."],
                False,
                None,
            )
        if ft == EnvFailureType.CONTAINER_EXITED:
            # Detect ECONNREFUSED at startup: app started before dependency was ready.
            # This requires a healthcheck on the dep + depends_on: service_healthy.
            if "econnrefused" in logs.lower() or "connection refused" in logs.lower():
                return (
                    [
                        "Startup race: app started before its dependency service accepted "
                        "connections. Add a healthcheck to the dependency and set "
                        "`depends_on: {<dep>: {condition: service_healthy}}` on the primary.",
                    ],
                    False,
                    None,
                )
            return (
                [
                    "Read the container log tail; add the missing env var or command.",
                    "If it died on init, try an older tag with fewer required setup steps.",
                ],
                False,
                None,
            )
        if ft == EnvFailureType.PORT_NOT_LISTENING:
            return (
                [
                    "Increase expected_startup_seconds.",
                    "Check whether the app binds 127.0.0.1 only; set a bind-all env var.",
                ],
                False,
                None,
            )
        if ft == EnvFailureType.ENDPOINT_404:
            return (
                [
                    "Run the setup wizard / complete installation before probing the vuln endpoint.",
                    "Verify the endpoint URL path matches this version of the app.",
                ],
                False,
                None,
            )
        if ft == EnvFailureType.VERSION_MISMATCH:
            return (
                ["Pin an older tag matching the vulnerable version; verify with version check."],
                False,
                None,
            )
        if ft == EnvFailureType.DEPENDENCY_MISSING:
            return (
                ["Add the missing dependency service (mysql/redis/etc) to the compose."],
                False,
                None,
            )
        if ft == EnvFailureType.CONFIG_HARDENED:
            return (
                ["Compose spec or image config is structurally invalid; escalate to next strategy."],
                True,
                None,
            )
        if ft == EnvFailureType.SETUP_FLOW_IN_PROGRESS:
            return (
                [
                    "Setup flow is converging (deeper step reached on each refinement). "
                    "Retry the same strategy on a fresh container so the generator can "
                    "continue with the accumulated failure history.",
                ],
                False,
                None,
            )
        if ft == EnvFailureType.SETUP_FLOW_FAILED:
            return (
                [
                    "Setup flow is stuck at the same step across refinements. The compose "
                    "likely doesn't satisfy the flow's preconditions — try a different "
                    "image/tag or a fresh compose synthesis.",
                ],
                True,
                StrategyName.LLM_SYNTH,
            )
        return (
            ["Escalate to LLM synthesis for a fresh approach."],
            True,
            StrategyName.LLM_SYNTH,
        )

    def _root_cause_hypothesis(self, ft: EnvFailureType) -> str:
        return {
            EnvFailureType.IMAGE_NOT_FOUND: "The requested image:tag doesn't exist in the chosen registry.",
            EnvFailureType.IMAGE_PULL_DENIED: "The registry requires auth or the path is wrong.",
            EnvFailureType.BUILD_ERROR: "A step in the Dockerfile failed.",
            EnvFailureType.CONTAINER_EXITED: "The container's main process died during startup.",
            EnvFailureType.CONTAINER_UNHEALTHY: "Container started but healthcheck is failing.",
            EnvFailureType.PORT_NOT_LISTENING: "The service did not bind the expected port within the startup window.",
            EnvFailureType.ENDPOINT_404: "The app is up but the vulnerable endpoint isn't exposed (setup incomplete or wrong path).",
            EnvFailureType.ENDPOINT_5XX: "The app errored on the vulnerable endpoint — likely missing config/dep.",
            EnvFailureType.VERSION_MISMATCH: "A patched version booted instead of the vulnerable one.",
            EnvFailureType.DEPENDENCY_MISSING: "An upstream service (DB, cache, etc) isn't present.",
            EnvFailureType.CONFIG_HARDENED: "A mitigation is active; we need an older or pre-fix configuration.",
            EnvFailureType.NETWORK_ERROR: "DNS/routing failure between services.",
            EnvFailureType.TIMEOUT: "Startup exceeded the budget.",
            EnvFailureType.SETUP_FLOW_FAILED: (
                "LLM-generated setup flow stalled at the same step across refinements — "
                "the compose likely doesn't match what the flow needs."
            ),
            EnvFailureType.SETUP_FLOW_IN_PROGRESS: (
                "LLM-generated setup flow is still converging; the refinement cap was "
                "reached before it could complete, but deeper steps ran each round."
            ),
            EnvFailureType.UNKNOWN: "Signal is not enough to classify; try an alternative strategy.",
        }.get(ft, "Unknown failure mode.")


def _summarize(outcome: AttemptOutcome, ft: EnvFailureType) -> str:
    if ft in (EnvFailureType.SETUP_FLOW_FAILED, EnvFailureType.SETUP_FLOW_IN_PROGRESS):
        err = (outcome.setup_flow_error or "").strip().splitlines()[:1]
        msg = err[0][:200] if err else "setup flow did not complete"
        return f"{ft.value}: {msg}"
    if outcome.hard_stderr:
        first = outcome.hard_stderr.strip().splitlines()[0][:200]
        return f"{ft.value}: {first}"
    if outcome.probe_result and outcome.probe_result.error_message:
        return f"{ft.value}: probe {outcome.probe_result.error_message[:200]}"
    return ft.value


def _flow_was_making_progress(history: list[dict]) -> bool:
    """True if each refinement reached a strictly deeper step than the
    first recorded round, signalling the LLM was converging.

    Rounds with a None ``failed_step_index`` (generator failure, runner
    crash) don't count as progress. Requires at least 2 rounds.
    """
    if not history or len(history) < 2:
        return False
    indices: list[int] = []
    for entry in history:
        idx = entry.get("failed_step_index")
        if isinstance(idx, int):
            indices.append(idx)
    if len(indices) < 2:
        return False
    # Progress = the max index strictly exceeds the first.
    return max(indices) > indices[0]
