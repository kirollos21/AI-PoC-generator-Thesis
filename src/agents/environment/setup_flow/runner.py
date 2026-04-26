"""
SetupFlowRunner — orchestrates a validated action list end-to-end.

Responsibilities:

- Substitute `{{variable}}` placeholders into action fields before each step
  executes (so later steps can use values captured earlier).
- Dispatch each action to the correct client (HTTP sidecar or host-side exec).
- Apply extractions, merging captured values into the runner's variable
  namespace and the eventual credentials dict.
- Enforce per-step timeouts (already baked into clients), a total-flow
  wallclock cap, and optional budget checks.
- Produce a SetupFlowResult with per-step outcomes so the diagnoser can
  decide whether to retry the flow or refine the compose.

The runner is deliberately separate from LLM generation — it accepts a
pre-built list of SetupActions. Phase B adds the generator.

Resume semantics (used later by refinement):

- `start_at_index` lets the caller re-run a flow from step N, reusing
  a previously-captured variable namespace. The cookie jar is NOT
  restored (fresh container → fresh session).
"""

from __future__ import annotations

import copy
import time
from dataclasses import replace
from typing import Any, Optional

import structlog

from src.agents.environment.setup_flow.exec_client import ExecClient, ExecStepResult
from src.agents.environment.setup_flow.http_client import HttpClient, HttpStepResult
from src.agents.environment.setup_flow.models import (
    DockerExec,
    ExtractSpec,
    HttpRequest,
    SetupAction,
    SetupFlowError,
    SetupFlowResult,
    Sleep,
    StepOutcome,
    StepStatus,
    StoreCredential,
    WaitForExec,
    WaitForHttp,
    WriteFile,
)
from src.agents.environment.setup_flow.variables import (
    extract_from_exec_result,
    extract_from_http_response,
    substitute,
)


logger = structlog.get_logger()


# How much HTTP body / exec output to keep on each step. The "failure"
# limit is wider so the LLM can read full JSON validation errors or HTML
# error pages on the next refinement round; success steps stay tight to
# control prompt size on long flows.
_SUCCESS_EXCERPT_LEN = 500
_FAILURE_EXCERPT_LEN = 3000
# Request body capture is one-shot (LLM only needs to see what we sent
# on the failed step); cap independently of response size.
_REQUEST_BODY_EXCERPT_LEN = 1500
# Response headers we forward to the refinement prompt. These are the
# ones that disambiguate wizard failures: Content-Type tells you JSON
# vs form, Location reveals redirects to a login/setup page, Set-Cookie
# carries CSRF/session cookies the LLM may need to capture, and
# WWW-Authenticate / Allow expose the real expected protocol.
_DIAGNOSTIC_RESPONSE_HEADERS = (
    "content-type", "location", "set-cookie",
    "www-authenticate", "allow", "x-powered-by", "server",
)


class SetupFlowRunner:
    """Executes a validated SetupAction list against a provisioned environment."""

    def __init__(
        self,
        *,
        http_client: HttpClient,
        exec_client: ExecClient,
        total_timeout_seconds: float = 600.0,
        budget_check: Optional[Any] = None,  # callable() -> (ok, reason) or None
    ):
        self.http = http_client
        self.exec = exec_client
        self.total_timeout_seconds = float(total_timeout_seconds)
        self._budget_check = budget_check
        self._logger = logger.bind(component="setup_flow_runner")

    def run(
        self,
        actions: list[SetupAction],
        *,
        initial_variables: Optional[dict[str, str]] = None,
        start_at_index: int = 0,
    ) -> SetupFlowResult:
        variables: dict[str, str] = dict(initial_variables or {})
        credentials: dict[str, str] = {}
        outcomes: list[StepOutcome] = []

        started = time.time()
        failed_index: Optional[int] = None
        first_error: Optional[str] = None

        # Skipped-step outcomes for anything before start_at_index
        # (so the caller's view of the flow remains aligned on indices).
        for i in range(start_at_index):
            outcomes.append(StepOutcome(
                index=i,
                kind=type(actions[i]).__name__ if i < len(actions) else "Unknown",
                status=StepStatus.SKIPPED,
                label=getattr(actions[i], "label", None) if i < len(actions) else None,
            ))

        for i in range(start_at_index, len(actions)):
            # Wallclock cap
            if time.time() - started > self.total_timeout_seconds:
                outcomes.append(StepOutcome(
                    index=i,
                    kind=type(actions[i]).__name__,
                    status=StepStatus.TIMEOUT,
                    error_message="setup flow total timeout exceeded",
                    label=getattr(actions[i], "label", None),
                ))
                failed_index = i
                first_error = "setup flow total timeout exceeded"
                # Mark remaining as skipped.
                for j in range(i + 1, len(actions)):
                    outcomes.append(StepOutcome(
                        index=j,
                        kind=type(actions[j]).__name__,
                        status=StepStatus.SKIPPED,
                        label=getattr(actions[j], "label", None),
                    ))
                break

            # Budget check (delegates to provisioner)
            if self._budget_check is not None:
                try:
                    ok, reason = self._budget_check()
                except Exception as e:  # defensive: budget callbacks shouldn't crash us
                    ok, reason = True, None
                    self._logger.warning("budget_check_error", error=str(e))
                if not ok:
                    outcomes.append(StepOutcome(
                        index=i,
                        kind=type(actions[i]).__name__,
                        status=StepStatus.SKIPPED,
                        error_message=f"budget exhausted: {reason}",
                        label=getattr(actions[i], "label", None),
                    ))
                    failed_index = i
                    first_error = f"budget exhausted: {reason}"
                    break

            action = actions[i]
            step_started = time.time()
            # Substitute {{vars}} into a deep copy of this action only —
            # the original list is preserved so the caller can retry.
            try:
                subbed = self._substitute_action(action, variables)
            except SetupFlowError as e:
                outcomes.append(StepOutcome(
                    index=i,
                    kind=type(action).__name__,
                    status=StepStatus.FAILED,
                    error_message=str(e),
                    label=getattr(action, "label", None),
                ))
                failed_index = i
                first_error = str(e)
                break

            # Dispatch
            try:
                outcome, step_vars = self._dispatch(i, subbed, credentials, variables)
            except SetupFlowError as e:
                outcome = StepOutcome(
                    index=i,
                    kind=type(action).__name__,
                    status=StepStatus.FAILED,
                    error_message=str(e),
                    label=getattr(action, "label", None),
                )
                step_vars = {}

            # Log step result so failures are visible in INFO-level output
            if outcome.status != StepStatus.SUCCESS:
                self._logger.info(
                    "step_failed",
                    step=i,
                    kind=outcome.kind,
                    status=outcome.status.value if hasattr(outcome.status, "value") else str(outcome.status),
                    http_status=outcome.http_status_code,
                    http_method=outcome.http_request_method,
                    http_url=outcome.http_request_url,
                    http_response=str(outcome.http_response_excerpt or "")[:300],
                    error=outcome.error_message,
                    duration_s=round(outcome.duration_seconds or 0, 1),
                )

            outcomes.append(outcome)
            variables.update(step_vars)
            if outcome.status != StepStatus.SUCCESS:
                failed_index = i
                first_error = outcome.error_message or f"step {i} failed"
                break

        duration = time.time() - started
        completed = failed_index is None and len(outcomes) >= len(actions)

        return SetupFlowResult(
            completed=completed,
            steps=outcomes,
            credentials=credentials,
            variables=variables,
            error_message=first_error,
            failed_step_index=failed_index,
            duration_seconds=duration,
        )

    # -------- dispatch --------

    def _dispatch(
        self,
        index: int,
        action: SetupAction,
        credentials: dict[str, str],
        variables: dict[str, str],
    ) -> tuple[StepOutcome, dict[str, str]]:
        kind = type(action).__name__
        label = getattr(action, "label", None)

        if isinstance(action, (HttpRequest, WaitForHttp)):
            res = self.http.execute(action)
            http_out = self._http_outcome(index, action, res)
            try:
                step_vars = self._http_extracts(action, res)
            except SetupFlowError as e:
                # Preserve HTTP details even when extraction fails (required cookie/header missing)
                from dataclasses import replace as dc_replace
                return dc_replace(http_out, status=StepStatus.FAILED, error_message=str(e)), {}
            return http_out, step_vars

        if isinstance(action, DockerExec):
            res = self.exec.execute_once(action)
            return self._exec_outcome(index, action, res), self._exec_extracts(action, res)

        if isinstance(action, WaitForExec):
            res = self.exec.wait_for(action)
            return self._exec_outcome(index, action, res), {}

        if isinstance(action, Sleep):
            time.sleep(max(0.0, min(30.0, action.seconds)))
            return StepOutcome(
                index=index, kind=kind, status=StepStatus.SUCCESS,
                duration_seconds=action.seconds, label=label,
            ), {}

        if isinstance(action, StoreCredential):
            credentials[action.key] = action.value
            return StepOutcome(
                index=index, kind=kind, status=StepStatus.SUCCESS,
                label=label, extracted={action.key: action.value},
            ), {}

        if isinstance(action, WriteFile):
            res = self.exec.write_file(action)
            return self._exec_outcome(index, action, res), {}

        raise SetupFlowError(f"unknown action type {kind} at step {index}")

    # -------- outcome/extraction helpers --------

    def _http_outcome(
        self, index: int, action: SetupAction, res: HttpStepResult,
    ) -> StepOutcome:
        status = StepStatus.SUCCESS if res.ok else StepStatus.FAILED
        if not res.ok and res.status_code is None and res.error_message and "timeout" in res.error_message.lower():
            status = StepStatus.TIMEOUT
        body_cap = _FAILURE_EXCERPT_LEN if status != StepStatus.SUCCESS else _SUCCESS_EXCERPT_LEN
        return StepOutcome(
            index=index,
            kind=type(action).__name__,
            status=status,
            duration_seconds=res.duration_seconds,
            label=getattr(action, "label", None),
            http_status_code=res.status_code,
            http_response_excerpt=(res.body or "")[:body_cap],
            http_request_method=_describe_http_method(action),
            http_request_url=res.final_url or _describe_http_url(action),
            http_request_headers_excerpt=_describe_http_headers(action),
            http_request_body_excerpt=_describe_http_body(action),
            http_response_headers_excerpt=_select_response_headers(res.headers),
            error_message=res.error_message,
        )

    def _exec_outcome(
        self, index: int, action: SetupAction, res: ExecStepResult,
    ) -> StepOutcome:
        status = StepStatus.SUCCESS if res.ok else StepStatus.FAILED
        if not res.ok and res.error_message and "timeout" in res.error_message.lower():
            status = StepStatus.TIMEOUT
        cap = _FAILURE_EXCERPT_LEN if status != StepStatus.SUCCESS else _SUCCESS_EXCERPT_LEN
        return StepOutcome(
            index=index,
            kind=type(action).__name__,
            status=status,
            duration_seconds=res.duration_seconds,
            label=getattr(action, "label", None),
            exec_exit_code=res.exit_code,
            exec_stdout_excerpt=(res.stdout or "")[-cap:],
            exec_stderr_excerpt=(res.stderr or "")[-cap:],
            error_message=res.error_message,
        )

    def _http_extracts(
        self, action: SetupAction, res: HttpStepResult,
    ) -> dict[str, str]:
        extracts: list[ExtractSpec] = getattr(action, "extract", []) or []
        if not extracts or not res.ok:
            return {}
        out: dict[str, str] = {}
        for spec in extracts:
            val = extract_from_http_response(
                spec,
                body=res.body,
                headers=res.headers,
                cookies=res.cookies,
                status_code=res.status_code,
            )
            if val is not None:
                out[spec.name] = val
        return out

    def _exec_extracts(
        self, action: SetupAction, res: ExecStepResult,
    ) -> dict[str, str]:
        extracts: list[ExtractSpec] = getattr(action, "extract", []) or []
        if not extracts or not res.ok:
            return {}
        out: dict[str, str] = {}
        for spec in extracts:
            val = extract_from_exec_result(
                spec,
                stdout=res.stdout,
                stderr=res.stderr,
                exit_code=res.exit_code if res.exit_code is not None else -1,
            )
            if val is not None:
                out[spec.name] = val
        return out

    # -------- substitution --------

    def _substitute_action(
        self, action: SetupAction, variables: dict[str, str],
    ) -> SetupAction:
        """Return a copy of the action with {{vars}} substituted in all template fields."""
        if isinstance(action, HttpRequest):
            return replace(
                action,
                path=substitute(action.path, variables),
                host=substitute(action.host, variables) if action.host else action.host,
                headers=substitute(action.headers, variables),
                body_form=substitute(action.body_form, variables) if action.body_form else None,
                body_json=substitute(action.body_json, variables) if action.body_json is not None else None,
                body_raw=substitute(action.body_raw, variables) if action.body_raw else None,
            )
        if isinstance(action, DockerExec):
            return replace(
                action,
                cmd=[substitute(x, variables) for x in action.cmd],
                env=substitute(action.env, variables),
                workdir=substitute(action.workdir, variables) if action.workdir else None,
            )
        if isinstance(action, WaitForHttp):
            return replace(
                action,
                path=substitute(action.path, variables),
                host=substitute(action.host, variables) if action.host else action.host,
            )
        if isinstance(action, WaitForExec):
            return replace(
                action,
                cmd=[substitute(x, variables) for x in action.cmd],
            )
        if isinstance(action, StoreCredential):
            return replace(
                action,
                value=substitute(action.value, variables),
            )
        if isinstance(action, WriteFile):
            return replace(
                action,
                path=substitute(action.path, variables),
                content=substitute(action.content, variables),
            )
        # Sleep: no templated fields
        return action


# -------- HTTP transcript helpers (for StepOutcome enrichment) --------


def _describe_http_method(action: SetupAction) -> Optional[str]:
    if isinstance(action, HttpRequest):
        return action.method
    if isinstance(action, WaitForHttp):
        return "GET"
    return None


def _describe_http_url(action: SetupAction) -> Optional[str]:
    """Best-effort URL string when the response carries no final_url
    (e.g. when the request never left because of a connection error)."""
    if not isinstance(action, (HttpRequest, WaitForHttp)):
        return None
    host = action.host or "<default-host>"
    port = action.port if action.port is not None else "<default-port>"
    return f"http://{host}:{port}{action.path or '/'}"


def _describe_http_headers(action: SetupAction) -> Optional[dict[str, str]]:
    """Return the request headers (post-substitution) or None when empty.

    We never echo back values for `Authorization` / `Cookie` payloads in
    full — they could contain freshly-captured session credentials and
    bloat the prompt. Length is preserved so the LLM still spots a
    wrong-shaped header.
    """
    if not isinstance(action, HttpRequest):
        return None
    if not action.headers:
        return None
    safe: dict[str, str] = {}
    for k, v in action.headers.items():
        kl = (k or "").lower()
        sv = str(v)
        if kl in ("authorization", "cookie") and len(sv) > 24:
            safe[str(k)] = f"<redacted len={len(sv)}>"
        else:
            safe[str(k)] = sv[:_REQUEST_BODY_EXCERPT_LEN]
    return safe


def _describe_http_body(action: SetupAction) -> Optional[str]:
    """Render the request body as a compact, readable excerpt.

    Encodes form bodies as `k=v&k=v`, JSON bodies as canonical JSON,
    raw bodies verbatim. Capped so a flow with many large requests can't
    blow past the prompt budget.
    """
    if not isinstance(action, HttpRequest):
        return None
    import json as _json
    from urllib.parse import urlencode as _urlencode

    if action.body_form is not None:
        try:
            return _urlencode(action.body_form)[:_REQUEST_BODY_EXCERPT_LEN]
        except Exception:
            return str(action.body_form)[:_REQUEST_BODY_EXCERPT_LEN]
    if action.body_json is not None:
        try:
            return _json.dumps(action.body_json, separators=(",", ":"))[
                :_REQUEST_BODY_EXCERPT_LEN
            ]
        except Exception:
            return str(action.body_json)[:_REQUEST_BODY_EXCERPT_LEN]
    if action.body_raw:
        return action.body_raw[:_REQUEST_BODY_EXCERPT_LEN]
    return None


def _select_response_headers(
    headers: Optional[dict[str, str]],
) -> Optional[dict[str, str]]:
    """Pick a small slice of response headers that disambiguate failures."""
    if not headers:
        return None
    out: dict[str, str] = {}
    for k, v in headers.items():
        if (k or "").lower() in _DIAGNOSTIC_RESPONSE_HEADERS:
            out[str(k)] = str(v)[:512]
    return out or None
