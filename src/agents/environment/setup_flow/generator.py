"""
Setup-flow generator: LLM → validated SetupAction list.

The generator is intentionally thin. It:

- Prepares a trimmed view of CVE intel + compose topology.
- Calls the LLM with `SETUP_FLOW_SYSTEM` and a per-CVE user prompt.
- Strips any markdown fences and slices to the outermost `{...}`.
- Validates the result through `schema.parse_action_list`, which is the
  only legal path from raw JSON to typed actions.

It does NOT execute anything — that is the runner's job. It is the
counterpart to `ExploitLLMClient`-backed generators elsewhere in the
codebase, but with a much smaller action grammar.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Optional

import structlog

from src.agents.environment.setup_flow.models import (
    SetupAction,
    SetupFlowError,
)
from src.agents.environment.setup_flow.prompts import (
    SETUP_FLOW_SYSTEM,
    build_user_prompt,
)
from src.agents.environment.setup_flow.schema import (
    parse_action_list,
    parse_probe_overrides,
)
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)


logger = structlog.get_logger()


@dataclass
class GeneratorResult:
    """Outcome of one generator call."""
    actions: list[SetupAction]
    notes: str = ""
    raw_json: Optional[dict[str, Any]] = None
    # Optional probe overrides the LLM asked the provisioner to apply
    # after the flow runs (e.g. a post-setup version-fingerprint URL).
    probe_overrides: dict[str, Any] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.probe_overrides is None:
            self.probe_overrides = {}


class SetupFlowGenerator:
    """Generate a validated SetupAction list from CVE intel + compose topology."""

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self.logger = logger.bind(component="setup_flow_generator")

    def generate(
        self,
        *,
        cve_id: str,
        intel_json: dict[str, Any],
        compose_services: list[str],
        workflow_id: str,
        primary_service: Optional[str] = None,
        primary_port: Optional[int] = None,
        refinement_context: Optional[dict[str, Any]] = None,
        budget_llm_call_cb: Optional[Callable[[], None]] = None,
    ) -> GeneratorResult:
        """Call the LLM and return validated actions.

        Raises:
            SetupFlowError: when the LLM is unavailable, returns
                unparseable JSON, or the actions violate the schema.
        """
        if not self.llm_client.initialize():
            raise SetupFlowError("setup_flow_generator: LLM unavailable")

        user_prompt = build_user_prompt(
            cve_id=cve_id,
            intel_json=intel_json or {},
            compose_services=compose_services or [],
            primary_service=primary_service,
            primary_port=primary_port,
            workflow_id=workflow_id,
            refinement_context=refinement_context,
        )

        if budget_llm_call_cb is not None:
            try:
                budget_llm_call_cb()
            except Exception as e:  # budget callbacks must never crash the caller
                self.logger.warning("budget_cb_error", error=str(e))

        try:
            raw_text = self._call_llm(SETUP_FLOW_SYSTEM, user_prompt)
        except Exception as e:
            raise SetupFlowError(f"setup_flow_generator: LLM call failed: {e}") from e

        raw_json = _extract_json_object(raw_text)
        if not raw_json:
            raise SetupFlowError("setup_flow_generator: no JSON object in LLM response")

        allowed_services = set(compose_services or [])
        try:
            actions = parse_action_list(raw_json, allowed_services=allowed_services or None)
        except SetupFlowError:
            raise
        except Exception as e:
            raise SetupFlowError(f"setup_flow_generator: action parse failed: {e}") from e

        notes = ""
        if isinstance(raw_json.get("notes"), str):
            notes = raw_json["notes"]

        probe_overrides = parse_probe_overrides(raw_json.get("probe_overrides"))

        self.logger.info(
            "setup_flow_generated",
            cve_id=cve_id,
            action_count=len(actions),
            refinement=refinement_context is not None,
            probe_override_keys=sorted(probe_overrides.keys()),
        )
        return GeneratorResult(
            actions=actions,
            notes=notes,
            raw_json=raw_json,
            probe_overrides=probe_overrides,
        )

    # -------- internals --------

    def _call_llm(self, system: str, user: str) -> str:
        """Invoke the underlying Anthropic/OpenAI client and return raw text.

        Uses prompt caching on Anthropic so repeated refinement calls within
        the same provisioning attempt don't re-tokenise the (large) system prompt.
        """
        cfg = self.llm_client.config
        if cfg.provider == "anthropic":
            system_block = [
                {"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}
            ]
            try:
                message = self.llm_client.client.messages.create(
                    model=cfg.model,
                    max_tokens=cfg.max_tokens,
                    temperature=cfg.temperature,
                    system=system_block,
                    messages=[{"role": "user", "content": user}],
                )
            except TypeError:
                message = self.llm_client.client.messages.create(
                    model=cfg.model,
                    max_tokens=cfg.max_tokens,
                    temperature=cfg.temperature,
                    system=system,
                    messages=[{"role": "user", "content": user}],
                )
            return message.content[0].text
        response = self.llm_client.client.chat.completions.create(
            model=cfg.model,
            max_tokens=cfg.max_tokens,
            temperature=cfg.temperature,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return response.choices[0].message.content or ""


def _extract_json_object(text: str) -> dict[str, Any]:
    """Extract the outermost JSON object from an LLM response."""
    if not text:
        return {}
    s = text.strip()
    if s.startswith("```"):
        lines = [ln for ln in s.splitlines() if not ln.startswith("```")]
        s = "\n".join(lines).strip()
    first = s.find("{")
    last = s.rfind("}")
    if first == -1 or last == -1 or last < first:
        return {}
    try:
        parsed = json.loads(s[first : last + 1])
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}
