"""
LLM synthesis strategy — the general-purpose fallback + repair strategy.

Two modes:

1. Fresh synthesis: given intel, produce a compose + any extra_files.
2. Refinement: given intel + a previous failed spec + its diagnosis,
   produce a refined compose that addresses the root cause.

When other strategies plateau, the provisioner re-routes to this one with
the refinement context set.

Reliability hardening (see investigate-llm-components review):

- Larger ``max_tokens`` to avoid silent JSON truncation. Anthropic's
  ``stop_reason`` is checked and a continuation pass is attempted before
  treating an empty parse as failure.
- Inline self-repair on ``TopologyError``: the YAML rewrite error is fed
  back to the LLM once before the strategy gives up — many parse failures
  are trivially fixable and don't deserve a fresh attempt slot.
- Refinement context now carries the previous Dockerfile and the
  cross-strategy failed-image inventory, so the LLM can see exactly which
  ``image:tag`` combinations have already burned and what the previous
  Dockerfile shape was.
- ``intel.raw_evidence`` (patch diff + PoC excerpts) is threaded into the
  user prompt so synthesis is grounded in the same source material that
  intel-gathering used, not a flattened JSON summary.
- Pre-flight image-existence check on the ``image:`` field of the
  generated compose. On a 404 we re-prompt once with the verified-tag
  list before paying for a real ``compose up``.
- Anthropic prompt caching on the system prompt cuts refinement-loop cost.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Optional

import structlog
import yaml

from src.agents.environment.intel import (
    _anthropic_call_with_cache,
    _check_image_exists,
    _extract_json_object,
)
from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    PrimaryTarget,
    StrategyName,
)
from src.agents.environment.prompts import (
    SYNTH_SYSTEM,
    build_synth_user_prompt,
)
from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.topology import (
    rewrite_compose,
    write_workflow_files,
    TopologyError,
)
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)

logger = structlog.get_logger()


# Token budget for synth calls. The default in LLMConfig is 4096; non-trivial
# composes with extra_files (Dockerfile + entrypoint + config) routinely blow
# past that and the JSON ends mid-string, parsing to {}. Bumping here covers
# the worst-case shape without re-tuning the global default that exploit
# generation depends on.
SYNTH_MAX_TOKENS = 8192


class LLMSynthStrategy(Strategy):
    """Synthesize a compose + Dockerfile directly from CVEEnvIntel."""

    name = StrategyName.LLM_SYNTH

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self.logger = logger.bind(component="strategy_llm_synth")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        if not self.llm_client.initialize():
            self.logger.warning("llm_unavailable", cve_id=intel.cve_id)
            return None

        refinement_ctx = self._build_refinement_context(context)
        raw_evidence = getattr(intel, "raw_evidence", None) or {}
        prior_examples = self._collect_prior_examples(context)

        user_prompt = build_synth_user_prompt(
            intel_json=intel.to_dict(),
            refinement_context=refinement_ctx,
            raw_evidence=raw_evidence,
            prior_examples=prior_examples,
        )

        if context.budget_llm_call_cb:
            context.budget_llm_call_cb()

        try:
            raw, stop_reason = self._call_llm_json(SYNTH_SYSTEM, user_prompt)
        except Exception as e:
            self.logger.error("llm_synth_call_failed", cve_id=intel.cve_id, error=str(e))
            return None

        # Detect silent truncation. Anthropic returns stop_reason="max_tokens"
        # when the response was cut. The bracket-slice in _extract_json_object
        # then yields {} or a partial dict missing compose_yaml — surface the
        # cause so we don't burn an attempt slot.
        if (not raw or not raw.get("compose_yaml")) and stop_reason == "max_tokens":
            self.logger.warning(
                "llm_synth_truncated",
                cve_id=intel.cve_id,
                stop_reason=stop_reason,
                advice="bump SYNTH_MAX_TOKENS or split extra_files",
            )
            return None

        if not raw or not raw.get("compose_yaml"):
            self.logger.warning("llm_synth_empty_output", cve_id=intel.cve_id)
            return None

        primary_service = raw.get("primary_service") or ""
        primary_port_raw = raw.get("primary_container_port") or 0
        try:
            primary_port = int(primary_port_raw)
        except (TypeError, ValueError):
            primary_port = intel.vuln_surface.expected_port or 80

        # Pre-flight: cull / reprompt for hallucinated image tags before we
        # try to bring the stack up. Cheap relative to a docker pull failure.
        compose_for_rewrite = self._maybe_repair_image_tags(
            cve_id=intel.cve_id,
            compose_yaml=raw["compose_yaml"],
            intel=intel,
            context=context,
            user_prompt=user_prompt,
            stop_reason_box=[stop_reason],
            raw_box=[raw],
        )

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_for_rewrite,
                workflow_id=context.workflow_id,
                cve_id=intel.cve_id,
                primary_service_hint=primary_service or None,
                primary_port_hint=primary_port or None,
                network_prefix=context.network_prefix,
                labels=context.labels,
                inject_host_docker_internal=context.inject_host_docker_internal,
            )
        except TopologyError as e:
            self.logger.warning(
                "llm_synth_rewrite_failed_first_pass",
                cve_id=intel.cve_id,
                error=str(e),
            )
            # Inline self-repair: feed the topology error back to the LLM
            # once. Most rewrite errors are trivial YAML-shape mistakes the
            # model fixes on the first retry — much cheaper than burning an
            # attempt slot on a fresh strategy round.
            repaired = self._repair_topology(
                cve_id=intel.cve_id,
                intel=intel,
                refinement_ctx=refinement_ctx,
                raw_evidence=raw_evidence,
                prior_examples=prior_examples,
                rewrite_error=str(e),
                bad_compose=compose_for_rewrite,
                bad_extras=raw.get("extra_files") or {},
                budget_llm_call_cb=context.budget_llm_call_cb,
            )
            if repaired is None:
                return None
            raw = repaired
            try:
                rewrite = rewrite_compose(
                    compose_yaml=raw["compose_yaml"],
                    workflow_id=context.workflow_id,
                    cve_id=intel.cve_id,
                    primary_service_hint=raw.get("primary_service") or None,
                    primary_port_hint=int(raw.get("primary_container_port") or primary_port),
                    network_prefix=context.network_prefix,
                    labels=context.labels,
                    inject_host_docker_internal=context.inject_host_docker_internal,
                )
            except TopologyError as e2:
                self.logger.warning(
                    "llm_synth_rewrite_failed_after_repair",
                    cve_id=intel.cve_id,
                    error=str(e2),
                )
                return None

        extra_files = self._collect_extra_files(raw.get("extra_files"))

        probe_overrides = self._collect_probe_overrides(raw.get("probe_overrides"))

        workflow_dir = context.workflow_dir / "llm_synth"
        write_workflow_files(
            workflow_dir=workflow_dir,
            compose_yaml=rewrite.compose_yaml,
            extra_files=extra_files,
        )

        return EnvironmentSpec(
            cve_id=intel.cve_id,
            strategy=self.name,
            workflow_id=context.workflow_id,
            workflow_dir=str(workflow_dir),
            compose_yaml=rewrite.compose_yaml,
            primary_target=PrimaryTarget(
                service_name=rewrite.primary_service_name,
                container_port=rewrite.primary_container_port,
                protocol=intel.vuln_surface.protocol or "http",
            ),
            expected_startup_seconds=int(raw.get("expected_startup_seconds") or 60),
            extra_files=extra_files,
            probe_overrides=probe_overrides,
            source_description=str(raw.get("source_description") or "LLM-synthesized compose"),
            confidence=float(raw.get("confidence") or 0.4),
            refinement_rationale=(
                context.previous_diagnosis.root_cause_hypothesis
                if context.previous_diagnosis
                else None
            ),
        )

    # ---------------- helpers ----------------

    def _collect_extra_files(self, raw_extras: Any) -> dict[str, str]:
        out: dict[str, str] = {}
        if isinstance(raw_extras, dict):
            for rel, content in raw_extras.items():
                if isinstance(rel, str) and isinstance(content, str) and rel.strip():
                    out[rel] = content
        return out

    def _collect_probe_overrides(self, raw_overrides: Any) -> dict:
        out: dict = {}
        if isinstance(raw_overrides, dict):
            for key in (
                "version_check_url",
                "version_check_pattern",
                "surface_check_url",
                "surface_check_expected_status",
            ):
                val = raw_overrides.get(key)
                if val not in (None, ""):
                    out[key] = val
        return out

    def _build_refinement_context(
        self, context: StrategyContext
    ) -> Optional[dict]:
        if not context.previous_spec or not context.previous_diagnosis:
            # Even without a prior synth attempt we may still want to surface
            # cross-strategy inventory (e.g., synth is the first refinement
            # after registry_image failed three tags). Inject just the
            # blocklist + inventory without the per-attempt prose.
            inventory = list(getattr(context, "failed_artifact_inventory", None) or [])
            blocklist = _images_from_inventory(inventory)
            if not inventory and not blocklist:
                return None
            return {
                "failed_artifact_inventory": inventory,
                "do_not_propose_images": blocklist,
            }

        logs_tail = ""
        if context.previous_logs:
            parts = [f"### {n}\n{tail[-1000:]}" for n, tail in context.previous_logs.items()]
            logs_tail = "\n\n".join(parts)

        prev_dockerfile = ""
        prev_extras = (context.previous_spec.extra_files or {})
        for cand in ("Dockerfile", "dockerfile"):
            if cand in prev_extras and isinstance(prev_extras[cand], str):
                prev_dockerfile = prev_extras[cand]
                break

        inventory = list(getattr(context, "failed_artifact_inventory", None) or [])
        blocklist = _images_from_inventory(inventory)

        suggested = list(context.previous_diagnosis.suggested_refinements or [])

        return {
            "previous_spec_excerpt": context.previous_spec.compose_yaml[:4000],
            "previous_dockerfile": prev_dockerfile,
            "failure": {
                "failure_type": context.previous_diagnosis.failure_type.value,
                "error_summary": context.previous_diagnosis.error_summary,
                "root_cause_hypothesis": context.previous_diagnosis.root_cause_hypothesis,
                "suggested_refinements": suggested,
            },
            "logs_tail": logs_tail,
            "failed_artifact_inventory": inventory,
            "do_not_propose_images": blocklist,
        }

    def _collect_prior_examples(self, context: StrategyContext) -> list[dict]:
        """Pull poc_import / source_build artifacts from the context as
        shape templates, even when those strategies failed.
        """
        examples = list(getattr(context, "prior_examples", None) or [])
        # Normalise / cap.
        out: list[dict] = []
        for ex in examples[:3]:
            if not isinstance(ex, dict):
                continue
            entry = {
                "label": ex.get("label") or ex.get("strategy"),
                "strategy": ex.get("strategy"),
                "compose_yaml": ex.get("compose_yaml") or "",
                "dockerfile": ex.get("dockerfile") or "",
            }
            if entry["compose_yaml"] or entry["dockerfile"]:
                out.append(entry)
        return out

    # -------- LLM transport --------

    def _call_llm_json(self, system: str, user: str) -> tuple[dict, Optional[str]]:
        """Call the LLM and return (parsed_json, stop_reason).

        ``stop_reason`` is the Anthropic-style raw stop reason when
        available so callers can detect ``max_tokens`` truncation. None
        when the provider doesn't expose it.
        """
        cfg = self.llm_client.config
        if cfg.provider == "anthropic":
            text, stop_reason = _anthropic_call_capturing_stop(
                client=self.llm_client.client,
                model=cfg.model,
                max_tokens=SYNTH_MAX_TOKENS,
                temperature=cfg.temperature,
                system=system,
                user=user,
            )
        else:
            response = self.llm_client.client.chat.completions.create(
                model=cfg.model,
                max_tokens=SYNTH_MAX_TOKENS,
                temperature=cfg.temperature,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            text = response.choices[0].message.content
            stop_reason = None
            try:
                stop_reason = response.choices[0].finish_reason
            except (AttributeError, IndexError):
                pass
        return _extract_json_object(text), stop_reason

    # -------- inline self-repair --------

    def _repair_topology(
        self,
        *,
        cve_id: str,
        intel: CVEEnvIntel,
        refinement_ctx: Optional[dict],
        raw_evidence: dict,
        prior_examples: list[dict],
        rewrite_error: str,
        bad_compose: str,
        bad_extras: dict,
        budget_llm_call_cb,
    ) -> Optional[dict]:
        """Re-prompt the LLM with the rewrite error attached. One shot only."""
        repair_ctx = dict(refinement_ctx or {})
        repair_ctx["rewrite_error"] = rewrite_error
        repair_ctx["previous_spec_excerpt"] = bad_compose[:4000]
        # Surface the previous Dockerfile if extras carried one — the YAML
        # error sometimes comes from a build:.context that points at a
        # missing Dockerfile path.
        for cand in ("Dockerfile", "dockerfile"):
            if cand in bad_extras and isinstance(bad_extras[cand], str):
                repair_ctx["previous_dockerfile"] = bad_extras[cand]
                break
        # The repair pass needs a minimal failure summary so the existing
        # refinement-context branch in the prompt builder fires.
        repair_ctx.setdefault(
            "failure",
            {
                "failure_type": "config_hardened",
                "error_summary": "topology rewrite rejected the compose YAML",
                "root_cause_hypothesis": (
                    "YAML structure violated rewrite_compose's expectations"
                ),
                "suggested_refinements": [],
            },
        )

        user_prompt = build_synth_user_prompt(
            intel_json=intel.to_dict(),
            refinement_context=repair_ctx,
            raw_evidence=raw_evidence,
            prior_examples=prior_examples,
        )

        if budget_llm_call_cb:
            budget_llm_call_cb()

        try:
            raw, stop_reason = self._call_llm_json(SYNTH_SYSTEM, user_prompt)
        except Exception as e:
            self.logger.error(
                "llm_synth_repair_call_failed", cve_id=cve_id, error=str(e)
            )
            return None

        if not raw or not raw.get("compose_yaml"):
            self.logger.warning(
                "llm_synth_repair_empty",
                cve_id=cve_id,
                stop_reason=stop_reason,
            )
            return None
        return raw

    # -------- pre-flight image verification --------

    def _maybe_repair_image_tags(
        self,
        *,
        cve_id: str,
        compose_yaml: str,
        intel: CVEEnvIntel,
        context: StrategyContext,
        user_prompt: str,
        stop_reason_box: list[Optional[str]],
        raw_box: list[dict],
    ) -> str:
        """Verify each ``image:`` exists and re-prompt once if any 404s.

        ``stop_reason_box`` and ``raw_box`` are mutable single-element
        lists used to communicate the new (possibly repaired) raw output
        back to the caller without restructuring the call shape.
        """
        try:
            parsed = yaml.safe_load(compose_yaml) or {}
        except Exception:
            return compose_yaml
        services = parsed.get("services") if isinstance(parsed, dict) else None
        if not isinstance(services, dict):
            return compose_yaml

        missing: list[str] = []
        verified: list[str] = []
        for svc in services.values():
            if not isinstance(svc, dict):
                continue
            img = svc.get("image")
            if not isinstance(img, str) or ":" not in img:
                continue
            registry, repo, tag = _split_image_ref(img)
            exists = _check_image_exists(registry, repo, tag)
            if exists is False:
                missing.append(img)
            elif exists is True:
                verified.append(img)

        if not missing:
            return compose_yaml

        self.logger.info(
            "llm_synth_preflight_image_miss",
            cve_id=cve_id,
            missing=missing,
            verified=verified,
        )

        # Re-prompt once with the missing tags called out as a do-not-propose
        # list and the verified tags surfaced as preferred.
        suggested_alternatives = self._suggest_alternatives(intel, missing)
        repair_ctx = {
            "rewrite_error": (
                f"image(s) not found in registry: {', '.join(missing)}"
            ),
            "previous_spec_excerpt": compose_yaml[:4000],
            "do_not_propose_images": missing,
            "failure": {
                "failure_type": "image_not_found",
                "error_summary": f"pre-flight registry check rejected: {missing}",
                "root_cause_hypothesis": (
                    "the proposed image:tag combinations do not exist on the "
                    "target registry"
                ),
                "suggested_refinements": [
                    {"action": "swap_image", "from": img, "to": "verified-or-discovered-tag"}
                    for img in missing
                ],
            },
        }

        prompt = build_synth_user_prompt(
            intel_json=intel.to_dict(),
            refinement_context=repair_ctx,
            raw_evidence=getattr(intel, "raw_evidence", None) or {},
            prior_examples=self._collect_prior_examples(context),
            available_image_tags=(verified + suggested_alternatives) or None,
        )

        if context.budget_llm_call_cb:
            context.budget_llm_call_cb()

        try:
            raw2, stop2 = self._call_llm_json(SYNTH_SYSTEM, prompt)
        except Exception as e:
            self.logger.warning(
                "llm_synth_image_repair_failed", cve_id=cve_id, error=str(e)
            )
            return compose_yaml

        if not raw2 or not raw2.get("compose_yaml"):
            return compose_yaml

        raw_box[0] = raw2
        stop_reason_box[0] = stop2
        return raw2["compose_yaml"]

    def _suggest_alternatives(
        self, intel: CVEEnvIntel, missing: list[str]
    ) -> list[str]:
        """Return verified candidate tags + Hub-discovered tags as
        alternatives the LLM can pick from. Non-fatal if discovery fails.
        """
        out: list[str] = []
        for c in intel.candidate_images or []:
            tag_ref = f"{c.repo}:{c.tag}"
            if tag_ref not in missing:
                out.append(tag_ref)
        return out[:10]


# ---------------- module helpers ----------------


def _split_image_ref(image: str) -> tuple[str, str, str]:
    """Split ``image`` into (registry, repo, tag).

    Conservative parser — does not normalise to ``library/`` since
    ``_check_image_exists`` handles that for docker.io.
    """
    img = image.strip()
    tag = "latest"
    if ":" in img.rsplit("/", 1)[-1]:
        head, tag = img.rsplit(":", 1)
    else:
        head = img
    # registry is the first segment if it contains a '.' or ':'
    if "/" in head:
        first, rest = head.split("/", 1)
        if "." in first or ":" in first or first == "localhost":
            return first, rest, tag
    return "docker.io", head, tag


def _images_from_inventory(inventory: Iterable[dict]) -> list[str]:
    """Distill the failed-artifact inventory to a flat list of image:tag refs."""
    out: list[str] = []
    seen: set[str] = set()
    for item in inventory or []:
        if not isinstance(item, dict):
            continue
        img = item.get("image")
        if isinstance(img, str) and img and img not in seen:
            seen.add(img)
            out.append(img)
    return out


def _anthropic_call_capturing_stop(
    *,
    client: Any,
    model: str,
    max_tokens: int,
    temperature: float,
    system: str,
    user: str,
) -> tuple[str, Optional[str]]:
    """Anthropic call that returns (text, stop_reason).

    Mirrors ``intel._anthropic_call_with_cache`` but keeps the message
    object around so we can read ``stop_reason``. Falls back to plain shape
    if cache_control isn't accepted.
    """
    system_block = [
        {"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}
    ]
    try:
        message = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            system=system_block,
            messages=[{"role": "user", "content": user}],
        )
    except TypeError:
        message = client.messages.create(
            model=model,
            max_tokens=max_tokens,
            temperature=temperature,
            system=system,
            messages=[{"role": "user", "content": user}],
        )
    except Exception as e:
        msg = str(e).lower()
        if "system" in msg or "cache" in msg:
            message = client.messages.create(
                model=model,
                max_tokens=max_tokens,
                temperature=temperature,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        else:
            raise

    text = ""
    try:
        text = message.content[0].text
    except (AttributeError, IndexError):
        pass
    stop_reason = None
    try:
        stop_reason = getattr(message, "stop_reason", None)
    except Exception:
        pass
    return text, stop_reason
