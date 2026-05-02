"""
LLM-judged probe verdict.

When the heuristic surface check fails on an HTTP response that does not
match a hardcoded "good" pattern (status 200-499 etc.), this module asks the
LLM whether the response actually represents a healthy application surface.

This catches the failure mode that bit us repeatedly: the heuristic decides
404 means "unhealthy" without considering that the URL was the wrong place
to look in the first place. The LLM, given the response evidence and the
CVE context, can answer the right question: "is the app up?".

The verdict is purely upgrade-only — it can flip a heuristic FAILED into
PASSED (and update the surface_ok / passed flags in place). It cannot
downgrade a heuristic PASS, because that path doesn't go through this module.
Cached in-process by (cve_id, url, status, body_hash) so repeated calls in
the same provisioning attempt are free.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Optional

import structlog

from src.agents.environment.models import CVEEnvIntel, ProbeResult
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)

logger = structlog.get_logger()


PROBE_VERDICT_SYSTEM = """You judge whether a Docker container is hosting a
working instance of an application that an exploit could attempt against.

You will be given a CVE id, the affected component, and an HTTP response the
readiness probe captured from the container. Your single job: decide whether
the application is RUNNING and SERVING HTTP. You are NOT validating that the
specific vulnerability is exploitable — that is the exploit's job, not yours.

A healthy verdict means: the HTTP server is responding and the body / headers
are consistent with the affected product (or any web app reasonable for it).

Examples that should be HEALTHY:
- 302 redirect to /login or /setup (app is up, just unauthenticated/uninstalled)
- 404 at a setup wizard endpoint that already finished (app is fully up)
- 401/403 with WWW-Authenticate header (app is up, requires auth)
- 200 with a generic landing page that doesn't mention the product by name

Examples that should be UNHEALTHY:
- 502/503/504 (gateway/upstream errors — server not actually serving)
- Connection-refused / TLS handshake failures (no HTTP at all)
- 200 from a generic "It works!" / nginx default page when CVE expects a
  specific product (decoy synth gone wrong)
- HTML body explicitly containing "service unavailable" or
  "still starting up" / migration banner

Output strict JSON, no prose:
{
  "healthy": true|false,
  "confidence": 0.0,
  "reason": "one short sentence"
}
"""


@dataclass
class ProbeVerdict:
    """Result returned by the LLM verdict."""

    healthy: bool
    confidence: float
    reason: str


class LLMProbeVerdict:
    """LLM-driven re-judge of an ambiguous probe outcome."""

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self._cache: dict[tuple, ProbeVerdict] = {}
        self.logger = logger.bind(component="probe_verdict")

    def judge(
        self,
        *,
        cve_id: str,
        intel: CVEEnvIntel,
        result: ProbeResult,
        probe_spec: dict[str, Any],
        budget_llm_call_cb=None,
    ) -> Optional[ProbeVerdict]:
        """Ask the LLM whether the probe response represents a healthy app.

        Returns None when no LLM call was made (no client, no body, or
        no status code to judge — the caller should keep the heuristic
        verdict). Returns a ProbeVerdict otherwise.
        """
        # We need a status code or response body to judge. Without one
        # there's nothing the LLM can reason about beyond what the
        # heuristic already saw.
        status = result.surface_status_code
        body = result.raw_response_excerpt or ""
        if status is None and not body:
            return None

        url = probe_spec.get("surface_check_url") or (
            f"http://{probe_spec.get('reachability_host')}:"
            f"{probe_spec.get('reachability_port')}/"
        )

        cache_key = (
            cve_id,
            url,
            status,
            hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:16],
        )
        if cache_key in self._cache:
            return self._cache[cache_key]

        if not self.llm_client.initialize():
            return None

        if budget_llm_call_cb:
            budget_llm_call_cb()

        try:
            user_prompt = _build_user_prompt(
                cve_id=cve_id, intel=intel, result=result, probe_spec=probe_spec, url=url,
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
                    max_tokens=512,
                    temperature=0.0,
                    system=PROBE_VERDICT_SYSTEM,
                    user=user_prompt,
                )
            else:
                response = self.llm_client.client.chat.completions.create(
                    model=cfg.model,
                    max_tokens=512,
                    temperature=0.0,
                    messages=[
                        {"role": "system", "content": PROBE_VERDICT_SYSTEM},
                        {"role": "user", "content": user_prompt},
                    ],
                )
                text = response.choices[0].message.content

            raw = _extract_json_object(text)
            if not raw:
                return None
            verdict = ProbeVerdict(
                healthy=bool(raw.get("healthy")),
                confidence=float(raw.get("confidence") or 0.0),
                reason=str(raw.get("reason") or ""),
            )
            self._cache[cache_key] = verdict
            self.logger.info(
                "probe_verdict",
                cve_id=cve_id,
                url=url,
                status=status,
                healthy=verdict.healthy,
                confidence=verdict.confidence,
                reason=verdict.reason[:120],
            )
            return verdict
        except Exception as e:
            self.logger.warning("probe_verdict_failed", error=str(e))
            return None


def _build_user_prompt(
    *,
    cve_id: str,
    intel: CVEEnvIntel,
    result: ProbeResult,
    probe_spec: dict,
    url: str,
) -> str:
    component = intel.component
    product = " ".join(
        x for x in (component.vendor, component.product) if x
    ) or "(unknown product)"
    versions = ", ".join(intel.vulnerable_versions[:3]) if intel.vulnerable_versions else "(unknown)"

    body_excerpt = (result.raw_response_excerpt or "")[:1500]
    return f"""## CVE
{cve_id}

## Affected component
{product} (vulnerable versions: {versions})

## Probe response
- URL: {url}
- HTTP status: {result.surface_status_code}
- Reachability OK: {result.reachability_ok}
- Heuristic surface_ok: {result.surface_ok}
- Heuristic version_ok: {result.version_ok}
- Probe error message: {(result.error_message or '')[:300]}

## Response body excerpt (truncated)
```
{body_excerpt}
```

Decide: is the application running and serving HTTP for {product}? Output JSON.
"""
