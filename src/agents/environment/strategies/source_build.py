"""
Source-build strategy — clone upstream at the vulnerable tag and let the LLM
author a Dockerfile grounded in ecosystem conventions.

This covers the long tail of CVEs that vulhub doesn't index and for which no
prebuilt Docker image of the vulnerable version exists. It's slower than
every other strategy (build phase measured in minutes) but has the widest
applicability — as long as the upstream repo is public and a tag/commit
markers the vulnerable build, we can usually get something running.

Flow:
1. Find an upstream Git repo URL from intel (candidate image notes,
   scaffold URLs, or `component.vendor/product` mapping).
2. Derive a git ref (tag) from `vulnerable_versions` + `fixed_version`.
3. Probe the repo for ecosystem markers (pom.xml, package.json, Gemfile,
   go.mod, requirements.txt, setup.py, Cargo.toml, composer.json) so the
   LLM doesn't have to guess the language.
4. Ask the LLM to synthesize a Dockerfile + compose pinned to that ref.
5. Emit the compose + Dockerfile + any `extra_files` for topology rewrite.

The Dockerfile does the clone inside the image (single-layer, cache-friendly),
which dodges host-side Git credentials and keeps the workflow dir small.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable, Optional

import structlog

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    PoCScaffold,
    PrimaryTarget,
    StrategyName,
)
from src.agents.environment.prompts import (
    SOURCE_BUILD_SYSTEM,
    build_source_build_user_prompt,
)
from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.topology import (
    TopologyError,
    rewrite_compose,
    write_workflow_files,
)
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)
from src.agents.specialized_exploits.source_code_fetcher import SourceCodeFetcher

logger = structlog.get_logger()


# Files we sniff to tell the LLM which ecosystem it's walking into.
ECOSYSTEM_MARKERS: tuple[tuple[str, str], ...] = (
    ("pom.xml", "java-maven"),
    ("build.gradle", "java-gradle"),
    ("build.gradle.kts", "java-gradle"),
    ("package.json", "node"),
    ("yarn.lock", "node-yarn"),
    ("Gemfile", "ruby"),
    ("go.mod", "go"),
    ("requirements.txt", "python"),
    ("pyproject.toml", "python"),
    ("setup.py", "python"),
    ("Cargo.toml", "rust"),
    ("composer.json", "php"),
    ("CMakeLists.txt", "c-cmake"),
    ("Makefile", "c-make"),
)


# Known-vendor → canonical GitHub repo mapping. Cheap fallback when the LLM
# doesn't emit a source URL. Keep this conservative — a wrong URL wastes
# a full build-phase attempt.
VENDOR_REPO_HINTS: dict[str, str] = {
    "apache struts": "https://github.com/apache/struts",
    "apache tomcat": "https://github.com/apache/tomcat",
    "apache shiro": "https://github.com/apache/shiro",
    "apache apisix": "https://github.com/apache/apisix",
    "apache airflow": "https://github.com/apache/airflow",
    "apache dubbo": "https://github.com/apache/dubbo",
    "apache solr": "https://github.com/apache/solr",
    "apache rocketmq": "https://github.com/apache/rocketmq",
    "apache druid": "https://github.com/apache/druid",
    "atlassian confluence": "https://github.com/atlassian/confluence",
    "atlassian jira": "https://github.com/atlassian/jira",
    "elastic elasticsearch": "https://github.com/elastic/elasticsearch",
    "gitea gitea": "https://github.com/go-gitea/gitea",
    "grafana grafana": "https://github.com/grafana/grafana",
    "hashicorp consul": "https://github.com/hashicorp/consul",
    "jenkins jenkins": "https://github.com/jenkinsci/jenkins",
    "nextcloud server": "https://github.com/nextcloud/server",
    "owncloud core": "https://github.com/owncloud/core",
    "rails rails": "https://github.com/rails/rails",
    "redmine redmine": "https://github.com/redmine/redmine",
    "sonatype nexus": "https://github.com/sonatype/nexus-public",
    "spring framework": "https://github.com/spring-projects/spring-framework",
    "wordpress wordpress": "https://github.com/WordPress/WordPress",
    "1panel": "https://github.com/1Panel-dev/1Panel",
    "discourse discourse": "https://github.com/discourse/discourse",
    "matrix-synapse": "https://github.com/matrix-org/synapse",
    "moodle moodle": "https://github.com/moodle/moodle",
}


class SourceBuildStrategy(Strategy):
    """Build the vulnerable version from source via an LLM-authored Dockerfile."""

    name = StrategyName.SOURCE_BUILD

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
        fetcher: Optional[SourceCodeFetcher] = None,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self.fetcher = fetcher or SourceCodeFetcher()
        self.logger = logger.bind(component="strategy_source_build")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        repo_url = self._pick_repo_url(intel)
        if not repo_url:
            self.logger.debug("source_build_no_repo", cve_id=intel.cve_id)
            return None

        ref = self._pick_ref(intel, repo_url=repo_url)

        if not self.llm_client.initialize():
            self.logger.warning("source_build_llm_unavailable", cve_id=intel.cve_id)
            return None

        build_hints = self._probe_build_hints(repo_url, ref)
        refinement_ctx = self._build_refinement_context(context)

        user_prompt = build_source_build_user_prompt(
            intel_json=intel.to_dict(),
            repo_url=repo_url,
            ref=ref,
            build_hints=build_hints,
            refinement_context=refinement_ctx,
        )

        if context.budget_llm_call_cb:
            context.budget_llm_call_cb()

        try:
            raw = self._call_llm_json(SOURCE_BUILD_SYSTEM, user_prompt)
        except Exception as e:
            self.logger.error(
                "source_build_llm_failed", cve_id=intel.cve_id, error=str(e)
            )
            return None

        if not raw:
            return None

        compose_src = raw.get("compose_yaml") or ""
        dockerfile = raw.get("dockerfile") or ""
        if not compose_src.strip() or not dockerfile.strip():
            self.logger.warning(
                "source_build_empty_output", cve_id=intel.cve_id
            )
            return None

        primary_service = raw.get("primary_service") or ""
        primary_port_raw = raw.get("primary_container_port") or 0
        try:
            primary_port = int(primary_port_raw)
        except (TypeError, ValueError):
            primary_port = intel.vuln_surface.expected_port or 80

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_src,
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
                "source_build_rewrite_failed", cve_id=intel.cve_id, error=str(e)
            )
            return None

        extra_files = {"Dockerfile": dockerfile}
        raw_extras = raw.get("extra_files") or {}
        if isinstance(raw_extras, dict):
            for rel, content in raw_extras.items():
                if isinstance(rel, str) and isinstance(content, str) and rel.strip():
                    # Don't let the LLM overwrite our rewritten compose.
                    if rel.strip() == "docker-compose.yml":
                        continue
                    extra_files[rel] = content

        probe_overrides: dict = {}
        raw_overrides = raw.get("probe_overrides") or {}
        if isinstance(raw_overrides, dict):
            for key in (
                "version_check_url",
                "version_check_pattern",
                "surface_check_url",
                "surface_check_expected_status",
            ):
                val = raw_overrides.get(key)
                if val not in (None, ""):
                    probe_overrides[key] = val

        workflow_dir = context.workflow_dir / "source_build"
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
            expected_startup_seconds=int(raw.get("expected_startup_seconds") or 180),
            extra_files=extra_files,
            probe_overrides=probe_overrides,
            source_description=str(
                raw.get("source_description")
                or f"source build from {repo_url}@{ref or 'unknown-ref'}"
            ),
            confidence=float(raw.get("confidence") or 0.5),
            refinement_rationale=(
                context.previous_diagnosis.root_cause_hypothesis
                if context.previous_diagnosis
                else None
            ),
        )

    # ------ repo/ref discovery ------

    def _pick_repo_url(self, intel: CVEEnvIntel) -> Optional[str]:
        """Locate an upstream source repo for the vulnerable component."""
        # 1. explicit scaffolds that point at upstream (heuristic: the repo
        #    path doesn't look like a PoC dump — prefer vendor-looking orgs).
        for scaffold in intel.public_poc_scaffolds or []:
            url = scaffold.source_url
            if not url:
                continue
            if _looks_like_upstream(url):
                return url

        # 2. candidate image notes sometimes include "see upstream: https://...".
        for img in intel.candidate_images or []:
            note = img.notes or ""
            m = re.search(r"(https?://github\.com/[^\s\"')]+)", note)
            if m:
                return m.group(1).rstrip(".,)")

        # 3. vendor/product → known-repo map
        vendor = (intel.component.vendor or "").lower().strip()
        product = (intel.component.product or "").lower().strip()
        keys = [
            f"{vendor} {product}",
            product,
            f"{vendor}/{product}",
        ]
        for key in keys:
            if not key:
                continue
            if key in VENDOR_REPO_HINTS:
                return VENDOR_REPO_HINTS[key]

        return None

    def _pick_ref(self, intel: CVEEnvIntel, repo_url: Optional[str] = None) -> Optional[str]:
        """Best-effort tag/commit for the vulnerable build.

        When a repo URL is given, fetches the real tag list and picks the
        closest match rather than blindly guessing a semver string that
        may not exist on the remote. Falls back to the guessing approach
        when the tag list is unavailable (no token, rate-limit, etc.).
        """
        candidates: list[str] = []

        for version in intel.vulnerable_versions or []:
            if not version:
                continue
            ref = _version_to_ref(version)
            if ref:
                candidates.append(ref)

        # Decrement-patch fallback from fixed_version.
        fixed = (intel.fixed_version or "").strip()
        if fixed:
            m = re.match(r"^(\d+)\.(\d+)\.(\d+)", fixed)
            if m:
                try:
                    patch = int(m.group(3))
                    if patch > 0:
                        candidates.append(f"v{m.group(1)}.{m.group(2)}.{patch - 1}")
                except ValueError:
                    pass

        if not candidates:
            return None

        # Validate against the real tag list when a URL is known.
        if repo_url:
            try:
                available = set(self.fetcher.list_tags(repo_url))
            except Exception:
                available = set()
            if available:
                for cand in candidates:
                    if cand in available:
                        return cand
                # No exact match — find the closest available tag whose
                # semver is lower than any fixed_version.
                best = _closest_tag(available, intel.fixed_version)
                if best:
                    return best

        # No tag list available: return the first candidate and hope.
        return candidates[0]

    # ------ repo content introspection ------

    def _probe_build_hints(self, repo_url: str, ref: Optional[str]) -> dict:
        """Peek at well-known files to tell the LLM what ecosystem this is."""
        hints: dict[str, object] = {"repo_url": repo_url, "ref": ref or "HEAD"}

        ecosystems: list[str] = []
        file_excerpts: dict[str, str] = {}

        for filename, ecosystem in ECOSYSTEM_MARKERS:
            try:
                fetched = self.fetcher.fetch_file(repo_url, filename, ref=ref or "master")
            except Exception:
                fetched = None
            if fetched and fetched.content:
                ecosystems.append(ecosystem)
                # Trim to a useful excerpt — the LLM doesn't need the full pom.
                file_excerpts[filename] = fetched.content[:1500]

        # Try README for a primary-port / run-command hint.
        for readme in ("README.md", "README.rst", "README"):
            try:
                fetched = self.fetcher.fetch_file(repo_url, readme, ref=ref or "master")
            except Exception:
                fetched = None
            if fetched and fetched.content:
                file_excerpts[readme] = fetched.content[:2000]
                break

        hints["ecosystems"] = ecosystems
        hints["file_excerpts"] = file_excerpts
        return hints

    # ------ refinement ------

    def _build_refinement_context(self, context: StrategyContext) -> Optional[dict]:
        if not context.previous_spec or not context.previous_diagnosis:
            return None
        logs_tail = ""
        if context.previous_logs:
            parts = [
                f"### {n}\n{tail[-1000:]}"
                for n, tail in context.previous_logs.items()
            ]
            logs_tail = "\n\n".join(parts)
        prev_df = (context.previous_spec.extra_files or {}).get("Dockerfile", "")
        return {
            "previous_dockerfile_excerpt": prev_df[:3000],
            "failure": {
                "failure_type": context.previous_diagnosis.failure_type.value,
                "error_summary": context.previous_diagnosis.error_summary,
                "root_cause_hypothesis": context.previous_diagnosis.root_cause_hypothesis,
                "suggested_refinements": context.previous_diagnosis.suggested_refinements,
            },
            "logs_tail": logs_tail,
        }

    # ------ LLM transport ------

    def _call_llm_json(self, system: str, user: str) -> dict:
        from src.agents.environment.intel import _extract_json_object

        cfg = self.llm_client.config
        if cfg.provider == "anthropic":
            message = self.llm_client.client.messages.create(
                model=cfg.model,
                max_tokens=cfg.max_tokens,
                temperature=cfg.temperature,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
            text = message.content[0].text
        else:
            response = self.llm_client.client.chat.completions.create(
                model=cfg.model,
                max_tokens=cfg.max_tokens,
                temperature=cfg.temperature,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            )
            text = response.choices[0].message.content
        return _extract_json_object(text)


# ------ module-local helpers ------


# Hosts we treat as probable upstream sources rather than PoC dumps.
_UPSTREAM_HOST_PATTERNS = (
    "github.com/apache/",
    "github.com/atlassian/",
    "github.com/elastic/",
    "github.com/spring-projects/",
    "github.com/wordpress/",
    "github.com/jenkinsci/",
    "github.com/grafana/",
    "github.com/redmine/",
    "github.com/discourse/",
    "github.com/moodle/",
    "github.com/nextcloud/",
    "github.com/sonatype/",
    "github.com/matrix-org/",
    "github.com/1panel-dev/",
    "github.com/go-gitea/",
)


def _looks_like_upstream(url: str) -> bool:
    lower = (url or "").lower()
    return any(pat in lower for pat in _UPSTREAM_HOST_PATTERNS)


def _closest_tag(available: set[str], fixed_version: Optional[str]) -> Optional[str]:
    """Find the highest available tag whose semver is strictly below fixed_version.

    Returns None when nothing useful can be determined from the tag set.
    """
    def _parse(tag: str):
        # Strip leading 'v', then parse up to 4 numeric components.
        t = tag.lstrip("v")
        parts = []
        for seg in t.split(".")[:4]:
            num = re.match(r"^\d+", seg)
            parts.append(int(num.group()) if num else 0)
        while len(parts) < 4:
            parts.append(0)
        return tuple(parts)

    fixed_tuple = None
    if fixed_version:
        try:
            fixed_tuple = _parse(fixed_version.lstrip("v"))
        except Exception:
            pass

    best_tag: Optional[str] = None
    best_ver: Optional[tuple] = None
    for tag in available:
        try:
            ver = _parse(tag)
        except Exception:
            continue
        if fixed_tuple is not None and ver >= fixed_tuple:
            continue
        if best_ver is None or ver > best_ver:
            best_ver = ver
            best_tag = tag
    return best_tag


def _version_to_ref(version: str) -> Optional[str]:
    """
    Convert a version string into a plausible git tag.

    Upstream tag conventions vary wildly; we pick the two most common forms
    (`v1.2.3` and `1.2.3`). The LLM can still override in its Dockerfile if
    introspection shows a non-standard tag scheme.
    """
    v = (version or "").strip()
    if not v:
        return None
    if v.lower().startswith("v") and v[1:2].isdigit():
        return v
    if re.match(r"^\d+(\.\d+){1,3}", v):
        return f"v{v}"
    return None
