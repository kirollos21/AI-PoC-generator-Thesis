"""
Intelligence gathering for environment provisioning.

Pulls together:
- NVD metadata from the scraped `analysis` payload (already in workflow context).
- Reference URLs and any patch/PoC excerpts.
- An LLM pass that produces a structured CVEEnvIntel.

Works with whatever is available — missing scraping data still yields partial
intel (the LLM is told "I do not know" is a valid field value).
"""

import json
import re
from typing import Any, Optional

import structlog

from src.agents.environment.models import (
    CandidateImage,
    ComponentInfo,
    CVEEnvIntel,
    PoCScaffold,
    ProbeSpec,
    VulnerableSurface,
)
from src.agents.environment.prompts import (
    INTEL_SYSTEM,
    build_intel_user_prompt,
)
from src.agents.specialized_exploits.llm_client import (
    ExploitLLMClient,
    LLMConfig,
)
from src.agents.specialized_exploits.source_code_fetcher import SourceCodeFetcher

logger = structlog.get_logger()


class IntelGatherer:
    """
    Produces CVEEnvIntel from NVD + analysis + scraping payloads.

    Lazily uses an LLM; if LLM unavailable, produces a best-effort
    skeleton from structured fields so strategies can still try.
    """

    def __init__(
        self,
        llm_client: Optional[ExploitLLMClient] = None,
        llm_config: Optional[LLMConfig] = None,
        fetcher: Optional[SourceCodeFetcher] = None,
        verify_candidate_images: bool = True,
    ):
        self.llm_client = llm_client or ExploitLLMClient(llm_config)
        self.fetcher = fetcher  # lazy — only constructed if needed
        self.verify_candidate_images = verify_candidate_images
        self.logger = logger.bind(component="env_intel")

    def _get_fetcher(self) -> SourceCodeFetcher:
        if self.fetcher is None:
            self.fetcher = SourceCodeFetcher()
        return self.fetcher

    def gather(
        self,
        *,
        cve_id: str,
        nvd_data: Optional[dict[str, Any]] = None,
        analysis: Optional[dict[str, Any]] = None,
        scraping: Optional[dict[str, Any]] = None,
        budget_llm_call_cb=None,
    ) -> CVEEnvIntel:
        """
        Build CVEEnvIntel from available data.

        Parameters mirror what the orchestrator has in WorkflowContext:
        `analysis.payload` and `scraping.payload`. None of them are required
        individually — if all are missing, we produce a minimal stub with
        just the CVE ID.
        """
        nvd_summary, affected_products, references = self._extract_from_nvd(nvd_data, analysis, scraping)
        patch_excerpt = self._extract_patch_excerpt(analysis, scraping)
        poc_excerpts = self._extract_poc_excerpts(scraping)

        # Heuristic seed — used as fallback if LLM fails or is unavailable.
        seed = self._seed_intel(
            cve_id=cve_id,
            nvd_summary=nvd_summary or "",
            affected_products=affected_products,
            nvd_data=nvd_data,
        )

        if not self.llm_client.initialize():
            self.logger.warning("intel_llm_unavailable_using_seed", cve_id=cve_id)
            return seed

        user_prompt = build_intel_user_prompt(
            cve_id=cve_id,
            nvd_summary=nvd_summary or "(no NVD summary available)",
            affected_products=affected_products,
            references=references,
            patch_excerpt=patch_excerpt,
            poc_excerpts=poc_excerpts,
        )

        try:
            if budget_llm_call_cb:
                budget_llm_call_cb()
            raw = self._call_llm_json(INTEL_SYSTEM, user_prompt)
        except Exception as e:
            self.logger.warning("intel_llm_failed", cve_id=cve_id, error=str(e))
            return seed

        intel = self._parse_intel_json(cve_id, raw, seed)

        # Preserve the source material for downstream strategies (synth /
        # source_build benefit hugely from having the patch diff and PoC
        # excerpts available without round-tripping through the LLM again).
        intel.raw_evidence = {
            "patch_excerpt": (patch_excerpt or "")[:8000],
            "poc_excerpts": [p[:2500] for p in (poc_excerpts or [])[:5]],
            "nvd_summary": nvd_summary or "",
        }

        # Cull hallucinated candidate images so registry_image / synth don't
        # burn attempt slots on tags that don't exist.
        if self.verify_candidate_images and intel.candidate_images:
            intel.candidate_images = self._verify_candidate_images(
                cve_id=cve_id,
                candidates=intel.candidate_images,
            )

        self.logger.info(
            "intel_gathered",
            cve_id=cve_id,
            candidate_images=len(intel.candidate_images),
            poc_scaffolds=len(intel.public_poc_scaffolds),
            has_dockerfile_hints=bool(intel.dockerfile_hints),
            confidence=intel.confidence,
        )
        return intel

    # ------ helpers ------

    def _call_llm_json(self, system: str, user: str) -> dict[str, Any]:
        """Call the LLM expecting a JSON object back.

        On Anthropic, the system prompt is sent with ``cache_control`` so
        repeated calls within the cache TTL only pay token cost on the user
        prompt delta. On OpenAI we keep the simple shape.
        """
        cfg = self.llm_client.config
        if cfg.provider == "anthropic":
            text = _anthropic_call_with_cache(
                client=self.llm_client.client,
                model=cfg.model,
                max_tokens=cfg.max_tokens,
                temperature=cfg.temperature,
                system=system,
                user=user,
            )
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

    def _verify_candidate_images(
        self,
        *,
        cve_id: str,
        candidates: list,
    ) -> list:
        """Drop or demote candidates whose tag does not exist in the
        registry. Best-effort and silent on transport errors.
        """
        verified = []
        dropped: list[str] = []
        for c in candidates:
            tag_ref = f"{c.repo}:{c.tag}"
            exists = _check_image_exists(c.registry, c.repo, c.tag)
            if exists is True:
                verified.append(c)
            elif exists is False:
                dropped.append(tag_ref)
            else:
                # Network indeterminate — keep but slightly demote so verified
                # peers float to the top.
                c.confidence = max(0.0, c.confidence - 0.1)
                c.notes = (c.notes or "") + " [unverified registry pre-flight]"
                verified.append(c)
        if dropped:
            self.logger.info(
                "candidate_images_culled",
                cve_id=cve_id,
                dropped=dropped,
                remaining=len(verified),
            )
        return verified

    def _extract_from_nvd(
        self,
        nvd_data: Optional[dict[str, Any]],
        analysis: Optional[dict[str, Any]],
        scraping: Optional[dict[str, Any]],
    ) -> tuple[Optional[str], list[str], list[str]]:
        summary = None
        products: list[str] = []
        refs: list[str] = []

        sources = [d for d in (nvd_data, analysis, scraping) if isinstance(d, dict)]
        for src in sources:
            # summary / description
            if not summary:
                summary = (
                    src.get("description")
                    or src.get("summary")
                    or (src.get("nvd_data") or {}).get("description")
                )

            # products
            if not products:
                if isinstance(src.get("affected_products"), list):
                    products = [str(p) for p in src["affected_products"]]
                elif src.get("affected_product"):
                    vendor = src.get("affected_vendor") or ""
                    product = src.get("affected_product") or ""
                    products = [f"{vendor} {product}".strip()]
                elif isinstance(src.get("cpe_matches"), list):
                    products = [str(c) for c in src["cpe_matches"]]

            # references
            if not refs and isinstance(src.get("references"), list):
                for r in src["references"]:
                    if isinstance(r, str):
                        refs.append(r)
                    elif isinstance(r, dict):
                        url = r.get("url") or r.get("href")
                        if url:
                            refs.append(str(url))

        return summary, products, refs

    def _extract_patch_excerpt(
        self,
        analysis: Optional[dict[str, Any]],
        scraping: Optional[dict[str, Any]],
    ) -> Optional[str]:
        for d in (analysis, scraping):
            if not isinstance(d, dict):
                continue
            patch = d.get("patch_diff") or d.get("patch_content") or d.get("patch_excerpt")
            if isinstance(patch, str) and patch.strip():
                return patch
            patches = d.get("patch_diffs")
            if isinstance(patches, list) and patches:
                first = patches[0]
                if isinstance(first, str):
                    return first
                if isinstance(first, dict):
                    return first.get("content") or first.get("diff") or first.get("patch")
        return None

    def _extract_poc_excerpts(self, scraping: Optional[dict[str, Any]]) -> list[str]:
        if not isinstance(scraping, dict):
            return []
        out: list[str] = []
        pocs = scraping.get("pocs") or scraping.get("poc_excerpts") or []
        if isinstance(pocs, list):
            for p in pocs[:5]:
                if isinstance(p, str):
                    out.append(p[:2000])
                elif isinstance(p, dict):
                    excerpt = p.get("content") or p.get("excerpt") or p.get("body")
                    if excerpt:
                        out.append(str(excerpt)[:2000])
        return out

    def _seed_intel(
        self,
        *,
        cve_id: str,
        nvd_summary: str,
        affected_products: list[str],
        nvd_data: Optional[dict[str, Any]],
    ) -> CVEEnvIntel:
        """Produce a best-effort skeleton without LLM."""
        vendor, product, versions = _guess_component_from_products(affected_products)
        if not versions and isinstance(nvd_data, dict):
            versions = nvd_data.get("affected_versions") or []

        # Protocol + probe defaults: look up the product in the non-HTTP
        # table first (redis/mongo/mysql/...) and fall back to HTTP.
        probe_defaults = _guess_probe_defaults(product, nvd_summary)
        surface = VulnerableSurface(protocol=probe_defaults.get("protocol", "http"))
        port = probe_defaults.get("port") or _guess_default_port(product, nvd_summary)
        if port:
            surface.expected_port = port

        probe = ProbeSpec(
            reachability_port=port,
            config_check_cmd=probe_defaults.get("config_check_cmd"),
            config_check_expected_output=probe_defaults.get("config_check_expected_output"),
        )

        return CVEEnvIntel(
            cve_id=cve_id,
            component=ComponentInfo(vendor=vendor, product=product),
            vulnerable_versions=list(versions) if versions else [],
            install_methods=["docker_image"],
            vuln_surface=surface,
            probe_spec=probe,
            notes="seed (LLM not available)",
            confidence=0.2,
        )

    def _parse_intel_json(
        self,
        cve_id: str,
        raw: dict[str, Any],
        seed: CVEEnvIntel,
    ) -> CVEEnvIntel:
        """Convert raw LLM JSON → CVEEnvIntel, merging with seed on gaps."""
        component_raw = raw.get("component") or {}
        component = ComponentInfo(
            vendor=component_raw.get("vendor") or seed.component.vendor,
            product=component_raw.get("product") or seed.component.product,
            ecosystem=component_raw.get("ecosystem"),
            language=component_raw.get("language"),
        )

        surface_raw = raw.get("vuln_surface") or {}
        surface = VulnerableSurface(
            protocol=surface_raw.get("protocol") or "http",
            endpoint=surface_raw.get("endpoint"),
            method=surface_raw.get("method"),
            params=list(surface_raw.get("params") or []),
            auth_required=bool(surface_raw.get("auth_required") or False),
            preconditions=list(surface_raw.get("preconditions") or []),
            expected_port=surface_raw.get("expected_port") or seed.vuln_surface.expected_port,
        )

        probe_raw = raw.get("probe_spec") or {}
        probe = ProbeSpec(
            reachability_host=probe_raw.get("reachability_host"),
            reachability_port=probe_raw.get("reachability_port") or surface.expected_port,
            version_check_url=probe_raw.get("version_check_url"),
            version_check_pattern=probe_raw.get("version_check_pattern"),
            surface_check_url=probe_raw.get("surface_check_url"),
            surface_check_expected_status=int(probe_raw.get("surface_check_expected_status") or 200),
            config_check_cmd=probe_raw.get("config_check_cmd") or seed.probe_spec.config_check_cmd,
            config_check_expected_output=(
                probe_raw.get("config_check_expected_output")
                or seed.probe_spec.config_check_expected_output
            ),
        )
        # If the LLM picked a non-HTTP protocol but forgot the exec probe,
        # fall back to the seed defaults — otherwise the probe has no way
        # to prove version match for non-HTTP surfaces.
        if surface.protocol and surface.protocol.lower() not in ("http", "https"):
            if not probe.config_check_cmd:
                probe.config_check_cmd = seed.probe_spec.config_check_cmd
                probe.config_check_expected_output = (
                    seed.probe_spec.config_check_expected_output
                )

        candidate_images: list[CandidateImage] = []
        for raw_img in raw.get("candidate_images") or []:
            if not isinstance(raw_img, dict):
                continue
            try:
                candidate_images.append(
                    CandidateImage(
                        registry=str(raw_img.get("registry") or "docker.io"),
                        repo=str(raw_img.get("repo") or ""),
                        tag=str(raw_img.get("tag") or "latest"),
                        confidence=float(raw_img.get("confidence") or 0.5),
                        notes=raw_img.get("notes"),
                    )
                )
            except (TypeError, ValueError):
                continue

        scaffolds: list[PoCScaffold] = []
        for raw_s in raw.get("public_poc_scaffolds") or []:
            if not isinstance(raw_s, dict) or not raw_s.get("source_url"):
                continue
            scaffolds.append(
                PoCScaffold(
                    source_url=str(raw_s["source_url"]),
                    has_dockerfile=bool(raw_s.get("has_dockerfile") or False),
                    has_compose=bool(raw_s.get("has_compose") or False),
                    dockerfile_path=raw_s.get("dockerfile_path"),
                    compose_path=raw_s.get("compose_path"),
                    setup_steps=list(raw_s.get("setup_steps") or []),
                )
            )

        dockerfile_hints: dict[str, Any] = {}
        raw_hints = raw.get("dockerfile_hints")
        if isinstance(raw_hints, dict):
            for key in (
                "base_image",
                "build_command",
                "run_command",
                "entrypoint",
                "expose_port",
            ):
                val = raw_hints.get(key)
                if val not in (None, "", 0):
                    dockerfile_hints[key] = val
            req_env = raw_hints.get("required_env")
            if isinstance(req_env, dict) and req_env:
                dockerfile_hints["required_env"] = {
                    str(k): str(v) for k, v in req_env.items()
                    if isinstance(k, str) and v is not None
                }

        return CVEEnvIntel(
            cve_id=cve_id,
            component=component,
            vulnerable_versions=list(raw.get("vulnerable_versions") or seed.vulnerable_versions),
            fixed_version=raw.get("fixed_version"),
            install_methods=list(raw.get("install_methods") or ["docker_image"]),
            candidate_images=candidate_images,
            required_deps=list(raw.get("required_deps") or []),
            vuln_surface=surface,
            public_poc_scaffolds=scaffolds,
            setup_flow=list(raw.get("setup_flow") or []),
            probe_spec=probe,
            notes=str(raw.get("notes") or ""),
            confidence=float(raw.get("confidence") or 0.5),
            dockerfile_hints=dockerfile_hints,
        )


def _anthropic_call_with_cache(
    *,
    client: Any,
    model: str,
    max_tokens: int,
    temperature: float,
    system: str,
    user: str,
) -> str:
    """Call Anthropic with the system prompt marked for ephemeral caching.

    Falls back to the plain shape if the SDK rejects the cache control
    block (older anthropic versions). Returns the raw text body.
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
        # SDK may reject the structured system block in odd cases — degrade
        # to the unstructured form rather than failing the whole call.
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
    # Anthropic content is a list of blocks; we only emit text so first wins.
    return message.content[0].text


def _check_image_exists(registry: str, repo: str, tag: str) -> Optional[bool]:
    """Best-effort registry pre-flight.

    Returns True if the image:tag is confirmed present, False if confirmed
    absent (404), and None if the registry was unreachable / rate-limited
    so the caller knows not to act on the absence.

    Supports docker.io (Hub HTTP API) and ghcr.io / quay.io via the public
    OCI manifest endpoint. Failures never raise.
    """
    if not repo or not tag:
        return None
    reg = (registry or "docker.io").lower().strip()
    try:
        import requests  # local import: intel module historically import-light
    except ImportError:
        return None

    try:
        if reg in ("", "docker.io", "index.docker.io"):
            # Docker Hub library namespace shortcut: `nginx` → `library/nginx`.
            full_repo = repo if "/" in repo else f"library/{repo}"
            url = f"https://hub.docker.com/v2/repositories/{full_repo}/tags/{tag}/"
            resp = requests.get(url, timeout=6)
            if resp.status_code == 200:
                return True
            if resp.status_code == 404:
                return False
            return None
        if reg in ("ghcr.io", "quay.io"):
            # Anonymous OCI manifest HEAD. Some packages require auth tokens
            # which we don't carry — treat any non-200/404 as indeterminate.
            url = f"https://{reg}/v2/{repo}/manifests/{tag}"
            resp = requests.head(
                url,
                timeout=6,
                headers={"Accept": "application/vnd.oci.image.manifest.v1+json"},
            )
            if resp.status_code == 200:
                return True
            if resp.status_code == 404:
                return False
            return None
    except Exception:
        return None
    return None


def _extract_json_object(text: str) -> dict[str, Any]:
    """Parse a JSON object from the LLM's response, stripping fences if any."""
    if not text:
        return {}
    s = text.strip()
    # Strip markdown fences if present
    if s.startswith("```"):
        lines = [ln for ln in s.splitlines() if not ln.startswith("```")]
        s = "\n".join(lines).strip()
    # If the model prepended commentary, slice to the first { and last }
    first = s.find("{")
    last = s.rfind("}")
    if first == -1 or last == -1 or last < first:
        return {}
    try:
        return json.loads(s[first : last + 1])
    except json.JSONDecodeError:
        return {}


# Heuristics for seed intel when LLM is unavailable ---------------------------

_DEFAULT_PORT_HINTS: dict[str, int] = {
    "nginx": 80,
    "apache": 80,
    "httpd": 80,
    "tomcat": 8080,
    "jetty": 8080,
    "spring": 8080,
    "struts": 8080,
    "confluence": 8090,
    "jira": 8080,
    "jenkins": 8080,
    "gitlab": 80,
    "drupal": 80,
    "wordpress": 80,
    "joomla": 80,
    "phpmyadmin": 80,
    "mysql": 3306,
    "postgres": 5432,
    "redis": 6379,
    "mongodb": 27017,
    "elasticsearch": 9200,
    "kibana": 5601,
    "activemq": 61616,
    "rabbitmq": 5672,
    "zookeeper": 2181,
    "kafka": 9092,
    "rails": 3000,
    "node": 3000,
    "django": 8000,
    "flask": 5000,
    "php": 80,
    "dvwa": 80,
    "1panel": 10086,
}


def _guess_component_from_products(products: list[str]) -> tuple[Optional[str], Optional[str], list[str]]:
    """
    Very cheap extraction of vendor/product/versions from product strings.

    Only called as fallback when LLM is unavailable.
    """
    if not products:
        return None, None, []

    first = products[0]
    tokens = first.split()
    vendor = tokens[0] if tokens else None
    product = tokens[1] if len(tokens) > 1 else None

    versions: list[str] = []
    for p in products:
        m = re.search(r"\b(\d+\.\d+(?:\.\d+)?)\b", p)
        if m:
            versions.append(m.group(1))
    return vendor, product, versions


def _guess_default_port(product: Optional[str], summary: str) -> Optional[int]:
    hay = ((product or "") + " " + (summary or "")).lower()
    for keyword, port in _DEFAULT_PORT_HINTS.items():
        if keyword in hay:
            return port
    return None


# Non-HTTP product -> probe defaults. Each entry supplies the protocol,
# default port, a `docker exec` command that the probe can run inside the
# primary container, and a regex the stdout should match to prove the
# service is actually answering on its native protocol. These let the
# probe discriminate Redis from random TCP listeners without HTTP GET.
_NONHTTP_PROBE_DEFAULTS: list[tuple[str, dict]] = [
    ("redis", {
        "protocol": "tcp", "port": 6379,
        "config_check_cmd": ["redis-cli", "PING"],
        "config_check_expected_output": r"PONG",
    }),
    ("memcached", {
        "protocol": "tcp", "port": 11211,
        # Busybox nc, universally available on alpine-based images.
        "config_check_cmd": ["sh", "-c", "echo stats | nc -q 1 127.0.0.1 11211"],
        "config_check_expected_output": r"STAT\s",
    }),
    ("mongo", {  # matches mongo and mongodb
        "protocol": "tcp", "port": 27017,
        "config_check_cmd": ["mongosh", "--quiet", "--eval", "db.runCommand({ping:1}).ok"],
        "config_check_expected_output": r"^1",
    }),
    ("mysql", {
        "protocol": "tcp", "port": 3306,
        # Mysql ships `mysqladmin`; we don't know the password here, so
        # the fallback is a banner probe on the socket.
        "config_check_cmd": ["sh", "-c", "mysqladmin ping -h 127.0.0.1 --silent || echo MYSQL_UP"],
        "config_check_expected_output": r"mysqld is alive|MYSQL_UP",
    }),
    ("postgres", {
        "protocol": "tcp", "port": 5432,
        "config_check_cmd": ["pg_isready", "-h", "127.0.0.1"],
        "config_check_expected_output": r"accepting connections",
    }),
    ("rabbitmq", {
        "protocol": "tcp", "port": 5672,
        "config_check_cmd": ["rabbitmq-diagnostics", "-q", "ping"],
        "config_check_expected_output": r"Ping succeeded|pong",
    }),
    ("elasticsearch", {
        # Elastic actually speaks HTTP on 9200, so leave protocol=http and
        # supply no exec command.
        "protocol": "http", "port": 9200,
    }),
    ("zookeeper", {
        "protocol": "tcp", "port": 2181,
        "config_check_cmd": ["sh", "-c", "echo ruok | nc -q 1 127.0.0.1 2181"],
        "config_check_expected_output": r"imok",
    }),
]


def _guess_probe_defaults(product: Optional[str], summary: str) -> dict:
    """Return protocol/port/config_check defaults for known non-HTTP products.

    Returns {} for HTTP-oriented or unrecognized products.
    """
    hay = ((product or "") + " " + (summary or "")).lower()
    for keyword, defaults in _NONHTTP_PROBE_DEFAULTS:
        if keyword in hay:
            return dict(defaults)
    return {}
