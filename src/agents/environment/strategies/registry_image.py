"""
Registry-image strategy.

When intel gives us candidate Docker images that already exist in public
registries (docker.io, ghcr.io, quay.io), spin up a minimal compose with
just that image + any required dependencies. Cheap and fast relative to
a full LLM synth call — no JSON schema negotiation.
"""

from pathlib import Path
from typing import List, Optional

import structlog

from src.agents.environment.models import (
    CandidateImage,
    CVEEnvIntel,
    EnvironmentSpec,
    PrimaryTarget,
    StrategyName,
)
from src.agents.environment.strategies.base import Strategy, StrategyContext
from src.agents.environment.topology import (
    rewrite_compose,
    write_workflow_files,
    TopologyError,
)
from src.agents.specialized_exploits.source_code_fetcher import SourceCodeFetcher

logger = structlog.get_logger()


# Default images for well-known dependencies: (image, port, env_vars).
DEFAULT_DEP_IMAGES: dict[str, tuple[str, int, dict[str, str]]] = {
    "mysql": ("mysql:5.7", 3306, {"MYSQL_ROOT_PASSWORD": "root", "MYSQL_DATABASE": "app"}),
    "mariadb": ("mariadb:10.6", 3306, {"MYSQL_ROOT_PASSWORD": "root", "MYSQL_DATABASE": "app"}),
    "postgres": ("postgres:15", 5432, {"POSTGRES_PASSWORD": "postgres", "POSTGRES_DB": "app"}),
    "postgresql": ("postgres:15", 5432, {"POSTGRES_PASSWORD": "postgres", "POSTGRES_DB": "app"}),
    "redis": ("redis:7", 6379, {}),
    "mongodb": ("mongo:6", 27017, {}),
    "mongo": ("mongo:6", 27017, {}),
    "rabbitmq": ("rabbitmq:3", 5672, {}),
    "elasticsearch": ("elasticsearch:7.17.0", 9200, {"discovery.type": "single-node"}),
    "memcached": ("memcached:1.6", 11211, {}),
}

# Healthcheck commands for deps that support them. Primary service can then
# use `depends_on: condition: service_healthy` to avoid starting before the
# dep is actually ready (the most common cause of ECONNREFUSED on boot).
_DEP_HEALTHCHECKS: dict[str, dict] = {
    "mysql": {
        "test": ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1",
                 "-u", "root", "--password=root"],
        "interval": "5s", "timeout": "5s", "retries": 12, "start_period": "10s",
    },
    "mariadb": {
        "test": ["CMD", "mysqladmin", "ping", "-h", "127.0.0.1",
                 "-u", "root", "--password=root"],
        "interval": "5s", "timeout": "5s", "retries": 12, "start_period": "10s",
    },
    "postgres": {
        "test": ["CMD-SHELL", "pg_isready -U postgres"],
        "interval": "5s", "timeout": "5s", "retries": 12, "start_period": "10s",
    },
    "postgresql": {
        "test": ["CMD-SHELL", "pg_isready -U postgres"],
        "interval": "5s", "timeout": "5s", "retries": 12, "start_period": "10s",
    },
    "redis": {
        "test": ["CMD", "redis-cli", "ping"],
        "interval": "5s", "timeout": "5s", "retries": 6, "start_period": "5s",
    },
}

# Env vars injected into the PRIMARY service so it can reach each dep.
# Common conventions cover most DB-backed web apps; extra vars that an app
# doesn't recognise are silently ignored by container runtimes.
_DEP_PRIMARY_ENV: dict[str, dict[str, str]] = {
    "mysql": {
        # Standard Docker/12-factor style
        "MYSQL_HOST": "mysql",
        "MYSQL_DATABASE": "app",
        "MYSQL_USER": "root",
        "MYSQL_PASSWORD": "root",
        "DATABASE_URL": "mysql://root:root@mysql/app",
        # Knex-style double-underscore env vars (Node.js apps using Knex ORM)
        # mysql2 is the correct driver name for MySQL connections in Knex
        "database__client": "mysql2",
        "database__connection__host": "mysql",
        "database__connection__port": "3306",
        "database__connection__user": "root",
        "database__connection__password": "root",
        "database__connection__database": "app",
    },
    "mariadb": {
        "MYSQL_HOST": "mariadb",
        "MYSQL_DATABASE": "app",
        "MYSQL_USER": "root",
        "MYSQL_PASSWORD": "root",
        "DATABASE_URL": "mysql://root:root@mariadb/app",
        # Knex-style — mysql2 driver
        "database__client": "mysql2",
        "database__connection__host": "mariadb",
        "database__connection__port": "3306",
        "database__connection__user": "root",
        "database__connection__password": "root",
        "database__connection__database": "app",
    },
    "postgres": {
        "PGHOST": "postgres",
        "PGDATABASE": "app",
        "PGUSER": "postgres",
        "PGPASSWORD": "postgres",
        "DATABASE_URL": "postgresql://postgres:postgres@postgres/app",
        # Knex-style double-underscore env vars (Node.js apps using Knex ORM)
        # pg is the correct driver name for PostgreSQL connections in Knex
        "database__client": "pg",
        "database__connection__host": "postgres",
        "database__connection__port": "5432",
        "database__connection__user": "postgres",
        "database__connection__password": "postgres",
        "database__connection__database": "app",
    },
    "postgresql": {
        "PGHOST": "postgresql",
        "PGDATABASE": "app",
        "PGUSER": "postgres",
        "PGPASSWORD": "postgres",
        "DATABASE_URL": "postgresql://postgres:postgres@postgresql/app",
        # Knex-style — pg driver
        "database__client": "pg",
        "database__connection__host": "postgresql",
        "database__connection__port": "5432",
        "database__connection__user": "postgres",
        "database__connection__password": "postgres",
        "database__connection__database": "app",
    },
    "redis": {
        "REDIS_HOST": "redis",
        "REDIS_URL": "redis://redis:6379",
    },
    "mongodb": {
        "MONGO_HOST": "mongodb",
        "MONGODB_URI": "mongodb://mongodb:27017/app",
    },
    "mongo": {
        "MONGO_HOST": "mongo",
        "MONGODB_URI": "mongodb://mongo:27017/app",
    },
}


class RegistryImageStrategy(Strategy):
    """Use a public registry image + default dependency services."""

    name = StrategyName.REGISTRY_IMAGE

    def __init__(self, fetcher: Optional[SourceCodeFetcher] = None):
        self.fetcher = fetcher or SourceCodeFetcher()
        self.logger = logger.bind(component="strategy_registry_image")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        # On refinement, skip the candidate that previously failed; step down.
        skip_tags = self._previously_failed_tags(context)
        candidates = [
            c for c in sorted(intel.candidate_images or [], key=lambda c: -c.confidence)
            if f"{c.repo}:{c.tag}" not in skip_tags
        ]

        # When all intel-supplied candidates are exhausted, query Docker Hub
        # for images matching the product + vulnerable version.
        if not candidates:
            discovered = self._discover_docker_hub(intel)
            if not discovered:
                self.logger.debug("no_candidate_images", cve_id=intel.cve_id)
                return None
            # Filter discovered tags against already-failed set too.
            candidates = [
                c for c in discovered
                if f"{c.repo}:{c.tag}" not in skip_tags
            ]
            if not candidates:
                return None
            self.logger.info(
                "registry_image_using_discovered_tags",
                cve_id=intel.cve_id,
                count=len(candidates),
            )

        primary = candidates[0]
        port = self._choose_port(intel)
        service_name = self._service_name_for(primary, intel)

        compose_yaml = self._build_compose_yaml(
            primary=primary,
            service_name=service_name,
            container_port=port,
            intel=intel,
        )

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_yaml,
                workflow_id=context.workflow_id,
                cve_id=intel.cve_id,
                primary_service_hint=service_name,
                primary_port_hint=port,
                network_prefix=context.network_prefix,
                labels=context.labels,
                inject_host_docker_internal=context.inject_host_docker_internal,
            )
        except TopologyError as e:
            self.logger.warning("registry_rewrite_failed", cve_id=intel.cve_id, error=str(e))
            return None

        workflow_dir = context.workflow_dir / "registry_image"
        write_workflow_files(workflow_dir=workflow_dir, compose_yaml=rewrite.compose_yaml)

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
            expected_startup_seconds=45,
            source_description=f"registry image {primary.registry}/{primary.repo}:{primary.tag}",
            confidence=primary.confidence,
            refinement_rationale=(
                "candidate image fallback after prior failure"
                if context.previous_diagnosis
                else None
            ),
            prior_attempt_id=(context.previous_spec.prior_attempt_id if context.previous_spec else None),
        )

    # ------ helpers ------

    def _choose_port(self, intel: CVEEnvIntel) -> int:
        port = intel.vuln_surface.expected_port or intel.probe_spec.reachability_port
        return int(port or 80)

    def _service_name_for(self, primary: CandidateImage, intel: CVEEnvIntel) -> str:
        base = (intel.component.product or primary.repo.rsplit("/", 1)[-1]).lower()
        safe = "".join(ch if ch.isalnum() else "-" for ch in base).strip("-") or "app"
        return safe[:40]

    def _build_compose_yaml(
        self,
        *,
        primary: CandidateImage,
        service_name: str,
        container_port: int,
        intel: CVEEnvIntel,
    ) -> str:
        import yaml

        # Build primary service env vars from all required dependencies.
        primary_env: dict[str, str] = {}
        dep_services_healthy: list[str] = []  # deps that have healthchecks
        dep_services_plain: list[str] = []    # deps without healthchecks

        dep_blocks: dict[str, dict] = {}
        for dep in intel.required_deps:
            dep_key = dep.lower().strip()
            if dep_key not in DEFAULT_DEP_IMAGES:
                continue
            dep_image, dep_port, dep_env = DEFAULT_DEP_IMAGES[dep_key]
            dep_name = dep_key.split(":")[0].replace("_", "-")

            dep_block: dict = {
                "image": dep_image,
                "restart": "no",
                "expose": [str(dep_port)],
            }
            if dep_env:
                dep_block["environment"] = dict(dep_env)
            if dep_key in _DEP_HEALTHCHECKS:
                dep_block["healthcheck"] = dict(_DEP_HEALTHCHECKS[dep_key])
                dep_services_healthy.append(dep_name)
            else:
                dep_services_plain.append(dep_name)

            dep_blocks[dep_name] = dep_block

            # Collect env vars the primary service needs to reach this dep.
            if dep_key in _DEP_PRIMARY_ENV:
                primary_env.update(_DEP_PRIMARY_ENV[dep_key])

        # Assemble depends_on — healthy deps use condition gate, plain deps
        # use the simple list form so compose accepts both in the same file.
        depends_on: dict | None = None
        if dep_services_healthy or dep_services_plain:
            depends_on = {}
            for name in dep_services_healthy:
                depends_on[name] = {"condition": "service_healthy"}
            for name in dep_services_plain:
                depends_on[name] = {"condition": "service_started"}

        primary_block: dict = {
            "image": self._image_ref(primary),
            "restart": "no",
            "expose": [str(container_port)],
        }
        if depends_on:
            primary_block["depends_on"] = depends_on
        if primary_env:
            primary_block["environment"] = primary_env

        services = {service_name: primary_block}
        services.update(dep_blocks)

        return yaml.dump({"services": services}, default_flow_style=False, sort_keys=False)

    def _image_ref(self, primary: CandidateImage) -> str:
        registry = primary.registry.strip()
        repo = primary.repo.strip()
        tag = (primary.tag or "latest").strip()
        if registry in ("", "docker.io"):
            return f"{repo}:{tag}"
        return f"{registry}/{repo}:{tag}"

    def _discover_docker_hub(self, intel: CVEEnvIntel) -> List[CandidateImage]:
        """Query Docker Hub for images matching the product + vulnerable version."""
        product = (intel.component.product or "").strip()
        if not product:
            return []
        version_hint = (intel.vulnerable_versions or [None])[0]
        try:
            raw = self.fetcher.search_docker_hub(
                product=product,
                version_hint=version_hint,
                max_results=6,
            )
        except Exception as e:
            self.logger.warning("docker_hub_discovery_failed", error=str(e))
            return []
        results: List[CandidateImage] = []
        for item in raw:
            try:
                results.append(CandidateImage(
                    registry=item.get("registry") or "docker.io",
                    repo=item["repo"],
                    tag=item["tag"],
                    confidence=float(item.get("confidence") or 0.3),
                    notes=f"discovered via Docker Hub search for {product!r}",
                ))
            except Exception:
                continue
        return results

    def _previously_failed_tags(self, context: StrategyContext) -> set[str]:
        if not context.previous_spec:
            return set()
        # Parse the previous compose to find the image that failed.
        import yaml
        try:
            parsed = yaml.safe_load(context.previous_spec.compose_yaml) or {}
        except Exception:
            return set()
        failed: set[str] = set()
        for svc in (parsed.get("services") or {}).values():
            if isinstance(svc, dict):
                img = svc.get("image")
                if isinstance(img, str):
                    # Strip the registry prefix so this matches _image_ref output.
                    if "/" in img and not img.startswith("docker.io/"):
                        _, rest = img.split("/", 1) if img.count("/") == 1 else (None, img)
                        failed.add(img)
                    failed.add(img)
        return failed
