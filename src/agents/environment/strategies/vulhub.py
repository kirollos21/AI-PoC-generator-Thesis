"""
Vulhub strategy — highest-confidence path for the ~300 CVEs vulhub covers.

Reads the existing `vulhub/<path>/docker-compose.yml`, rewrites it onto our
workflow network, and calls it done. Supplementary files (init.sql,
config snippets, Dockerfiles referenced by `build:` directives) are copied
into the workflow dir so the compose context resolves.
"""

from pathlib import Path
from typing import Optional

import structlog
import yaml

from src.agents.environment.models import (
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
from src.agents.environment.vulhub_index import VulhubIndex, VulhubEntry

logger = structlog.get_logger()


class VulhubStrategy(Strategy):
    """Use a vulhub entry as the canonical environment."""

    name = StrategyName.VULHUB

    def __init__(self, vulhub_index: VulhubIndex):
        self.index = vulhub_index
        self.logger = logger.bind(component="strategy_vulhub")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        entry = self.index.find_existing(intel.cve_id)
        if not entry:
            self.logger.debug("vulhub_entry_not_found", cve_id=intel.cve_id)
            return None

        try:
            compose_src = entry.compose_path(self.index.vulhub_root).read_text(encoding="utf-8")
        except Exception as e:
            self.logger.warning("vulhub_compose_read_failed", cve_id=intel.cve_id, error=str(e))
            return None

        primary_hint = None
        port_hint = intel.vuln_surface.expected_port
        if not port_hint:
            port_hint = intel.probe_spec.reachability_port

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_src,
                workflow_id=context.workflow_id,
                cve_id=intel.cve_id,
                primary_service_hint=primary_hint,
                primary_port_hint=port_hint,
                network_prefix=context.network_prefix,
                labels=context.labels,
                inject_host_docker_internal=context.inject_host_docker_internal,
            )
        except TopologyError as e:
            self.logger.warning("vulhub_rewrite_failed", cve_id=intel.cve_id, error=str(e))
            return None

        # Copy any sibling files the compose references (Dockerfiles, configs, data dirs).
        extra_files = self._collect_context_files(entry)

        workflow_dir = context.workflow_dir / "vulhub"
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
            expected_startup_seconds=max(intel.probe_spec.reachability_port and 30 or 20, 30),
            extra_files=extra_files,
            source_description=f"vulhub entry: {entry.path}",
            confidence=0.9,
        )

    # ------ helpers ------

    def _collect_context_files(self, entry: VulhubEntry) -> dict[str, str]:
        """
        Copy the compose's sibling files into `extra_files`.

        We parse the compose for `build:` contexts, volume bind mounts, and
        copy those sibling files verbatim.
        """
        src_dir = entry.absolute_path(self.index.vulhub_root)
        if not src_dir.is_dir():
            return {}

        compose_path = entry.compose_path(self.index.vulhub_root)
        try:
            parsed = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
        except Exception:
            parsed = {}

        wanted_rel_paths: set[str] = set()

        services = parsed.get("services") if isinstance(parsed, dict) else None
        if isinstance(services, dict):
            for svc in services.values():
                if not isinstance(svc, dict):
                    continue
                build = svc.get("build")
                if isinstance(build, str):
                    wanted_rel_paths.add(build.strip("./"))
                elif isinstance(build, dict):
                    ctx = build.get("context")
                    if isinstance(ctx, str):
                        wanted_rel_paths.add(ctx.strip("./"))
                    df = build.get("dockerfile")
                    if isinstance(df, str):
                        wanted_rel_paths.add(df.strip("./"))
                for vol in svc.get("volumes") or []:
                    if isinstance(vol, str) and ":" in vol:
                        host_side = vol.split(":", 1)[0]
                        if host_side.startswith("./") or not host_side.startswith("/"):
                            wanted_rel_paths.add(host_side.strip("./"))
                    elif isinstance(vol, dict):
                        source = vol.get("source")
                        if isinstance(source, str) and (source.startswith("./") or not source.startswith("/")):
                            wanted_rel_paths.add(source.strip("./"))

        extra: dict[str, str] = {}

        # Always include Dockerfile at the root if present.
        if (src_dir / "Dockerfile").is_file():
            wanted_rel_paths.add("Dockerfile")

        for rel in wanted_rel_paths:
            if not rel or rel.startswith(".."):
                continue
            target = src_dir / rel
            if target.is_file():
                try:
                    extra[rel] = target.read_text(encoding="utf-8", errors="replace")
                except Exception:
                    continue
            elif target.is_dir():
                for child in target.rglob("*"):
                    if child.is_file():
                        try:
                            rel_child = child.relative_to(src_dir).as_posix()
                            extra[rel_child] = child.read_text(encoding="utf-8", errors="replace")
                        except Exception:
                            continue

        return extra
