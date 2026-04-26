"""
Override strategy — user-supplied compose wins, always.

An escape hatch for research workflows: when the user points the
provisioner at a `docker-compose.yml` (via `ENV_OVERRIDE_COMPOSE_PATH` or a
per-workflow override passed on the `StrategyContext`), we adopt it as-is
after a topology rewrite. Highest priority; never refined by the loop
because the user is the authority.

If the declared file doesn't exist, the strategy no-ops so the provisioner
falls through to the next entry in `strategy_order`.
"""

from __future__ import annotations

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
    TopologyError,
    rewrite_compose,
    write_workflow_files,
)

logger = structlog.get_logger()


class OverrideStrategy(Strategy):
    """Adopt a user-provided compose without any LLM involvement."""

    name = StrategyName.OVERRIDE

    def __init__(self):
        self.logger = logger.bind(component="strategy_override")

    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        path_str = context.override_compose_path
        if not path_str:
            self.logger.debug("override_no_path_configured", cve_id=intel.cve_id)
            return None

        path = Path(path_str).expanduser()
        if not path.is_file():
            self.logger.warning(
                "override_compose_missing",
                cve_id=intel.cve_id,
                path=str(path),
            )
            return None

        try:
            compose_src = path.read_text(encoding="utf-8")
        except Exception as e:
            self.logger.warning(
                "override_compose_read_failed",
                cve_id=intel.cve_id,
                path=str(path),
                error=str(e),
            )
            return None

        try:
            rewrite = rewrite_compose(
                compose_yaml=compose_src,
                workflow_id=context.workflow_id,
                cve_id=intel.cve_id,
                primary_service_hint=None,
                primary_port_hint=(
                    intel.vuln_surface.expected_port
                    or intel.probe_spec.reachability_port
                ),
                network_prefix=context.network_prefix,
                labels=context.labels,
                inject_host_docker_internal=context.inject_host_docker_internal,
            )
        except TopologyError as e:
            self.logger.warning(
                "override_rewrite_failed", cve_id=intel.cve_id, error=str(e)
            )
            return None

        extra_files = _sibling_context_files(path)

        workflow_dir = context.workflow_dir / "override"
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
            expected_startup_seconds=60,
            extra_files=extra_files,
            source_description=f"override compose at {path}",
            confidence=1.0,
        )


def _sibling_context_files(compose_path: Path) -> dict[str, str]:
    """
    Read the referenced sibling files (Dockerfile, configs, bind mounts) next
    to the user's compose so `docker compose up` can resolve build contexts
    when we copy the compose into the workflow dir.

    Mirrors VulhubStrategy._collect_context_files — keeps the pattern uniform.
    """
    src_dir = compose_path.parent
    try:
        parsed = yaml.safe_load(compose_path.read_text(encoding="utf-8")) or {}
    except Exception:
        parsed = {}

    wanted: set[str] = set()
    services = parsed.get("services") if isinstance(parsed, dict) else None
    if isinstance(services, dict):
        for svc in services.values():
            if not isinstance(svc, dict):
                continue
            build = svc.get("build")
            if isinstance(build, str):
                wanted.add(build.strip("./"))
            elif isinstance(build, dict):
                ctx = build.get("context")
                if isinstance(ctx, str):
                    wanted.add(ctx.strip("./"))
                df = build.get("dockerfile")
                if isinstance(df, str):
                    wanted.add(df.strip("./"))
            for vol in svc.get("volumes") or []:
                if isinstance(vol, str) and ":" in vol:
                    host_side = vol.split(":", 1)[0]
                    if host_side.startswith("./") or not host_side.startswith("/"):
                        wanted.add(host_side.strip("./"))
                elif isinstance(vol, dict):
                    source = vol.get("source")
                    if isinstance(source, str) and (
                        source.startswith("./") or not source.startswith("/")
                    ):
                        wanted.add(source.strip("./"))

    if (src_dir / "Dockerfile").is_file():
        wanted.add("Dockerfile")

    extra: dict[str, str] = {}
    for rel in wanted:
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
                        extra[rel_child] = child.read_text(
                            encoding="utf-8", errors="replace"
                        )
                    except Exception:
                        continue
    return extra
