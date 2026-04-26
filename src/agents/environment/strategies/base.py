"""
Strategy base class and shared context object.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvFailureDiagnosis,
    EnvironmentSpec,
    StrategyName,
)


@dataclass
class StrategyContext:
    """
    Everything a strategy needs to build a spec.

    Passed by the provisioner on each `build()` call so strategies remain
    stateless and unit-testable.
    """

    cve_id: str
    workflow_id: str
    workflow_dir: Path
    network_prefix: str
    inject_host_docker_internal: bool
    labels: dict[str, str]
    override_compose_path: Optional[str] = None

    # Refinement inputs (None on the first attempt for this strategy)
    previous_spec: Optional[EnvironmentSpec] = None
    previous_diagnosis: Optional[EnvFailureDiagnosis] = None
    previous_logs: dict[str, str] = None  # type: ignore[assignment]
    budget_llm_call_cb: Any = None

    # Cross-strategy memory: every image:tag any prior attempt ran along
    # with the failure_type it produced. Lets refinement strategies (esp.
    # llm_synth) avoid re-proposing tags that already burned, even when
    # the immediately-preceding attempt was on a different strategy.
    failed_artifact_inventory: list[dict] = None  # type: ignore[assignment]

    # Prior compose / Dockerfile artifacts produced by any strategy this
    # run (poc_import, source_build, ...) — useful as shape templates for
    # llm_synth even when those strategies failed the probe. Each item:
    # {"strategy": str, "label": str, "compose_yaml": str, "dockerfile": str}.
    prior_examples: list[dict] = None  # type: ignore[assignment]


class Strategy(ABC):
    """A pluggable provisioning strategy."""

    name: StrategyName

    @abstractmethod
    def build(
        self,
        intel: CVEEnvIntel,
        context: StrategyContext,
    ) -> Optional[EnvironmentSpec]:
        """
        Build an EnvironmentSpec.

        Return None if this strategy is not applicable for this intel (e.g.,
        vulhub has no entry for the CVE). Raising is reserved for unexpected
        errors so the provisioner can escalate gracefully.
        """
        ...
