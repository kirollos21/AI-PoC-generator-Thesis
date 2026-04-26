"""Tests for the provisioner's strategy-skip visibility.

When a strategy's `build()` returns None (or raises), the provisioner
silently moves to the next one. Without surfacing those skips, the
EnvironmentHandle gives no clue *why* nothing ran. These tests pin the
contract: every skip is recorded with a reason in `handle.diagnostics`.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentHandle,
    ProvisionBudget,
    ProvisionStatus,
    StrategyName,
)
from src.agents.environment.provisioner import Provisioner


class _StubStrategy:
    """Minimal strategy that returns a canned spec or None / raises."""

    def __init__(self, name: StrategyName, behavior):
        self.name = name
        self._behavior = behavior  # callable(intel, ctx) -> spec | None | raises

    def build(self, intel, ctx):
        return self._behavior(intel, ctx)


def _provisioner_with_strategies(strategy_map, *, intel: CVEEnvIntel) -> Provisioner:
    """Build a Provisioner with mocked intel + strategy registry + minimal runtime."""
    intel_gatherer = MagicMock()
    intel_gatherer.gather.return_value = intel

    compose_runtime = MagicMock()
    compose_runtime.ensure_network.return_value = None

    p = Provisioner(
        intel_gatherer=intel_gatherer,
        compose_runtime=compose_runtime,
        probe_runner=MagicMock(),
        diagnoser=MagicMock(),
    )
    p._strategies = strategy_map  # type: ignore[assignment]
    # Force the configured strategy_order to exactly the keys we provided.
    with patch.object(
        Provisioner, "_resolve_strategy_order",
        lambda self, intel: list(strategy_map.keys()),
    ):
        p._resolve_strategy_order = lambda intel: list(strategy_map.keys())  # type: ignore
    return p


def _budget(max_attempts: int = 3, max_llm: int = 6) -> ProvisionBudget:
    return ProvisionBudget(
        max_wallclock_seconds=30,
        max_attempts=max_attempts,
        max_llm_calls=max_llm,
        plateau_window=2,
        min_progress_improvement=0.1,
    )


def test_skip_records_reason_when_build_returns_none(tmp_path) -> None:
    """A strategy returning None must appear in diagnostics.strategies_skipped."""
    intel = CVEEnvIntel(cve_id="CVE-VIS-1")

    strategies = {
        StrategyName.VULHUB: _StubStrategy(
            StrategyName.VULHUB, lambda intel, ctx: None
        ),
        StrategyName.REGISTRY_IMAGE: _StubStrategy(
            StrategyName.REGISTRY_IMAGE, lambda intel, ctx: None
        ),
        StrategyName.LLM_SYNTH: _StubStrategy(
            StrategyName.LLM_SYNTH, lambda intel, ctx: None
        ),
    }
    p = _provisioner_with_strategies(strategies, intel=intel)

    with patch("src.agents.environment.provisioner.app_settings") as s:
        s.base_dir = tmp_path
        s.env_provisioning = p.env_settings
        handle = p.provision(
            cve_id="CVE-VIS-1",
            workflow_id="wf-vis-1",
            budget=_budget(),
        )

    assert handle.status == ProvisionStatus.FAILED
    skipped = handle.diagnostics.get("strategies_skipped") or []
    names = [s["strategy"] for s in skipped]
    assert names == ["vulhub", "registry_image", "llm_synth"]
    assert all(s["reason"] == "build_returned_none" for s in skipped)


def test_skip_records_exception_type_and_message(tmp_path) -> None:
    """An exception in build() yields a typed reason — not just 'unknown'."""
    intel = CVEEnvIntel(cve_id="CVE-VIS-2")

    def _boom(intel, ctx):
        raise ValueError("repo lookup failed")

    strategies = {
        StrategyName.SOURCE_BUILD: _StubStrategy(StrategyName.SOURCE_BUILD, _boom),
        StrategyName.LLM_SYNTH: _StubStrategy(
            StrategyName.LLM_SYNTH, lambda intel, ctx: None
        ),
    }
    p = _provisioner_with_strategies(strategies, intel=intel)

    with patch("src.agents.environment.provisioner.app_settings") as s:
        s.base_dir = tmp_path
        s.env_provisioning = p.env_settings
        handle = p.provision(
            cve_id="CVE-VIS-2",
            workflow_id="wf-vis-2",
            budget=_budget(),
        )

    skipped = handle.diagnostics.get("strategies_skipped") or []
    by_name = {s["strategy"]: s["reason"] for s in skipped}
    assert "source_build" in by_name
    assert by_name["source_build"].startswith("exception: ValueError:")
    assert "repo lookup failed" in by_name["source_build"]


def test_skips_do_not_consume_attempt_budget(tmp_path) -> None:
    """A skipped strategy must not count against `attempts_made`.

    Otherwise a CVE with three N/A strategies would burn the attempt budget
    before any real compose-up runs.
    """
    intel = CVEEnvIntel(cve_id="CVE-VIS-3")
    strategies = {
        StrategyName.VULHUB: _StubStrategy(
            StrategyName.VULHUB, lambda intel, ctx: None
        ),
        StrategyName.REGISTRY_IMAGE: _StubStrategy(
            StrategyName.REGISTRY_IMAGE, lambda intel, ctx: None
        ),
    }
    p = _provisioner_with_strategies(strategies, intel=intel)

    with patch("src.agents.environment.provisioner.app_settings") as s:
        s.base_dir = tmp_path
        s.env_provisioning = p.env_settings
        handle = p.provision(
            cve_id="CVE-VIS-3",
            workflow_id="wf-vis-3",
            budget=_budget(max_attempts=1),  # tight cap
        )

    # Both strategies got skipped; no real attempt ran; attempts_made stays 0.
    assert handle.attempts_made == 0
    assert handle.status == ProvisionStatus.FAILED
    assert len(handle.diagnostics["strategies_skipped"]) == 2
