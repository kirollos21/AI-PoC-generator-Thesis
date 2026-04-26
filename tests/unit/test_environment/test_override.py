"""Unit tests for OverrideStrategy."""

import textwrap
from pathlib import Path

import yaml

from src.agents.environment.models import (
    CVEEnvIntel,
    ProbeSpec,
    StrategyName,
    VulnerableSurface,
)
from src.agents.environment.strategies.base import StrategyContext
from src.agents.environment.strategies.override import OverrideStrategy


def _intel(cve_id: str = "CVE-OVR-1") -> CVEEnvIntel:
    return CVEEnvIntel(
        cve_id=cve_id,
        vuln_surface=VulnerableSurface(protocol="http", expected_port=8080),
        probe_spec=ProbeSpec(reachability_port=8080),
    )


def _context(workflow_dir: Path, override_path: str | None) -> StrategyContext:
    return StrategyContext(
        cve_id="CVE-OVR-1",
        workflow_id="wf-ovr",
        workflow_dir=workflow_dir,
        network_prefix="poc-wf",
        inject_host_docker_internal=True,
        labels={"poc-generator.workflow": "wf-ovr"},
        override_compose_path=override_path,
    )


def test_override_returns_none_when_path_unset(tmp_path: Path) -> None:
    spec = OverrideStrategy().build(_intel(), _context(tmp_path, None))
    assert spec is None


def test_override_returns_none_when_path_missing(tmp_path: Path) -> None:
    spec = OverrideStrategy().build(
        _intel(), _context(tmp_path, str(tmp_path / "does-not-exist.yml"))
    )
    assert spec is None


def test_override_adopts_user_compose_with_topology_rewrite(tmp_path: Path) -> None:
    src_compose = tmp_path / "docker-compose.yml"
    src_compose.write_text(
        textwrap.dedent(
            """
            services:
              app:
                image: nginx:1.25
                ports:
                  - "8080:8080"
            """
        ).strip(),
        encoding="utf-8",
    )

    spec = OverrideStrategy().build(_intel(), _context(tmp_path, str(src_compose)))

    assert spec is not None
    assert spec.strategy is StrategyName.OVERRIDE
    assert spec.confidence == 1.0
    assert spec.primary_target.service_name == "app"
    assert spec.primary_target.container_port == 8080

    parsed = yaml.safe_load(spec.compose_yaml)
    # Topology rewrite must have attached the per-workflow network.
    assert parsed["networks"]["poc_wf_network"]["name"] == "poc-wf-wf-ovr"
    assert "poc_wf_network" in parsed["services"]["app"]["networks"]

    # The compose was materialized in workflow_dir/override/
    written = Path(spec.workflow_dir) / "docker-compose.yml"
    assert written.is_file()


def test_override_pulls_sibling_dockerfile_into_extra_files(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.11\nEXPOSE 9000\n", encoding="utf-8"
    )
    src_compose = tmp_path / "docker-compose.yml"
    src_compose.write_text(
        textwrap.dedent(
            """
            services:
              app:
                build: .
                ports:
                  - "9000:9000"
            """
        ).strip(),
        encoding="utf-8",
    )

    spec = OverrideStrategy().build(_intel(), _context(tmp_path, str(src_compose)))

    assert spec is not None
    assert "Dockerfile" in spec.extra_files
    assert "FROM python:3.11" in spec.extra_files["Dockerfile"]
