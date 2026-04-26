"""Unit tests for PoCImportStrategy."""

import textwrap
from pathlib import Path
from typing import Optional

import yaml

from src.agents.environment.models import (
    CVEEnvIntel,
    PoCScaffold,
    ProbeSpec,
    StrategyName,
    VulnerableSurface,
)
from src.agents.environment.strategies.base import StrategyContext
from src.agents.environment.strategies.poc_import import PoCImportStrategy
from src.agents.specialized_exploits.source_code_fetcher import GitHubFile


class _FetcherStub:
    """Returns canned GitHubFile responses for known paths."""

    def __init__(self, files: dict[str, str]):
        self.files = files
        self.calls: list[tuple[str, str]] = []

    def _make_file(self, repo_url: str, path: str) -> Optional[GitHubFile]:
        if path not in self.files:
            return None
        return GitHubFile(
            path=path,
            content=self.files[path],
            language="yaml" if path.endswith((".yml", ".yaml")) else "text",
            size=len(self.files[path]),
            url=f"{repo_url}/blob/HEAD/{path}",
            sha="deadbeef",
        )

    def fetch_file(self, repo_url: str, path: str, ref: str = "master"):
        self.calls.append((repo_url, path))
        return self._make_file(repo_url, path)

    def fetch_file_gitlab(self, repo_url: str, path: str, ref: str = "main"):
        self.calls.append((repo_url, path))
        return self._make_file(repo_url, path)


def _intel_with_scaffold(scaffold: PoCScaffold) -> CVEEnvIntel:
    return CVEEnvIntel(
        cve_id="CVE-PI-1",
        vuln_surface=VulnerableSurface(protocol="http", expected_port=8080),
        probe_spec=ProbeSpec(reachability_port=8080),
        public_poc_scaffolds=[scaffold],
    )


def _ctx(tmp_path: Path) -> StrategyContext:
    return StrategyContext(
        cve_id="CVE-PI-1",
        workflow_id="wf-pi",
        workflow_dir=tmp_path,
        network_prefix="poc-wf",
        inject_host_docker_internal=True,
        labels={"poc-generator.workflow": "wf-pi"},
    )


def test_returns_none_when_no_scaffolds(tmp_path: Path) -> None:
    intel = CVEEnvIntel(cve_id="CVE-X")
    spec = PoCImportStrategy(fetcher=_FetcherStub({})).build(intel, _ctx(tmp_path))
    assert spec is None


def test_skips_unsupported_vcs_host(tmp_path: Path) -> None:
    # Bitbucket is not supported; should return None without fetching.
    scaffold = PoCScaffold(source_url="https://bitbucket.org/foo/bar", has_compose=True)
    spec = PoCImportStrategy(fetcher=_FetcherStub({})).build(
        _intel_with_scaffold(scaffold), _ctx(tmp_path)
    )
    assert spec is None


def test_imports_gitlab_compose(tmp_path: Path) -> None:
    raw = textwrap.dedent(
        """
        services:
          app:
            image: vulnerable/app:1.0
            ports:
              - "8080:8080"
        """
    ).strip()
    fetcher = _FetcherStub({"docker-compose.yml": raw})
    scaffold = PoCScaffold(
        source_url="https://gitlab.com/poc-author/cve-demo",
        has_compose=True,
    )
    spec = PoCImportStrategy(fetcher=fetcher).build(
        _intel_with_scaffold(scaffold), _ctx(tmp_path)
    )
    assert spec is not None
    assert spec.strategy is StrategyName.POC_IMPORT


def test_imports_compose_and_sanitizes(tmp_path: Path) -> None:
    raw = textwrap.dedent(
        """
        services:
          app:
            image: vulnerable/app:1.0
            privileged: true
            cap_add: [SYS_ADMIN]
            network_mode: host
            ports:
              - "8080:8080"
            volumes:
              - /etc/shadow:/host-shadow:ro
              - ./config.json:/app/config.json
        """
    ).strip()
    fetcher = _FetcherStub({"docker-compose.yml": raw, "config.json": "{}"})
    scaffold = PoCScaffold(
        source_url="https://github.com/poc-author/cve-demo",
        has_compose=True,
    )

    spec = PoCImportStrategy(fetcher=fetcher).build(
        _intel_with_scaffold(scaffold), _ctx(tmp_path)
    )

    assert spec is not None
    assert spec.strategy is StrategyName.POC_IMPORT
    assert spec.confidence == 0.7

    parsed = yaml.safe_load(spec.compose_yaml)
    svc = parsed["services"]["app"]
    # Dangerous knobs removed.
    assert "privileged" not in svc
    assert "cap_add" not in svc
    assert "network_mode" not in svc
    # Host-path volume dropped, relative kept.
    vols = svc.get("volumes") or []
    assert all("/etc/shadow" not in v for v in vols)
    assert any("config.json" in v for v in vols)
    # Per-workflow network attached by topology rewrite.
    assert "poc_wf_network" in svc["networks"]


def test_falls_back_to_dockerfile_when_no_compose(tmp_path: Path) -> None:
    fetcher = _FetcherStub(
        {
            "Dockerfile": "FROM python:3.11\nEXPOSE 5000\nCMD [\"python\", \"app.py\"]\n",
        }
    )
    scaffold = PoCScaffold(
        source_url="https://github.com/poc-author/cve-demo",
        has_dockerfile=True,
    )

    spec = PoCImportStrategy(fetcher=fetcher).build(
        _intel_with_scaffold(scaffold), _ctx(tmp_path)
    )

    assert spec is not None
    assert "Dockerfile" in spec.extra_files
    assert "FROM python:3.11" in spec.extra_files["Dockerfile"]
    parsed = yaml.safe_load(spec.compose_yaml)
    # The synthesized service must build from the local context (".") and
    # carry the workflow network via topology rewrite.
    [svc_name] = list(parsed["services"].keys())
    svc = parsed["services"][svc_name]
    assert svc.get("build") == {"context": "."} or svc.get("build") == "."
    assert "poc_wf_network" in svc["networks"]


def test_skips_previously_failed_source(tmp_path: Path) -> None:
    """If a prior attempt referenced this URL, the strategy must not retry."""
    from src.agents.environment.models import EnvironmentSpec, PrimaryTarget

    scaffold = PoCScaffold(
        source_url="https://github.com/poc-author/cve-demo",
        has_compose=True,
    )
    fetcher = _FetcherStub({"docker-compose.yml": "services:\n  app:\n    image: x\n"})
    prev = EnvironmentSpec(
        cve_id="CVE-PI-1",
        strategy=StrategyName.POC_IMPORT,
        workflow_id="wf-pi",
        workflow_dir=str(tmp_path),
        compose_yaml="",
        primary_target=PrimaryTarget(service_name="app", container_port=80),
        source_description="compose imported from https://github.com/poc-author/cve-demo (path=docker-compose.yml)",
    )

    ctx = _ctx(tmp_path)
    ctx.previous_spec = prev

    spec = PoCImportStrategy(fetcher=fetcher).build(
        _intel_with_scaffold(scaffold), ctx
    )
    assert spec is None
    # Fetcher must never have been hit since the only scaffold was filtered out.
    assert fetcher.calls == []
