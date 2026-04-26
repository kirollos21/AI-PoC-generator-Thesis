"""Unit tests for SourceBuildStrategy."""

import textwrap
from pathlib import Path
from unittest.mock import MagicMock

import yaml

from src.agents.environment.models import (
    ComponentInfo,
    CVEEnvIntel,
    PoCScaffold,
    ProbeSpec,
    StrategyName,
    VulnerableSurface,
)
from src.agents.environment.strategies.base import StrategyContext
from src.agents.environment.strategies.source_build import (
    SourceBuildStrategy,
    _looks_like_upstream,
    _version_to_ref,
)
from src.agents.specialized_exploits.source_code_fetcher import GitHubFile


class _FetcherStub:
    def __init__(self, files: dict[str, str]):
        self.files = files

    def fetch_file(self, repo_url: str, path: str, ref: str = "master"):
        if path not in self.files:
            return None
        return GitHubFile(
            path=path,
            content=self.files[path],
            language="text",
            size=len(self.files[path]),
            url=f"{repo_url}/{path}",
            sha="abc",
        )


def _ctx(tmp_path: Path) -> StrategyContext:
    return StrategyContext(
        cve_id="CVE-SB-1",
        workflow_id="wf-sb",
        workflow_dir=tmp_path,
        network_prefix="poc-wf",
        inject_host_docker_internal=True,
        labels={"poc-generator.workflow": "wf-sb"},
    )


def _intel(
    *,
    vendor: str = "apache",
    product: str = "struts",
    versions: list[str] | None = None,
    fixed: str | None = None,
) -> CVEEnvIntel:
    return CVEEnvIntel(
        cve_id="CVE-SB-1",
        component=ComponentInfo(vendor=vendor, product=product, ecosystem="java"),
        vulnerable_versions=versions or ["2.5.10"],
        fixed_version=fixed,
        vuln_surface=VulnerableSurface(protocol="http", expected_port=8080),
        probe_spec=ProbeSpec(reachability_port=8080),
    )


def test_version_to_ref_handles_common_shapes() -> None:
    assert _version_to_ref("2.5.10") == "v2.5.10"
    assert _version_to_ref("v3.0.1") == "v3.0.1"
    assert _version_to_ref("not-a-version") is None
    assert _version_to_ref("") is None


def test_looks_like_upstream_recognizes_vendor_orgs() -> None:
    assert _looks_like_upstream("https://github.com/apache/struts")
    assert _looks_like_upstream("https://github.com/jenkinsci/jenkins")
    assert not _looks_like_upstream("https://github.com/random-user/poc-dump")


def test_returns_none_when_no_repo_url_resolvable(tmp_path: Path) -> None:
    intel = CVEEnvIntel(cve_id="CVE-X")  # no vendor, no scaffolds
    strat = SourceBuildStrategy(
        llm_client=MagicMock(),
        fetcher=_FetcherStub({}),
    )
    spec = strat.build(intel, _ctx(tmp_path))
    assert spec is None


def test_returns_none_when_llm_unavailable(tmp_path: Path) -> None:
    llm = MagicMock()
    llm.initialize.return_value = False
    strat = SourceBuildStrategy(llm_client=llm, fetcher=_FetcherStub({}))
    spec = strat.build(_intel(), _ctx(tmp_path))
    assert spec is None
    llm.initialize.assert_called_once()


def test_emits_spec_with_dockerfile_and_probe_overrides(tmp_path: Path) -> None:
    """Happy path: vendor map → repo, ecosystem markers probed, LLM returns JSON."""
    fetcher = _FetcherStub(
        {
            "pom.xml": "<project></project>",
            "README.md": "Run on port 8080",
        }
    )

    llm = MagicMock()
    llm.initialize.return_value = True
    llm.config = MagicMock(
        provider="anthropic", model="claude-x", max_tokens=2048, temperature=0.2
    )
    fake_response = MagicMock()
    fake_response.content = [
        MagicMock(
            text=(
                '{"dockerfile": "FROM maven:3.9 AS build\\nRUN echo build",'
                ' "compose_yaml": "services:\\n  app:\\n    build: .\\n    ports: [\\"8080:8080\\"]\\n",'
                ' "primary_service": "app",'
                ' "primary_container_port": 8080,'
                ' "expected_startup_seconds": 200,'
                ' "extra_files": {"entrypoint.sh": "#!/bin/sh\\nexec java -jar app.jar\\n"},'
                ' "probe_overrides": {"version_check_url": "/version", "version_check_pattern": "2\\\\.5\\\\.10"},'
                ' "source_description": "built from apache/struts@v2.5.10",'
                ' "confidence": 0.55'
                "}"
            )
        )
    ]
    llm.client = MagicMock()
    llm.client.messages.create.return_value = fake_response

    budget_calls = {"n": 0}

    def _bump():
        budget_calls["n"] += 1

    ctx = _ctx(tmp_path)
    ctx.budget_llm_call_cb = _bump

    strat = SourceBuildStrategy(llm_client=llm, fetcher=fetcher)
    spec = strat.build(_intel(versions=["2.5.10"]), ctx)

    assert spec is not None
    assert spec.strategy is StrategyName.SOURCE_BUILD
    assert spec.expected_startup_seconds == 200
    assert spec.confidence == 0.55
    assert spec.probe_overrides["version_check_url"] == "/version"
    assert spec.probe_overrides["version_check_pattern"] == r"2\.5\.10"
    assert spec.extra_files["Dockerfile"].startswith("FROM maven:3.9")
    assert "entrypoint.sh" in spec.extra_files
    # Topology rewrite ran.
    parsed = yaml.safe_load(spec.compose_yaml)
    assert "poc_wf_network" in parsed["services"]["app"]["networks"]
    # Budget callback fired exactly once for the synthesis call.
    assert budget_calls["n"] == 1


def test_picks_upstream_scaffold_over_vendor_map(tmp_path: Path) -> None:
    """Explicit upstream scaffold beats VENDOR_REPO_HINTS lookup."""
    intel = CVEEnvIntel(
        cve_id="CVE-SB-2",
        component=ComponentInfo(vendor="apache", product="struts"),
        vulnerable_versions=["2.5.10"],
        public_poc_scaffolds=[
            PoCScaffold(source_url="https://github.com/apache/struts", has_compose=False),
            PoCScaffold(source_url="https://github.com/random/poc", has_dockerfile=True),
        ],
    )

    llm = MagicMock()
    llm.initialize.return_value = True
    llm.config = MagicMock(provider="anthropic", model="x", max_tokens=1, temperature=0.2)
    llm.client = MagicMock()
    llm.client.messages.create.return_value = MagicMock(
        content=[MagicMock(text='{"dockerfile":"","compose_yaml":""}')]
    )

    captured = {"repo_url": None}
    fetcher = _FetcherStub({})

    real_pick = SourceBuildStrategy._pick_repo_url

    def _spy(self, intel_arg):
        captured["repo_url"] = real_pick(self, intel_arg)
        return captured["repo_url"]

    SourceBuildStrategy._pick_repo_url = _spy
    try:
        strat = SourceBuildStrategy(llm_client=llm, fetcher=fetcher)
        strat.build(intel, _ctx(tmp_path))
    finally:
        SourceBuildStrategy._pick_repo_url = real_pick

    assert captured["repo_url"] == "https://github.com/apache/struts"
