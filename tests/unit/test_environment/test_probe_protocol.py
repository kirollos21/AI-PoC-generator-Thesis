"""Tests for protocol-aware probe spec building + config-check post-processing.

The probe script itself runs inside an ephemeral docker container, which
makes direct execution awkward in unit tests. These tests target the two
seams we can exercise without docker:

1. `_build_probe_spec_json` — correct protocol normalization + field
   wiring for both HTTP and non-HTTP surfaces.
2. `_apply_config_check` — host-side docker-exec post-processing, with
   subprocess mocked. This is where non-HTTP protocols get their version
   and surface evidence.
"""

from unittest.mock import patch, MagicMock

import pytest

from src.agents.environment.models import (
    CVEEnvIntel,
    EnvironmentSpec,
    PrimaryTarget,
    ProbeResult,
    ProbeSpec,
    StrategyName,
    VulnerableSurface,
)
from src.agents.environment.probe import ProbeRunner, _normalize_protocol


def _spec(
    *,
    strategy: StrategyName = StrategyName.VULHUB,
    service: str = "redis",
    port: int = 6379,
    protocol: str = "tcp",
    probe_overrides: dict | None = None,
    workflow_id: str = "wf-x",
) -> EnvironmentSpec:
    return EnvironmentSpec(
        cve_id="CVE-TEST",
        strategy=strategy,
        workflow_id=workflow_id,
        workflow_dir="/tmp/wf",
        compose_yaml="services: {}\n",
        primary_target=PrimaryTarget(
            service_name=service, container_port=port, protocol=protocol
        ),
        probe_overrides=probe_overrides or {},
    )


def _intel(
    *,
    protocol: str = "tcp",
    version_pattern: str | None = None,
    config_check_cmd: list[str] | None = None,
    config_check_expected: str | None = None,
) -> CVEEnvIntel:
    intel = CVEEnvIntel(cve_id="CVE-TEST")
    intel.vuln_surface = VulnerableSurface(protocol=protocol)
    intel.probe_spec = ProbeSpec(
        version_check_pattern=version_pattern,
        config_check_cmd=config_check_cmd,
        config_check_expected_output=config_check_expected,
    )
    return intel


class TestNormalizeProtocol:
    @pytest.mark.parametrize("raw,expected", [
        ("http", "http"),
        ("HTTPS", "https"),
        ("redis", "tcp"),
        ("mongodb", "tcp"),
        ("mysql", "tcp"),
        ("ssh", "tcp"),
        ("tcp", "tcp"),
        ("grpc", "grpc"),
        ("", "http"),  # missing -> default
        (None, "http"),
        ("nonsense", "tcp"),  # unknown non-empty -> tcp (safer default than HTTP)
    ])
    def test_maps_to_canonical(self, raw, expected) -> None:
        assert _normalize_protocol(raw) == expected


class TestBuildProbeSpec:
    def test_http_surface_builds_http_checks(self) -> None:
        intel = _intel(protocol="http")
        intel.probe_spec.version_check_url = "/version"
        intel.probe_spec.surface_check_url = "/api/vuln"
        spec = _spec(protocol="http", service="app", port=8080)

        runner = ProbeRunner()
        out = runner._build_probe_spec_json(spec=spec, intel=intel)

        assert out["protocol"] == "http"
        assert out["reachability_host"] == "app"
        assert out["reachability_port"] == 8080
        assert out["version_check_url"] == "http://app:8080/version"
        assert out["surface_check_url"] == "http://app:8080/api/vuln"

    def test_redis_surface_produces_tcp_protocol(self) -> None:
        """Intel says 'redis' -> probe spec protocol == 'tcp'."""
        intel = _intel(protocol="redis")
        spec = _spec(protocol="tcp", service="redis", port=6379)

        runner = ProbeRunner()
        out = runner._build_probe_spec_json(spec=spec, intel=intel)

        assert out["protocol"] == "tcp"
        assert out["reachability_host"] == "redis"
        assert out["reachability_port"] == 6379

    def test_override_protocol_wins_over_intel(self) -> None:
        intel = _intel(protocol="http")
        spec = _spec(probe_overrides={"protocol": "tcp"})
        out = ProbeRunner()._build_probe_spec_json(spec=spec, intel=intel)
        assert out["protocol"] == "tcp"

    def test_require_version_match_llm_synth(self) -> None:
        intel = _intel(protocol="http")
        spec = _spec(strategy=StrategyName.LLM_SYNTH)
        out = ProbeRunner()._build_probe_spec_json(spec=spec, intel=intel)
        assert out["require_version_match"] is True


class TestApplyConfigCheck:
    def _base_probe_spec(self, protocol: str, version_pattern: str | None = None) -> dict:
        return {
            "reachability_host": "redis",
            "reachability_port": 6379,
            "protocol": protocol,
            "version_check_pattern": version_pattern,
        }

    def test_no_cmd_is_noop(self) -> None:
        """Without config_check_cmd the result is unchanged."""
        result = ProbeResult(
            passed=True, reachability_ok=True, version_ok=True, surface_ok=True,
            config_ok=True,
        )
        spec = _spec()
        intel = _intel()  # no config cmd

        ProbeRunner()._apply_config_check(
            result=result,
            spec=spec,
            intel=intel,
            probe_spec=self._base_probe_spec("tcp"),
        )
        assert result.passed is True
        assert result.config_ok is True

    def test_tcp_config_match_satisfies_required_version(self) -> None:
        """Redis-style probe: PING output matches -> version_ok flips true."""
        result = ProbeResult(
            passed=False,
            reachability_ok=True,
            version_ok=False,  # script pre-set this because require_version
            surface_ok=True,
            config_ok=True,
            version_match_required=True,
            version_match_satisfied=False,
            error_message="non-http protocol requires version evidence from config_check_cmd",
        )
        spec = _spec(service="redis", port=6379)
        intel = _intel(
            protocol="redis",
            config_check_cmd=["redis-cli", "PING"],
            config_check_expected="PONG",
        )

        with patch(
            "src.agents.environment.probe.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="PONG\n", stderr=""),
        ) as mock_run:
            ProbeRunner()._apply_config_check(
                result=result,
                spec=spec,
                intel=intel,
                probe_spec=self._base_probe_spec("tcp"),
            )

        # Assert the docker exec went to the workflow-scoped container.
        called_cmd = mock_run.call_args[0][0]
        assert called_cmd[:3] == ["docker", "exec", "poc-wf-wf-x-redis"]
        assert called_cmd[3:] == ["redis-cli", "PING"]

        assert result.config_ok is True
        assert result.version_match_satisfied is True
        assert result.version_ok is True
        assert result.passed is True

    def test_tcp_config_mismatch_keeps_failure(self) -> None:
        result = ProbeResult(
            passed=False, reachability_ok=True, version_ok=False, surface_ok=True,
            config_ok=True, version_match_required=True,
        )
        spec = _spec()
        intel = _intel(
            protocol="redis",
            config_check_cmd=["redis-cli", "PING"],
            config_check_expected="PONG",
        )

        with patch(
            "src.agents.environment.probe.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="NOAUTH\n", stderr=""),
        ):
            ProbeRunner()._apply_config_check(
                result=result, spec=spec, intel=intel,
                probe_spec=self._base_probe_spec("tcp"),
            )

        assert result.config_ok is False
        assert result.version_match_satisfied is False
        assert result.passed is False

    def test_tcp_falls_back_to_version_pattern_when_expected_missing(self) -> None:
        """If intel gave version_check_pattern but no config_expected, reuse it."""
        result = ProbeResult(
            passed=False, reachability_ok=True, version_ok=False, surface_ok=True,
            config_ok=True, version_match_required=True,
        )
        spec = _spec()
        intel = _intel(
            protocol="redis",
            version_pattern=r"redis_version:6\.0\.",
            config_check_cmd=["redis-cli", "INFO", "server"],
        )
        # Realistic INFO output from Redis 6.0.x
        info_output = "# Server\r\nredis_version:6.0.16\r\nos:linux\r\n"

        with patch(
            "src.agents.environment.probe.subprocess.run",
            return_value=MagicMock(returncode=0, stdout=info_output, stderr=""),
        ):
            ProbeRunner()._apply_config_check(
                result=result, spec=spec, intel=intel,
                probe_spec=self._base_probe_spec(
                    "tcp", version_pattern=r"redis_version:6\.0\."
                ),
            )

        assert result.version_match_satisfied is True
        assert result.version_ok is True
        assert result.passed is True

    def test_timeout_downgrades_to_failed(self) -> None:
        import subprocess as sp
        result = ProbeResult(
            passed=True, reachability_ok=True, version_ok=True, surface_ok=True,
            config_ok=True,
        )
        spec = _spec()
        intel = _intel(
            protocol="redis",
            config_check_cmd=["redis-cli", "PING"],
            config_check_expected="PONG",
        )

        with patch(
            "src.agents.environment.probe.subprocess.run",
            side_effect=sp.TimeoutExpired(cmd="docker exec ...", timeout=20),
        ):
            ProbeRunner()._apply_config_check(
                result=result, spec=spec, intel=intel,
                probe_spec=self._base_probe_spec("tcp"),
            )
        assert result.config_ok is False
        assert result.passed is False
        assert "timeout" in (result.error_message or "").lower()

    def test_http_config_check_runs_but_does_not_override_version(self) -> None:
        """On HTTP, config_check is advisory — version signal already came
        from the script's HTTP regex match."""
        result = ProbeResult(
            passed=True, reachability_ok=True, version_ok=True, surface_ok=True,
            config_ok=True, version_match_required=True,
            version_match_satisfied=True,  # script already confirmed via HTTP
        )
        spec = _spec(protocol="http", service="app", port=8080)
        intel = _intel(
            protocol="http",
            config_check_cmd=["cat", "/etc/version"],
        )

        with patch(
            "src.agents.environment.probe.subprocess.run",
            return_value=MagicMock(returncode=0, stdout="anything", stderr=""),
        ):
            ProbeRunner()._apply_config_check(
                result=result, spec=spec, intel=intel,
                probe_spec=self._base_probe_spec("http"),
            )

        # HTTP already had its own version evidence; config_check with no
        # expected pattern just requires rc==0.
        assert result.version_match_satisfied is True  # unchanged
        assert result.passed is True
