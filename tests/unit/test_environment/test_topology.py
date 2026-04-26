"""Unit tests for compose rewriting (topology module)."""

import textwrap

import pytest
import yaml

from src.agents.environment.topology import (
    TopologyError,
    rewrite_compose,
    workflow_container_name,
    workflow_network_name,
)


SAMPLE_COMPOSE = textwrap.dedent(
    """
    version: "3"
    services:
      app:
        image: vulhub/struts2:2.5.10
        ports:
          - "8080:8080"
      db:
        image: mysql:5.7
        environment:
          MYSQL_ROOT_PASSWORD: root
    """
).strip()


def test_network_name_is_deterministic_and_slugified() -> None:
    assert workflow_network_name("abc-123") == "poc-wf-abc-123"
    # underscores preserved; slashes replaced
    assert workflow_network_name("wf/with/slashes") == "poc-wf-wf-with-slashes"


def test_rewrite_attaches_workflow_network_and_labels() -> None:
    result = rewrite_compose(
        compose_yaml=SAMPLE_COMPOSE,
        workflow_id="wf-1",
        cve_id="CVE-2017-5638",
        labels={"poc-generator.workflow": "wf-1", "poc-generator.cve": "CVE-2017-5638"},
    )

    parsed = yaml.safe_load(result.compose_yaml)
    assert "networks" in parsed
    assert parsed["networks"]["poc_wf_network"]["external"] is True
    assert parsed["networks"]["poc_wf_network"]["name"] == "poc-wf-wf-1"

    # Both services attached to the workflow network
    for svc_name in ("app", "db"):
        svc = parsed["services"][svc_name]
        assert "poc_wf_network" in svc["networks"]
        # Labels applied
        assert svc["labels"]["poc-generator.workflow"] == "wf-1"
        assert svc["labels"]["poc-generator.cve"] == "CVE-2017-5638"
        # Container names are workflow-scoped
        assert svc["container_name"].startswith("poc-wf-wf-1-")

    # Primary service identified by web port
    assert result.primary_service_name == "app"
    assert result.primary_container_port == 8080
    assert result.workflow_network_name == "poc-wf-wf-1"


def test_rewrite_drops_network_mode_host() -> None:
    compose = textwrap.dedent(
        """
        services:
          bad:
            image: nginx
            network_mode: host
            ports:
              - "80:80"
        """
    ).strip()

    result = rewrite_compose(
        compose_yaml=compose,
        workflow_id="wf-2",
        cve_id="CVE-X",
    )
    parsed = yaml.safe_load(result.compose_yaml)
    assert "network_mode" not in parsed["services"]["bad"]
    # Still attached to workflow network
    assert "poc_wf_network" in parsed["services"]["bad"]["networks"]


def test_rewrite_injects_host_docker_internal() -> None:
    result = rewrite_compose(
        compose_yaml=SAMPLE_COMPOSE,
        workflow_id="wf-3",
        cve_id="CVE-X",
    )
    parsed = yaml.safe_load(result.compose_yaml)
    hosts = parsed["services"]["app"].get("extra_hosts") or []
    assert "host.docker.internal:host-gateway" in hosts


def test_rewrite_rejects_compose_without_services() -> None:
    with pytest.raises(TopologyError):
        rewrite_compose(
            compose_yaml="version: '3'\n",
            workflow_id="wf-4",
            cve_id="CVE-X",
        )


def test_rewrite_raises_on_invalid_yaml() -> None:
    with pytest.raises(TopologyError):
        rewrite_compose(
            compose_yaml=":not valid yaml::",
            workflow_id="wf-5",
            cve_id="CVE-X",
        )


def test_workflow_container_name_shape() -> None:
    name = workflow_container_name("abc", "app")
    assert name == "poc-wf-abc-app"


def test_rewrite_strips_fixed_host_ports_to_ephemeral() -> None:
    """Host-side bindings are dropped so Compose v2 picks an ephemeral port.

    Eliminates host port conflicts (e.g. local Redis already on 6379).
    """
    compose = textwrap.dedent(
        """
        services:
          redis:
            image: redis:5.0
            ports:
              - "6379:6379"
        """
    ).strip()
    result = rewrite_compose(
        compose_yaml=compose, workflow_id="wf-strip", cve_id="CVE-X"
    )
    parsed = yaml.safe_load(result.compose_yaml)
    ports = parsed["services"]["redis"]["ports"]
    assert ports == ["6379"], f"expected stripped form, got {ports}"


def test_rewrite_strips_ip_bound_and_long_form_ports() -> None:
    """All forms of host binding (ip:port:port, long-form dict) get normalized."""
    compose = textwrap.dedent(
        """
        services:
          web:
            image: nginx
            ports:
              - "127.0.0.1:8080:80"
              - target: 443
                published: 8443
                protocol: tcp
                mode: host
              - "53:53/udp"
        """
    ).strip()
    result = rewrite_compose(
        compose_yaml=compose, workflow_id="wf-forms", cve_id="CVE-X"
    )
    parsed = yaml.safe_load(result.compose_yaml)
    ports = parsed["services"]["web"]["ports"]
    # Container ports kept; host sides dropped; protocol preserved on udp.
    assert "80" in ports
    assert "443/tcp" in ports
    assert "53/udp" in ports
    # No entry retains a fixed host port.
    assert all(":" not in p for p in ports)


def test_rewrite_dedups_collapsed_port_entries() -> None:
    """Two host-side variants of the same container port collapse to one entry."""
    compose = textwrap.dedent(
        """
        services:
          app:
            image: nginx
            ports:
              - "8080:80"
              - "9090:80"
        """
    ).strip()
    result = rewrite_compose(
        compose_yaml=compose, workflow_id="wf-dup", cve_id="CVE-X"
    )
    parsed = yaml.safe_load(result.compose_yaml)
    assert parsed["services"]["app"]["ports"] == ["80"]


def test_rewrite_publishes_primary_port_when_compose_only_exposed() -> None:
    """If the primary service uses `expose` not `ports`, we publish it ephemerally."""
    compose = textwrap.dedent(
        """
        services:
          app:
            image: vulnerable/x
            expose:
              - "8080"
        """
    ).strip()
    result = rewrite_compose(
        compose_yaml=compose,
        workflow_id="wf-exp",
        cve_id="CVE-X",
        primary_port_hint=8080,
    )
    parsed = yaml.safe_load(result.compose_yaml)
    assert parsed["services"]["app"]["ports"] == ["8080"]


def test_primary_hint_overrides_port_heuristic() -> None:
    compose = textwrap.dedent(
        """
        services:
          web:
            image: nginx
            ports: ["80:80"]
          api:
            image: python:3.11
            ports: ["5000:5000"]
        """
    ).strip()
    result = rewrite_compose(
        compose_yaml=compose,
        workflow_id="wf-7",
        cve_id="CVE-X",
        primary_service_hint="api",
    )
    assert result.primary_service_name == "api"
    assert result.primary_container_port == 5000
