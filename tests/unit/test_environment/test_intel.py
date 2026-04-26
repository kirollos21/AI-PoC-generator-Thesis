"""Unit tests for IntelGatherer — LLM-free seeding + JSON extraction."""

from unittest.mock import MagicMock

import pytest

from src.agents.environment.intel import IntelGatherer, _extract_json_object
from src.agents.environment.models import CVEEnvIntel


def _gatherer_llm_unavailable() -> IntelGatherer:
    client = MagicMock()
    client.initialize.return_value = False
    return IntelGatherer(llm_client=client)


def test_seed_intel_when_llm_unavailable() -> None:
    gatherer = _gatherer_llm_unavailable()
    intel = gatherer.gather(
        cve_id="CVE-2018-TEST",
        nvd_data={
            "description": "Jenkins CI OGNL injection vulnerability",
            "affected_products": ["Jenkins 2.100"],
        },
    )
    assert isinstance(intel, CVEEnvIntel)
    assert intel.cve_id == "CVE-2018-TEST"
    # Heuristic default port for jenkins
    assert intel.vuln_surface.expected_port == 8080


def test_gather_handles_missing_inputs_gracefully() -> None:
    gatherer = _gatherer_llm_unavailable()
    intel = gatherer.gather(cve_id="CVE-1999-0001")
    assert intel.cve_id == "CVE-1999-0001"
    assert isinstance(intel.candidate_images, list)


def test_extract_json_object_strips_fences() -> None:
    text = """```json
    {"a": 1, "b": [2, 3]}
    ```"""
    got = _extract_json_object(text)
    assert got == {"a": 1, "b": [2, 3]}


def test_extract_json_object_slices_prefix_commentary() -> None:
    text = 'Here is the answer: {"x": "y"}\nthanks!'
    assert _extract_json_object(text) == {"x": "y"}


def test_extract_json_object_returns_empty_on_garbage() -> None:
    assert _extract_json_object("") == {}
    assert _extract_json_object("no json here at all") == {}
    assert _extract_json_object("{ broken json") == {}


def test_gather_parses_llm_response_when_available() -> None:
    # Mock LLM returns a well-formed intel JSON
    llm_client = MagicMock()
    llm_client.initialize.return_value = True
    llm_client.config = MagicMock(
        provider="anthropic",
        model="test-model",
        max_tokens=2048,
        temperature=0.1,
    )

    message = MagicMock()
    message.content = [
        MagicMock(
            text=(
                '{"component": {"vendor": "apache", "product": "struts", '
                '"ecosystem": "java", "language": "java"},'
                '"vulnerable_versions": ["2.5.10"], "fixed_version": "2.5.13",'
                '"install_methods": ["docker_image"],'
                '"candidate_images": [{"registry": "docker.io", "repo": "vulhub/struts2", '
                '"tag": "2.5.10", "confidence": 0.9, "notes": null}],'
                '"required_deps": [],'
                '"vuln_surface": {"protocol": "http", "endpoint": "/", "method": "GET",'
                '"params": [], "auth_required": false, "preconditions": [], "expected_port": 8080},'
                '"public_poc_scaffolds": [],'
                '"setup_flow": [],'
                '"probe_spec": {"reachability_host": null, "reachability_port": 8080,'
                '"version_check_url": null, "version_check_pattern": null,'
                '"surface_check_url": "http://host:8080/", "surface_check_expected_status": 200,'
                '"config_check_cmd": null, "config_check_expected_output": null},'
                '"notes": "", "confidence": 0.85}'
            )
        )
    ]
    llm_client.client.messages.create.return_value = message

    # Disable the registry pre-flight so this test doesn't depend on whether
    # `vulhub/struts2:2.5.10` is currently published on Docker Hub.
    gatherer = IntelGatherer(llm_client=llm_client, verify_candidate_images=False)
    intel = gatherer.gather(
        cve_id="CVE-2017-5638",
        nvd_data={"description": "struts ognl"},
    )
    assert intel.component.product == "struts"
    assert intel.candidate_images and intel.candidate_images[0].repo == "vulhub/struts2"
    assert intel.vuln_surface.expected_port == 8080
    assert intel.confidence == pytest.approx(0.85, rel=1e-3)


def test_budget_callback_is_invoked_on_llm_call() -> None:
    llm_client = MagicMock()
    llm_client.initialize.return_value = True
    llm_client.config = MagicMock(
        provider="anthropic",
        model="test-model",
        max_tokens=1024,
        temperature=0.1,
    )
    # Return something parseable so we don't error out
    message = MagicMock()
    message.content = [MagicMock(text='{"confidence": 0.5}')]
    llm_client.client.messages.create.return_value = message

    gatherer = IntelGatherer(llm_client=llm_client)
    calls = {"n": 0}

    def budget_cb():
        calls["n"] += 1

    gatherer.gather(cve_id="CVE-X", budget_llm_call_cb=budget_cb)
    assert calls["n"] == 1
