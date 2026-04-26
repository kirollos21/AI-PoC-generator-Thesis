"""Tests for setup_flow.schema — turning raw LLM JSON into typed actions."""

import pytest

from src.agents.environment.setup_flow.models import (
    DockerExec,
    HttpRequest,
    SetupFlowError,
    Sleep,
    StoreCredential,
    WaitForExec,
    WaitForHttp,
)
from src.agents.environment.setup_flow.schema import (
    parse_action_list,
    parse_probe_overrides,
)


def test_parses_http_request_with_form_body() -> None:
    raw = [{
        "kind": "http_request",
        "method": "POST",
        "path": "/web/database/create",
        "body_form": {"master_pwd": "admin", "name": "db1"},
        "expect_status": 303,
        "extract": [
            {"name": "session_id", "source": "cookies", "cookie_name": "session_id"},
        ],
    }]
    actions = parse_action_list(raw)
    assert len(actions) == 1
    act = actions[0]
    assert isinstance(act, HttpRequest)
    assert act.method == "POST"
    assert act.body_form == {"master_pwd": "admin", "name": "db1"}
    assert act.expect_status == 303
    assert len(act.extract) == 1
    assert act.extract[0].cookie_name == "session_id"


def test_parses_docker_exec_with_service_whitelist() -> None:
    raw = [{
        "kind": "docker_exec",
        "service": "odoo",
        "cmd": ["odoo", "-d", "{{db}}", "-i", "website", "--stop-after-init"],
    }]
    actions = parse_action_list(raw, allowed_services={"odoo", "postgres"})
    assert isinstance(actions[0], DockerExec)
    assert actions[0].service == "odoo"


def test_rejects_docker_exec_to_unknown_service() -> None:
    raw = [{"kind": "docker_exec", "service": "evil", "cmd": ["sh"]}]
    with pytest.raises(SetupFlowError, match="not in the workflow compose"):
        parse_action_list(raw, allowed_services={"odoo"})


def test_rejects_unknown_action_kind() -> None:
    raw = [{"kind": "download_and_run", "url": "http://evil/x"}]
    with pytest.raises(SetupFlowError, match="unknown action kind"):
        parse_action_list(raw)


def test_rejects_http_request_with_two_bodies() -> None:
    raw = [{
        "kind": "http_request", "method": "POST", "path": "/x",
        "body_form": {"a": "1"}, "body_json": {"a": 1},
    }]
    with pytest.raises(SetupFlowError, match="at most one of"):
        parse_action_list(raw)


def test_rejects_invalid_http_method() -> None:
    raw = [{"kind": "http_request", "method": "TRACE", "path": "/"}]
    with pytest.raises(SetupFlowError, match="invalid method"):
        parse_action_list(raw)


def test_clamps_sleep_above_30_seconds() -> None:
    actions = parse_action_list([{"kind": "sleep", "seconds": 500}])
    assert isinstance(actions[0], Sleep)
    assert actions[0].seconds == 30.0


def test_rejects_negative_sleep() -> None:
    with pytest.raises(SetupFlowError, match="non-negative"):
        parse_action_list([{"kind": "sleep", "seconds": -1}])


def test_parses_wait_for_http_and_wait_for_exec() -> None:
    raw = [
        {"kind": "wait_for_http", "path": "/web/login", "expect_status": 200,
         "timeout_seconds": 60},
        {"kind": "wait_for_exec", "service": "postgres",
         "cmd": ["pg_isready", "-h", "127.0.0.1"],
         "expect_stdout_regex": "accepting"},
    ]
    actions = parse_action_list(raw, allowed_services={"postgres"})
    assert isinstance(actions[0], WaitForHttp)
    assert actions[0].expect_status == 200
    assert isinstance(actions[1], WaitForExec)
    assert actions[1].expect_stdout_regex == "accepting"


def test_accepts_kind_aliases() -> None:
    raw = [
        {"kind": "http", "method": "GET", "path": "/"},
        {"kind": "exec", "service": "x", "cmd": ["true"]},
        {"kind": "wait_http", "path": "/"},
    ]
    actions = parse_action_list(raw, allowed_services={"x"})
    assert isinstance(actions[0], HttpRequest)
    assert isinstance(actions[1], DockerExec)
    assert isinstance(actions[2], WaitForHttp)


def test_extract_spec_requires_exactly_one_mode() -> None:
    raw = [{
        "kind": "http_request", "path": "/",
        "extract": [{"name": "x", "source": "body"}],  # no regex/json_path/etc.
    }]
    with pytest.raises(SetupFlowError, match="exactly one of"):
        parse_action_list(raw)

    raw2 = [{
        "kind": "http_request", "path": "/",
        "extract": [{"name": "x", "source": "body",
                     "regex": "v", "json_path": "y"}],
    }]
    with pytest.raises(SetupFlowError, match="exactly one of"):
        parse_action_list(raw2)


def test_parses_store_credential() -> None:
    raw = [{"kind": "store_credential", "key": "admin_password", "value": "{{pw}}"}]
    actions = parse_action_list(raw)
    assert isinstance(actions[0], StoreCredential)
    assert actions[0].key == "admin_password"
    assert actions[0].value == "{{pw}}"


def test_probe_overrides_only_forwards_known_keys() -> None:
    raw = {
        "protocol": "http",
        "version_check_url": "/web/login",
        "version_check_pattern": "Odoo",
        "evil_key": "rm -rf /",  # should be dropped
    }
    out = parse_probe_overrides(raw)
    assert out == {
        "protocol": "http",
        "version_check_url": "/web/login",
        "version_check_pattern": "Odoo",
    }


def test_accepts_actions_wrapped_in_object() -> None:
    """LLM often returns {actions: [...]} instead of a bare list."""
    raw = {"actions": [{"kind": "sleep", "seconds": 1.0}]}
    actions = parse_action_list(raw)
    assert len(actions) == 1
    assert isinstance(actions[0], Sleep)


def test_docker_exec_requires_non_empty_cmd() -> None:
    raw = [{"kind": "docker_exec", "service": "x", "cmd": []}]
    with pytest.raises(SetupFlowError, match="cannot be empty"):
        parse_action_list(raw, allowed_services={"x"})


def test_reports_step_index_on_validation_failure() -> None:
    raw = [
        {"kind": "sleep", "seconds": 1},
        {"kind": "sleep", "seconds": -5},  # invalid at index 1
    ]
    with pytest.raises(SetupFlowError) as ei:
        parse_action_list(raw)
    assert ei.value.step_index == 1
