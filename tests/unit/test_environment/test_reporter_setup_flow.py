"""Tests for the reporter's setup_flow subsection.

Exercises the module-level helper ``_render_setup_flow_section`` in
``src/agents/reporting_agent.py`` so we can assert the markdown layout
without spinning up the full ReportingAgent (which pulls in a lot of
other subsystems).
"""

from __future__ import annotations

from src.agents.reporting_agent import _render_setup_flow_section


def test_returns_empty_when_no_setup_flow_activity() -> None:
    handle = {
        "attempt_history": [
            {"strategy": "vulhub", "setup_flow_ran": False,
             "setup_flow_completed": False, "setup_flow_error": None,
             "setup_flow_skip_reason": None, "setup_flow_refinements": 0},
        ],
        "credentials": {},
    }
    assert _render_setup_flow_section(handle) == ""


def test_success_summary_masks_credentials_and_shows_refinement_count() -> None:
    handle = {
        "credentials": {"admin_password": "hunter2", "db_url": "postgres://.."},
        "attempt_history": [
            {
                "strategy": "vulhub",
                "setup_flow_ran": True,
                "setup_flow_completed": True,
                "setup_flow_refinements": 2,
                "setup_flow_skip_reason": None,
                "setup_flow_error": None,
                "setup_flow_steps": [
                    {"index": 0, "kind": "HttpRequest", "status": "success",
                     "error_message": None, "label": "create-db"},
                    {"index": 1, "kind": "DockerExec", "status": "success",
                     "error_message": None, "label": "install-module"},
                ],
                "setup_flow_flow_history": [
                    {"failed_step_index": 0, "failed_step_kind": "HttpRequest",
                     "completed": False},
                    {"failed_step_index": 1, "failed_step_kind": "HttpRequest",
                     "completed": False},
                    {"completed": True, "failed_step_index": None,
                     "failed_step_kind": None},
                ],
            },
        ],
    }
    out = _render_setup_flow_section(handle)

    assert "### Setup Flow" in out
    assert "completed=`True`" in out
    assert "refinements=`2`" in out
    assert "steps=`2/2`" in out
    # Credential values are masked.
    assert "hunter2" not in out
    assert "postgres://" not in out
    assert "`admin_password`" in out
    assert "`***`" in out
    # Trajectory rendered.
    assert "refinement trajectory" in out
    assert "completed" in out


def test_failure_summary_shows_step_errors_and_trajectory() -> None:
    handle = {
        "credentials": {},
        "attempt_history": [
            {
                "strategy": "vulhub",
                "setup_flow_ran": True,
                "setup_flow_completed": False,
                "setup_flow_refinements": 3,
                "setup_flow_skip_reason": None,
                "setup_flow_error": "db creation returned 500 ISE",
                "setup_flow_steps": [
                    {"index": 0, "kind": "WaitForHttp", "status": "success",
                     "error_message": None, "label": "app-up"},
                    {"index": 1, "kind": "HttpRequest", "status": "failed",
                     "error_message": "500 on /web/database/create",
                     "label": "create-db",
                     "http_response_excerpt": "Internal Server Error"},
                ],
                "setup_flow_flow_history": [
                    {"failed_step_index": 1, "failed_step_kind": "HttpRequest",
                     "completed": False},
                    {"failed_step_index": 1, "failed_step_kind": "HttpRequest",
                     "completed": False},
                    {"failed_step_index": 1, "failed_step_kind": "HttpRequest",
                     "completed": False},
                ],
            },
        ],
    }
    out = _render_setup_flow_section(handle)

    assert "### Setup Flow" in out
    assert "completed=`False`" in out
    assert "refinements=`3`" in out
    assert "500 on /web/database/create" in out
    assert "Internal Server Error" in out
    assert "stuck at step 1 (HttpRequest)" in out
