"""Unit tests for ProvisionBudget (cap + plateau detection)."""

import time

from src.agents.environment.models import ProvisionBudget


def test_can_attempt_initially_allowed() -> None:
    b = ProvisionBudget()
    ok, reason = b.can_attempt()
    assert ok
    assert reason is None


def test_attempt_cap_blocks_when_continuations_exhausted() -> None:
    b = ProvisionBudget(max_attempts=2, max_setup_flow_continuations=0)
    b.record_attempt(0.1)
    b.record_attempt(0.2)
    ok, reason = b.can_attempt()
    assert not ok
    assert "attempt cap" in reason


def test_attempt_cap_allows_continuations() -> None:
    b = ProvisionBudget(max_attempts=2, max_setup_flow_continuations=2)
    b.record_attempt(0.1)
    b.record_attempt(0.2)
    ok, reason = b.can_attempt()
    assert ok
    assert reason is None
    b.record_setup_flow_continuation(0.5)
    b.record_setup_flow_continuation(0.5)
    ok2, reason2 = b.can_attempt()
    assert not ok2
    assert "attempt cap" in reason2


def test_llm_call_cap_blocks() -> None:
    b = ProvisionBudget(max_llm_calls=3)
    b.record_llm_call(3)
    ok, reason = b.can_attempt()
    assert not ok
    assert "LLM call cap" in reason


def test_wallclock_cap_blocks() -> None:
    b = ProvisionBudget(max_wallclock_seconds=0)
    # make time elapsed positive
    b.started_at = time.time() - 1
    ok, reason = b.can_attempt()
    assert not ok
    assert "wall-clock cap" in reason


def test_plateau_needs_full_window() -> None:
    b = ProvisionBudget(plateau_window=3, min_progress_improvement=0.1)
    b.record_attempt(0.5)
    b.record_attempt(0.51)
    assert not b.detect_plateau()  # only 2 samples

    b.record_attempt(0.52)
    assert b.detect_plateau()  # variance 0.02 < 0.1


def test_plateau_false_when_variance_high() -> None:
    b = ProvisionBudget(plateau_window=3, min_progress_improvement=0.1)
    for v in (0.2, 0.5, 0.9):
        b.record_attempt(v)
    assert not b.detect_plateau()


def test_record_attempt_increments_and_tracks_score() -> None:
    b = ProvisionBudget()
    b.record_attempt(0.75)
    b.record_attempt(0.9)
    assert b.attempts_made == 2
    assert b.progress_scores == [0.75, 0.9]


def test_wallclock_remaining_nonnegative() -> None:
    b = ProvisionBudget(max_wallclock_seconds=5)
    assert b.wallclock_remaining() <= 5
    b.started_at = time.time() - 10
    assert b.wallclock_remaining() == 0
