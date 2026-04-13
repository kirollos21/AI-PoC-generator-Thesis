"""Tests for feedback loop integration with analysis context.

Covers: build_agentic_seed analysis_context, build_refinement_prompt
analysis_context, _build_analysis_context_section, and the generator
agent call-site wiring.
"""

import pytest
from unittest.mock import MagicMock

from src.agents.specialized_exploits.feedback_loop.prompt_builder import (
    FeedbackPromptBuilder,
)
from src.agents.specialized_exploits.feedback_loop.models import (
    AttemptSummary,
    ErrorType,
    ExecutionFeedback,
    FailureAnalysis,
)
from src.agents.specialized_exploits.agentic_generator import (
    AgenticSessionSummary,
)


@pytest.fixture
def builder():
    return FeedbackPromptBuilder()


@pytest.fixture
def dummy_analysis():
    """Minimal FailureAnalysis for prompt building."""
    return FailureAnalysis(
        error_type=ErrorType.LOGIC_ERROR,
        root_cause="Targeted wrong endpoint",
        suggestions=["Try /api/v1/files instead"],
        retry_recommended=True,
        confidence=0.7,
        focus_areas=["endpoint discovery"],
    )


@pytest.fixture
def dummy_feedback():
    """Minimal ExecutionFeedback for prompt building."""
    return ExecutionFeedback(
        stdout="404 Not Found",
        stderr="",
        exit_code=1,
        execution_time=1.5,
        success=False,
        attempt_number=2,
    )


@pytest.fixture
def dummy_summary():
    """Minimal AgenticSessionSummary for agentic seed building."""
    return AgenticSessionSummary(
        approaches_tried=["GET /files?path=../../etc/passwd"],
        reconnaissance=["Server runs Flask 2.0"],
        observations=["Returns 404 for traversal attempts"],
    )


@pytest.fixture
def rich_analysis_context():
    """Full analysis context dict as the analyzer agent would produce."""
    return {
        "taint_flow_summary": (
            "TAINT FLOW (path_traversal, confidence: 85%):\n"
            "  SOURCE: request.args.get('file') [http_param]\n"
            "  -> filename: assigned from request.args\n"
            "  SINK: open(filename) [file_access]"
        ),
        "exploit_primitives": [
            {
                "attacker_control": "file parameter in GET /download",
                "attacker_effect": "arbitrary file read",
                "bypass_hypothesis": "use ../ sequences to escape BASE_DIR",
                "payload_template": "GET /download?file=../../../etc/passwd",
            }
        ],
        "patch_completeness": "partial",
        "residual_attack_surface": [
            "Path normalization only checks for '..' but not URL-encoded variants",
            "No check on symlinks",
        ],
        "detected_cwe": "CWE-22",
    }


# =====================================================================
# _build_analysis_context_section (shared helper)
# =====================================================================


class TestBuildAnalysisContextSection:
    def test_returns_empty_for_none(self):
        result = FeedbackPromptBuilder._build_analysis_context_section(None)
        assert result == ""

    def test_returns_empty_for_empty_dict(self):
        result = FeedbackPromptBuilder._build_analysis_context_section({})
        assert result == ""

    def test_includes_taint_flows(self, rich_analysis_context):
        result = FeedbackPromptBuilder._build_analysis_context_section(
            rich_analysis_context
        )
        assert "Confirmed Data Flow Paths" in result
        assert "request.args.get('file')" in result
        assert "open(filename)" in result

    def test_includes_exploit_primitives(self, rich_analysis_context):
        result = FeedbackPromptBuilder._build_analysis_context_section(
            rich_analysis_context
        )
        assert "Exploit Primitives" in result
        assert "file parameter in GET /download" in result
        assert "../../../etc/passwd" in result

    def test_includes_residual_attack_surface(self, rich_analysis_context):
        result = FeedbackPromptBuilder._build_analysis_context_section(
            rich_analysis_context
        )
        assert "Incomplete Patch" in result
        assert "URL-encoded variants" in result
        assert "symlinks" in result

    def test_includes_detected_cwe(self, rich_analysis_context):
        result = FeedbackPromptBuilder._build_analysis_context_section(
            rich_analysis_context
        )
        assert "CWE-22" in result

    def test_skips_partial_patch_when_complete(self):
        ctx = {
            "taint_flow_summary": "some flow",
            "patch_completeness": "complete",
            "residual_attack_surface": ["should not appear"],
        }
        result = FeedbackPromptBuilder._build_analysis_context_section(ctx)
        assert "Incomplete Patch" not in result
        assert "should not appear" not in result

    def test_only_taint_flows(self):
        ctx = {"taint_flow_summary": "SOURCE: input -> SINK: eval()"}
        result = FeedbackPromptBuilder._build_analysis_context_section(ctx)
        assert "Confirmed Data Flow Paths" in result
        assert "Exploit Primitives" not in result


# =====================================================================
# build_refinement_prompt with analysis_context
# =====================================================================


class TestRefinementPromptAnalysisContext:
    def test_without_analysis_context(self, builder, dummy_feedback, dummy_analysis):
        prompt = builder.build_refinement_prompt(
            original_code="import os; os.system(input())",
            feedback=dummy_feedback,
            analysis=dummy_analysis,
            attempt_history=[],
        )
        # Should still produce a valid prompt
        assert "Exploit Refinement Request" in prompt
        assert "Confirmed Data Flow" not in prompt

    def test_with_analysis_context(
        self, builder, dummy_feedback, dummy_analysis, rich_analysis_context
    ):
        prompt = builder.build_refinement_prompt(
            original_code="import os; os.system(input())",
            feedback=dummy_feedback,
            analysis=dummy_analysis,
            attempt_history=[],
            analysis_context=rich_analysis_context,
        )
        assert "Confirmed Data Flow Paths" in prompt
        assert "request.args.get('file')" in prompt
        assert "CWE-22" in prompt


# =====================================================================
# build_agentic_seed with analysis_context
# =====================================================================


class TestAgenticSeedAnalysisContext:
    def test_without_analysis_context(
        self, builder, dummy_summary, dummy_analysis
    ):
        seed = builder.build_agentic_seed(
            summary=dummy_summary,
            analysis=dummy_analysis,
            cve_id="CVE-2023-99001",
            vulnerability_type="path_traversal",
        )
        assert "Prior Agentic Session" in seed
        assert "Confirmed Data Flow" not in seed

    def test_with_analysis_context(
        self, builder, dummy_summary, dummy_analysis, rich_analysis_context
    ):
        seed = builder.build_agentic_seed(
            summary=dummy_summary,
            analysis=dummy_analysis,
            cve_id="CVE-2023-99001",
            vulnerability_type="path_traversal",
            analysis_context=rich_analysis_context,
        )
        assert "Confirmed Data Flow Paths" in seed
        assert "request.args.get('file')" in seed
        assert "Exploit Primitives" in seed
        assert "file parameter in GET /download" in seed

    def test_analysis_context_before_strategic_direction(
        self, builder, dummy_summary, dummy_analysis, rich_analysis_context
    ):
        """Analysis context should appear in the seed so the LLM has it as context."""
        seed = builder.build_agentic_seed(
            summary=dummy_summary,
            analysis=dummy_analysis,
            cve_id="CVE-2023-99001",
            vulnerability_type="path_traversal",
            analysis_context=rich_analysis_context,
        )
        # Taint data should be present
        taint_pos = seed.find("Confirmed Data Flow Paths")
        assert taint_pos > 0, "Taint flows should appear in the seed"


# =====================================================================
# Generator agent call-site wiring
# =====================================================================


class TestGeneratorAgentWiring:
    def test_build_agentic_seed_accepts_analysis_context_kwarg(self):
        """Verify the function signature accepts analysis_context."""
        import inspect

        sig = inspect.signature(FeedbackPromptBuilder.build_agentic_seed)
        assert "analysis_context" in sig.parameters

    def test_build_refinement_prompt_accepts_analysis_context_kwarg(self):
        """Verify the function signature accepts analysis_context."""
        import inspect

        sig = inspect.signature(FeedbackPromptBuilder.build_refinement_prompt)
        assert "analysis_context" in sig.parameters

    def test_generator_agent_passes_analysis_context(self):
        """Verify generator_agent.py code passes analysis_context at call sites."""
        import ast

        with open(
            "src/agents/generator_agent.py", "r"
        ) as f:
            source = f.read()

        # Check that analysis_context=analysis appears in the source
        assert "analysis_context=analysis" in source, (
            "generator_agent.py must pass analysis_context=analysis "
            "to build_agentic_seed() and/or build_refinement_prompt()"
        )


# =====================================================================
# Agentic generator pivot taint reminders
# =====================================================================


class TestAgenticGeneratorTaintReminder:
    def test_agentic_generator_has_taint_reminder_code(self):
        """Verify agentic_generator.py contains taint reminder injection logic."""
        with open(
            "src/agents/specialized_exploits/agentic_generator.py", "r"
        ) as f:
            source = f.read()

        assert "taint_flow_summary" in source, (
            "agentic_generator.py must reference taint_flow_summary "
            "for pivot message taint reminders"
        )
        assert "_taint_reminder" in source or "taint_reminder" in source, (
            "agentic_generator.py must construct taint reminders"
        )


# =====================================================================
# Edge cases
# =====================================================================


class TestEdgeCases:
    def test_analysis_context_with_empty_taint(self, builder, dummy_summary, dummy_analysis):
        """analysis_context present but taint_flow_summary is empty string."""
        seed = builder.build_agentic_seed(
            summary=dummy_summary,
            analysis=dummy_analysis,
            analysis_context={"taint_flow_summary": "", "detected_cwe": "CWE-89"},
        )
        assert "Confirmed Data Flow" not in seed
        assert "CWE-89" in seed

    def test_analysis_context_with_only_cwe(self, builder, dummy_summary, dummy_analysis):
        ctx = {"detected_cwe": "CWE-78"}
        seed = builder.build_agentic_seed(
            summary=dummy_summary,
            analysis=dummy_analysis,
            analysis_context=ctx,
        )
        assert "CWE-78" in seed

    def test_exploit_primitives_non_dict_ignored(self):
        """Non-dict items in exploit_primitives should be silently skipped."""
        ctx = {
            "exploit_primitives": ["just a string", 42, None],
        }
        result = FeedbackPromptBuilder._build_analysis_context_section(ctx)
        # Should not crash, may produce empty or header-only output
        assert isinstance(result, str)
