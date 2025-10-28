"""
Integration tests for complete exploit generation workflow.

Tests the entire pipeline from scraping to reporting through
all specialized agents.
"""

import pytest
from unittest.mock import AsyncMock, MagicMock, patch

from src.orchestration.orchestrator import Orchestrator
from src.orchestration.workflow import WorkflowState, WorkflowTransition
from src.agents.scraper_agent import ScraperAgent
from src.agents.analyzer_agent import AnalyzerAgent, AnalysisResult
from src.agents.generator_agent import GeneratorAgent
from src.agents.validator_agent import ValidatorAgent
from src.agents.reporting_agent import ReportingAgent
from src.communication.protocol import ActionType, RequestMessage


@pytest.mark.integration
class TestCompleteWorkflow:
    """Test complete exploit generation workflow."""

    @pytest.mark.asyncio
    async def test_scraper_to_analyzer_flow(self):
        """Test flow from scraping to analysis."""
        # Mock CVE data
        cve_data = {
            "cve_id": "CVE-2023-TEST-0001",
            "vulnerability_type": "SQLi",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "description": "SQL injection in login form",
        }

        # Scraper agent
        scraper = ScraperAgent()
        scraper.nvd_scraper = AsyncMock()
        scraper.nvd_scraper.scrape_cve = AsyncMock(return_value=cve_data)
        scraper.vuln_repo = None

        # Analyzer agent
        analyzer = AnalyzerAgent()
        analyzer.llm_client = MagicMock()

        # Test scraping
        scrape_request = RequestMessage(
            sender="orchestrator",
            recipient="scraper-1",
            action=ActionType.SCRAPE_CVE,
            payload={"cve_id": "CVE-2023-TEST-0001"},
        )

        scrape_response = await scraper._handle_scrape_cve(scrape_request)
        assert scrape_response.payload["cve_id"] == "CVE-2023-TEST-0001"

        # Test analysis
        analyze_request = RequestMessage(
            sender="orchestrator",
            recipient="analyzer-1",
            action=ActionType.ANALYZE_VULNERABILITY,
            payload={"cve_data": cve_data},
        )

        with patch.object(analyzer, '_analyze_with_llm', new_callable=AsyncMock) as mock:
            mock.return_value = AnalysisResult(
                vulnerability_type="SQLi",
                severity_assessment="HIGH",
                attack_vectors=[],
                exploit_strategy="SQL injection attack",
                confidence_score=0.8,
            )

            analyze_response = await analyzer._handle_analyze_vulnerability(analyze_request)
            assert "analysis" in analyze_response.payload

    @pytest.mark.asyncio
    async def test_analyzer_to_generator_flow(self):
        """Test flow from analysis to exploit generation."""
        # Analysis result
        analysis = {
            "vulnerability_type": "SQLi",
            "severity_assessment": "HIGH",
            "exploit_strategy": "SQL injection via login form",
            "confidence_score": 0.9,
        }

        # Generator agent
        generator = GeneratorAgent()

        generate_request = RequestMessage(
            sender="orchestrator",
            recipient="generator-1",
            action=ActionType.GENERATE_EXPLOIT,
            payload={
                "cve_id": "CVE-2023-TEST-0001",
                "analysis": analysis,
                "target_url": "http://localhost:8080/login",
            },
        )

        generate_response = await generator._handle_generate_exploit(generate_request)

        assert generate_response.payload["cve_id"] == "CVE-2023-TEST-0001"
        assert "exploit" in generate_response.payload
        exploit = generate_response.payload["exploit"]
        assert exploit["type"] == "sql_injection"
        assert "code" in exploit

    @pytest.mark.asyncio
    async def test_generator_to_validator_flow(self):
        """Test flow from generation to validation."""
        # Exploit
        exploit = {
            "code": "print('EXPLOITATION SUCCESSFUL!')",
            "language": "python",
            "type": "sql_injection",
        }

        # Validator agent (mock Docker)
        validator = ValidatorAgent()
        validator.docker_client = MagicMock()

        # Mock container
        mock_container = MagicMock()
        mock_container.short_id = "abc123"
        mock_container.id = "abc123456"
        mock_container.exec_run = MagicMock(return_value=MagicMock(
            exit_code=0,
            output=(b"EXPLOITATION SUCCESSFUL!", b""),
        ))

        validator.docker_client.containers.run = MagicMock(return_value=mock_container)

        validate_request = RequestMessage(
            sender="orchestrator",
            recipient="validator-1",
            action=ActionType.VALIDATE_EXPLOIT,
            payload={
                "cve_id": "CVE-2023-TEST-0001",
                "exploit": exploit,
            },
        )

        with patch.object(validator, '_execute_exploit', new_callable=AsyncMock) as mock_exec:
            mock_exec.return_value = {
                "success": True,
                "evidence": {"exit_code": 0},
                "logs": "EXPLOITATION SUCCESSFUL!",
            }

            validate_response = await validator._handle_validate_exploit(validate_request)

            assert "validation_result" in validate_response.payload
            # Success depends on mocked execution

    @pytest.mark.asyncio
    async def test_validator_to_reporting_flow(self):
        """Test flow from validation to reporting."""
        # Complete workflow data
        workflow_data = {
            "workflow_id": "test-workflow",
            "status": "completed",
            "vulnerability_data": {
                "cve_id": "CVE-2023-TEST-0001",
                "severity": "HIGH",
                "cvss_score": 7.5,
                "description": "SQL injection vulnerability",
            },
            "analysis": {
                "vulnerability_type": "SQLi",
                "exploit_strategy": "SQL injection",
            },
            "exploit": {
                "code": "# Exploit code",
                "type": "sql_injection",
                "language": "python",
            },
            "validation_result": {
                "success": True,
                "evidence": {},
            },
        }

        # Reporting agent
        reporter = ReportingAgent()
        reporter.report_repo = None  # Skip database

        report_request = RequestMessage(
            sender="orchestrator",
            recipient="reporter-1",
            action=ActionType.GENERATE_REPORT,
            payload={
                "cve_id": "CVE-2023-TEST-0001",
                "workflow_data": workflow_data,
            },
        )

        report_response = await reporter._handle_generate_report(report_request)

        assert report_response.payload["cve_id"] == "CVE-2023-TEST-0001"
        assert "report_path" in report_response.payload


@pytest.mark.integration
class TestWorkflowWithOrchestrator:
    """Test complete workflow coordinated by orchestrator."""

    @pytest.mark.asyncio
    async def test_orchestrator_workflow_coordination(self, test_redis_client):
        """Test orchestrator coordinates all agents."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Start workflow
        start_request = RequestMessage(
            sender="cli",
            recipient="orchestrator",
            action=ActionType.START_WORKFLOW,
            payload={"cve_id": "CVE-2023-TEST-0001"},
        )

        start_response = await orchestrator._handle_start_workflow(start_request)

        assert start_response is not None
        assert "workflow_id" in start_response.payload
        workflow_id = start_response.payload["workflow_id"]

        # Verify workflow was created
        status = await orchestrator.get_workflow_status(workflow_id)
        assert status is not None
        assert status["cve_id"] == "CVE-2023-TEST-0001"

    @pytest.mark.asyncio
    async def test_workflow_state_progression(self, test_redis_client):
        """Test workflow progresses through all states."""
        from src.orchestration.workflow import WorkflowContext, WorkflowStateMachine

        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-TEST-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Progress through states
        state_machine.transition(WorkflowTransition.START)
        assert state_machine.context.state == WorkflowState.INITIALIZING

        state_machine.transition(WorkflowTransition.START)
        assert state_machine.context.state == WorkflowState.SCRAPING

        state_machine.transition(
            WorkflowTransition.SCRAPE_SUCCESS,
            result={"cve_data": {}}
        )
        assert state_machine.context.state == WorkflowState.ANALYZING

        state_machine.transition(
            WorkflowTransition.ANALYZE_SUCCESS,
            result={"analysis": {}}
        )
        assert state_machine.context.state == WorkflowState.GENERATING

        state_machine.transition(
            WorkflowTransition.GENERATE_SUCCESS,
            result={"exploit": {}}
        )
        assert state_machine.context.state == WorkflowState.VALIDATING

        state_machine.transition(
            WorkflowTransition.VALIDATE_SUCCESS,
            result={"validation": {}}
        )
        assert state_machine.context.state == WorkflowState.REPORTING

        state_machine.transition(
            WorkflowTransition.REPORT_SUCCESS,
            result={"report": {}}
        )
        assert state_machine.context.state == WorkflowState.COMPLETED
        assert state_machine.is_terminal() is True


@pytest.mark.integration
class TestErrorHandlingFlow:
    """Test error handling throughout workflow."""

    @pytest.mark.asyncio
    async def test_scraping_failure_recovery(self):
        """Test recovery from scraping failure."""
        from src.orchestration.workflow import WorkflowContext, WorkflowStateMachine

        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-TEST-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Start workflow
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(WorkflowTransition.START)
        assert state_machine.context.state == WorkflowState.SCRAPING

        # Fail scraping
        state_machine.transition(
            WorkflowTransition.SCRAPE_FAILURE,
            error={"message": "Network error"}
        )
        assert state_machine.context.state == WorkflowState.SCRAPING_FAILED

        # Check retry capability
        assert state_machine.can_retry() is True

        # Retry
        state_machine.increment_retry()
        state_machine.transition(WorkflowTransition.RETRY)
        assert state_machine.context.state == WorkflowState.SCRAPING

    @pytest.mark.asyncio
    async def test_validation_failure_refinement(self):
        """Test exploit refinement after validation failure."""
        # Generator
        generator = GeneratorAgent()

        # Initial exploit
        exploit_code = "print('test')"

        # Feedback from validation
        feedback = {
            "error": "Exploit failed to execute",
            "suggestions": ["Add error handling", "Fix syntax"],
        }

        refine_request = RequestMessage(
            sender="orchestrator",
            recipient="generator-1",
            action=ActionType.REFINE_EXPLOIT,
            payload={
                "cve_id": "CVE-2023-TEST-0001",
                "exploit_code": exploit_code,
                "feedback": feedback,
            },
        )

        # Should refine or return original
        response = await generator._handle_refine_exploit(refine_request)
        assert response is not None
        assert "exploit" in response.payload


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
