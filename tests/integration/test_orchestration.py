"""
Integration tests for orchestration layer.

Tests complete workflow coordination from scraping to reporting.
"""

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from src.orchestration.orchestrator import Orchestrator
from src.orchestration.workflow import (
    WorkflowContext,
    WorkflowState,
    WorkflowStateMachine,
    WorkflowTransition,
)
from src.communication.protocol import (
    ActionType,
    EventType,
    RequestMessage,
    create_request,
)
from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability, AgentStatus


@pytest.mark.integration
class TestWorkflowStateMachine:
    """Test workflow state machine."""

    def test_workflow_creation(self):
        """Test creating a workflow context."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        assert context.workflow_id == "test-workflow"
        assert context.cve_id == "CVE-2023-0001"
        assert context.state == WorkflowState.IDLE

    def test_state_transitions(self):
        """Test valid state transitions."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # IDLE -> INITIALIZING
        success = state_machine.transition(WorkflowTransition.START)
        assert success is True
        assert state_machine.context.state == WorkflowState.INITIALIZING

        # INITIALIZING -> SCRAPING
        success = state_machine.transition(WorkflowTransition.START)
        assert success is True
        assert state_machine.context.state == WorkflowState.SCRAPING

        # SCRAPING -> ANALYZING (success)
        result = {"data": "scraped"}
        success = state_machine.transition(
            WorkflowTransition.SCRAPE_SUCCESS,
            result=result,
        )
        assert success is True
        assert state_machine.context.state == WorkflowState.ANALYZING
        assert state_machine.context.scraping_result == result

    def test_invalid_transition(self):
        """Test invalid state transition."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Try to go directly to ANALYZING from IDLE (invalid)
        success = state_machine.transition(WorkflowTransition.ANALYZE_SUCCESS)
        assert success is False
        assert state_machine.context.state == WorkflowState.IDLE

    def test_error_handling(self):
        """Test error tracking in workflow."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Start workflow
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(WorkflowTransition.START)

        # Scraping fails
        error = {"message": "Network error", "code": "NET_ERROR"}
        success = state_machine.transition(
            WorkflowTransition.SCRAPE_FAILURE,
            error=error,
        )

        assert success is True
        assert state_machine.context.state == WorkflowState.SCRAPING_FAILED
        assert len(state_machine.context.errors) == 1
        assert state_machine.context.errors[0]["error"] == error

    def test_retry_logic(self):
        """Test retry logic."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Can retry initially
        assert state_machine.can_retry(max_retries=3) is True

        # Increment retries
        state_machine.increment_retry()
        state_machine.increment_retry()
        state_machine.increment_retry()

        # Can't retry after max
        assert state_machine.can_retry(max_retries=3) is False

    def test_progress_tracking(self):
        """Test workflow progress tracking."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        state_machine = WorkflowStateMachine(context)

        # Start and complete scraping
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(
            WorkflowTransition.SCRAPE_SUCCESS,
            result={"data": "test"},
        )

        # Get progress
        progress = state_machine.get_progress()

        assert progress["workflow_id"] == "test-workflow"
        assert progress["current_state"] == WorkflowState.ANALYZING.value
        assert progress["progress_percentage"] == 20.0  # 1 of 5 steps

    def test_terminal_states(self):
        """Test terminal state detection."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
            state=WorkflowState.COMPLETED,
        )

        state_machine = WorkflowStateMachine(context)

        assert state_machine.is_terminal() is True

        context.state = WorkflowState.SCRAPING
        assert state_machine.is_terminal() is False

    def test_workflow_serialization(self):
        """Test workflow context serialization."""
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        # To dict
        data = context.to_dict()
        assert data["workflow_id"] == "test-workflow"
        assert data["state"] == "idle"

        # From dict
        restored = WorkflowContext.from_dict(data)
        assert restored.workflow_id == context.workflow_id
        assert restored.state == context.state


@pytest.mark.integration
class TestOrchestrator:
    """Test orchestrator agent."""

    @pytest.mark.asyncio
    async def test_orchestrator_initialization(self, test_redis_client):
        """Test orchestrator initializes correctly."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        capabilities = orchestrator.get_capabilities()

        assert len(capabilities) >= 4
        assert any(cap.action == ActionType.START_WORKFLOW.value for cap in capabilities)

    @pytest.mark.asyncio
    async def test_start_workflow(self, test_redis_client):
        """Test starting a workflow."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Create start workflow request
        request = RequestMessage(
            sender="cli",
            recipient="orchestrator",
            action=ActionType.START_WORKFLOW,
            payload={"cve_id": "CVE-2023-0001"},
        )

        # Handle the request
        response = await orchestrator._handle_start_workflow(request)

        assert response is not None
        assert response.payload["cve_id"] == "CVE-2023-0001"
        assert "workflow_id" in response.payload

    @pytest.mark.asyncio
    async def test_workflow_storage(self, test_redis_client):
        """Test workflow context is stored in Redis."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )

        # Store workflow
        await orchestrator._store_workflow(context)

        # Load workflow
        loaded = await orchestrator._load_workflow("test-workflow")

        assert loaded is not None
        assert loaded.workflow_id == "test-workflow"
        assert loaded.cve_id == "CVE-2023-0001"

    @pytest.mark.asyncio
    async def test_cancel_workflow(self, test_redis_client):
        """Test cancelling a workflow."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Start a workflow
        start_request = RequestMessage(
            sender="cli",
            recipient="orchestrator",
            action=ActionType.START_WORKFLOW,
            payload={"cve_id": "CVE-2023-0001"},
        )

        start_response = await orchestrator._handle_start_workflow(start_request)
        workflow_id = start_response.payload["workflow_id"]

        # Cancel workflow
        cancel_request = RequestMessage(
            sender="cli",
            recipient="orchestrator",
            action=ActionType.CANCEL_WORKFLOW,
            payload={"workflow_id": workflow_id},
        )

        cancel_response = await orchestrator._handle_cancel_workflow(cancel_request)

        assert cancel_response is not None
        assert cancel_response.payload["workflow_id"] == workflow_id
        assert cancel_response.payload["state"] == WorkflowState.CANCELLED.value

    @pytest.mark.asyncio
    async def test_get_workflow_status(self, test_redis_client):
        """Test getting workflow status."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Start a workflow
        request = RequestMessage(
            sender="cli",
            recipient="orchestrator",
            action=ActionType.START_WORKFLOW,
            payload={"cve_id": "CVE-2023-0001"},
        )

        response = await orchestrator._handle_start_workflow(request)
        workflow_id = response.payload["workflow_id"]

        # Get status
        status = await orchestrator.get_workflow_status(workflow_id)

        assert status is not None
        assert status["workflow_id"] == workflow_id
        assert "current_state" in status
        assert "progress_percentage" in status

    @pytest.mark.asyncio
    async def test_list_active_workflows(self, test_redis_client):
        """Test listing active workflows."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Start multiple workflows
        for i in range(3):
            request = RequestMessage(
                sender="cli",
                recipient="orchestrator",
                action=ActionType.START_WORKFLOW,
                payload={"cve_id": f"CVE-2023-000{i}"},
            )
            await orchestrator._handle_start_workflow(request)

        # List workflows
        workflows = await orchestrator.list_active_workflows()

        assert len(workflows) == 3


@pytest.mark.integration
class TestCompleteWorkflow:
    """Test complete workflow execution."""

    @pytest.mark.asyncio
    async def test_scraping_phase(self, test_redis_client):
        """Test scraping phase of workflow."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Create workflow
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )
        state_machine = WorkflowStateMachine(context)
        orchestrator._active_workflows[context.workflow_id] = state_machine

        # Note: This would normally trigger scraper agent
        # For now, we test the orchestrator's ability to manage the workflow

        # Simulate successful scraping
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(
            WorkflowTransition.SCRAPE_SUCCESS,
            result={"cve_data": "test"},
        )

        assert state_machine.context.state == WorkflowState.ANALYZING
        assert state_machine.context.scraping_result is not None

    @pytest.mark.asyncio
    async def test_failure_and_retry(self, test_redis_client):
        """Test workflow failure and retry logic."""
        orchestrator = Orchestrator(redis_client=test_redis_client)

        # Create workflow
        context = WorkflowContext(
            workflow_id="test-workflow",
            cve_id="CVE-2023-0001",
        )
        state_machine = WorkflowStateMachine(context)

        # Start workflow
        state_machine.transition(WorkflowTransition.START)
        state_machine.transition(WorkflowTransition.START)

        # Simulate failure
        state_machine.transition(
            WorkflowTransition.SCRAPE_FAILURE,
            error={"message": "Network error"},
        )

        assert state_machine.context.state == WorkflowState.SCRAPING_FAILED
        assert state_machine.can_retry() is True

        # Retry
        state_machine.increment_retry()
        state_machine.transition(WorkflowTransition.RETRY)

        assert state_machine.context.state == WorkflowState.SCRAPING


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
