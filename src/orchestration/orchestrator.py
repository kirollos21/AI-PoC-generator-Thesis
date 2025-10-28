"""
Orchestrator agent for workflow coordination.

The orchestrator is the hub in the hub-and-spoke communication model,
coordinating all other agents and managing workflow execution.
"""

import uuid
from typing import Any, Optional

import structlog

from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability
from src.communication.protocol import (
    ActionType,
    EventType,
    Message,
    Priority,
    ResponseMessage,
    create_request,
)
from src.communication.redis_client import RedisClient
from src.orchestration.workflow import (
    WorkflowContext,
    WorkflowState,
    WorkflowStateMachine,
    WorkflowTransition,
)
from src.utils.exceptions import OrchestrationException

logger = structlog.get_logger()


class Orchestrator(BaseAgent):
    """
    Orchestrator agent.

    Responsibilities:
    - Coordinate workflow execution
    - Distribute tasks to specialized agents
    - Aggregate results
    - Handle errors and retries
    - Manage workflow state
    """

    def __init__(
        self,
        agent_id: str = "orchestrator",
        redis_client: Optional[RedisClient] = None,
    ):
        """Initialize orchestrator."""
        super().__init__(
            agent_id=agent_id,
            agent_type="orchestrator",
        )

        self.redis_client = redis_client or RedisClient()
        self._active_workflows: dict[str, WorkflowStateMachine] = {}

        self.logger = logger.bind(
            component="orchestrator",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return orchestrator capabilities."""
        return [
            AgentCapability(
                action=ActionType.START_WORKFLOW.value,
                description="Start a new exploit generation workflow",
                parameters={"cve_id": "string"},
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.PAUSE_WORKFLOW.value,
                description="Pause an active workflow",
                parameters={"workflow_id": "string"},
                timeout=30,
            ),
            AgentCapability(
                action=ActionType.RESUME_WORKFLOW.value,
                description="Resume a paused workflow",
                parameters={"workflow_id": "string"},
                timeout=30,
            ),
            AgentCapability(
                action=ActionType.CANCEL_WORKFLOW.value,
                description="Cancel a workflow",
                parameters={"workflow_id": "string"},
                timeout=30,
            ),
        ]

    async def handle_message(self, message: Message) -> Optional[ResponseMessage]:
        """Handle incoming messages."""
        try:
            if message.action == ActionType.START_WORKFLOW:
                return await self._handle_start_workflow(message)
            elif message.action == ActionType.CANCEL_WORKFLOW:
                return await self._handle_cancel_workflow(message)
            elif message.message_type.value == "event":
                await self._handle_event(message)
                return None
            elif message.message_type.value == "response":
                await self._handle_response(message)
                return None
            else:
                self.logger.warning(
                    "unknown_action",
                    action=message.action,
                    message_id=message.message_id,
                )
                return None

        except Exception as e:
            self.logger.error(
                "message_handling_error",
                error=str(e),
                message_id=message.message_id,
            )
            return message.create_response(
                self.agent_id,
                {},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_start_workflow(self, message: Message) -> ResponseMessage:
        """Handle start workflow request."""
        try:
            cve_id = message.payload.get("cve_id")
            if not cve_id:
                raise OrchestrationException("cve_id is required")

            # Create workflow context
            workflow_id = str(uuid.uuid4())
            context = WorkflowContext(
                workflow_id=workflow_id,
                cve_id=cve_id,
                metadata=message.payload.get("metadata", {}),
            )

            # Create state machine
            state_machine = WorkflowStateMachine(context)
            self._active_workflows[workflow_id] = state_machine

            # Store workflow in Redis
            await self._store_workflow(context)

            self.logger.info(
                "workflow_started",
                workflow_id=workflow_id,
                cve_id=cve_id,
            )

            # Transition to initializing
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Start scraping phase
            await self._start_scraping(state_machine)

            return message.create_response(
                self.agent_id,
                {
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "state": state_machine.context.state.value,
                },
            )

        except Exception as e:
            self.logger.error("start_workflow_failed", error=str(e))
            raise

    async def _handle_cancel_workflow(self, message: Message) -> ResponseMessage:
        """Handle cancel workflow request."""
        try:
            workflow_id = message.payload.get("workflow_id")
            if not workflow_id:
                raise OrchestrationException("workflow_id is required")

            state_machine = self._active_workflows.get(workflow_id)
            if not state_machine:
                # Try to load from Redis
                context = await self._load_workflow(workflow_id)
                if context:
                    state_machine = WorkflowStateMachine(context)
                    self._active_workflows[workflow_id] = state_machine
                else:
                    raise OrchestrationException(f"Workflow {workflow_id} not found")

            # Transition to cancelled
            state_machine.transition(WorkflowTransition.CANCEL)
            await self._store_workflow(state_machine.context)

            self.logger.info("workflow_cancelled", workflow_id=workflow_id)

            return message.create_response(
                self.agent_id,
                {
                    "workflow_id": workflow_id,
                    "state": state_machine.context.state.value,
                },
            )

        except Exception as e:
            self.logger.error("cancel_workflow_failed", error=str(e))
            raise

    async def _handle_event(self, message: Message) -> None:
        """Handle event messages from agents."""
        event_type = message.event_type
        payload = message.payload

        self.logger.debug(
            "event_received",
            event_type=event_type,
            sender=message.sender,
        )

        # Update workflow state based on events
        if event_type in [EventType.TASK_COMPLETED, EventType.TASK_FAILED]:
            await self._update_workflow_from_event(message)

    async def _handle_response(self, message: Message) -> None:
        """Handle response messages from agents."""
        workflow_id = message.payload.get("workflow_id")
        if not workflow_id:
            return

        state_machine = self._active_workflows.get(workflow_id)
        if not state_machine:
            return

        # Process response based on current state
        if message.error:
            await self._handle_task_failure(state_machine, message)
        else:
            await self._handle_task_success(state_machine, message)

    async def _start_scraping(self, state_machine: WorkflowStateMachine) -> None:
        """Start scraping phase."""
        try:
            # Transition to scraping
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Find scraper agents
            scraper_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.SCRAPE_CVE.value
            )

            if not scraper_agents:
                self.logger.error("no_scraper_agents_found")
                state_machine.transition(
                    WorkflowTransition.SCRAPE_FAILURE,
                    error={"message": "No scraper agents available"},
                )
                await self._store_workflow(state_machine.context)
                return

            # Send scraping request
            scraper = scraper_agents[0]  # Use first available
            request = create_request(
                sender=self.agent_id,
                recipient=scraper.agent_id,
                action=ActionType.SCRAPE_CVE,
                payload={
                    "workflow_id": state_machine.context.workflow_id,
                    "cve_id": state_machine.context.cve_id,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "scraping_started",
                workflow_id=state_machine.context.workflow_id,
                scraper=scraper.agent_id,
            )

        except Exception as e:
            self.logger.error("start_scraping_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.SCRAPE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _handle_task_success(
        self,
        state_machine: WorkflowStateMachine,
        message: Message,
    ) -> None:
        """Handle successful task completion."""
        current_state = state_machine.context.state

        # Determine transition based on current state
        if current_state == WorkflowState.SCRAPING:
            state_machine.transition(
                WorkflowTransition.SCRAPE_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)
            # Continue to analysis
            await self._start_analysis(state_machine)

        elif current_state == WorkflowState.ANALYZING:
            state_machine.transition(
                WorkflowTransition.ANALYZE_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)
            # Continue to generation
            await self._start_generation(state_machine)

        elif current_state == WorkflowState.GENERATING:
            state_machine.transition(
                WorkflowTransition.GENERATE_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)
            # Continue to validation
            await self._start_validation(state_machine)

        elif current_state == WorkflowState.VALIDATING:
            state_machine.transition(
                WorkflowTransition.VALIDATE_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)
            # Continue to reporting
            await self._start_reporting(state_machine)

        elif current_state == WorkflowState.REPORTING:
            state_machine.transition(
                WorkflowTransition.REPORT_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)
            # Workflow complete
            self.logger.info(
                "workflow_completed",
                workflow_id=state_machine.context.workflow_id,
            )

    async def _handle_task_failure(
        self,
        state_machine: WorkflowStateMachine,
        message: Message,
    ) -> None:
        """Handle task failure."""
        current_state = state_machine.context.state
        error = message.error

        self.logger.warning(
            "task_failed",
            workflow_id=state_machine.context.workflow_id,
            state=current_state.value,
            error=error,
        )

        # Determine failure transition
        failure_transitions = {
            WorkflowState.SCRAPING: WorkflowTransition.SCRAPE_FAILURE,
            WorkflowState.ANALYZING: WorkflowTransition.ANALYZE_FAILURE,
            WorkflowState.GENERATING: WorkflowTransition.GENERATE_FAILURE,
            WorkflowState.VALIDATING: WorkflowTransition.VALIDATE_FAILURE,
            WorkflowState.REPORTING: WorkflowTransition.REPORT_FAILURE,
        }

        failure_transition = failure_transitions.get(current_state)
        if failure_transition:
            state_machine.transition(failure_transition, error=error)
            await self._store_workflow(state_machine.context)

            # Check if can retry
            if state_machine.can_retry():
                state_machine.increment_retry()
                # Retry will be handled by next phase
            else:
                # Max retries exceeded, fail workflow
                state_machine.transition(WorkflowTransition.CANCEL)
                await self._store_workflow(state_machine.context)

    async def _start_analysis(self, state_machine: WorkflowStateMachine) -> None:
        """Start analysis phase (stub for Phase 3)."""
        self.logger.info("analysis_phase_not_implemented")
        # For now, simulate success
        state_machine.transition(
            WorkflowTransition.ANALYZE_SUCCESS,
            result={"simulated": True},
        )
        await self._store_workflow(state_machine.context)

    async def _start_generation(self, state_machine: WorkflowStateMachine) -> None:
        """Start generation phase (stub for Phase 3)."""
        self.logger.info("generation_phase_not_implemented")
        # For now, simulate success
        state_machine.transition(
            WorkflowTransition.GENERATE_SUCCESS,
            result={"simulated": True},
        )
        await self._store_workflow(state_machine.context)

    async def _start_validation(self, state_machine: WorkflowStateMachine) -> None:
        """Start validation phase (stub for Phase 3)."""
        self.logger.info("validation_phase_not_implemented")
        # For now, simulate success
        state_machine.transition(
            WorkflowTransition.VALIDATE_SUCCESS,
            result={"simulated": True},
        )
        await self._store_workflow(state_machine.context)

    async def _start_reporting(self, state_machine: WorkflowStateMachine) -> None:
        """Start reporting phase (stub for Phase 3)."""
        self.logger.info("reporting_phase_not_implemented")
        # For now, simulate success
        state_machine.transition(
            WorkflowTransition.REPORT_SUCCESS,
            result={"simulated": True},
        )
        await self._store_workflow(state_machine.context)

    async def _update_workflow_from_event(self, message: Message) -> None:
        """Update workflow state from event."""
        # Will be implemented when needed
        pass

    async def _store_workflow(self, context: WorkflowContext) -> None:
        """Store workflow context in Redis."""
        try:
            key = f"workflow:{context.workflow_id}"
            await self.redis_client.set_async(
                key,
                context.to_dict(),
                ttl=86400,  # 24 hours
            )
        except Exception as e:
            self.logger.error("store_workflow_failed", error=str(e))

    async def _load_workflow(self, workflow_id: str) -> Optional[WorkflowContext]:
        """Load workflow context from Redis."""
        try:
            key = f"workflow:{workflow_id}"
            data = await self.redis_client.get_async(key)
            if data:
                return WorkflowContext.from_dict(data)
            return None
        except Exception as e:
            self.logger.error("load_workflow_failed", error=str(e))
            return None

    async def get_workflow_status(self, workflow_id: str) -> Optional[dict[str, Any]]:
        """Get workflow status."""
        state_machine = self._active_workflows.get(workflow_id)

        if not state_machine:
            context = await self._load_workflow(workflow_id)
            if context:
                state_machine = WorkflowStateMachine(context)
            else:
                return None

        return state_machine.get_progress()

    async def list_active_workflows(self) -> list[dict[str, Any]]:
        """List all active workflows."""
        workflows = []
        for workflow_id, state_machine in self._active_workflows.items():
            workflows.append(state_machine.get_progress())
        return workflows
