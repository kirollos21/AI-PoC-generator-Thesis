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
from src.communication.message_broker import StreamNames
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
        agent_registry: Optional[Any] = None,
        enable_vffinder: bool = True,
        enable_feedback_loop: bool = True,
        llm_provider: str = "anthropic",
    ):
        """Initialize orchestrator."""
        self.redis_client = redis_client or RedisClient()

        super().__init__(
            agent_id=agent_id,
            agent_type="orchestrator",
            redis_client=self.redis_client,
            agent_registry=agent_registry,
        )
        self._active_workflows: dict[str, WorkflowStateMachine] = {}

        self.logger = logger.bind(
            component="orchestrator",
            agent_id=self.agent_id,
        )

        # Store configuration flags (kept for compatibility)
        self.enable_vffinder = enable_vffinder
        self.enable_feedback_loop = enable_feedback_loop
        self.llm_provider = llm_provider

        # Note: Analysis and generation are now delegated to AnalyzerAgent and GeneratorAgent
        # These flags are kept for backward compatibility but no longer used internally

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

    def get_subscribed_streams(self) -> list[str]:
        """
        Orchestrator subscribes to REQUESTS, RESPONSES, and EVENTS streams.

        Returns:
            List of stream names
        """
        return [
            StreamNames.REQUESTS,  # For workflow control requests
            StreamNames.RESPONSES,  # For responses from other agents
            StreamNames.EVENTS,  # For events from agents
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

        # Check if this is a refinement response
        if message.payload.get("exploit") and state_machine.context.metadata.get("awaiting_refinement"):
            # Handle refinement completion
            self.logger.info(
                "exploit_refined",
                workflow_id=state_machine.context.workflow_id,
                refinement_attempt=state_machine.context.metadata.get("refinement_attempts", 0),
            )

            # Update generation result with refined exploit
            refined_exploit = message.payload.get("exploit")
            state_machine.context.generation_result["exploit"] = refined_exploit
            state_machine.context.metadata["awaiting_refinement"] = False
            await self._store_workflow(state_machine.context)

            # Re-run validation with refined exploit
            await self._start_validation(state_machine)
            return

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
            # AnalyzerAgent returns: {"cve_id": ..., "workflow_id": ..., "analysis": {...}}
            # Extract the "analysis" field for storage
            analysis_data = message.payload.get("analysis", {})
            state_machine.transition(
                WorkflowTransition.ANALYZE_SUCCESS,
                result=analysis_data,
            )
            await self._store_workflow(state_machine.context)
            # Continue to generation
            await self._start_generation(state_machine)

        elif current_state == WorkflowState.GENERATING:
            # GeneratorAgent returns: {"cve_id": ..., "workflow_id": ..., "exploit": {...}}
            # Store full payload including exploit
            generation_data = {
                "exploit": message.payload.get("exploit", {}),
                "generation_method": "generator_agent",
                "success": True,
            }
            state_machine.transition(
                WorkflowTransition.GENERATE_SUCCESS,
                result=generation_data,
            )
            await self._store_workflow(state_machine.context)
            # Continue to validation
            await self._start_validation(state_machine)

        elif current_state == WorkflowState.VALIDATING:
            state_machine.transition(
                WorkflowTransition.VALIDATE_SUCCESS,
                result=message.payload,
            )
            # Clear refinement attempts on successful validation
            state_machine.context.metadata["refinement_attempts"] = 0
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

        # Special handling for validation failures with feedback loop
        if current_state == WorkflowState.VALIDATING and self.enable_feedback_loop:
            max_refinements = 3
            refinement_attempts = state_machine.context.metadata.get("refinement_attempts", 0)

            if refinement_attempts < max_refinements:
                # Try to refine exploit based on validation feedback
                validation_feedback = message.payload.get("feedback", error)

                self.logger.info(
                    "triggering_feedback_loop",
                    workflow_id=state_machine.context.workflow_id,
                    attempt=refinement_attempts + 1,
                    max_attempts=max_refinements,
                )

                # Mark that we're awaiting refinement
                state_machine.context.metadata["awaiting_refinement"] = True
                await self._store_workflow(state_machine.context)

                # Trigger exploit refinement
                await self._refine_exploit(state_machine, validation_feedback)
                return  # Don't transition to failure yet

            else:
                self.logger.warning(
                    "max_refinement_attempts_reached",
                    workflow_id=state_machine.context.workflow_id,
                    attempts=refinement_attempts,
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
        """Start analysis phase with AnalyzerAgent."""
        try:
            # Note: State should already be ANALYZING from previous SCRAPE_SUCCESS transition
            # Get CVE data from scraping results
            scraping_result = state_machine.context.scraping_result or {}
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id

            self.logger.info(
                "starting_analysis",
                cve_id=cve_id,
                workflow_id=workflow_id,
            )

            # Find analyzer agents
            analyzer_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.ANALYZE_VULNERABILITY.value
            )

            if not analyzer_agents:
                self.logger.error("no_analyzer_agents_found")
                state_machine.transition(
                    WorkflowTransition.ANALYZE_FAILURE,
                    error={"message": "No analyzer agents available"},
                )
                await self._store_workflow(state_machine.context)
                return

            # Prepare CVE data for analyzer
            cve_data = {
                "cve_id": cve_id,
                "description": scraping_result.get("description", ""),
                "vulnerability_type": scraping_result.get("vulnerability_type"),
                "cvss_score": scraping_result.get("cvss_score", "N/A"),
                "severity": scraping_result.get("severity", "Unknown"),
                "cwe_id": scraping_result.get("cwe_id", "Unknown"),
                "affected_product": scraping_result.get("affected_product"),
                "affected_versions": scraping_result.get("affected_versions", []),
                "references": scraping_result.get("references", []),
            }

            # Use first available analyzer
            analyzer = analyzer_agents[0]

            # Send analysis request
            request = create_request(
                sender=self.agent_id,
                recipient=analyzer.agent_id,
                action=ActionType.ANALYZE_VULNERABILITY,
                payload={
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "cve_data": cve_data,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "analysis_request_sent",
                workflow_id=workflow_id,
                analyzer=analyzer.agent_id,
            )

            # Response will be handled by _handle_response
            # Don't transition here - wait for analyzer response

        except Exception as e:
            self.logger.error("analysis_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.ANALYZE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _start_generation(self, state_machine: WorkflowStateMachine) -> None:
        """Start generation phase with GeneratorAgent."""
        try:
            # Note: State should already be GENERATING from previous ANALYZE_SUCCESS transition
            # Get data from previous phases
            analysis_result = state_machine.context.analysis_result or {}
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id
            target_url = state_machine.context.metadata.get("target_url", "http://localhost:8080")

            self.logger.info(
                "starting_generation",
                cve_id=cve_id,
                workflow_id=workflow_id,
            )

            # Find generator agents
            generator_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.GENERATE_EXPLOIT.value
            )

            if not generator_agents:
                self.logger.error("no_generator_agents_found")
                state_machine.transition(
                    WorkflowTransition.GENERATE_FAILURE,
                    error={"message": "No generator agents available"},
                )
                await self._store_workflow(state_machine.context)
                return

            # Use first available generator
            generator = generator_agents[0]

            # Send generation request
            request = create_request(
                sender=self.agent_id,
                recipient=generator.agent_id,
                action=ActionType.GENERATE_EXPLOIT,
                payload={
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "analysis": analysis_result,
                    "target_url": target_url,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "generation_request_sent",
                workflow_id=workflow_id,
                generator=generator.agent_id,
            )

            # Response will be handled by _handle_response
            # Don't transition here - wait for generator response

        except Exception as e:
            self.logger.error("generation_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.GENERATE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _refine_exploit(self, state_machine: WorkflowStateMachine, validation_feedback: dict) -> None:
        """Refine exploit based on validation feedback (feedback loop)."""
        try:
            generation_result = state_machine.context.generation_result or {}
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id
            exploit_data = generation_result.get("exploit", {})
            exploit_code = exploit_data.get("code", "")

            self.logger.info(
                "refining_exploit",
                cve_id=cve_id,
                workflow_id=workflow_id,
                refinement_attempt=state_machine.context.metadata.get("refinement_attempts", 0) + 1,
            )

            # Find generator agents
            generator_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.REFINE_EXPLOIT.value
            )

            if not generator_agents:
                self.logger.warning("no_generator_agents_for_refinement")
                # Can't refine without generator, mark validation as failed
                state_machine.transition(
                    WorkflowTransition.VALIDATE_FAILURE,
                    error={"message": "Cannot refine exploit - no generator agents available"},
                )
                await self._store_workflow(state_machine.context)
                return

            # Use first available generator
            generator = generator_agents[0]

            # Send refinement request
            request = create_request(
                sender=self.agent_id,
                recipient=generator.agent_id,
                action=ActionType.REFINE_EXPLOIT,
                payload={
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "exploit_code": exploit_code,
                    "feedback": validation_feedback,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            # Increment refinement counter
            state_machine.context.metadata["refinement_attempts"] = (
                state_machine.context.metadata.get("refinement_attempts", 0) + 1
            )
            await self._store_workflow(state_machine.context)

            self.logger.info(
                "refinement_request_sent",
                workflow_id=workflow_id,
                generator=generator.agent_id,
            )

            # Response will be handled by _handle_response
            # After refinement, it will re-run validation

        except Exception as e:
            self.logger.error("refinement_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.VALIDATE_FAILURE,
                error={"message": f"Exploit refinement failed: {e}"},
            )
            await self._store_workflow(state_machine.context)

    async def _start_validation(self, state_machine: WorkflowStateMachine) -> None:
        """Start validation phase with ValidatorAgent."""
        try:
            # Note: State should already be VALIDATING from previous GENERATE_SUCCESS transition
            # Get data from previous phases
            generation_result = state_machine.context.generation_result or {}
            cve_id = state_machine.context.cve_id

            exploit_data = generation_result.get("exploit", {})

            self.logger.info(
                "starting_validation",
                cve_id=cve_id,
                has_exploit=bool(exploit_data.get("code")),
            )

            # Find validator agents
            validator_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.VALIDATE_EXPLOIT.value
            )

            if not validator_agents:
                self.logger.warning("no_validator_agents_found")
                # Skip validation - transition to success and continue to reporting
                state_machine.transition(
                    WorkflowTransition.VALIDATE_SUCCESS,
                    result={
                        "success": False,
                        "skipped": True,
                        "reason": "No validator agents available",
                    },
                )
                await self._store_workflow(state_machine.context)
                # Continue to reporting since validation was skipped
                await self._start_reporting(state_machine)
                return

            # Use first available validator
            validator = validator_agents[0]

            # Send validation request
            request = create_request(
                sender=self.agent_id,
                recipient=validator.agent_id,
                action=ActionType.VALIDATE_EXPLOIT,
                payload={
                    "workflow_id": state_machine.context.workflow_id,
                    "cve_id": cve_id,
                    "exploit": exploit_data,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "validation_request_sent",
                validator=validator.agent_id,
                workflow_id=state_machine.context.workflow_id,
            )

            # Note: Response will be handled by _handle_response
            # Don't transition here - wait for validator response

        except Exception as e:
            self.logger.error("validation_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.VALIDATE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _start_reporting(self, state_machine: WorkflowStateMachine) -> None:
        """Start reporting phase with ReportingAgent."""
        try:
            # Note: State should already be REPORTING from previous VALIDATE_SUCCESS transition
            # Collect all workflow data
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id

            scraping_result = state_machine.context.scraping_result or {}
            analysis_result = state_machine.context.analysis_result or {}
            generation_result = state_machine.context.generation_result or {}
            validation_result = state_machine.context.validation_result or {}

            self.logger.info(
                "starting_reporting",
                cve_id=cve_id,
                workflow_id=workflow_id,
            )

            # Build comprehensive workflow data for report
            workflow_data = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "status": state_machine.context.state.value,
                "vulnerability_data": {
                    "cve_id": cve_id,
                    "description": scraping_result.get("description", ""),
                    "severity": scraping_result.get("severity", "Unknown"),
                    "cvss_score": scraping_result.get("cvss_score", "N/A"),
                    "cvss_vector": scraping_result.get("cvss_vector", "N/A"),
                    "cwe_id": scraping_result.get("cwe_id", "Unknown"),
                    "cwe_name": scraping_result.get("cwe_name", ""),
                    "affected_product": scraping_result.get("affected_product", "Unknown"),
                    "affected_vendor": scraping_result.get("affected_vendor", "Unknown"),
                    "affected_versions": scraping_result.get("affected_versions", []),
                    "published_date": scraping_result.get("published_date", "Unknown"),
                    "references": scraping_result.get("references", []),
                    "vulnerability_type": analysis_result.get("vulnerability_type", "Unknown"),
                },
                "analysis": {
                    "vulnerability_type": analysis_result.get("vulnerability_type", "Unknown"),
                    "confidence_score": analysis_result.get("confidence_score", 0.0),
                    "attack_vectors": analysis_result.get("attack_vectors", []),
                    "exploitable_functions": analysis_result.get("exploitable_functions", []),
                    "exploit_strategy": analysis_result.get("exploit_strategy", ""),
                },
                "exploit": generation_result.get("exploit", {}),
                "validation_result": validation_result,
                "execution_time": state_machine.context.metadata.get("execution_time", "N/A"),
            }

            # Find reporting agents
            reporter_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.GENERATE_REPORT.value
            )

            if not reporter_agents:
                self.logger.warning("no_reporter_agents_found")
                # Skip reporting - transition to completed
                state_machine.transition(
                    WorkflowTransition.REPORT_SUCCESS,
                    result={
                        "success": False,
                        "skipped": True,
                        "reason": "No reporter agents available",
                    },
                )
                await self._store_workflow(state_machine.context)
                # Workflow completes here
                return

            # Use first available reporter
            reporter = reporter_agents[0]

            # Send reporting request
            request = create_request(
                sender=self.agent_id,
                recipient=reporter.agent_id,
                action=ActionType.GENERATE_REPORT,
                payload={
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "workflow_data": workflow_data,
                    "output_format": "markdown",
                },
                priority=Priority.NORMAL,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "reporting_request_sent",
                reporter=reporter.agent_id,
                workflow_id=workflow_id,
            )

            # Note: Response will be handled by _handle_response
            # Don't transition here - wait for reporter response

        except Exception as e:
            self.logger.error("reporting_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.REPORT_FAILURE,
                error={"message": str(e)},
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
