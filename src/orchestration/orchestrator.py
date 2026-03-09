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

# Import target management and exploit wrapping utilities
try:
    from src.agents.target_manager import TargetManager
    from src.agents.exploit_wrapper import ExploitWrapper
    TARGET_MANAGER_AVAILABLE = True
except ImportError:
    TARGET_MANAGER_AVAILABLE = False
    TargetManager = None
    ExploitWrapper = None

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

        # Initialize target manager if available
        self.target_manager = None
        if TARGET_MANAGER_AVAILABLE and TargetManager:
            self.target_manager = TargetManager()
            self.logger.info("target_manager_initialized")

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
            # Only create response for request messages, not responses/events
            if hasattr(message, 'create_response'):
                return message.create_response(
                    self.agent_id,
                    {},
                    error={"message": str(e), "type": type(e).__name__},
                )
            return None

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
            generation_data = {
                "exploit": message.payload.get("exploit", {}),
                "generation_method": "generator_agent",
                "success": True,
            }
            # Preserve agentic session summary for cross-iteration learning
            session_summary = message.payload.get("session_summary")
            if session_summary:
                state_machine.context.metadata["last_session_summary"] = session_summary
                generation_data["session_summary"] = session_summary

            state_machine.transition(
                WorkflowTransition.GENERATE_SUCCESS,
                result=generation_data,
            )
            await self._store_workflow(state_machine.context)
            await self._start_validation(state_machine)

        elif current_state == WorkflowState.VALIDATING:
            validation_result = message.payload.get("validation_result", message.payload)

            if validation_result.get("success"):
                # Validation succeeded
                state_machine.transition(
                    WorkflowTransition.VALIDATE_SUCCESS,
                    result=validation_result,
                )
                # Clear refinement attempts on successful validation
                state_machine.context.metadata["refinement_attempts"] = 0
                await self._store_workflow(state_machine.context)
                await self._start_reporting(state_machine)
            else:
                # Validation failed - check for refinement
                state_machine.transition(
                    WorkflowTransition.VALIDATE_FAILURE,
                    result=validation_result,
                )
                await self._store_workflow(state_machine.context)
                await self._handle_validation_failure_with_refinement(state_machine, validation_result)

        elif current_state == WorkflowState.REPORTING:
            state_machine.transition(
                WorkflowTransition.REPORT_SUCCESS,
                result=message.payload,
            )
            await self._store_workflow(state_machine.context)

            # Clean up workflow state in generator agent
            await self._cleanup_workflow_state(state_machine.context.workflow_id)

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

            # Extract source code from scraping result (if available)
            source_code = scraping_result.get("source_code")
            source_files = scraping_result.get("source_files")  # Multi-file support
            language = scraping_result.get("language")

            # Extract from GitHub advisory data if available
            github_data = scraping_result.get("github_advisory_data", {})
            if github_data and not source_code:
                source_code = github_data.get("source_code")
                source_files = github_data.get("source_files")
                if not language:
                    language = github_data.get("language")

            # Use first available analyzer
            analyzer = analyzer_agents[0]

            # Build analysis request payload
            analysis_payload = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "cve_data": cve_data,
            }

            # Add source code if available (enables VFFinder)
            if source_code:
                analysis_payload["source_code"] = source_code
                self.logger.info(
                    "source_code_available_for_vffinder",
                    cve_id=cve_id,
                    code_length=len(source_code),
                    language=language,
                )

            if source_files:
                analysis_payload["source_files"] = source_files
                self.logger.info(
                    "multi_file_source_available_for_vffinder",
                    cve_id=cve_id,
                    file_count=len(source_files),
                )

            if language:
                analysis_payload["language"] = language

            # Send analysis request
            request = create_request(
                sender=self.agent_id,
                recipient=analyzer.agent_id,
                action=ActionType.ANALYZE_VULNERABILITY,
                payload=analysis_payload,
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
        """Start generation phase with GeneratorAgent.

        Deploys the vulnerable target *before* generation so the agentic
        generator can probe it during exploit development.
        """
        try:
            analysis_result = state_machine.context.analysis_result or {}
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id
            target_url = state_machine.context.metadata.get("target_url", "http://localhost:8080")
            vuln_type = analysis_result.get("vulnerability_type", "unknown")

            self.logger.info(
                "starting_generation",
                cve_id=cve_id,
                workflow_id=workflow_id,
            )

            # Deploy target early so the agentic generator can probe it
            if (self.target_manager
                    and TARGET_MANAGER_AVAILABLE
                    and not state_machine.context.metadata.get("target_deployed")):
                try:
                    target_info = await self.target_manager.deploy_target(
                        vuln_type=vuln_type, cve_id=cve_id,
                    )
                    target_url = target_info.get("target_url", target_url)
                    state_machine.context.metadata["target_url"] = target_url
                    state_machine.context.metadata["target_deployed"] = True
                    self.logger.info(
                        "target_deployed_for_generation",
                        vuln_type=vuln_type, target_url=target_url,
                    )
                except Exception as e:
                    self.logger.warning("target_deployment_failed_before_generation", error=str(e))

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

            generator = generator_agents[0]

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
        """Start validation phase (mandatory unless explicitly disabled)."""
        try:
            generation_result = state_machine.context.generation_result or {}
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id
            exploit_data = generation_result.get("exploit", {})

            # Find validator agents
            validator_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.VALIDATE_EXPLOIT.value
            )

            # Check if validation is mandatory
            from src.config.settings import settings
            mandatory_validation = settings.validation.mandatory_validation

            if not validator_agents:
                error_msg = "No validator agents available"
                self.logger.error("no_validator_agents_found", mandatory=mandatory_validation)

                if mandatory_validation:
                    # FAIL workflow - don't skip silently
                    state_machine.transition(
                        WorkflowTransition.VALIDATE_FAILURE,
                        error={
                            "message": error_msg,
                            "type": "ValidatorNotAvailable",
                            "recoverable": False,
                            "suggestion": "Ensure ValidatorAgent is started and Docker is accessible"
                        },
                    )
                    await self._store_workflow(state_machine.context)
                    return
                else:
                    # Only skip if explicitly allowed
                    self.logger.warning("validation_skipped_not_mandatory")
                    state_machine.transition(
                        WorkflowTransition.VALIDATE_SUCCESS,
                        result={
                            "success": False,
                            "skipped": True,
                            "reason": error_msg,
                            "validation_status": "skipped",
                            "evidence": {"skipped": True, "reason": error_msg},
                            "logs": f"Validation skipped: {error_msg}",
                        },
                    )
                    await self._store_workflow(state_machine.context)
                    await self._start_reporting(state_machine)
                    return

            # Use first available validator
            validator = validator_agents[0]

            # Get vulnerability type from analysis
            analysis_result = state_machine.context.analysis_result or {}
            vuln_type = analysis_result.get("vulnerability_type", "unknown")

            # Deploy target if not already deployed during generation phase
            target_url = state_machine.context.metadata.get("target_url")
            if (self.target_manager
                    and TARGET_MANAGER_AVAILABLE
                    and not state_machine.context.metadata.get("target_deployed")):
                try:
                    target_info = await self.target_manager.deploy_target(
                        vuln_type=vuln_type,
                        cve_id=cve_id,
                    )
                    target_url = target_info.get("target_url", target_url)
                    state_machine.context.metadata["target_url"] = target_url
                    state_machine.context.metadata["target_deployed"] = True
                    self.logger.info(
                        "target_deployed",
                        vuln_type=vuln_type,
                        target_url=target_url,
                    )
                except Exception as e:
                    self.logger.warning("target_deployment_failed", error=str(e))

            # Wrap exploit with validation enhancements
            if TARGET_MANAGER_AVAILABLE and ExploitWrapper:
                try:
                    exploit_data = ExploitWrapper.enhance_exploit_dict(
                        exploit_data,
                        target_url=target_url,
                        vuln_type=vuln_type,
                    )
                    self.logger.info("exploit_wrapped_for_validation")
                except Exception as e:
                    self.logger.warning("exploit_wrapping_failed", error=str(e))
                    # Continue with original exploit if wrapping fails

            # Inject CVE description so the validator has full context.
            # The exploit generator dict never carries this; we source it from
            # the scraping result stored in the workflow state.
            scraping_result = state_machine.context.scraping_result or {}
            cve_description = scraping_result.get("description", "")
            if cve_description:
                exploit_data["cve_description"] = cve_description

            # Send validation request with vuln_type
            request = create_request(
                sender=self.agent_id,
                recipient=validator.agent_id,
                action=ActionType.VALIDATE_EXPLOIT,
                payload={
                    "workflow_id": workflow_id,
                    "cve_id": cve_id,
                    "exploit": exploit_data,
                    "vuln_type": vuln_type,
                    "target_url": target_url,
                },
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "validation_request_sent",
                validator=validator.agent_id,
                vuln_type=vuln_type,
            )

        except Exception as e:
            self.logger.error("validation_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.VALIDATE_FAILURE,
                error={"message": str(e), "type": type(e).__name__}
            )
            await self._store_workflow(state_machine.context)

    async def _handle_validation_failure_with_refinement(
        self, state_machine: WorkflowStateMachine, validation_result: dict
    ) -> None:
        """Handle validation failure with intelligent refinement loop."""

        # Import settings
        from src.config.settings import settings

        # Check if refinement enabled (use class flag or settings)
        if not self.enable_feedback_loop and not settings.validation.enable_auto_refinement:
            self.logger.info("auto_refinement_disabled_proceeding_to_report")
            await self._start_reporting(state_machine)
            return

        # Get current iteration
        iteration = state_machine.context.metadata.get("refinement_iteration", 0)
        max_iterations = settings.validation.max_refinement_iterations

        if iteration >= max_iterations:
            self.logger.warning(
                "max_refinement_iterations_reached",
                iterations=iteration,
                max=max_iterations,
                workflow_id=state_machine.context.workflow_id,
            )
            await self._start_reporting(state_machine)
            return

        # Calculate improvement score for plateau detection
        improvement_scores = state_machine.context.metadata.get("improvement_scores", [])
        current_score = self._calculate_validation_score(validation_result)
        improvement_scores.append(current_score)
        state_machine.context.metadata["improvement_scores"] = improvement_scores

        # Check for plateau (no improvement in last 3 iterations)
        if len(improvement_scores) >= 3:
            recent_scores = improvement_scores[-3:]
            variance = max(recent_scores) - min(recent_scores)
            min_improvement = settings.validation.feedback_min_improvement

            if variance < min_improvement:
                self.logger.info(
                    "plateau_detected_stopping_refinement",
                    scores=recent_scores,
                    variance=variance,
                    threshold=min_improvement,
                )
                await self._start_reporting(state_machine)
                return

        # Increment iteration counter
        iteration += 1
        state_machine.context.metadata["refinement_iteration"] = iteration

        # Build attempt summary for history
        attempt_summary = {
            "attempt_number": iteration - 1,
            "error_type": self._classify_error_type(validation_result),
            "error_message": validation_result.get("logs", "")[:200],
            "success": validation_result.get("success", False),
            "execution_time": validation_result.get("execution_time", 0),
            "score": current_score,
        }

        # Store in refinement history
        refinement_history = state_machine.context.metadata.get("refinement_history", [])
        refinement_history.append(attempt_summary)
        state_machine.context.metadata["refinement_history"] = refinement_history

        self.logger.info(
            "starting_intelligent_refinement",
            iteration=iteration,
            max=max_iterations,
            current_score=current_score,
            history_length=len(refinement_history),
        )

        # Find generator agent
        generator_agents = await self.agent_registry.find_agent_by_capability(
            ActionType.REFINE_EXPLOIT.value
        )

        if not generator_agents:
            # Log all available agents for debugging
            all_agents = await self.agent_registry.list_agents()
            self.logger.error(
                "no_generator_for_refinement",
                available_agents=[f"{a.agent_id}({a.status})" for a in all_agents],
                looking_for=ActionType.REFINE_EXPLOIT.value,
            )
            # Proceed to reporting with failed validation
            await self._start_reporting(state_machine)
            return

        generator = generator_agents[0]

        # Build structured refinement request with analysis context, vulnerability
        # type, and the agentic session summary from the previous generation.
        refinement_payload = {
            "workflow_id": state_machine.context.workflow_id,
            "cve_id": state_machine.context.cve_id,
            "previous_exploit": state_machine.context.generation_result.get("exploit"),
            "validation_feedback": {
                "success": validation_result.get("success", False),
                "evidence": validation_result.get("evidence", {}),
                "success_indicators": validation_result.get("success_indicators", {}),
                "logs": validation_result.get("logs", ""),
                "execution_time": validation_result.get("execution_time", 0),
            },
            "iteration": iteration,
            "attempt_history": refinement_history,
            "analysis": state_machine.context.analysis_result,
            "target_url": state_machine.context.metadata.get("target_url"),
        }

        # Pass the last agentic session summary so the generator can seed a
        # fresh agentic session with distilled learnings.
        last_summary = state_machine.context.metadata.get("last_session_summary")
        if last_summary:
            refinement_payload["session_summary"] = last_summary

        request = create_request(
            sender=self.agent_id,
            recipient=generator.agent_id,
            action=ActionType.REFINE_EXPLOIT,
            payload=refinement_payload,
            priority=Priority.HIGH,
        )

        # Transition to refining state
        state_machine.transition(WorkflowTransition.RETRY)

        await self.message_broker.send_message(request)
        await self._store_workflow(state_machine.context)

    def _calculate_validation_score(self, validation_result: dict) -> float:
        """Calculate validation quality score (0.0 to 1.0) for plateau detection."""
        score = 0.0

        success_indicators = validation_result.get("success_indicators", {})
        evidence = validation_result.get("evidence", {})

        # Exit code (0.25 weight)
        if success_indicators.get("exit_code_zero"):
            score += 0.25

        # Success keywords found (0.35 weight)
        keywords = success_indicators.get("keywords_found", [])
        if keywords:
            score += min(0.35, len(keywords) * 0.1)

        # Low error count (0.20 weight)
        errors = success_indicators.get("errors_found", [])
        if len(errors) == 0:
            score += 0.20
        elif len(errors) < 3:
            score += 0.20 * (1 - len(errors) / 3)

        # Evidence quality (0.20 weight)
        evidence_fields = ["http_status", "response_time", "content_length"]
        evidence_count = sum(1 for field in evidence_fields if evidence.get(field))
        score += min(0.20, evidence_count * 0.07)

        return min(1.0, score)

    def _classify_error_type(self, validation_result: dict) -> str:
        """Classify validation error type for history tracking."""
        logs = validation_result.get("logs", "").lower()
        evidence = validation_result.get("evidence", {})
        exit_code = evidence.get("exit_code", -1)

        # Syntax errors
        if "syntaxerror" in logs or "invalid syntax" in logs:
            return "syntax_error"

        # Import/dependency errors
        if "importerror" in logs or "modulenotfound" in logs or "no module named" in logs:
            return "import_error"

        # Network/connection errors
        if "connection refused" in logs or "connection error" in logs or "failed to establish" in logs:
            return "network_error"

        # Timeout errors
        if "timeout" in logs or "timed out" in logs:
            return "timeout_error"

        # Authentication/authorization errors
        if "unauthorized" in logs or "forbidden" in logs or "401" in logs or "403" in logs:
            return "auth_error"

        # Target-related errors
        if "target" in logs and ("unreachable" in logs or "not found" in logs):
            return "target_error"

        # Logic errors (ran but didn't achieve goal)
        if exit_code == 0:
            return "logic_error"

        # Generic runtime error
        return "runtime_error"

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
                # Log all available agents for debugging
                all_agents = await self.agent_registry.list_agents()
                self.logger.warning(
                    "no_reporter_agents_found",
                    available_agents=[f"{a.agent_id}({a.status})" for a in all_agents],
                    looking_for=ActionType.GENERATE_REPORT.value,
                )
                # Skip reporting - transition to completed
                # Use START transition to move from VALIDATING_FAILED to REPORTING, then REPORT_SUCCESS
                if state_machine.context.state == WorkflowState.VALIDATING_FAILED:
                    # For failed validation, we still want to report (even if partial)
                    state_machine.context.state = WorkflowState.REPORTING

                state_machine.transition(
                    WorkflowTransition.REPORT_SUCCESS,
                    result={
                        "success": False,
                        "skipped": True,
                        "reason": "No reporter agents available",
                    },
                )
                await self._store_workflow(state_machine.context)

                # Clean up workflow state in generator agent
                await self._cleanup_workflow_state(state_machine.context.workflow_id)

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

    async def _cleanup_workflow_state(self, workflow_id: str) -> None:
        """
        Clean up workflow-specific state in agents after workflow completion.

        Calls cleanup methods on agents to free memory associated with completed workflows.
        This is important for long-running systems to prevent memory leaks.
        """
        try:
            # Find generator agents and clean up their workflow state
            generator_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.GENERATE_EXPLOIT.value
            )

            for generator in generator_agents:
                # Check if agent has cleanup method
                if hasattr(generator, 'cleanup_workflow_state'):
                    try:
                        generator.cleanup_workflow_state(workflow_id)
                        self.logger.debug(
                            "cleaned_generator_workflow_state",
                            workflow_id=workflow_id,
                            agent_id=generator.agent_id,
                        )
                    except Exception as e:
                        self.logger.warning(
                            "generator_cleanup_failed",
                            workflow_id=workflow_id,
                            agent_id=generator.agent_id,
                            error=str(e),
                        )
        except Exception as e:
            self.logger.error("workflow_cleanup_failed", workflow_id=workflow_id, error=str(e))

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
