"""
Orchestrator agent for workflow coordination.

The orchestrator is the hub in the hub-and-spoke communication model,
coordinating all other agents and managing workflow execution.
"""

import uuid
from typing import Any, Optional

import structlog

from src.agents.base_agent import BaseAgent
from src.agents.specialized_exploits.orchestrator import ExploitOrchestrator, OrchestratorConfig
from src.agents.specialized_exploits.vffinder_analyzer import VFFinderAnalyzer
from src.agents.specialized_exploits.base_exploit_agent import AnalysisContext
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
        enable_vffinder: bool = True,
        enable_feedback_loop: bool = True,
        llm_provider: str = "anthropic",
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

        # Initialize autonomous components
        self.enable_vffinder = enable_vffinder
        self.enable_feedback_loop = enable_feedback_loop
        self.llm_provider = llm_provider

        # Initialize VFFinder analyzer
        if self.enable_vffinder:
            try:
                self.vffinder_analyzer = VFFinderAnalyzer(
                    llm_provider=llm_provider,
                    use_few_shot=True,
                    use_call_graph=True,
                )
                self.logger.info("vffinder_analyzer_initialized")
            except Exception as e:
                self.logger.warning("vffinder_init_failed", error=str(e))
                self.vffinder_analyzer = None
        else:
            self.vffinder_analyzer = None

        # Initialize exploit orchestrator
        try:
            exploit_config = OrchestratorConfig(
                use_llm=True,
                llm_provider=llm_provider,
                fetch_source_code=True,
            )
            self.exploit_orchestrator = ExploitOrchestrator(exploit_config)
            self.logger.info("exploit_orchestrator_initialized")
        except Exception as e:
            self.logger.error("exploit_orchestrator_init_failed", error=str(e))
            raise OrchestrationException(f"Failed to initialize exploit orchestrator: {e}")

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
            # Debug: List all agents first
            all_agents = await self.agent_registry.list_agents()
            self.logger.info(
                "all_registered_agents",
                count=len(all_agents),
                agents=[{
                    "id": a.agent_id,
                    "type": a.agent_type,
                    "status": a.status.value,
                    "capabilities": [c.action for c in a.capabilities]
                } for a in all_agents]
            )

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
        """Start analysis phase with VFFinder or fallback analyzer."""
        try:
            # Transition to analyzing
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Get CVE data from scraping results
            scraping_result = state_machine.context.results.get("scraping", {})
            cve_id = state_machine.context.cve_id
            cve_description = scraping_result.get("description", "")
            vulnerability_type = scraping_result.get("vulnerability_type")
            source_code = scraping_result.get("source_code")
            repo_url = scraping_result.get("repo_url")
            vulnerable_file = scraping_result.get("vulnerable_file")

            self.logger.info(
                "starting_analysis",
                cve_id=cve_id,
                has_source_code=source_code is not None,
                use_vffinder=self.vffinder_analyzer is not None,
            )

            analysis_result = None

            # Try VFFinder analyzer if enabled and source code available
            if self.vffinder_analyzer and source_code:
                try:
                    self.logger.info("using_vffinder_analyzer")
                    vffinder_result = self.vffinder_analyzer.analyze(
                        cve_id=cve_id,
                        description=cve_description,
                        source_code=source_code,
                    )

                    # Convert VFFinder result to AnalysisContext
                    analysis_result = {
                        "vulnerability_type": vffinder_result.vulnerability_type,
                        "confidence_score": vffinder_result.confidence_score,
                        "attack_vectors": [vffinder_result.cve_entities.attack_vector],
                        "root_cause": vffinder_result.cve_entities.root_cause,
                        "impact": vffinder_result.cve_entities.impact,
                        "exploitable_functions": vffinder_result.matched_functions,
                        "vulnerable_components": vffinder_result.cve_entities.vulnerability_components,
                        "exploit_strategy": vffinder_result.exploit_strategy,
                        "analyzer": "vffinder",
                        "llm_model": vffinder_result.llm_model,
                    }

                    self.logger.info(
                        "vffinder_analysis_complete",
                        vulnerability_type=vffinder_result.vulnerability_type,
                        confidence=vffinder_result.confidence_score,
                        matched_functions=len(vffinder_result.matched_functions),
                    )

                except Exception as e:
                    self.logger.warning("vffinder_analysis_failed", error=str(e))
                    analysis_result = None

            # Fallback to basic analysis if VFFinder not available or failed
            if analysis_result is None:
                self.logger.info("using_fallback_analysis")

                # Use ExploitOrchestrator's classification
                analysis = self.exploit_orchestrator.analyze_cve(
                    cve_id=cve_id,
                    description=cve_description,
                    vulnerability_type=vulnerability_type,
                )

                analysis_result = {
                    "vulnerability_type": analysis.category.value,
                    "confidence_score": analysis.confidence,
                    "subcategory": analysis.subcategory,
                    "analyzer": "exploit_orchestrator",
                    "exploit_strategy": f"Generate {analysis.category.value} exploit targeting {analysis.subcategory or 'standard'} variant",
                }

            # Store analysis result in context
            state_machine.context.results["analysis"] = analysis_result

            # Transition to success
            state_machine.transition(
                WorkflowTransition.ANALYZE_SUCCESS,
                result=analysis_result,
            )
            await self._store_workflow(state_machine.context)

            self.logger.info(
                "analysis_complete",
                cve_id=cve_id,
                vulnerability_type=analysis_result.get("vulnerability_type"),
                analyzer=analysis_result.get("analyzer"),
            )

        except Exception as e:
            self.logger.error("analysis_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.ANALYZE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _start_generation(self, state_machine: WorkflowStateMachine) -> None:
        """Start generation phase with exploit orchestrator and optional feedback loop."""
        try:
            # Transition to generating
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Get data from previous phases
            scraping_result = state_machine.context.results.get("scraping", {})
            analysis_result = state_machine.context.results.get("analysis", {})

            cve_id = state_machine.context.cve_id
            cve_description = scraping_result.get("description", "")
            vulnerability_type = analysis_result.get("vulnerability_type")
            repo_url = scraping_result.get("repo_url")
            vulnerable_file = scraping_result.get("vulnerable_file")
            target_url = state_machine.context.metadata.get("target_url", "http://localhost:8080")

            self.logger.info(
                "starting_generation",
                cve_id=cve_id,
                vulnerability_type=vulnerability_type,
                feedback_loop_enabled=self.enable_feedback_loop,
            )

            # Build analysis context for generation
            analysis_context = None
            if analysis_result.get("analyzer") == "vffinder":
                analysis_context = AnalysisContext(
                    vulnerability_type=vulnerability_type,
                    attack_vectors=analysis_result.get("attack_vectors", []),
                    root_cause=analysis_result.get("root_cause", ""),
                    impact=analysis_result.get("impact", ""),
                    exploitable_functions=analysis_result.get("exploitable_functions", []),
                    vulnerable_components=analysis_result.get("vulnerable_components", []),
                    exploit_strategy=analysis_result.get("exploit_strategy", ""),
                    confidence_score=analysis_result.get("confidence_score", 0.5),
                )

            generation_result = None

            # Use feedback loop if enabled
            if self.enable_feedback_loop:
                try:
                    self.logger.info("using_feedback_loop_generation")

                    # Note: Feedback loop requires an executor function
                    # Since we don't have validation environment yet, we'll generate without executor
                    # The feedback loop will be used during validation phase instead
                    generation_result = self.exploit_orchestrator.generate_exploit(
                        cve_id=cve_id,
                        description=cve_description,
                        target_url=target_url,
                        vulnerability_type=vulnerability_type,
                        repo_url=repo_url,
                        vulnerable_file=vulnerable_file,
                        analysis_context=analysis_context,
                    )

                    # Store that feedback loop should be used in validation
                    generation_result["use_feedback_in_validation"] = True

                except Exception as e:
                    self.logger.warning("feedback_loop_generation_failed", error=str(e))
                    generation_result = None

            # Fallback or direct generation
            if generation_result is None or not generation_result.get("success"):
                self.logger.info("using_direct_generation")

                generation_result = self.exploit_orchestrator.generate_exploit(
                    cve_id=cve_id,
                    description=cve_description,
                    target_url=target_url,
                    vulnerability_type=vulnerability_type,
                    repo_url=repo_url,
                    vulnerable_file=vulnerable_file,
                    analysis_context=analysis_context,
                )

            if not generation_result.get("success"):
                raise OrchestrationException(
                    f"Exploit generation failed: {generation_result.get('error', 'Unknown error')}"
                )

            # Store generation result
            state_machine.context.results["generation"] = generation_result

            # Transition to success
            state_machine.transition(
                WorkflowTransition.GENERATE_SUCCESS,
                result=generation_result,
            )
            await self._store_workflow(state_machine.context)

            self.logger.info(
                "generation_complete",
                cve_id=cve_id,
                generation_method=generation_result.get("generation_method"),
                has_exploit_code=bool(generation_result.get("exploit", {}).get("code")),
            )

        except Exception as e:
            self.logger.error("generation_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.GENERATE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _start_validation(self, state_machine: WorkflowStateMachine) -> None:
        """Start validation phase with ValidatorAgent."""
        try:
            # Transition to validating
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Get data from previous phases
            generation_result = state_machine.context.results.get("generation", {})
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
                # Skip validation if no validator available
                validation_result = {
                    "success": False,
                    "skipped": True,
                    "reason": "No validator agents available",
                }
            else:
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

                # Send and wait for response
                await self.message_broker.send_message(request)

                self.logger.info(
                    "validation_request_sent",
                    validator=validator.agent_id,
                    workflow_id=state_machine.context.workflow_id,
                )

                # Note: Response will be handled by _handle_response
                # For now, we'll store a pending status
                validation_result = {
                    "status": "pending",
                    "validator": validator.agent_id,
                    "request_id": request.message_id,
                }

            # Store validation result
            state_machine.context.results["validation"] = validation_result

            # If validation was skipped or pending, transition to success
            # Real validation results will be handled in _handle_response
            if validation_result.get("skipped") or validation_result.get("status") == "pending":
                state_machine.transition(
                    WorkflowTransition.VALIDATE_SUCCESS,
                    result=validation_result,
                )
                await self._store_workflow(state_machine.context)

            self.logger.info(
                "validation_initiated",
                cve_id=cve_id,
                status=validation_result.get("status", "unknown"),
            )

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
            # Transition to reporting
            state_machine.transition(WorkflowTransition.START)
            await self._store_workflow(state_machine.context)

            # Collect all workflow data
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id

            scraping_result = state_machine.context.results.get("scraping", {})
            analysis_result = state_machine.context.results.get("analysis", {})
            generation_result = state_machine.context.results.get("generation", {})
            validation_result = state_machine.context.results.get("validation", {})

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
                # Create a basic report locally as fallback
                report_result = {
                    "success": False,
                    "skipped": True,
                    "reason": "No reporter agents available",
                }
            else:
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

                # Send and wait for response
                await self.message_broker.send_message(request)

                self.logger.info(
                    "reporting_request_sent",
                    reporter=reporter.agent_id,
                    workflow_id=workflow_id,
                )

                # Note: Response will be handled by _handle_response
                report_result = {
                    "status": "pending",
                    "reporter": reporter.agent_id,
                    "request_id": request.message_id,
                }

            # Store report result
            state_machine.context.results["reporting"] = report_result

            # If reporting was skipped or pending, transition to success
            # Real reporting results will be handled in _handle_response
            if report_result.get("skipped") or report_result.get("status") == "pending":
                state_machine.transition(
                    WorkflowTransition.REPORT_SUCCESS,
                    result=report_result,
                )
                await self._store_workflow(state_machine.context)

            self.logger.info(
                "reporting_initiated",
                cve_id=cve_id,
                status=report_result.get("status", "unknown"),
            )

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
