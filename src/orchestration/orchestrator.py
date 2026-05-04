"""
Orchestrator agent for workflow coordination.

The orchestrator is the hub in the hub-and-spoke communication model,
coordinating all other agents and managing workflow execution.
"""

import asyncio
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Optional


def _flatten_refs(refs: Any) -> list:
    """Normalise NVD's categorised reference dict or a plain list into a flat URL list."""
    if not refs:
        return []
    if isinstance(refs, list):
        return refs
    if isinstance(refs, dict):
        return [url for urls in refs.values() for url in (urls if isinstance(urls, list) else [urls])]
    return []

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
from src.utils.pipeline_trace import create_trace, flush as flush_trace, record as trace_record

# Import exploit wrapping utility. TargetManager has been removed in favor
# of the LLM-driven EnvironmentAgent (see src/agents/environment/).
try:
    from src.agents.exploit_wrapper import ExploitWrapper
    EXPLOIT_WRAPPER_AVAILABLE = True
except ImportError:
    EXPLOIT_WRAPPER_AVAILABLE = False
    ExploitWrapper = None

logger = structlog.get_logger()

# Lazy import so the GUI module is optional (CLI runs don't need it).
try:
    from src.gui.event_bus import event_bus as _gui_event_bus
except Exception:
    _gui_event_bus = None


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
        self._phase_watchdogs: dict[str, asyncio.Task] = {}  # workflow_id -> active watchdog

        self.logger = logger.bind(
            component="orchestrator",
            agent_id=self.agent_id,
        )

        # Store configuration flags
        self.enable_feedback_loop = enable_feedback_loop
        self.llm_provider = llm_provider

        # Note: Analysis and generation are delegated to AnalyzerAgent and GeneratorAgent.
        # Environment provisioning is delegated to EnvironmentAgent (replaces TargetManager).

    async def _emit_gui_event(
        self,
        state_machine: "WorkflowStateMachine",
        event_type: str,
        **kwargs: Any,
    ) -> None:
        """Publish a structured event to the GUI event bus (no-op for CLI runs)."""
        if _gui_event_bus is None:
            return
        run_id = state_machine.context.metadata.get("gui_run_id")
        if not run_id:
            return
        try:
            event = {
                "type": event_type,
                "run_id": run_id,
                "workflow_id": state_machine.context.workflow_id,
                "cve_id": state_machine.context.cve_id,
                "workflow_state": state_machine.context.state.value,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                **kwargs,
            }
            await _gui_event_bus.publish(run_id, event)
        except Exception:
            pass  # Never fail the pipeline for GUI events

    async def _schedule_phase_watchdog(
        self,
        state_machine: "WorkflowStateMachine",
        phase: str,
        timeout_secs: int,
    ) -> None:
        """Start (or replace) a watchdog for a workflow phase.
        If the phase has not advanced within `timeout_secs`, the watchdog
        transitions the workflow to a failure state and starts reporting.
        """
        workflow_id = state_machine.context.workflow_id
        old = self._phase_watchdogs.pop(workflow_id, None)
        # Never cancel the task that is currently running — this method can be
        # called from within a watchdog task (e.g. watchdog fires → _start_reporting
        # → _schedule_phase_watchdog), and self-cancellation would interrupt the
        # call mid-execution at the next await point.
        if old and not old.done() and old is not asyncio.current_task():
            old.cancel()
        task = asyncio.create_task(
            self._phase_watchdog_task(workflow_id, phase, timeout_secs)
        )
        self._phase_watchdogs[workflow_id] = task

    def _cancel_phase_watchdog(self, workflow_id: str) -> None:
        """Cancel any running watchdog for this workflow (call on phase success)."""
        task = self._phase_watchdogs.pop(workflow_id, None)
        if task and not task.done():
            task.cancel()

    async def _phase_watchdog_task(
        self, workflow_id: str, phase: str, timeout_secs: int
    ) -> None:
        """Coroutine: sleep, then fail the workflow if still in `phase`."""
        try:
            # Emit a "still working" heartbeat at ~half the timeout
            await asyncio.sleep(timeout_secs // 2)
            state_machine = self._active_workflows.get(workflow_id)
            if state_machine and state_machine.context.state.value == phase:
                await self._emit_gui_event(
                    state_machine, "milestone",
                    message=f"Still working on {phase.replace('_', ' ')}…",
                    level="info",
                )
            await asyncio.sleep(timeout_secs - timeout_secs // 2)
            state_machine = self._active_workflows.get(workflow_id)
            if not state_machine:
                return
            if state_machine.context.state.value != phase:
                return  # Phase already advanced — nothing to do
            self.logger.error(
                "phase_watchdog_timeout",
                workflow_id=workflow_id,
                phase=phase,
                timeout_secs=timeout_secs,
            )
            await self._emit_gui_event(
                state_machine, "milestone",
                message=f"Phase '{phase.replace('_', ' ')}' timed out after {timeout_secs}s",
                level="error",
            )
            from src.orchestration.workflow import WorkflowTransition
            failure_map = {
                "scraping":         WorkflowTransition.SCRAPE_FAILURE,
                "analyzing":        WorkflowTransition.ANALYZE_FAILURE,
                "provisioning_env": WorkflowTransition.PROVISION_ENV_FAILURE,
                "generating":       WorkflowTransition.GENERATE_FAILURE,
                "validating":       WorkflowTransition.VALIDATE_FAILURE,
                "reporting":        WorkflowTransition.REPORT_FAILURE,
            }
            transition = failure_map.get(phase)
            if transition:
                try:
                    state_machine.transition(
                        transition,
                        error={"message": f"Agent timed out after {timeout_secs}s"},
                    )
                    await self._store_workflow(state_machine.context)
                    if phase != "reporting":
                        # For provisioning timeouts, record a failure handle so the report
                        # has something to show in the environment tab.
                        if phase == "provisioning_env" and not state_machine.context.metadata.get("environment_handle"):
                            state_machine.context.metadata["environment_handle"] = {
                                "status": "timeout",
                                "strategy": "unknown",
                                "diagnostics": {
                                    "error": f"Environment agent did not respond within {timeout_secs}s",
                                    "phase": "provisioning_env",
                                },
                            }
                        await self._start_reporting(state_machine)
                    else:
                        # Reporting timed out — move to FAILED so pipeline.run() can exit.
                        # Avoid calling _cleanup_workflow_state here because it calls
                        # _cancel_phase_watchdog, which would cancel *this* running task.
                        try:
                            state_machine.transition(WorkflowTransition.CANCEL)
                            await self._store_workflow(state_machine.context)
                            self._active_workflows.pop(workflow_id, None)
                            # Pipeline shutdown() will flush traces via flush_all()
                        except Exception as _ce:
                            self.logger.error("watchdog_reporting_cancel_failed", error=str(_ce))
                except Exception as exc:
                    self.logger.error("watchdog_transition_failed", error=str(exc))
        except asyncio.CancelledError:
            pass  # Normal cancellation when phase completes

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

            # Create pipeline trace for debugging (agentic tool calls, refinement loops)
            create_trace(cve_id=cve_id, workflow_id=workflow_id)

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
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="scraping",
                message="Gathering CVE intelligence",
            )
            await self._schedule_phase_watchdog(state_machine, "scraping", 120)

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
        self._cancel_phase_watchdog(state_machine.context.workflow_id)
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
            sr = state_machine.context.scraping_result or {}
            await self._emit_gui_event(
                state_machine, "milestone",
                message="CVE intelligence collected",
                level="success",
            )
            await self._emit_gui_event(
                state_machine, "state_data",
                slice="vulnerability",
                data={
                    "cve_id": state_machine.context.cve_id,
                    "description": sr.get("description", ""),
                    "severity": sr.get("severity", "Unknown"),
                    "cvss_score": sr.get("cvss_score", "N/A"),
                    "cvss_vector": sr.get("cvss_vector", ""),
                    "cwe_id": sr.get("cwe_id", "Unknown"),
                    "cwe_name": sr.get("cwe_name", ""),
                    "affected_product": sr.get("affected_product", "Unknown"),
                    "affected_vendor": sr.get("affected_vendor", "Unknown"),
                    "affected_versions": (sr.get("affected_versions") or [])[:6],
                    "published_date": sr.get("published_date", ""),
                    "references": _flatten_refs(sr.get("references"))[:8],
                    "patch_diffs_count": len(sr.get("patch_diffs") or []),
                    "reference_content_count": len(sr.get("reference_content") or []),
                },
            )
            # Continue to analysis
            await self._start_analysis(state_machine)

        elif current_state == WorkflowState.ANALYZING:
            # AnalyzerAgent returns: {"cve_id": ..., "workflow_id": ..., "analysis": {...}}
            # Extract the "analysis" field for storage
            analysis_data = message.payload.get("analysis", {})
            vuln_type = analysis_data.get("vulnerability_type", "")
            state_machine.transition(
                WorkflowTransition.ANALYZE_SUCCESS,
                result=analysis_data,
            )
            await self._store_workflow(state_machine.context)
            await self._emit_gui_event(
                state_machine, "milestone",
                message=f"Attack surface mapped{f' — {vuln_type}' if vuln_type else ''}",
                level="success",
                vuln_type=vuln_type,
            )
            entry_points = analysis_data.get("entry_points") or []
            attack_vectors = analysis_data.get("attack_vectors") or []
            primitives = analysis_data.get("exploit_primitives") or []
            await self._emit_gui_event(
                state_machine, "state_data",
                slice="analysis",
                data={
                    "vulnerability_type": vuln_type,
                    "vulnerable_parameter": analysis_data.get("vulnerable_parameter"),
                    "entry_points": entry_points[:8],
                    "entry_points_total": len(entry_points),
                    "attack_vectors": [
                        {
                            "type": av.get("type") or av.get("vector_type") or "—",
                            "description": (av.get("description") or av.get("detail") or "")[:240],
                        } for av in attack_vectors[:6]
                    ],
                    "exploit_primitives_count": len(primitives),
                    "patch_completeness": analysis_data.get("patch_completeness"),
                    "taint_flow_summary": (analysis_data.get("taint_flow_summary") or "")[:600],
                    "exploit_strategy": (analysis_data.get("exploit_strategy") or "")[:600],
                },
            )
            # Environment provisioning is mandatory — EnvironmentAgent is the
            # sole source of the workflow network and target URL.
            await self._start_env_provisioning(state_machine)

        elif current_state == WorkflowState.PROVISIONING_ENV:
            # EnvironmentAgent returns: {"handle": {...}}
            handle_dict = message.payload.get("handle") or {}
            status = (handle_dict.get("status") or "").lower()
            if status == "ready":
                state_machine.transition(
                    WorkflowTransition.PROVISION_ENV_SUCCESS,
                    result=handle_dict,
                )
                state_machine.context.metadata["environment_handle"] = handle_dict
                target_url = handle_dict.get("target_url_internal")
                state_machine.context.metadata["target_url"] = target_url
                state_machine.context.metadata["target_deployed"] = True
                await self._store_workflow(state_machine.context)
                await self._emit_gui_event(
                    state_machine, "milestone",
                    message=f"Target environment ready{f' at {target_url}' if target_url else ''}",
                    level="success",
                )
                await self._emit_gui_event(
                    state_machine, "state_data",
                    slice="environment",
                    data={
                        "status": handle_dict.get("status"),
                        "strategy": handle_dict.get("strategy"),
                        "target_url_internal": handle_dict.get("target_url_internal"),
                        "target_url_external": handle_dict.get("target_url_external"),
                        "image": handle_dict.get("image") or handle_dict.get("registry_image"),
                        "container_name": handle_dict.get("container_name"),
                        "network_name": handle_dict.get("network_name"),
                        "readiness_proof": handle_dict.get("readiness_proof") or {},
                        "attempt_count": len(handle_dict.get("attempt_history") or handle_dict.get("attempts") or []),
                    },
                )
                await self._start_generation(state_machine)
            else:
                # Honest failure path: skip generation/validation, go to reporting.
                state_machine.transition(
                    WorkflowTransition.PROVISION_ENV_FAILURE,
                    result=handle_dict,
                    error={
                        "message": "Environment provisioning failed",
                        "diagnostics": handle_dict.get("diagnostics") or {},
                    },
                )
                state_machine.context.metadata["environment_handle"] = handle_dict
                await self._store_workflow(state_machine.context)
                await self._emit_gui_event(
                    state_machine, "milestone",
                    message="Environment provisioning failed — see diagnostics",
                    level="warning",
                )
                await self._emit_gui_event(
                    state_machine, "state_data",
                    slice="environment",
                    data={
                        "status": handle_dict.get("status") or "failed",
                        "strategy": handle_dict.get("strategy"),
                        "diagnostics": handle_dict.get("diagnostics") or {},
                        "attempt_count": len(handle_dict.get("attempt_history") or handle_dict.get("attempts") or []),
                    },
                )
                await self._start_reporting(state_machine)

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

            # Preserve target_unreachable flag for refinement short-circuit
            if message.payload.get("target_unreachable"):
                generation_data["target_unreachable"] = True

            state_machine.transition(
                WorkflowTransition.GENERATE_SUCCESS,
                result=generation_data,
            )
            await self._store_workflow(state_machine.context)
            await self._emit_gui_event(
                state_machine, "milestone",
                message="Exploit built — running in isolation",
                level="info",
            )
            exploit_obj = generation_data.get("exploit") or {}
            iter_idx = state_machine.context.metadata.get("refinement_attempts", 0)
            await self._emit_gui_event(
                state_machine, "state_data",
                slice="exploit",
                data={
                    "language": exploit_obj.get("language") or "python",
                    "type": exploit_obj.get("type") or exploit_obj.get("exploit_type"),
                    "code": exploit_obj.get("code") or "",
                    "code_length": len(exploit_obj.get("code") or ""),
                    "dependencies": exploit_obj.get("dependencies") or [],
                    "usage": exploit_obj.get("usage") or "",
                    "refinement_iteration": iter_idx,
                    "tool_call_count": (session_summary or {}).get("tool_call_count"),
                    "approaches_count": len((session_summary or {}).get("approaches_tried") or []),
                },
            )
            await self._start_validation(state_machine)

        elif current_state == WorkflowState.VALIDATING:
            validation_result = message.payload.get("validation_result", message.payload)

            # Record validation for pipeline trace
            trace_record(
                state_machine.context.workflow_id,
                "validation_result",
                success=validation_result.get("success", False),
                failure_type=validation_result.get("evidence", {}).get("failure_type", ""),
                stdout_preview=(validation_result.get("logs", "") or "")[:500],
                reasoning=(validation_result.get("evidence", {}).get("reasoning", "") or "")[:300],
            )

            # Emit a snapshot of the validation outcome for the live GUI panel.
            await self._emit_gui_event(
                state_machine, "state_data",
                slice="validation",
                data={
                    "success": bool(validation_result.get("success")),
                    "exit_code": (validation_result.get("evidence") or {}).get("exit_code"),
                    "execution_time": validation_result.get("execution_time"),
                    "failure_type": (validation_result.get("evidence") or {}).get("failure_type", ""),
                    "logs_preview": (validation_result.get("logs") or "")[-2000:],
                    "keywords_found": (validation_result.get("success_indicators") or {}).get("keywords_found", []),
                    "reasoning": ((validation_result.get("evidence") or {}).get("reasoning") or "")[:500],
                },
            )

            if validation_result.get("success"):
                # Validation succeeded
                state_machine.transition(
                    WorkflowTransition.VALIDATE_SUCCESS,
                    result=validation_result,
                )
                # Clear refinement attempts on successful validation
                state_machine.context.metadata["refinement_attempts"] = 0
                await self._store_workflow(state_machine.context)
                await self._emit_gui_event(
                    state_machine, "milestone",
                    message="Exploit confirmed working",
                    level="success",
                )
                await self._start_reporting(state_machine)
            else:
                # Validation failed - check for refinement
                state_machine.transition(
                    WorkflowTransition.VALIDATE_FAILURE,
                    result=validation_result,
                )
                await self._store_workflow(state_machine.context)
                await self._emit_gui_event(
                    state_machine, "milestone",
                    message="Exploit did not succeed — analysing failure",
                    level="warning",
                )
                await self._handle_validation_failure_with_refinement(state_machine, validation_result)

        elif current_state == WorkflowState.REPORTING:
            # Guard: ignore stale responses from non-reporter agents that arrive
            # after the state has already been moved to REPORTING.
            if message.action != ActionType.GENERATE_REPORT:
                return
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
            await self._emit_gui_event(
                state_machine, "run_completed",
                message="Assessment complete",
                report_path=message.payload.get("report_path"),
                report_data_path=message.payload.get("report_data_path"),
            )

    async def _handle_task_failure(
        self,
        state_machine: WorkflowStateMachine,
        message: Message,
    ) -> None:
        """Handle task failure."""
        self._cancel_phase_watchdog(state_machine.context.workflow_id)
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
            WorkflowState.PROVISIONING_ENV: WorkflowTransition.PROVISION_ENV_FAILURE,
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
                # Flush pipeline trace so user gets debug info even on failure
                trace_path = flush_trace(state_machine.context.workflow_id)
                if trace_path:
                    self.logger.info(
                        "pipeline_trace_written_on_failure",
                        workflow_id=state_machine.context.workflow_id,
                        path=str(trace_path),
                    )
                # Tear down Docker environment — workflow is permanently terminal
                await asyncio.to_thread(self._teardown_env, state_machine.context.workflow_id)
                self._active_workflows.pop(state_machine.context.workflow_id, None)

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
                "cvss_vector": scraping_result.get("cvss_vector"),
                "severity": scraping_result.get("severity", "Unknown"),
                "cwe_id": scraping_result.get("cwe_id", "Unknown"),
                "affected_product": scraping_result.get("affected_product"),
                "affected_vendor": scraping_result.get("affected_vendor"),
                "affected_versions": scraping_result.get("affected_versions", []),
                "references": _flatten_refs(scraping_result.get("references")),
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

            # Add patch diffs and reference content (enables VFFinder even without raw source)
            patch_diffs = scraping_result.get("patch_diffs", [])
            if patch_diffs:
                analysis_payload["patch_diffs"] = patch_diffs
                self.logger.info(
                    "patch_diffs_available_for_analysis",
                    cve_id=cve_id,
                    diff_count=len(patch_diffs),
                )

            reference_content = scraping_result.get("reference_content", [])
            if reference_content:
                analysis_payload["reference_content"] = reference_content
                self.logger.info(
                    "reference_content_available_for_analysis",
                    cve_id=cve_id,
                    ref_count=len(reference_content),
                )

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
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="analyzing",
                message="Analyzing attack surface",
            )
            await self._schedule_phase_watchdog(state_machine, "analyzing", 240)

            # Response will be handled by _handle_response
            # Don't transition here - wait for analyzer response

        except Exception as e:
            self.logger.error("analysis_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.ANALYZE_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _start_env_provisioning(self, state_machine: WorkflowStateMachine) -> None:
        """
        Ask the EnvironmentAgent to provision a target for this CVE.

        The agent runs its own LLM-driven repair loop. When the response
        arrives we either continue to generation (handle.status == ready)
        or skip straight to reporting with honest diagnostics.
        """
        try:
            cve_id = state_machine.context.cve_id
            workflow_id = state_machine.context.workflow_id
            analysis_result = state_machine.context.analysis_result or {}
            scraping_result = state_machine.context.scraping_result or {}

            self.logger.info(
                "starting_env_provisioning",
                cve_id=cve_id,
                workflow_id=workflow_id,
            )

            env_agents = await self.agent_registry.find_agent_by_capability(
                ActionType.PROVISION_ENVIRONMENT.value
            )
            if not env_agents:
                # No env agent registered — provisioning is mandatory.
                self.logger.error(
                    "no_env_agents_found",
                    workflow_id=workflow_id,
                )
                state_machine.transition(
                    WorkflowTransition.PROVISION_ENV_FAILURE,
                    error={
                        "message": (
                            "No agent registered for PROVISION_ENVIRONMENT; "
                            "EnvironmentAgent must be started before workflows."
                        ),
                        "type": "EnvironmentAgentMissing",
                    },
                )
                await self._store_workflow(state_machine.context)
                return

            env_agent = env_agents[0]
            nvd_data = scraping_result.get("nvd_data") or scraping_result

            provision_payload: dict = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "analysis": analysis_result,
                "scraping": scraping_result,
                "nvd_data": nvd_data,
            }
            gui_run_id = state_machine.context.metadata.get("gui_run_id")
            if gui_run_id:
                provision_payload["gui_run_id"] = gui_run_id

            request = create_request(
                sender=self.agent_id,
                recipient=env_agent.agent_id,
                action=ActionType.PROVISION_ENVIRONMENT,
                payload=provision_payload,
                priority=Priority.HIGH,
            )
            await self.message_broker.send_message(request)

            self.logger.info(
                "env_provisioning_request_sent",
                workflow_id=workflow_id,
                env_agent=env_agent.agent_id,
            )
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="provisioning_env",
                message="Provisioning target environment",
            )
            from src.config.settings import settings as _s
            _prov_timeout = _s.env_provisioning.max_wallclock_seconds + 60
            await self._schedule_phase_watchdog(state_machine, "provisioning_env", _prov_timeout)

        except Exception as e:
            self.logger.error("env_provisioning_dispatch_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.PROVISION_ENV_FAILURE,
                error={"message": str(e), "type": type(e).__name__},
            )
            await self._store_workflow(state_machine.context)
            await self._start_reporting(state_machine)

    async def _start_generation(self, state_machine: WorkflowStateMachine) -> None:
        """
        Start generation phase with GeneratorAgent.

        Requires an EnvironmentHandle populated by the EnvironmentAgent; the
        legacy TargetManager deploy path has been removed.
        """
        try:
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

            generator = generator_agents[0]

            env_handle = state_machine.context.metadata.get("environment_handle")
            gen_payload = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "analysis": analysis_result,
                "target_url": target_url,
            }
            if env_handle:
                gen_payload["environment_handle"] = env_handle
            gui_run_id = state_machine.context.metadata.get("gui_run_id")
            if gui_run_id:
                gen_payload["gui_run_id"] = gui_run_id
            request = create_request(
                sender=self.agent_id,
                recipient=generator.agent_id,
                action=ActionType.GENERATE_EXPLOIT,
                payload=gen_payload,
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "generation_request_sent",
                workflow_id=workflow_id,
                generator=generator.agent_id,
            )
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="generating",
                message="Building exploit",
            )
            await self._schedule_phase_watchdog(state_machine, "generating", 480)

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
            refine_payload = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "exploit_code": exploit_code,
                "feedback": validation_feedback,
            }
            env_handle = state_machine.context.metadata.get("environment_handle")
            if env_handle:
                refine_payload["environment_handle"] = env_handle
            request = create_request(
                sender=self.agent_id,
                recipient=generator.agent_id,
                action=ActionType.REFINE_EXPLOIT,
                payload=refine_payload,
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

            # The EnvironmentAgent populates target_url + environment_handle
            # during PROVISIONING_ENV; this path only reads them.
            target_url = state_machine.context.metadata.get("target_url")
            env_handle = state_machine.context.metadata.get("environment_handle")

            # Wrap exploit with validation enhancements
            if EXPLOIT_WRAPPER_AVAILABLE and ExploitWrapper:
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
            validation_payload = {
                "workflow_id": workflow_id,
                "cve_id": cve_id,
                "exploit": exploit_data,
                "vuln_type": vuln_type,
                "target_url": target_url,
            }
            if env_handle:
                validation_payload["environment_handle"] = env_handle
            request = create_request(
                sender=self.agent_id,
                recipient=validator.agent_id,
                action=ActionType.VALIDATE_EXPLOIT,
                payload=validation_payload,
                priority=Priority.HIGH,
            )

            await self.message_broker.send_message(request)

            self.logger.info(
                "validation_request_sent",
                validator=validator.agent_id,
                vuln_type=vuln_type,
            )
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="validating",
                message="Running exploit in isolation",
            )
            await self._schedule_phase_watchdog(state_machine, "validating", 180)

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

        # Short-circuit: if the LLM validator says the code is correct but
        # the failure is a connection/infrastructure issue, don't waste
        # refinement iterations — the exploit is done, the infra is broken.
        evidence = validation_result.get("evidence", {})
        failure_type = (
            evidence.get("failure_type", "")
            or validation_result.get("failure_type", "")
        )
        code_correct = evidence.get("code_correct", False) or evidence.get("code_correctness", False)
        is_infra_failure = failure_type in (
            "connection_error", "infrastructure", "dns_failure", "network_error",
        )
        if code_correct and is_infra_failure:
            self.logger.warning(
                "exploit_correct_but_infra_failure_skipping_refinement",
                workflow_id=state_machine.context.workflow_id,
                failure_type=failure_type,
            )
            state_machine.context.metadata["skip_reason"] = (
                "Exploit code assessed as correct by LLM validator; "
                f"failure was infrastructure ({failure_type}), not exploit logic."
            )
            await self._start_reporting(state_machine)
            return

        # Also short-circuit if the generation result itself flagged infra
        gen_result = state_machine.context.generation_result or {}
        exploit_meta = gen_result.get("exploit", {})
        if (exploit_meta.get("confirmed_working") is False
                and gen_result.get("target_unreachable")):
            self.logger.warning(
                "target_unreachable_during_generation_skipping_refinement",
                workflow_id=state_machine.context.workflow_id,
            )
            state_machine.context.metadata["skip_reason"] = (
                "Target was unreachable during generation; exploit written "
                "from CVE knowledge. Refinement cannot help without connectivity."
            )
            await self._start_reporting(state_machine)
            return

        # Get current iteration
        iteration = state_machine.context.metadata.get("refinement_iteration", 0)
        max_iterations = settings.validation.max_refinement_iterations

        # -- Adaptive budget scaler for iteration-aware thresholds ----------
        from src.agents.specialized_exploits.budget_scaler import BudgetScaler
        _scaler = BudgetScaler(
            max_steps=settings.agent.agentic_max_steps,
            max_iterations=max_iterations,
        )

        # -- Soft / hard iteration cap (Issue 7) ---------------------------
        hard_max = max_iterations + 2  # absolute ceiling
        if iteration >= hard_max:
            self.logger.warning(
                "hard_max_refinement_reached",
                iterations=iteration,
                hard_max=hard_max,
                workflow_id=state_machine.context.workflow_id,
            )
            await self._start_reporting(state_machine)
            return

        if iteration >= max_iterations:
            # Beyond soft cap: only continue if strong dimensional improvement
            dim_scores = state_machine.context.metadata.get("dimensional_scores", [])
            extend = False
            if len(dim_scores) >= 2:
                try:
                    from src.agents.specialized_exploits.feedback_loop.models import DimensionalScore
                    prev_ds = DimensionalScore.from_dict(dim_scores[-2])
                    curr_ds = DimensionalScore.from_dict(dim_scores[-1])
                    extend = curr_ds.any_improvement(prev_ds, threshold=0.10)
                except Exception:
                    pass
            if extend:
                self.logger.info(
                    "extending_refinement_beyond_soft_max",
                    iteration=iteration,
                    soft_max=max_iterations,
                    hard_max=hard_max,
                )
            else:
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

        # -- Adaptive plateau detection (Issues 6 & 9) ---------------------
        # Thresholds are lenient early (keep trying) and strict late (stop wasting).
        if len(improvement_scores) >= 3:
            recent_scores = improvement_scores[-3:]
            variance = max(recent_scores) - min(recent_scores)
            adaptive_threshold = min(
                _scaler.improvement_threshold(iteration),
                settings.validation.feedback_min_improvement,
            )

            if variance < adaptive_threshold:
                # Before stopping, check if dimensional scores show improvement
                dim_scores = state_machine.context.metadata.get("dimensional_scores", [])
                has_dimensional_improvement = False
                if len(dim_scores) >= 2:
                    try:
                        from src.agents.specialized_exploits.feedback_loop.models import DimensionalScore
                        prev_ds = DimensionalScore.from_dict(dim_scores[-2])
                        curr_ds = DimensionalScore.from_dict(dim_scores[-1])
                        adaptive_dim = _scaler.dimensional_threshold(iteration)
                        has_dimensional_improvement = curr_ds.any_improvement(prev_ds, threshold=adaptive_dim)
                    except Exception:
                        pass

                if has_dimensional_improvement:
                    self.logger.info(
                        "scalar_plateau_but_dimensional_improvement",
                        scores=recent_scores,
                        variance=variance,
                        adaptive_threshold=adaptive_threshold,
                        continuing=True,
                    )
                else:
                    self.logger.info(
                        "plateau_detected_stopping_refinement",
                        scores=recent_scores,
                        variance=variance,
                        threshold=adaptive_threshold,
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
        await self._emit_gui_event(
            state_machine,
            "milestone",
            message=f"Refining exploit (attempt {iteration}/{max_iterations})",
            level="info",
            iteration=iteration,
            max_iterations=max_iterations,
        )

        # Record refinement start for pipeline trace (includes adaptive thresholds)
        trace_record(
            state_machine.context.workflow_id,
            "refinement_start",
            iteration=iteration,
            max_iterations=max_iterations,
            hard_max=max_iterations + 2,
            current_score=current_score,
            error_type=attempt_summary.get("error_type", ""),
            adaptive_improvement_threshold=round(_scaler.improvement_threshold(iteration), 3),
            adaptive_dimensional_threshold=round(_scaler.dimensional_threshold(iteration), 3),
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

        # Forward the per-workflow environment handle so the generator's
        # agentic runner can attach to the same Docker network as the target.
        env_handle = state_machine.context.metadata.get("environment_handle")
        if env_handle:
            refinement_payload["environment_handle"] = env_handle
        gui_run_id = state_machine.context.metadata.get("gui_run_id")
        if gui_run_id:
            refinement_payload["gui_run_id"] = gui_run_id

        # Compute and store dimensional score for plateau detection
        tool_history = (
            last_summary.get("tool_call_history", [])
            if isinstance(last_summary, dict) and last_summary
            else []
        )
        if tool_history:
            try:
                from src.agents.specialized_exploits.feedback_loop.llm_failure_analyzer import LLMFailureAnalyzer
                dim_scorer = LLMFailureAnalyzer()
                analysis_result = state_machine.context.analysis_result or {}
                dim_score = dim_scorer.score_dimensions(
                    tool_history=tool_history,
                    cve_id=state_machine.context.cve_id,
                    vulnerability_type=analysis_result.get("vulnerability_type", ""),
                    cve_description=analysis_result.get("description", ""),
                    validation_output=validation_result.get("logs", ""),
                )
                if dim_score:
                    dim_scores = state_machine.context.metadata.get("dimensional_scores", [])
                    dim_scores.append(dim_score.to_dict())
                    state_machine.context.metadata["dimensional_scores"] = dim_scores
                    vuln_type = analysis_result.get("vulnerability_type", "default")
                    self.logger.info(
                        "dimensional_score_stored",
                        composite=f"{dim_score.composite_for_vuln_type(vuln_type):.2f}",
                        vuln_type=vuln_type,
                        weakest=dim_score.weakest_dimension()[0],
                    )
            except Exception as exc:
                self.logger.debug("dimensional_scoring_skipped", error=str(exc))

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
        # Guard against the generator hanging on this refinement iteration
        await self._schedule_phase_watchdog(state_machine, "generating", 480)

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
            # Ensure we are in REPORTING state before dispatching the reporter request.
            # _start_reporting can be called from failure states (env_failed, gen_failed,
            # validating_failed, watchdog) where state != REPORTING.  _handle_task_success
            # only processes the reporter response when state == REPORTING, so we must
            # transition there first.
            if state_machine.context.state != WorkflowState.REPORTING:
                try:
                    state_machine.transition(WorkflowTransition.REPORT_SUCCESS, result={})
                    await self._store_workflow(state_machine.context)
                except Exception as _te:
                    self.logger.warning(
                        "reporting_state_transition_failed",
                        from_state=state_machine.context.state.value,
                        error=str(_te),
                    )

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
            metadata = state_machine.context.metadata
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
                    "references": _flatten_refs(scraping_result.get("references")),
                    "vulnerability_type": analysis_result.get("vulnerability_type", "Unknown"),
                },
                "analysis": analysis_result,
                "exploit": generation_result.get("exploit", {}),
                "generation_result": generation_result,
                "validation_result": validation_result,
                "execution_time": metadata.get("execution_time", "N/A"),
                # Agentic workflow context
                "session_summary": generation_result.get("session_summary")
                    or metadata.get("last_session_summary"),
                "refinement_history": metadata.get("refinement_history", []),
                "refinement_iteration": metadata.get("refinement_iteration", 0),
                "dimensional_scores": metadata.get("dimensional_scores", []),
                "improvement_scores": metadata.get("improvement_scores", []),
                "target_url": metadata.get("target_url", ""),
                "environment_handle": metadata.get("environment_handle"),
                "created_at": state_machine.context.created_at.isoformat(),
                "errors": state_machine.context.errors,
                "retry_counts": state_machine.context.retry_counts,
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
                # Skip reporting — force state to REPORTING so REPORT_SUCCESS → COMPLETED works
                # regardless of which failure state we came from.
                if state_machine.context.state != WorkflowState.REPORTING:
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
            await self._emit_gui_event(
                state_machine,
                "phase_started",
                phase="reporting",
                message="Generating assessment report",
            )
            await self._schedule_phase_watchdog(state_machine, "reporting", 120)

            # Note: Response will be handled by _handle_response
            # Don't transition here - wait for reporter response

        except Exception as e:
            self.logger.error("reporting_failed", error=str(e))
            state_machine.transition(
                WorkflowTransition.REPORT_FAILURE,
                error={"message": str(e)},
            )
            await self._store_workflow(state_machine.context)

    async def _update_workflow_from_event(self, _message: Message) -> None:
        """Update workflow state from event."""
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

    def _teardown_env(self, workflow_id: str) -> None:
        """Kill all Docker containers and networks created for this workflow.

        Uses the same name prefix that ComposeRuntime stamps on every container
        (``poc-wf-<slug>-``), so this works regardless of which strategy was
        used, how many attempt rounds ran, or whether compose files still exist.
        Runs synchronously — keep it on the fast path by using short timeouts.
        """
        slug = "".join(ch if ch.isalnum() else "-" for ch in workflow_id.lower()).strip("-") or "x"
        prefix = f"poc-wf-{slug}-"
        try:
            r = subprocess.run(
                ["docker", "ps", "-aq", "--filter", f"name={prefix}"],
                capture_output=True, text=True, timeout=10,
            )
            ids = [i for i in (r.stdout or "").split() if i]
            if ids:
                subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, text=True, timeout=30)
                self.logger.info("workflow_containers_removed", workflow_id=workflow_id, count=len(ids))
        except Exception as _ce:
            self.logger.warning("container_teardown_failed", workflow_id=workflow_id, error=str(_ce))
        try:
            r = subprocess.run(
                ["docker", "network", "ls", "-q", "--filter", f"name={prefix}"],
                capture_output=True, text=True, timeout=10,
            )
            net_ids = [i for i in (r.stdout or "").split() if i]
            if net_ids:
                subprocess.run(["docker", "network", "rm", *net_ids], capture_output=True, text=True, timeout=15)
                self.logger.info("workflow_networks_removed", workflow_id=workflow_id, count=len(net_ids))
        except Exception as _ne:
            self.logger.warning("network_teardown_failed", workflow_id=workflow_id, error=str(_ne))

    async def _cleanup_workflow_state(self, workflow_id: str) -> None:
        """
        Clean up workflow-specific state in agents after workflow completion.

        Calls cleanup methods on agents to free memory associated with completed workflows.
        This is important for long-running systems to prevent memory leaks.
        """
        try:
            # Cancel any lingering watchdog before removing the state machine
            self._cancel_phase_watchdog(workflow_id)

            # Tear down Docker environment for this workflow
            await asyncio.to_thread(self._teardown_env, workflow_id)

            # Flush pipeline trace to file (agentic tool calls, refinement loops)
            trace_path = flush_trace(workflow_id)
            if trace_path:
                self.logger.info(
                    "pipeline_trace_written",
                    workflow_id=workflow_id,
                    path=str(trace_path),
                )
                # Store in workflow context so pipeline can surface it to user
                state_machine = self._active_workflows.get(workflow_id)
                if state_machine:
                    state_machine.context.metadata["pipeline_trace_path"] = str(trace_path)
                    await self._store_workflow(state_machine.context)

            # Remove from active-workflow map to free memory (do this after trace write)
            self._active_workflows.pop(workflow_id, None)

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
        for _, state_machine in self._active_workflows.items():
            workflows.append(state_machine.get_progress())
        return workflows
