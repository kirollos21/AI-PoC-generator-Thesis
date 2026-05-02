"""
EnvironmentAgent — BaseAgent subclass that exposes the Provisioner.

Handles:
- ActionType.PROVISION_ENVIRONMENT: CVE → EnvironmentHandle
- ActionType.TEARDOWN_ENVIRONMENT: workflow_id → remove containers/network

All provisioning work runs in a worker thread so the async message loop
stays responsive (the provisioner uses blocking subprocess and LLM calls).
"""

import asyncio
from typing import Optional

import structlog

from src.agents.base_agent import BaseAgent
from src.agents.environment.models import (
    EnvironmentHandle,
    ProvisionBudget,
    ProvisionStatus,
)
from src.agents.environment.provisioner import Provisioner
from src.communication.agent_registry import (
    AgentCapability,
    AgentRegistry,
    AgentStatus,
)
from src.communication.message_broker import MessageBroker
from src.communication.protocol import (
    ActionType,
    RequestMessage,
    ResponseMessage,
    create_response,
)
from src.config.settings import settings as app_settings

logger = structlog.get_logger()


class EnvironmentAgent(BaseAgent):
    """
    LLM-driven environment provisioning agent.

    Input:  {cve_id, workflow_id, analysis, scraping, nvd_data}
    Output: {handle: EnvironmentHandle.to_dict()}
    """

    def __init__(
        self,
        agent_id: str = "environment-agent-1",
        message_broker: Optional[MessageBroker] = None,
        agent_registry: Optional[AgentRegistry] = None,
        provisioner: Optional[Provisioner] = None,
        redis_client=None,
    ):
        super().__init__(
            agent_id=agent_id,
            agent_type="environment",
            message_broker=message_broker,
            agent_registry=agent_registry,
            redis_client=redis_client,
        )
        self.provisioner = provisioner or Provisioner()
        self._handles: dict[str, EnvironmentHandle] = {}

    def get_capabilities(self) -> list[AgentCapability]:
        return [
            AgentCapability(
                action=ActionType.PROVISION_ENVIRONMENT.value,
                description="LLM-driven per-CVE environment provisioning with repair loop",
                parameters={
                    "cve_id": "string",
                    "workflow_id": "string",
                    "analysis": "object (optional)",
                    "scraping": "object (optional)",
                    "nvd_data": "object (optional)",
                },
                timeout=app_settings.env_provisioning.max_wallclock_seconds + 60,
            ),
            AgentCapability(
                action=ActionType.TEARDOWN_ENVIRONMENT.value,
                description="Remove containers and network for a workflow",
                parameters={"workflow_id": "string"},
                timeout=60,
            ),
        ]

    async def handle_message(
        self,
        message: RequestMessage,
    ) -> Optional[ResponseMessage]:
        if message.action == ActionType.PROVISION_ENVIRONMENT:
            return await self._handle_provision(message)
        if message.action == ActionType.TEARDOWN_ENVIRONMENT:
            return await self._handle_teardown(message)
        return create_response(
            message,
            self.agent_id,
            payload={},
            error={"message": f"unsupported action: {message.action}", "type": "UnsupportedAction"},
        )

    # ------ Handlers ------

    async def _handle_provision(self, message: RequestMessage) -> ResponseMessage:
        payload = message.payload or {}
        cve_id = payload.get("cve_id")
        workflow_id = payload.get("workflow_id")

        if not cve_id or not workflow_id:
            return create_response(
                message,
                self.agent_id,
                {},
                error={
                    "message": "cve_id and workflow_id are required",
                    "type": "ValidationError",
                },
            )

        analysis = payload.get("analysis") or None
        scraping = payload.get("scraping") or None
        nvd_data = payload.get("nvd_data") or None
        gui_run_id = payload.get("gui_run_id")

        self.logger.info(
            "provision_request_received",
            cve_id=cve_id,
            workflow_id=workflow_id,
        )

        # Build a thread-safe progress callback if the request came from the GUI.
        # The provisioner runs in a worker thread so we use run_coroutine_threadsafe
        # to post milestone events back to the async event loop.
        loop = asyncio.get_running_loop()
        progress_cb = None
        if gui_run_id:
            try:
                from src.gui.event_bus import event_bus as _gui_bus
                _captured_run_id = gui_run_id
                _captured_loop = loop
                _captured_bus = _gui_bus

                def _progress_cb(message: str, level: str = "info", **extra):
                    asyncio.run_coroutine_threadsafe(
                        _captured_bus.publish(
                            _captured_run_id,
                            {
                                "type": "milestone",
                                "run_id": _captured_run_id,
                                "message": message,
                                "level": level,
                                **extra,
                            },
                        ),
                        _captured_loop,
                    )

                progress_cb = _progress_cb
            except Exception:
                pass  # GUI event bus unavailable — degrade gracefully

        # Run provisioner in a worker thread (provisioner uses blocking
        # subprocess + anthropic SDK calls).
        handle: EnvironmentHandle = await loop.run_in_executor(
            None,
            lambda: self.provisioner.provision(
                cve_id=cve_id,
                workflow_id=workflow_id,
                nvd_data=nvd_data,
                analysis=analysis,
                scraping=scraping,
                progress_cb=progress_cb,
            ),
        )

        self._handles[workflow_id] = handle

        self.logger.info(
            "provision_request_complete",
            cve_id=cve_id,
            workflow_id=workflow_id,
            status=handle.status.value,
            strategy=handle.strategy_used.value if handle.strategy_used else None,
            attempts=handle.attempts_made,
            wallclock=handle.wallclock_seconds,
            llm_calls=handle.llm_calls_made,
        )

        return create_response(
            message,
            self.agent_id,
            payload={"workflow_id": workflow_id, "handle": handle.to_dict()},
            error=None if handle.is_ready() else {
                "message": handle.diagnostics.get("final_error_summary") or handle.status.value,
                "type": "ProvisioningFailure",
                "status": handle.status.value,
                "diagnostics": handle.diagnostics,
            },
        )

    async def _handle_teardown(self, message: RequestMessage) -> ResponseMessage:
        workflow_id = (message.payload or {}).get("workflow_id")
        if not workflow_id:
            return create_response(
                message,
                self.agent_id,
                {},
                error={"message": "workflow_id is required", "type": "ValidationError"},
            )

        handle = self._handles.get(workflow_id)
        if handle is None:
            # Synthesize a minimal handle so reap-by-label still works.
            handle = EnvironmentHandle(
                workflow_id=workflow_id,
                cve_id=(message.payload or {}).get("cve_id") or "unknown",
                status=ProvisionStatus.FAILED,
            )

        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, self.provisioner.teardown, handle)
        self._handles.pop(workflow_id, None)

        return create_response(
            message,
            self.agent_id,
            payload={"teardown": "ok", "workflow_id": workflow_id},
        )
