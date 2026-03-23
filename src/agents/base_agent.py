"""
Base agent class for all agents in the system.

Provides common functionality for agent lifecycle, message handling,
health checks, and communication.
"""

import asyncio
from abc import ABC, abstractmethod
from typing import Any, Optional

import structlog

from src.communication.agent_registry import (
    AgentCapability,
    AgentRegistry,
    AgentStatus,
)
from src.communication.message_broker import MessageBroker, StreamNames
from src.communication.protocol import (
    ActionType,
    EventType,
    Message,
    MessageType,
    RequestMessage,
    ResponseMessage,
    create_event,
    create_response,
)
from src.utils.exceptions import AgentException

logger = structlog.get_logger()


class BaseAgent(ABC):
    """
    Base class for all agents.

    Provides:
    - Agent lifecycle management (start, stop)
    - Message handling
    - Registration and heartbeat
    - Health checks
    - Error handling
    """

    def __init__(
        self,
        agent_id: str,
        agent_type: str,
        message_broker: Optional[MessageBroker] = None,
        agent_registry: Optional[AgentRegistry] = None,
        redis_client: Optional["RedisClient"] = None,  # type: ignore
    ):
        """
        Initialize base agent.

        Args:
            agent_id: Unique agent identifier
            agent_type: Type of agent
            message_broker: Message broker instance
            agent_registry: Agent registry instance
            redis_client: Shared Redis client instance
        """
        self.agent_id = agent_id
        self.agent_type = agent_type
        # Use agent_id as both consumer name AND consumer group so each agent gets its own messages
        self.message_broker = message_broker or MessageBroker(
            redis_client=redis_client,
            consumer_name=agent_id,
            consumer_group=agent_id,  # Each agent has its own consumer group
        )
        self.agent_registry = agent_registry or AgentRegistry()

        self._running = False
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._message_task: Optional[asyncio.Task] = None
        self._status = AgentStatus.STOPPED

        self.logger = logger.bind(
            component=self.agent_type,
            agent_id=self.agent_id,
        )

    @abstractmethod
    def get_capabilities(self) -> list[AgentCapability]:
        """
        Return list of capabilities this agent supports.

        Returns:
            List of AgentCapability objects
        """
        pass

    @abstractmethod
    async def handle_message(self, message: RequestMessage) -> Optional[ResponseMessage]:
        """
        Handle incoming message.

        Args:
            message: Incoming request message

        Returns:
            Response message or None
        """
        pass

    def get_subscribed_streams(self) -> list[str]:
        """
        Return list of streams this agent should subscribe to.

        Override this method to subscribe to additional streams.
        Default is to only subscribe to REQUESTS stream.

        Returns:
            List of stream names
        """
        return [StreamNames.REQUESTS]

    async def start(self) -> None:
        """Start the agent."""
        if self._running:
            self.logger.warning("agent_already_running")
            return

        try:
            self.logger.info("starting_agent")

            # Initialize message broker
            await self.message_broker.initialize()

            # Register agent
            await self.agent_registry.register_agent(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                capabilities=self.get_capabilities(),
                metadata=self._get_metadata(),
            )

            # Update status
            self._status = AgentStatus.STARTING
            await self.agent_registry.update_status(self.agent_id, AgentStatus.STARTING)

            # Send started event
            await self._send_event(
                EventType.AGENT_STARTED,
                {"agent_id": self.agent_id, "agent_type": self.agent_type},
            )

            # Start message handling - subscribe to all configured streams
            self._running = True
            streams_to_subscribe = self.get_subscribed_streams()

            for stream in streams_to_subscribe:
                task = await self.message_broker.subscribe_to_stream(
                    stream,
                    self._handle_incoming_message,
                )
                # Store the first task as _message_task for backward compatibility
                if self._message_task is None:
                    self._message_task = task

            self.logger.info("subscribed_to_streams", streams=streams_to_subscribe)

            # Update status to ready BEFORE starting heartbeat
            self._status = AgentStatus.READY
            await self.agent_registry.update_status(self.agent_id, AgentStatus.READY)

            # Start heartbeat AFTER status is set to READY
            self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

            self.logger.info("agent_started")

        except Exception as e:
            self.logger.error("agent_start_failed", error=str(e))
            self._status = AgentStatus.ERROR
            raise AgentException(f"Failed to start agent: {e}")

    async def stop(self) -> None:
        """Stop the agent."""
        if not self._running:
            return

        try:
            self.logger.info("stopping_agent")

            self._running = False
            self._status = AgentStatus.STOPPING
            await self.agent_registry.update_status(self.agent_id, AgentStatus.STOPPING)

            # Cancel heartbeat
            if self._heartbeat_task and not self._heartbeat_task.done():
                self._heartbeat_task.cancel()
                try:
                    await self._heartbeat_task
                except asyncio.CancelledError:
                    pass

            # Stop message broker
            await self.message_broker.stop()

            # Send stopped event
            await self._send_event(
                EventType.AGENT_STOPPED,
                {"agent_id": self.agent_id},
            )

            # Unregister agent
            await self.agent_registry.unregister_agent(self.agent_id)

            self._status = AgentStatus.STOPPED
            self.logger.info("agent_stopped")

        except Exception as e:
            self.logger.error("agent_stop_failed", error=str(e))
            raise AgentException(f"Failed to stop agent: {e}")

    async def _handle_incoming_message(self, message: Message) -> None:
        """Handle incoming message and route to handler."""
        # Filter messages for this agent
        if message.recipient != self.agent_id:
            return

        try:
            self.logger.debug(
                "message_received",
                message_id=message.message_id,
                sender=message.sender,
                message_type=message.message_type.value,
                action=message.action.value if message.action else None,
            )

            # Update status to busy for request processing
            old_status = self._status
            if message.message_type == MessageType.REQUEST:
                self._status = AgentStatus.BUSY
                await self.agent_registry.update_status(self.agent_id, AgentStatus.BUSY)

            # Handle message through the agent's handle_message method
            # which should handle all message types (request, response, event)
            response = await self.handle_message(message)

            # Send response if provided (only for requests)
            if response and message.message_type == MessageType.REQUEST:
                await self.message_broker.send_message(response)
                self.logger.debug(
                    "response_sent",
                    message_id=response.message_id,
                    correlation_id=response.correlation_id,
                )

            # Restore status
            if message.message_type == MessageType.REQUEST:
                self._status = old_status
                await self.agent_registry.update_status(self.agent_id, old_status)

        except Exception as e:
            self.logger.error(
                "message_handling_failed",
                error=str(e),
                message_id=message.message_id,
            )

            # Only send error response for requests
            if message.message_type == MessageType.REQUEST:
                error_response = create_response(
                    message,
                    self.agent_id,
                    {},
                    error={
                        "message": str(e),
                        "type": type(e).__name__,
                    },
                )
                await self.message_broker.send_message(error_response)

            # Send error event
            await self._send_event(
                EventType.AGENT_ERROR,
                {
                    "agent_id": self.agent_id,
                    "error": str(e),
                    "message_id": message.message_id,
                },
            )

            self._status = AgentStatus.ERROR
            await self.agent_registry.update_status(self.agent_id, AgentStatus.ERROR)

    async def _heartbeat_loop(self) -> None:
        """Send periodic heartbeats."""
        while self._running:
            try:
                health = await self.get_health()
                success = await self.agent_registry.heartbeat(
                    self.agent_id,
                    health=health,
                )

                if success:
                    self.logger.debug("heartbeat_sent", health=health)
                else:
                    self.logger.warning("heartbeat_failed", action="attempt_re_register")
                    await self._re_register_after_heartbeat_failure()

                await asyncio.sleep(self.agent_registry.HEARTBEAT_INTERVAL)

            except asyncio.CancelledError:
                break
            except Exception as e:
                self.logger.error("heartbeat_error", error=str(e))
                await asyncio.sleep(self.agent_registry.HEARTBEAT_INTERVAL)

    async def _re_register_after_heartbeat_failure(self) -> None:
        """
        Re-register this agent when heartbeat fails because the registry entry is missing.

        This can happen if Redis TTL expires during a long event-loop stall.
        """
        try:
            await self.agent_registry.register_agent(
                agent_id=self.agent_id,
                agent_type=self.agent_type,
                capabilities=self.get_capabilities(),
                metadata=self._get_metadata(),
            )
            await self.agent_registry.update_status(self.agent_id, self._status)
            self.logger.info("agent_re_registered", status=self._status.value)
        except Exception as e:
            self.logger.error("agent_re_register_failed", error=str(e))

    async def get_health(self) -> dict[str, Any]:
        """
        Get agent health information.

        Returns:
            Health dictionary
        """
        return {
            "status": self._status.value,
            "running": self._running,
            "message_queue_size": 0,  # Could be enhanced
        }

    def _get_metadata(self) -> dict[str, Any]:
        """Get agent metadata."""
        return {
            "version": "1.0.0",
            "capabilities_count": len(self.get_capabilities()),
        }

    async def _send_event(
        self,
        event_type: EventType,
        payload: dict[str, Any],
    ) -> None:
        """Send an event message."""
        try:
            event = create_event(
                sender=self.agent_id,
                event_type=event_type,
                payload=payload,
            )
            await self.message_broker.send_message(event)
        except Exception as e:
            self.logger.error("send_event_failed", error=str(e), event_type=event_type)

    async def send_request(
        self,
        recipient: str,
        action: ActionType,
        payload: dict[str, Any],
        wait_for_response: bool = False,
        timeout: int = 30,
    ) -> Optional[Message]:
        """
        Send a request message to another agent.

        Args:
            recipient: Recipient agent ID
            action: Action to perform
            payload: Request payload
            wait_for_response: Whether to wait for response
            timeout: Timeout in seconds

        Returns:
            Response message if wait_for_response=True
        """
        from src.communication.protocol import create_request

        try:
            request = create_request(
                sender=self.agent_id,
                recipient=recipient,
                action=action,
                payload=payload,
            )

            await self.message_broker.send_message(request)

            self.logger.debug(
                "request_sent",
                recipient=recipient,
                action=action.value,
                correlation_id=request.correlation_id,
            )

            if wait_for_response:
                response = await self.message_broker.wait_for_response(
                    request.correlation_id,
                    timeout=timeout,
                )
                return response

            return None

        except Exception as e:
            self.logger.error(
                "send_request_failed",
                error=str(e),
                recipient=recipient,
                action=action.value,
            )
            raise

    @property
    def status(self) -> AgentStatus:
        """Get current agent status."""
        return self._status

    @property
    def is_running(self) -> bool:
        """Check if agent is running."""
        return self._running
