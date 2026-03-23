"""
Agent registry for tracking and discovering agents.

Maintains a registry of active agents with their capabilities,
status, and health information.
"""

import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import structlog

from src.communication.redis_client import RedisClient
from src.utils.exceptions import AgentRegistryException

logger = structlog.get_logger()


class AgentStatus(str, Enum):
    """Agent status enumeration."""

    STARTING = "starting"
    READY = "ready"
    BUSY = "busy"
    IDLE = "idle"
    STOPPING = "stopping"
    STOPPED = "stopped"
    ERROR = "error"
    UNHEALTHY = "unhealthy"


@dataclass
class AgentCapability:
    """Agent capability definition."""

    action: str
    description: str
    parameters: dict[str, Any] = field(default_factory=dict)
    timeout: int = 300  # Default 5 minutes


@dataclass
class AgentInfo:
    """Agent information."""

    agent_id: str
    agent_type: str
    status: AgentStatus
    capabilities: list[AgentCapability]
    registered_at: datetime
    last_heartbeat: datetime
    metadata: dict[str, Any] = field(default_factory=dict)
    health: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "agent_id": self.agent_id,
            "agent_type": self.agent_type,
            "status": self.status.value,
            "capabilities": [
                {
                    "action": cap.action,
                    "description": cap.description,
                    "parameters": cap.parameters,
                    "timeout": cap.timeout,
                }
                for cap in self.capabilities
            ],
            "registered_at": self.registered_at.isoformat(),
            "last_heartbeat": self.last_heartbeat.isoformat(),
            "metadata": self.metadata,
            "health": self.health,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AgentInfo":
        """Create from dictionary."""
        return cls(
            agent_id=data["agent_id"],
            agent_type=data["agent_type"],
            status=AgentStatus(data["status"]),
            capabilities=[
                AgentCapability(
                    action=cap["action"],
                    description=cap["description"],
                    parameters=cap.get("parameters", {}),
                    timeout=cap.get("timeout", 300),
                )
                for cap in data["capabilities"]
            ],
            registered_at=datetime.fromisoformat(data["registered_at"]),
            last_heartbeat=datetime.fromisoformat(data["last_heartbeat"]),
            metadata=data.get("metadata", {}),
            health=data.get("health", {}),
        )


class AgentRegistry:
    """
    Registry for tracking active agents.

    Uses Redis for distributed agent discovery and health monitoring.
    """

    REGISTRY_KEY_PREFIX = "agent:registry:"
    # Keep registry entries alive long enough to survive occasional
    # event-loop stalls caused by long-running synchronous operations.
    HEARTBEAT_TTL = 180  # Seconds
    HEARTBEAT_INTERVAL = 10  # Seconds

    def __init__(self, redis_client: Optional[RedisClient] = None):
        """Initialize agent registry."""
        self.redis_client = redis_client or RedisClient()
        self.logger = logger.bind(component="agent_registry")

    async def register_agent(
        self,
        agent_id: str,
        agent_type: str,
        capabilities: list[AgentCapability],
        metadata: Optional[dict[str, Any]] = None,
    ) -> AgentInfo:
        """
        Register an agent in the registry.

        Args:
            agent_id: Unique agent identifier
            agent_type: Type of agent (e.g., "scraper", "analyzer")
            capabilities: List of agent capabilities
            metadata: Optional metadata

        Returns:
            AgentInfo object
        """
        try:
            now = datetime.now(timezone.utc)

            agent_info = AgentInfo(
                agent_id=agent_id,
                agent_type=agent_type,
                status=AgentStatus.STARTING,
                capabilities=capabilities,
                registered_at=now,
                last_heartbeat=now,
                metadata=metadata or {},
            )

            # Store in Redis
            key = f"{self.REGISTRY_KEY_PREFIX}{agent_id}"
            await self.redis_client.set_async(
                key,
                agent_info.to_dict(),
                ttl=self.HEARTBEAT_TTL,
            )

            self.logger.info(
                "agent_registered",
                agent_id=agent_id,
                agent_type=agent_type,
                capabilities=[cap.action for cap in capabilities],
            )

            return agent_info

        except Exception as e:
            self.logger.error("registration_failed", error=str(e), agent_id=agent_id)
            raise AgentRegistryException(f"Failed to register agent: {e}")

    async def unregister_agent(self, agent_id: str) -> bool:
        """
        Unregister an agent from the registry.

        Args:
            agent_id: Agent identifier

        Returns:
            True if successful
        """
        try:
            key = f"{self.REGISTRY_KEY_PREFIX}{agent_id}"
            deleted = await self.redis_client.delete_async(key)

            self.logger.info("agent_unregistered", agent_id=agent_id)
            return deleted > 0

        except Exception as e:
            self.logger.error("unregistration_failed", error=str(e), agent_id=agent_id)
            return False

    async def update_status(
        self,
        agent_id: str,
        status: AgentStatus,
    ) -> bool:
        """
        Update agent status.

        Args:
            agent_id: Agent identifier
            status: New status

        Returns:
            True if successful
        """
        try:
            agent_info = await self.get_agent(agent_id)
            if not agent_info:
                return False

            agent_info.status = status
            agent_info.last_heartbeat = datetime.now(timezone.utc)

            key = f"{self.REGISTRY_KEY_PREFIX}{agent_id}"
            await self.redis_client.set_async(
                key,
                agent_info.to_dict(),
                ttl=self.HEARTBEAT_TTL,
            )

            self.logger.debug(
                "status_updated",
                agent_id=agent_id,
                status=status.value,
            )

            return True

        except Exception as e:
            self.logger.error(
                "status_update_failed",
                error=str(e),
                agent_id=agent_id,
            )
            return False

    async def heartbeat(
        self,
        agent_id: str,
        health: Optional[dict[str, Any]] = None,
    ) -> bool:
        """
        Send heartbeat for an agent.

        Args:
            agent_id: Agent identifier
            health: Optional health information

        Returns:
            True if successful
        """
        try:
            agent_info = await self.get_agent(agent_id)
            if not agent_info:
                return False

            agent_info.last_heartbeat = datetime.now(timezone.utc)
            if health:
                agent_info.health = health

            key = f"{self.REGISTRY_KEY_PREFIX}{agent_id}"
            await self.redis_client.set_async(
                key,
                agent_info.to_dict(),
                ttl=self.HEARTBEAT_TTL,
            )

            self.logger.debug("heartbeat_sent", agent_id=agent_id)
            return True

        except Exception as e:
            self.logger.error("heartbeat_failed", error=str(e), agent_id=agent_id)
            return False

    async def get_agent(self, agent_id: str) -> Optional[AgentInfo]:
        """
        Get agent information.

        Args:
            agent_id: Agent identifier

        Returns:
            AgentInfo or None if not found
        """
        try:
            key = f"{self.REGISTRY_KEY_PREFIX}{agent_id}"
            data = await self.redis_client.get_async(key)

            if not data:
                return None

            return AgentInfo.from_dict(data)

        except Exception as e:
            self.logger.error("get_agent_failed", error=str(e), agent_id=agent_id)
            return None

    async def list_agents(
        self,
        agent_type: Optional[str] = None,
        status: Optional[AgentStatus] = None,
    ) -> list[AgentInfo]:
        """
        List all registered agents.

        Args:
            agent_type: Optional filter by agent type
            status: Optional filter by status

        Returns:
            List of AgentInfo objects
        """
        try:
            # Get all agent keys
            pattern = f"{self.REGISTRY_KEY_PREFIX}*"
            keys = await self.redis_client._async_client.keys(pattern)

            agents = []
            for key in keys:
                if isinstance(key, bytes):
                    key = key.decode()

                data = await self.redis_client.get_async(key)
                if data:
                    agent_info = AgentInfo.from_dict(data)

                    # Apply filters
                    if agent_type and agent_info.agent_type != agent_type:
                        continue
                    if status and agent_info.status != status:
                        continue

                    agents.append(agent_info)

            return agents

        except Exception as e:
            self.logger.error("list_agents_failed", error=str(e))
            return []

    async def find_agent_by_capability(
        self,
        action: str,
    ) -> list[AgentInfo]:
        """
        Find agents that support a specific action.

        Args:
            action: Action to search for

        Returns:
            List of agents supporting the action
        """
        try:
            all_agents = await self.list_agents()

            matching_agents = [
                agent
                for agent in all_agents
                if any(cap.action == action for cap in agent.capabilities)
                and agent.status in [AgentStatus.READY, AgentStatus.IDLE, AgentStatus.BUSY]
            ]

            return matching_agents

        except Exception as e:
            self.logger.error(
                "find_by_capability_failed",
                error=str(e),
                action=action,
            )
            return []

    async def get_healthy_agents(self) -> list[AgentInfo]:
        """Get all healthy agents."""
        all_agents = await self.list_agents()

        now = datetime.now(timezone.utc)
        healthy_agents = []

        for agent in all_agents:
            # Check if last heartbeat is recent
            time_since_heartbeat = (now - agent.last_heartbeat).total_seconds()

            if time_since_heartbeat < self.HEARTBEAT_TTL * 2:
                healthy_agents.append(agent)

        return healthy_agents

    async def cleanup_stale_agents(self) -> int:
        """
        Clean up agents with stale heartbeats.

        Returns:
            Number of agents cleaned up
        """
        try:
            all_agents = await self.list_agents()
            now = datetime.now(timezone.utc)
            cleaned = 0

            for agent in all_agents:
                time_since_heartbeat = (now - agent.last_heartbeat).total_seconds()

                if time_since_heartbeat > self.HEARTBEAT_TTL * 3:
                    await self.unregister_agent(agent.agent_id)
                    cleaned += 1
                    self.logger.warning(
                        "stale_agent_removed",
                        agent_id=agent.agent_id,
                        time_since_heartbeat=time_since_heartbeat,
                    )

            return cleaned

        except Exception as e:
            self.logger.error("cleanup_failed", error=str(e))
            return 0
