"""
Unit tests for agent registry.

Tests agent registration, discovery, and health monitoring.
"""

import pytest
import asyncio
from datetime import datetime, timezone

from src.communication.agent_registry import (
    AgentRegistry,
    AgentStatus,
    AgentCapability,
    AgentInfo,
)
from src.communication.protocol import ActionType


class TestAgentStatus:
    """Test agent status enumeration."""

    def test_status_values(self):
        """Test status values."""
        assert AgentStatus.STARTING == "starting"
        assert AgentStatus.READY == "ready"
        assert AgentStatus.BUSY == "busy"
        assert AgentStatus.IDLE == "idle"
        assert AgentStatus.STOPPING == "stopping"
        assert AgentStatus.STOPPED == "stopped"
        assert AgentStatus.ERROR == "error"


class TestAgentCapability:
    """Test agent capability definition."""

    def test_capability_creation(self):
        """Test creating a capability."""
        cap = AgentCapability(
            action="scrape_cve",
            description="Scrape CVE data from NVD",
            parameters={"cve_id": "string"},
            timeout=300,
        )

        assert cap.action == "scrape_cve"
        assert cap.description == "Scrape CVE data from NVD"
        assert cap.timeout == 300


class TestAgentInfo:
    """Test agent information structure."""

    def test_agent_info_creation(self):
        """Test creating agent info."""
        now = datetime.now(timezone.utc)

        info = AgentInfo(
            agent_id="scraper-1",
            agent_type="scraper",
            status=AgentStatus.READY,
            capabilities=[
                AgentCapability(action="scrape_cve", description="Scrape CVE")
            ],
            registered_at=now,
            last_heartbeat=now,
        )

        assert info.agent_id == "scraper-1"
        assert info.agent_type == "scraper"
        assert info.status == AgentStatus.READY
        assert len(info.capabilities) == 1

    def test_agent_info_serialization(self):
        """Test agent info to/from dict."""
        now = datetime.now(timezone.utc)

        info = AgentInfo(
            agent_id="scraper-1",
            agent_type="scraper",
            status=AgentStatus.READY,
            capabilities=[
                AgentCapability(action="scrape_cve", description="Scrape CVE")
            ],
            registered_at=now,
            last_heartbeat=now,
            metadata={"version": "1.0"},
        )

        # To dict
        data = info.to_dict()
        assert data["agent_id"] == "scraper-1"
        assert data["status"] == "ready"
        assert len(data["capabilities"]) == 1

        # From dict
        restored = AgentInfo.from_dict(data)
        assert restored.agent_id == info.agent_id
        assert restored.status == info.status


class TestAgentRegistry:
    """Test agent registry functionality."""

    @pytest.mark.asyncio
    async def test_register_agent(self, test_redis_client):
        """Test registering an agent."""
        registry = AgentRegistry(redis_client=test_redis_client)

        capabilities = [
            AgentCapability(
                action=ActionType.SCRAPE_CVE.value,
                description="Scrape CVE data",
            )
        ]

        info = await registry.register_agent(
            agent_id="scraper-1",
            agent_type="scraper",
            capabilities=capabilities,
            metadata={"version": "1.0"},
        )

        assert info.agent_id == "scraper-1"
        assert info.status == AgentStatus.STARTING
        assert len(info.capabilities) == 1

    @pytest.mark.asyncio
    async def test_get_agent(self, test_redis_client):
        """Test retrieving agent information."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agent
        capabilities = [
            AgentCapability(action="test_action", description="Test")
        ]

        await registry.register_agent(
            agent_id="test-agent",
            agent_type="test",
            capabilities=capabilities,
        )

        # Retrieve agent
        info = await registry.get_agent("test-agent")

        assert info is not None
        assert info.agent_id == "test-agent"

    @pytest.mark.asyncio
    async def test_get_nonexistent_agent(self, test_redis_client):
        """Test retrieving non-existent agent."""
        registry = AgentRegistry(redis_client=test_redis_client)

        info = await registry.get_agent("nonexistent")

        assert info is None

    @pytest.mark.asyncio
    async def test_update_status(self, test_redis_client):
        """Test updating agent status."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agent
        capabilities = [
            AgentCapability(action="test", description="Test")
        ]

        await registry.register_agent(
            agent_id="test-agent",
            agent_type="test",
            capabilities=capabilities,
        )

        # Update status
        success = await registry.update_status("test-agent", AgentStatus.READY)
        assert success is True

        # Verify update
        info = await registry.get_agent("test-agent")
        assert info.status == AgentStatus.READY

    @pytest.mark.asyncio
    async def test_heartbeat(self, test_redis_client):
        """Test sending agent heartbeat."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agent
        capabilities = [
            AgentCapability(action="test", description="Test")
        ]

        await registry.register_agent(
            agent_id="test-agent",
            agent_type="test",
            capabilities=capabilities,
        )

        # Send heartbeat
        health = {"cpu": 25, "memory": 50}
        success = await registry.heartbeat("test-agent", health=health)
        assert success is True

        # Verify health was updated
        info = await registry.get_agent("test-agent")
        assert info.health == health

    @pytest.mark.asyncio
    async def test_unregister_agent(self, test_redis_client):
        """Test unregistering an agent."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agent
        capabilities = [
            AgentCapability(action="test", description="Test")
        ]

        await registry.register_agent(
            agent_id="test-agent",
            agent_type="test",
            capabilities=capabilities,
        )

        # Unregister
        success = await registry.unregister_agent("test-agent")
        assert success is True

        # Verify removed
        info = await registry.get_agent("test-agent")
        assert info is None

    @pytest.mark.asyncio
    async def test_list_agents(self, test_redis_client):
        """Test listing all agents."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register multiple agents
        for i in range(3):
            capabilities = [
                AgentCapability(action=f"action_{i}", description=f"Action {i}")
            ]

            await registry.register_agent(
                agent_id=f"agent-{i}",
                agent_type="test",
                capabilities=capabilities,
            )

        # List all agents
        agents = await registry.list_agents()

        assert len(agents) == 3

    @pytest.mark.asyncio
    async def test_list_agents_by_type(self, test_redis_client):
        """Test listing agents by type."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agents of different types
        for agent_type in ["scraper", "analyzer", "scraper"]:
            capabilities = [
                AgentCapability(action="test", description="Test")
            ]

            await registry.register_agent(
                agent_id=f"{agent_type}-{id(agent_type)}",
                agent_type=agent_type,
                capabilities=capabilities,
            )

        # List scrapers only
        scrapers = await registry.list_agents(agent_type="scraper")

        assert len(scrapers) == 2
        for agent in scrapers:
            assert agent.agent_type == "scraper"

    @pytest.mark.asyncio
    async def test_list_agents_by_status(self, test_redis_client):
        """Test listing agents by status."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agents and set different statuses
        capabilities = [
            AgentCapability(action="test", description="Test")
        ]

        await registry.register_agent(
            agent_id="agent-1",
            agent_type="test",
            capabilities=capabilities,
        )

        await registry.update_status("agent-1", AgentStatus.READY)

        await registry.register_agent(
            agent_id="agent-2",
            agent_type="test",
            capabilities=capabilities,
        )

        # List ready agents
        ready_agents = await registry.list_agents(status=AgentStatus.READY)

        assert len(ready_agents) >= 1
        for agent in ready_agents:
            assert agent.status == AgentStatus.READY

    @pytest.mark.asyncio
    async def test_find_agent_by_capability(self, test_redis_client):
        """Test finding agents by capability."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register agents with different capabilities
        scraper_caps = [
            AgentCapability(action=ActionType.SCRAPE_CVE.value, description="Scrape")
        ]

        await registry.register_agent(
            agent_id="scraper-1",
            agent_type="scraper",
            capabilities=scraper_caps,
        )

        await registry.update_status("scraper-1", AgentStatus.READY)

        analyzer_caps = [
            AgentCapability(action=ActionType.ANALYZE_VULNERABILITY.value, description="Analyze")
        ]

        await registry.register_agent(
            agent_id="analyzer-1",
            agent_type="analyzer",
            capabilities=analyzer_caps,
        )

        # Find scraping agents
        scrapers = await registry.find_agent_by_capability(ActionType.SCRAPE_CVE.value)

        assert len(scrapers) >= 1
        assert any(ActionType.SCRAPE_CVE.value in [c.action for c in agent.capabilities] for agent in scrapers)

    @pytest.mark.asyncio
    async def test_get_healthy_agents(self, test_redis_client):
        """Test getting healthy agents."""
        registry = AgentRegistry(redis_client=test_redis_client)

        # Register and heartbeat agent
        capabilities = [
            AgentCapability(action="test", description="Test")
        ]

        await registry.register_agent(
            agent_id="healthy-agent",
            agent_type="test",
            capabilities=capabilities,
        )

        await registry.heartbeat("healthy-agent")

        # Get healthy agents
        healthy = await registry.get_healthy_agents()

        assert len(healthy) >= 1
        assert any(agent.agent_id == "healthy-agent" for agent in healthy)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
