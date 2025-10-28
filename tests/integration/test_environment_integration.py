"""
Integration tests for environment builder.

Tests complete environment lifecycle with Docker.
"""

import pytest
from unittest.mock import MagicMock, AsyncMock, patch

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.agents.environment_builder.templates.sqli_template import get_template


@pytest.mark.integration
class TestEnvironmentLifecycle:
    """Test complete environment lifecycle."""

    @pytest.mark.asyncio
    async def test_environment_creation_mock(self):
        """Test environment creation with mocked Docker."""
        builder = EnvironmentBuilder()

        # Mock Docker client
        builder.docker_client = MagicMock()
        builder.docker_client.networks.create = MagicMock(return_value=MagicMock())
        builder.docker_client.volumes.create = MagicMock(return_value=MagicMock())

        mock_container = MagicMock()
        mock_container.short_id = "abc123"
        mock_container.status = "running"
        builder.docker_client.containers.create = MagicMock(return_value=mock_container)

        template = get_template()

        env = await builder.create_environment(
            template=template,
            cve_id="CVE-2023-TEST",
        )

        assert env is not None
        assert env.environment_id is not None
        assert env.cve_id == "CVE-2023-TEST"
        assert len(env.containers) == len(template.containers)

    @pytest.mark.asyncio
    async def test_get_connection_info(self):
        """Test getting connection info."""
        builder = EnvironmentBuilder()
        builder.docker_client = MagicMock()

        # Create mock environment
        mock_container = MagicMock()
        mock_container.short_id = "abc123"
        mock_container.status = "running"
        mock_container.reload = MagicMock()
        mock_container.attrs = {
            "NetworkSettings": {
                "Networks": {
                    "test_net": {"IPAddress": "172.20.0.2"}
                },
                "Ports": {"80/tcp": [{"HostPort": "8080"}]},
            }
        }

        template = get_template()
        env = await builder.create_environment(
            template=template,
            cve_id="CVE-2023-TEST",
        )

        env.containers["webapp"] = mock_container

        info = builder.get_connection_info(env.environment_id)

        assert "webapp" in info
        assert info["webapp"]["status"] == "running"

    @pytest.mark.asyncio
    async def test_environment_cleanup(self):
        """Test environment cleanup."""
        builder = EnvironmentBuilder()
        builder.docker_client = MagicMock()

        template = get_template()
        env = await builder.create_environment(
            template=template,
            cve_id="CVE-2023-TEST",
        )

        # Cleanup
        await builder.cleanup_environment(env.environment_id)

        # Environment should be removed from active
        assert env.environment_id not in builder.active_environments


if __name__ == "__main__":
    pytest.main([__file__, "-v", "-s"])
