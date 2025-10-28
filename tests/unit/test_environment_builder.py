"""
Unit tests for environment builder.

Tests environment creation, template management, and resource cleanup.
"""

import pytest
from unittest.mock import MagicMock, AsyncMock, patch

from src.agents.environment_builder.builder import EnvironmentBuilder
from src.agents.environment_builder.models import (
    EnvironmentTemplate,
    ContainerConfig,
    NetworkConfig,
    PortMapping,
    VolumeMount,
    VolumeConfig,
    HealthCheck,
    HealthCheckType,
)


class TestEnvironmentModels:
    """Test environment models."""

    def test_port_mapping_to_docker_format(self):
        """Test port mapping conversion."""
        port = PortMapping(container_port=8080, host_port=80, protocol="tcp")
        assert port.to_docker_format() == "80:8080/tcp"

        port_no_host = PortMapping(container_port=3306)
        assert port_no_host.to_docker_format() == "3306/tcp"

    def test_container_config_to_docker_compose(self):
        """Test container config conversion."""
        container = ContainerConfig(
            name="webapp",
            image="nginx:alpine",
            ports=[PortMapping(container_port=80, host_port=8080)],
            environment={"VAR": "value"},
            networks=["test_net"],
        )

        compose = container.to_docker_compose()

        assert compose["image"] == "nginx:alpine"
        assert compose["container_name"] == "webapp"
        assert "8080:80/tcp" in compose["ports"]
        assert compose["environment"]["VAR"] == "value"

    def test_network_config_to_docker_compose(self):
        """Test network config conversion."""
        network = NetworkConfig(
            name="test_net",
            driver="bridge",
            internal=True,
        )

        compose = network.to_docker_compose()

        assert compose["driver"] == "bridge"
        assert compose["internal"] is True

    def test_environment_template_to_docker_compose(self):
        """Test full template conversion."""
        container = ContainerConfig(
            name="web",
            image="nginx:alpine",
            networks=["test_net"],
        )

        network = NetworkConfig(name="test_net")

        template = EnvironmentTemplate(
            name="test",
            description="Test template",
            vulnerability_types=["test"],
            containers=[container],
            networks=[network],
        )

        compose = template.to_docker_compose()

        assert compose["version"] == "3.8"
        assert "web" in compose["services"]
        assert "test_net" in compose["networks"]


class TestEnvironmentBuilder:
    """Test environment builder functionality."""

    @pytest.mark.asyncio
    async def test_builder_initialization(self):
        """Test builder initializes correctly."""
        builder = EnvironmentBuilder()

        with patch('docker.from_env') as mock_docker:
            mock_client = MagicMock()
            mock_docker.return_value = mock_client

            await builder.initialize()

            assert builder.docker_client is not None
            mock_client.ping.assert_called_once()

    def test_register_template(self):
        """Test template registration."""
        builder = EnvironmentBuilder()

        template = EnvironmentTemplate(
            name="test",
            description="Test template",
            vulnerability_types=["test"],
            containers=[],
        )

        builder.register_template(template)

        assert "test" in builder.templates
        assert builder.get_template("test") == template

    def test_get_template_for_type(self):
        """Test getting template by vulnerability type."""
        builder = EnvironmentBuilder()

        template = EnvironmentTemplate(
            name="sqli",
            description="SQL Injection",
            vulnerability_types=["sqli", "sql_injection"],
            containers=[],
        )

        builder.register_template(template)

        found = builder.get_template_for_type("SQLi")
        assert found == template

        found = builder.get_template_for_type("sql")
        assert found == template

    def test_list_templates(self):
        """Test listing available templates."""
        builder = EnvironmentBuilder()

        template1 = EnvironmentTemplate(
            name="sqli",
            description="SQL Injection",
            vulnerability_types=["sqli"],
            containers=[],
        )

        template2 = EnvironmentTemplate(
            name="xss",
            description="XSS",
            vulnerability_types=["xss"],
            containers=[],
        )

        builder.register_template(template1)
        builder.register_template(template2)

        templates = builder.list_templates()

        assert len(templates) == 2
        assert "sqli" in templates
        assert "xss" in templates


class TestEnvironmentTemplates:
    """Test pre-built templates."""

    def test_sqli_template(self):
        """Test SQL injection template."""
        from src.agents.environment_builder.templates.sqli_template import get_template

        template = get_template()

        assert template.name == "sqli"
        assert "sqli" in template.vulnerability_types
        assert len(template.containers) == 2
        assert len(template.networks) == 1

        # Check MySQL container
        mysql = next((c for c in template.containers if c.name == "mysql"), None)
        assert mysql is not None
        assert mysql.image == "mysql:8.0"
        assert "MYSQL_DATABASE" in mysql.environment

        # Check webapp container
        webapp = next((c for c in template.containers if c.name == "webapp"), None)
        assert webapp is not None
        assert len(webapp.depends_on) > 0

    def test_xss_template(self):
        """Test XSS template."""
        from src.agents.environment_builder.templates.xss_template import get_template

        template = get_template()

        assert template.name == "xss"
        assert "xss" in template.vulnerability_types
        assert len(template.containers) == 1

    def test_rce_template(self):
        """Test RCE template."""
        from src.agents.environment_builder.templates.rce_template import get_template

        template = get_template()

        assert template.name == "rce"
        assert "rce" in template.vulnerability_types
        # RCE template should have isolated network
        assert template.networks[0].internal is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
