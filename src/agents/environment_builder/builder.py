"""
Environment Builder for creating complex vulnerable environments.

Orchestrates Docker containers, networks, and volumes to create
realistic attack surfaces for exploit validation.
"""

import asyncio
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import docker
import structlog
import yaml

from src.agents.environment_builder.models import (
    Environment,
    EnvironmentTemplate,
    HealthCheck,
    HealthCheckType,
)
from src.utils.exceptions import EnvironmentBuilderException

logger = structlog.get_logger()


class EnvironmentBuilder:
    """
    Environment builder for creating complex vulnerable environments.

    Features:
    - Template-based environment creation
    - Multi-container orchestration
    - Network isolation
    - Volume management
    - Health checking
    - Automatic cleanup
    """

    def __init__(self):
        """Initialize environment builder."""
        self.docker_client = None
        self.templates: dict[str, EnvironmentTemplate] = {}
        self.active_environments: dict[str, Environment] = {}

        self.logger = logger.bind(component="environment_builder")

    async def initialize(self) -> None:
        """Initialize Docker client and load templates."""
        try:
            self.docker_client = docker.from_env()
            self.docker_client.ping()
            self.logger.info("docker_client_initialized")

            # Load templates
            await self._load_templates()

        except Exception as e:
            self.logger.error("initialization_failed", error=str(e))
            raise EnvironmentBuilderException(f"Failed to initialize: {e}")

    async def _load_templates(self) -> None:
        """Load environment templates."""
        # Templates will be loaded from template directory
        # For now, we'll register them programmatically
        self.logger.info("loading_templates")

        # Import and register templates
        try:
            from src.agents.environment_builder.templates import (
                sqli_template,
                xss_template,
                rce_template,
                postgresql_template,
                redis_template,
            )

            self.register_template(sqli_template.get_template())
            self.register_template(xss_template.get_template())
            self.register_template(rce_template.get_template())
            self.register_template(postgresql_template.get_template())
            self.register_template(redis_template.get_template())

            self.logger.info("templates_loaded", count=len(self.templates))

        except ImportError as e:
            self.logger.warning("template_import_failed", error=str(e))

    def register_template(self, template: EnvironmentTemplate) -> None:
        """Register an environment template."""
        self.templates[template.name] = template
        self.logger.debug("template_registered", name=template.name)

    def get_template(self, name: str) -> Optional[EnvironmentTemplate]:
        """Get template by name."""
        return self.templates.get(name)

    def get_template_for_type(self, vuln_type: str) -> Optional[EnvironmentTemplate]:
        """Get template for vulnerability type."""
        vuln_type_lower = vuln_type.lower()

        for template in self.templates.values():
            for template_type in template.vulnerability_types:
                if template_type.lower() in vuln_type_lower:
                    return template

        return None

    def list_templates(self) -> list[str]:
        """List available template names."""
        return list(self.templates.keys())

    async def create_environment(
        self,
        template: EnvironmentTemplate,
        cve_id: str,
        custom_config: Optional[dict[str, Any]] = None,
    ) -> Environment:
        """
        Create environment from template.

        Args:
            template: Environment template
            cve_id: CVE ID for labeling
            custom_config: Custom configuration overrides

        Returns:
            Running environment instance
        """
        environment_id = str(uuid.uuid4())[:8]

        self.logger.info(
            "creating_environment",
            environment_id=environment_id,
            template=template.name,
            cve_id=cve_id,
        )

        try:
            # Create environment instance
            env = Environment(
                environment_id=environment_id,
                template=template,
                cve_id=cve_id,
                created_at=datetime.now(timezone.utc).isoformat(),
            )

            # Apply custom config
            if custom_config:
                env.metadata.update(custom_config)

            # Create networks
            await self._create_networks(env)

            # Create volumes
            await self._create_volumes(env)

            # Create containers
            await self._create_containers(env)

            # Store active environment
            self.active_environments[environment_id] = env

            self.logger.info(
                "environment_created",
                environment_id=environment_id,
                containers=len(env.containers),
            )

            return env

        except Exception as e:
            self.logger.error(
                "environment_creation_failed",
                error=str(e),
                environment_id=environment_id,
            )
            # Cleanup partial environment
            await self.cleanup_environment(environment_id)
            raise EnvironmentBuilderException(f"Failed to create environment: {e}")

    async def _create_networks(self, env: Environment) -> None:
        """Create networks for environment."""
        for network_config in env.template.networks:
            try:
                # Create network
                ipam_config = None
                if network_config.ipam:
                    ipam_config = docker.types.IPAMConfig(
                        pool_configs=[docker.types.IPAMPool(**network_config.ipam)]
                    )

                network = self.docker_client.networks.create(
                    name=f"{env.environment_id}_{network_config.name}",
                    driver=network_config.driver,
                    internal=network_config.internal,
                    ipam=ipam_config,
                    labels={
                        "poc-generator.environment": env.environment_id,
                        "poc-generator.cve": env.cve_id,
                        "poc-generator.network": network_config.name,
                    },
                )

                env.networks[network_config.name] = network

                self.logger.debug(
                    "network_created",
                    network=network_config.name,
                    id=network.short_id,
                )

            except Exception as e:
                self.logger.error(
                    "network_creation_failed",
                    network=network_config.name,
                    error=str(e),
                )
                raise

    async def _create_volumes(self, env: Environment) -> None:
        """Create volumes for environment."""
        for volume_config in env.template.volumes:
            try:
                volume = self.docker_client.volumes.create(
                    name=f"{env.environment_id}_{volume_config.name}",
                    driver=volume_config.driver,
                    driver_opts=volume_config.driver_opts,
                    labels={
                        "poc-generator.environment": env.environment_id,
                        "poc-generator.cve": env.cve_id,
                        "poc-generator.volume": volume_config.name,
                    },
                )

                env.volumes[volume_config.name] = volume

                self.logger.debug("volume_created", volume=volume_config.name)

            except Exception as e:
                self.logger.error(
                    "volume_creation_failed",
                    volume=volume_config.name,
                    error=str(e),
                )
                raise

    async def _create_containers(self, env: Environment) -> None:
        """Create containers for environment."""
        for container_config in env.template.containers:
            try:
                # Prepare network connections
                networks = []
                for network_name in container_config.networks:
                    if network_name in env.networks:
                        networks.append(f"{env.environment_id}_{network_name}")

                # Prepare volumes
                volumes = {}
                for volume_mount in container_config.volumes:
                    source = volume_mount.source
                    if volume_mount.source and not volume_mount.source.startswith("/"):
                        # Named volume
                        source = f"{env.environment_id}_{volume_mount.source}"
                    volumes[source] = {
                        "bind": volume_mount.target,
                        "mode": "ro" if volume_mount.read_only else "rw",
                    }

                # Prepare ports
                ports = {}
                for port_mapping in container_config.ports:
                    container_port = f"{port_mapping.container_port}/{port_mapping.protocol}"
                    if port_mapping.host_port:
                        ports[container_port] = port_mapping.host_port

                # Create container
                container = self.docker_client.containers.create(
                    image=container_config.image,
                    name=f"{env.environment_id}_{container_config.name}",
                    command=container_config.command,
                    environment=container_config.environment,
                    volumes=volumes,
                    ports=ports,
                    network=networks[0] if networks else None,
                    mem_limit=container_config.mem_limit,
                    cpu_quota=container_config.cpu_quota,
                    labels={
                        "poc-generator.environment": env.environment_id,
                        "poc-generator.cve": env.cve_id,
                        "poc-generator.container": container_config.name,
                        **container_config.labels,
                    },
                    detach=True,
                )

                # Connect to additional networks
                for network_name in networks[1:]:
                    network = self.docker_client.networks.get(network_name)
                    network.connect(container)

                # Start container
                container.start()

                env.containers[container_config.name] = container

                self.logger.debug(
                    "container_created",
                    container=container_config.name,
                    id=container.short_id,
                )

            except Exception as e:
                self.logger.error(
                    "container_creation_failed",
                    container=container_config.name,
                    error=str(e),
                )
                raise

    async def wait_until_ready(
        self,
        environment_id: str,
        timeout: int = 120,
    ) -> bool:
        """
        Wait until environment is ready.

        Args:
            environment_id: Environment ID
            timeout: Timeout in seconds

        Returns:
            True if ready, False if timeout
        """
        env = self.active_environments.get(environment_id)
        if not env:
            raise EnvironmentBuilderException(f"Environment {environment_id} not found")

        self.logger.info("waiting_for_environment", environment_id=environment_id)

        start_time = time.time()

        # Check health of all containers
        while time.time() - start_time < timeout:
            all_healthy = True

            for container_name, container in env.containers.items():
                # Refresh container state
                container.reload()

                if container.status != "running":
                    all_healthy = False
                    break

                # Check container health if configured
                health = container.attrs.get("State", {}).get("Health", {})
                if health and health.get("Status") != "healthy":
                    all_healthy = False
                    break

            if all_healthy:
                env.is_ready = True
                self.logger.info(
                    "environment_ready",
                    environment_id=environment_id,
                    elapsed=time.time() - start_time,
                )
                return True

            await asyncio.sleep(2)

        self.logger.warning(
            "environment_ready_timeout",
            environment_id=environment_id,
            timeout=timeout,
        )
        return False

    def get_connection_info(self, environment_id: str) -> dict[str, Any]:
        """Get connection information for environment."""
        env = self.active_environments.get(environment_id)
        if not env:
            raise EnvironmentBuilderException(f"Environment {environment_id} not found")

        connection_info = {}

        for container_name, container in env.containers.items():
            container.reload()

            # Get IP addresses from networks
            networks = container.attrs.get("NetworkSettings", {}).get("Networks", {})
            ips = {net_name: net_info.get("IPAddress") for net_name, net_info in networks.items()}

            # Get ports
            ports = container.attrs.get("NetworkSettings", {}).get("Ports", {})

            connection_info[container_name] = {
                "container_id": container.short_id,
                "ip_addresses": ips,
                "ports": ports,
                "status": container.status,
            }

        return connection_info

    async def cleanup_environment(self, environment_id: str) -> None:
        """Cleanup environment and all resources."""
        env = self.active_environments.get(environment_id)
        if not env:
            self.logger.warning(
                "environment_not_found_for_cleanup",
                environment_id=environment_id,
            )
            return

        self.logger.info("cleaning_up_environment", environment_id=environment_id)

        # Stop and remove containers
        for container_name, container in env.containers.items():
            try:
                container.stop(timeout=5)
                container.remove()
                self.logger.debug("container_removed", container=container_name)
            except Exception as e:
                self.logger.warning(
                    "container_cleanup_failed",
                    container=container_name,
                    error=str(e),
                )

        # Remove networks
        for network_name, network in env.networks.items():
            try:
                network.remove()
                self.logger.debug("network_removed", network=network_name)
            except Exception as e:
                self.logger.warning(
                    "network_cleanup_failed",
                    network=network_name,
                    error=str(e),
                )

        # Remove volumes
        for volume_name, volume in env.volumes.items():
            try:
                volume.remove()
                self.logger.debug("volume_removed", volume=volume_name)
            except Exception as e:
                self.logger.warning(
                    "volume_cleanup_failed",
                    volume=volume_name,
                    error=str(e),
                )

        # Remove from active environments
        del self.active_environments[environment_id]

        self.logger.info("environment_cleaned_up", environment_id=environment_id)

    async def cleanup_all(self) -> None:
        """Cleanup all active environments."""
        environment_ids = list(self.active_environments.keys())

        for environment_id in environment_ids:
            await self.cleanup_environment(environment_id)

        self.logger.info("all_environments_cleaned_up", count=len(environment_ids))
