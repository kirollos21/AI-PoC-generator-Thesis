"""
Data models for environment builder.

Defines structures for environment templates, containers, networks,
volumes, and health checks.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class HealthCheckType(str, Enum):
    """Health check types."""

    HTTP = "http"
    TCP = "tcp"
    EXEC = "exec"
    CONTAINER = "container"


class VolumeType(str, Enum):
    """Volume types."""

    BIND = "bind"
    VOLUME = "volume"
    TMPFS = "tmpfs"


@dataclass
class PortMapping:
    """Port mapping configuration."""

    container_port: int
    host_port: Optional[int] = None
    protocol: str = "tcp"

    def to_docker_format(self) -> str:
        """Convert to Docker format (host:container/protocol)."""
        if self.host_port:
            return f"{self.host_port}:{self.container_port}/{self.protocol}"
        return f"{self.container_port}/{self.protocol}"


@dataclass
class VolumeMount:
    """Volume mount configuration."""

    target: str
    source: Optional[str] = None
    type: VolumeType = VolumeType.VOLUME
    read_only: bool = False

    def to_docker_format(self) -> dict[str, Any]:
        """Convert to Docker API format."""
        mount = {
            "Target": self.target,
            "Type": self.type.value,
            "ReadOnly": self.read_only,
        }
        if self.source:
            mount["Source"] = self.source
        return mount


@dataclass
class HealthCheck:
    """Health check configuration."""

    type: HealthCheckType
    interval: int = 5  # seconds
    timeout: int = 5  # seconds
    retries: int = 10
    start_period: int = 5  # seconds

    # HTTP specific
    endpoint: Optional[str] = None
    expected_status: Optional[int] = None

    # TCP specific
    host: Optional[str] = None
    port: Optional[int] = None

    # Exec specific
    command: Optional[list[str]] = None
    expected_output: Optional[str] = None

    # Container specific
    container_name: Optional[str] = None
    expected_status: str = "running"


@dataclass
class ContainerConfig:
    """Container configuration."""

    name: str
    image: str
    ports: list[PortMapping] = field(default_factory=list)
    environment: dict[str, str] = field(default_factory=dict)
    volumes: list[VolumeMount] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    healthcheck: Optional[HealthCheck] = None
    command: Optional[str | list[str]] = None
    entrypoint: Optional[str | list[str]] = None
    working_dir: Optional[str] = None
    user: Optional[str] = None
    mem_limit: str = "512m"
    cpu_quota: int = 50000  # 50% of one core
    labels: dict[str, str] = field(default_factory=dict)

    def to_docker_compose(self) -> dict[str, Any]:
        """Convert to docker-compose format."""
        config = {
            "image": self.image,
            "container_name": self.name,
        }

        if self.ports:
            config["ports"] = [p.to_docker_format() for p in self.ports]

        if self.environment:
            config["environment"] = self.environment

        if self.volumes:
            config["volumes"] = [
                f"{v.source}:{v.target}{':ro' if v.read_only else ''}"
                if v.source
                else f"{v.target}"
                for v in self.volumes
            ]

        if self.networks:
            config["networks"] = self.networks

        if self.depends_on:
            config["depends_on"] = self.depends_on

        if self.command:
            config["command"] = self.command

        if self.entrypoint:
            config["entrypoint"] = self.entrypoint

        if self.working_dir:
            config["working_dir"] = self.working_dir

        if self.user:
            config["user"] = self.user

        if self.mem_limit:
            config["mem_limit"] = self.mem_limit

        if self.labels:
            config["labels"] = self.labels

        # Health check
        if self.healthcheck and self.healthcheck.type == HealthCheckType.EXEC:
            config["healthcheck"] = {
                "test": ["CMD"] + (self.healthcheck.command or []),
                "interval": f"{self.healthcheck.interval}s",
                "timeout": f"{self.healthcheck.timeout}s",
                "retries": self.healthcheck.retries,
                "start_period": f"{self.healthcheck.start_period}s",
            }

        return config


@dataclass
class NetworkConfig:
    """Network configuration."""

    name: str
    driver: str = "bridge"
    internal: bool = False
    ipam: dict[str, Any] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)
    options: dict[str, str] = field(default_factory=dict)

    def to_docker_compose(self) -> dict[str, Any]:
        """Convert to docker-compose format."""
        config = {
            "driver": self.driver,
        }

        if self.internal:
            config["internal"] = True

        if self.ipam:
            config["ipam"] = self.ipam

        if self.labels:
            config["labels"] = self.labels

        if self.options:
            config["driver_opts"] = self.options

        return config


@dataclass
class VolumeConfig:
    """Volume configuration."""

    name: str
    driver: str = "local"
    driver_opts: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)

    def to_docker_compose(self) -> dict[str, Any]:
        """Convert to docker-compose format."""
        config = {}

        if self.driver != "local":
            config["driver"] = self.driver

        if self.driver_opts:
            config["driver_opts"] = self.driver_opts

        if self.labels:
            config["labels"] = self.labels

        return config if config else None


@dataclass
class EnvironmentTemplate:
    """Environment template definition."""

    name: str
    description: str
    vulnerability_types: list[str]
    containers: list[ContainerConfig]
    networks: list[NetworkConfig] = field(default_factory=list)
    volumes: list[VolumeConfig] = field(default_factory=list)
    environment_vars: dict[str, str] = field(default_factory=dict)
    healthchecks: list[HealthCheck] = field(default_factory=list)
    setup_scripts: list[str] = field(default_factory=list)
    cleanup_scripts: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_docker_compose(self) -> dict[str, Any]:
        """Convert entire template to docker-compose format."""
        compose = {
            "version": "3.8",
            "services": {},
        }

        # Add services
        for container in self.containers:
            compose["services"][container.name] = container.to_docker_compose()

        # Add networks
        if self.networks:
            compose["networks"] = {
                network.name: network.to_docker_compose() for network in self.networks
            }

        # Add volumes
        if self.volumes:
            compose["volumes"] = {
                volume.name: volume.to_docker_compose() for volume in self.volumes
            }

        return compose


@dataclass
class Environment:
    """Running environment instance."""

    environment_id: str
    template: EnvironmentTemplate
    cve_id: str
    containers: dict[str, Any] = field(default_factory=dict)
    networks: dict[str, Any] = field(default_factory=dict)
    volumes: dict[str, Any] = field(default_factory=dict)
    connection_info: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    is_ready: bool = False
    created_at: Optional[str] = None
