"""
Redis environment template.

Creates a Redis cache environment for testing NoSQL injection,
cache poisoning, and unauthorized access vulnerabilities.
"""

from src.agents.environment_builder.models import (
    ContainerConfig,
    EnvironmentTemplate,
    HealthCheck,
    HealthCheckType,
    NetworkConfig,
    PortMapping,
)


def get_template() -> EnvironmentTemplate:
    """Get Redis environment template."""

    # Network configuration
    network = NetworkConfig(
        name="redis_net",
        driver="bridge",
        internal=False,
        ipam={
            "config": [{"subnet": "172.23.0.0/16", "gateway": "172.23.0.1"}]
        },
    )

    # Redis container (no authentication - vulnerable!)
    redis_container = ContainerConfig(
        name="redis",
        image="redis:7-alpine",
        command=["redis-server", "--protected-mode", "no"],  # Vulnerable: no protection
        ports=[
            PortMapping(container_port=6379, host_port=6380),
        ],
        networks=["redis_net"],
        healthcheck=HealthCheck(
            type=HealthCheckType.EXEC,
            command=["redis-cli", "ping"],
            interval=5,
            timeout=3,
            retries=5,
        ),
        mem_limit="128m",
        cpu_quota=25000,
    )

    template = EnvironmentTemplate(
        name="redis",
        description="Redis cache environment for testing NoSQL injection and unauthorized access",
        vulnerability_types=[
            "redis",
            "nosql",
            "nosql_injection",
            "cache_poisoning",
            "unauthorized_access",
        ],
        containers=[redis_container],
        networks=[network],
        metadata={
            "redis_port": 6379,
            "default_target": "redis://redis:6379",
            "vulnerable_features": [
                "No authentication required",
                "Protected mode disabled",
                "Direct network exposure",
                "No ACL configured",
            ],
            "test_commands": [
                "redis-cli PING",
                "redis-cli SET test 'vulnerable'",
                "redis-cli GET test",
                "redis-cli CONFIG GET dir",  # Information disclosure
            ],
        },
    )

    return template
