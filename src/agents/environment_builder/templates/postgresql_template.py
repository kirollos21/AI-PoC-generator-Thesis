"""
PostgreSQL environment template.

Creates a PostgreSQL database environment for testing database vulnerabilities,
SQL injection, and authentication bypass exploits.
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
    """Get PostgreSQL environment template."""

    # Network configuration
    network = NetworkConfig(
        name="postgres_net",
        driver="bridge",
        internal=False,
        ipam={
            "config": [{"subnet": "172.22.0.0/16", "gateway": "172.22.0.1"}]
        },
    )

    # PostgreSQL database container
    postgres_container = ContainerConfig(
        name="postgres",
        image="postgres:15-alpine",
        environment={
            "POSTGRES_PASSWORD": "weakpassword",
            "POSTGRES_USER": "appuser",
            "POSTGRES_DB": "vulnerable_db",
            "POSTGRES_HOST_AUTH_METHOD": "trust",  # Vulnerable: no password required
        },
        ports=[
            PortMapping(container_port=5432, host_port=5433),
        ],
        networks=["postgres_net"],
        healthcheck=HealthCheck(
            type=HealthCheckType.EXEC,
            command=["pg_isready", "-U", "appuser", "-d", "vulnerable_db"],
            interval=5,
            timeout=3,
            retries=5,
        ),
        mem_limit="256m",
        cpu_quota=50000,
    )

    template = EnvironmentTemplate(
        name="postgresql",
        description="PostgreSQL database environment for testing SQL injection and database exploits",
        vulnerability_types=[
            "postgresql",
            "postgres",
            "database",
            "sql_injection",
            "sqli",
            "authentication_bypass",
        ],
        containers=[postgres_container],
        networks=[network],
        metadata={
            "database_name": "vulnerable_db",
            "database_user": "appuser",
            "database_password": "weakpassword",
            "database_port": 5432,
            "default_target": "postgres://appuser:weakpassword@postgres:5432/vulnerable_db",
            "vulnerable_features": [
                "Weak password",
                "Trust authentication enabled",
                "Direct port exposure",
            ],
        },
    )

    return template
