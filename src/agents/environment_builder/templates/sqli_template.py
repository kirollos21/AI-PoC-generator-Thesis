"""
SQL Injection environment template.

Creates a vulnerable web application with MySQL database for testing
SQL injection exploits.
"""

from src.agents.environment_builder.models import (
    ContainerConfig,
    EnvironmentTemplate,
    HealthCheck,
    HealthCheckType,
    NetworkConfig,
    PortMapping,
    VolumeMount,
    VolumeType,
)


def get_template() -> EnvironmentTemplate:
    """Get SQL injection environment template."""

    # Network configuration
    network = NetworkConfig(
        name="sqli_net",
        driver="bridge",
        internal=False,
        ipam={
            "config": [{"subnet": "172.20.0.0/16", "gateway": "172.20.0.1"}]
        },
    )

    # MySQL database container
    mysql_container = ContainerConfig(
        name="mysql",
        image="mysql:8.0",
        environment={
            "MYSQL_ROOT_PASSWORD": "rootpass",
            "MYSQL_DATABASE": "webapp",
            "MYSQL_USER": "webapp",
            "MYSQL_PASSWORD": "insecure123",
        },
        ports=[
            PortMapping(container_port=3306, host_port=None),
        ],
        networks=["sqli_net"],
        healthcheck=HealthCheck(
            type=HealthCheckType.EXEC,
            command=["mysqladmin", "ping", "-h", "localhost"],
            interval=5,
            timeout=5,
            retries=10,
        ),
        mem_limit="256m",
    )

    # Web application container (vulnerable to SQLi)
    webapp_container = ContainerConfig(
        name="webapp",
        image="python:3.11-slim",
        command=[
            "bash",
            "-c",
            """
            pip install flask mysql-connector-python &&
            python /app/app.py
            """,
        ],
        environment={
            "DB_HOST": "mysql",
            "DB_USER": "webapp",
            "DB_PASS": "insecure123",
            "DB_NAME": "webapp",
            "FLASK_APP": "app.py",
        },
        ports=[
            PortMapping(container_port=5000, host_port=8080),
        ],
        volumes=[
            VolumeMount(
                source="/tmp/webapp",  # Would contain vulnerable app code
                target="/app",
                type=VolumeType.BIND,
                read_only=True,
            ),
        ],
        networks=["sqli_net"],
        depends_on=["mysql"],
        mem_limit="256m",
    )

    template = EnvironmentTemplate(
        name="sqli",
        description="SQL Injection vulnerable environment with MySQL",
        vulnerability_types=["sqli", "sql_injection", "sql"],
        containers=[mysql_container, webapp_container],
        networks=[network],
        volumes=[],
        metadata={
            "default_target": "http://webapp:5000/login",
            "database_type": "mysql",
            "web_framework": "flask",
        },
    )

    return template
