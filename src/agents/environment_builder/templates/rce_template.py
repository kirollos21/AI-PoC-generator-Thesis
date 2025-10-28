"""
RCE environment template.

Creates a vulnerable application for testing Remote Code Execution exploits.
"""

from src.agents.environment_builder.models import (
    ContainerConfig,
    EnvironmentTemplate,
    NetworkConfig,
    PortMapping,
)


def get_template() -> EnvironmentTemplate:
    """Get RCE environment template."""

    network = NetworkConfig(
        name="rce_net",
        driver="bridge",
        internal=True,  # Isolated for security
    )

    app_container = ContainerConfig(
        name="app",
        image="python:3.11-slim",
        command=["python", "-m", "http.server", "8000"],
        ports=[PortMapping(container_port=8000, host_port=8080)],
        networks=["rce_net"],
        mem_limit="256m",
    )

    template = EnvironmentTemplate(
        name="rce",
        description="RCE vulnerable environment",
        vulnerability_types=["rce", "remote_code_execution", "command_injection"],
        containers=[app_container],
        networks=[network],
        metadata={
            "default_target": "http://app:8000/",
            "execution_context": "python",
        },
    )

    return template
