"""
XSS environment template.

Creates a vulnerable web application for testing XSS exploits.
"""

from src.agents.environment_builder.models import (
    ContainerConfig,
    EnvironmentTemplate,
    NetworkConfig,
    PortMapping,
)


def get_template() -> EnvironmentTemplate:
    """Get XSS environment template."""

    network = NetworkConfig(
        name="xss_net",
        driver="bridge",
        internal=False,
    )

    webapp_container = ContainerConfig(
        name="webapp",
        image="nginx:alpine",
        ports=[PortMapping(container_port=80, host_port=8080)],
        networks=["xss_net"],
        mem_limit="128m",
    )

    template = EnvironmentTemplate(
        name="xss",
        description="XSS vulnerable environment",
        vulnerability_types=["xss", "cross_site_scripting"],
        containers=[webapp_container],
        networks=[network],
        metadata={
            "default_target": "http://webapp:80/comment",
            "web_server": "nginx",
        },
    )

    return template
