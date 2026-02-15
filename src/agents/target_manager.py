"""
Vulnerable Target Manager

Manages deployment and lifecycle of vulnerable target applications
for exploit validation across different CVE types.
"""

import asyncio
import time
from pathlib import Path
from typing import Optional, Dict, Any
import docker
import structlog

logger = structlog.get_logger()


class TargetManager:
    """
    Manages vulnerable target applications for exploit validation.

    Handles:
    - Dynamic deployment of vulnerable targets
    - Target health checking
    - Network configuration
    - Cleanup and lifecycle management
    """

    # Target configurations per vulnerability type
    TARGET_CONFIGS = {
        "path_traversal": {
            "name": "rails-vuln-target",  # Alias name for network
            "build_path": "vulhub/rails/CVE-2019-5418",
            "compose_service": "web",  # Service name in docker-compose
            "port": 3000,
            "target_url": "http://rails-vuln-target:3000",
            "health_check": "/robots",
            "startup_time": 15,
        },
        "sqli": {
            "name": "dvwa",
            "image": "vulnerables/web-dvwa:latest",
            "port": 80,
            "target_url": "http://dvwa:80",
            "health_check": "/",
            "startup_time": 10,
        },
        "xss": {
            "name": "dvwa",
            "image": "vulnerables/web-dvwa:latest",
            "port": 80,
            "target_url": "http://dvwa:80",
            "health_check": "/",
            "startup_time": 10,
        },
        "rce": {
            "name": "vuln-rce",
            "image": "hmlio/vaas-cve-2014-6271:latest",
            "port": 8080,
            "target_url": "http://vuln-rce:8080",
            "health_check": "/",
            "startup_time": 8,
        },
        "ssrf": {
            "name": "ssrf-target",
            "image": "ubuntu:20.04",
            "command": "bash -c 'apt-get update && apt-get install -y python3 python3-pip && python3 -m http.server 8080'",
            "port": 8080,
            "target_url": "http://ssrf-target:8080",
            "health_check": "/",
            "startup_time": 20,
        },
        "default": {
            "name": "generic-target",
            "image": "python:3.11-slim",  # Use Python image for default
            "command": "sleep infinity",
            "port": None,
            "target_url": None,
            "startup_time": 3,
        }
    }

    def __init__(self, network_name: str = "poc-validation-network"):
        """Initialize target manager."""
        self.docker_client = docker.from_env()
        self.network_name = network_name
        self.deployed_targets = {}
        self.logger = logger.bind(component="target_manager")

    def _normalize_vuln_type(self, vuln_type: str) -> str:
        """
        Normalize vulnerability type to match config keys.

        Handles variations like:
        - "Path Traversal / Arbitrary File Read" -> "path_traversal"
        - "SQL Injection" -> "sqli"
        - "Cross-Site Scripting (XSS)" -> "xss"
        """
        vuln_lower = vuln_type.lower().strip()

        # Direct mappings
        if "path" in vuln_lower and "travers" in vuln_lower:
            return "path_traversal"
        elif "sql" in vuln_lower and "inject" in vuln_lower:
            return "sqli"
        elif "xss" in vuln_lower or "cross-site script" in vuln_lower:
            return "xss"
        elif "command" in vuln_lower and "inject" in vuln_lower:
            return "rce"
        elif "rce" in vuln_lower or "remote code" in vuln_lower:
            return "rce"
        elif "ssrf" in vuln_lower or "server-side request" in vuln_lower:
            return "ssrf"
        elif "deserial" in vuln_lower:
            return "deserialization"

        # Fallback: check if it matches a key directly
        for key in self.TARGET_CONFIGS.keys():
            if key in vuln_lower or vuln_lower in key:
                return key

        return "default"

    async def ensure_network(self) -> str:
        """Ensure validation network exists."""
        try:
            network = self.docker_client.networks.get(self.network_name)
            self.logger.debug("network_exists", network=self.network_name)
            return network.name
        except docker.errors.NotFound:
            self.logger.info("creating_network", network=self.network_name)
            network = self.docker_client.networks.create(
                self.network_name,
                driver="bridge",
                check_duplicate=True,
            )
            return network.name

    async def deploy_target(
        self,
        vuln_type: str,
        cve_id: str = None,
        force_redeploy: bool = False,
    ) -> Dict[str, Any]:
        """
        Deploy a vulnerable target for the given vulnerability type.

        Args:
            vuln_type: Vulnerability type (sqli, xss, rce, path_traversal, etc.)
            cve_id: Optional CVE ID for CVE-specific targets
            force_redeploy: Force redeployment even if target exists

        Returns:
            Target info dict with container, URL, etc.
        """
        # Normalize vulnerability type
        vuln_type_normalized = self._normalize_vuln_type(vuln_type)
        self.logger.debug("normalized_vuln_type", original=vuln_type, normalized=vuln_type_normalized)

        config = self.TARGET_CONFIGS.get(vuln_type_normalized, self.TARGET_CONFIGS["default"])

        target_name = config["name"]

        # Check if target already deployed
        if target_name in self.deployed_targets and not force_redeploy:
            target_info = self.deployed_targets[target_name]
            if await self._check_target_health(target_info):
                self.logger.info("target_already_deployed", target=target_name)
                return target_info

        # Ensure network exists
        await self.ensure_network()

        # Deploy target
        self.logger.info(
            "deploying_target",
            vuln_type=vuln_type,
            target=target_name,
            cve_id=cve_id,
        )

        try:
            # Stop existing container if any
            try:
                existing = self.docker_client.containers.get(target_name)
                existing.stop(timeout=5)
                existing.remove()
                self.logger.debug("removed_existing_container", target=target_name)
            except docker.errors.NotFound:
                pass

            # Build or pull image
            container = None
            if "build_path" in config:
                # Build from Dockerfile
                container = await self._build_and_run(config, target_name)
            elif "image" in config:
                # Pull and run image
                container = await self._pull_and_run(config, target_name)
            else:
                raise ValueError(f"No image or build_path in config for {vuln_type}")

            # Wait for startup
            startup_time = config.get("startup_time", 10)
            self.logger.info("waiting_for_startup", target=target_name, seconds=startup_time)
            await asyncio.sleep(startup_time)

            # Store target info
            target_info = {
                "container": container,
                "container_id": container.id,
                "container_name": target_name,
                "target_url": config.get("target_url"),
                "port": config.get("port"),
                "vuln_type": vuln_type,
                "network": self.network_name,
            }

            self.deployed_targets[target_name] = target_info

            self.logger.info(
                "target_deployed",
                target=target_name,
                url=target_info["target_url"],
            )

            return target_info

        except Exception as e:
            self.logger.error("target_deployment_failed", error=str(e), target=target_name)
            raise

    async def _build_and_run(self, config: dict, target_name: str):
        """Build image from Dockerfile and run container."""
        build_path = Path(config["build_path"])

        if not build_path.exists():
            raise FileNotFoundError(f"Build path not found: {build_path}")

        self.logger.info("building_image", path=str(build_path), target=target_name)

        # Build image using docker compose (v2 syntax)
        import subprocess
        result = subprocess.run(
            ["docker", "compose", "build"],
            cwd=str(build_path),
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            self.logger.error("build_failed", error=result.stderr)
            raise RuntimeError(f"Docker build failed: {result.stderr}")

        # Get image name from docker-compose.yml
        # For now, use the target name as image tag
        image_tag = f"{build_path.name}:latest"

        # Run container
        container_params = {
            "image": image_tag,
            "name": target_name,
            "network": self.network_name,
            "detach": True,
            "labels": {
                "poc-generator.target": target_name,
                "poc-generator.type": "vulnerable-target",
            },
        }

        if config.get("command"):
            container_params["command"] = config["command"]

        # Use docker compose up instead
        result = subprocess.run(
            ["docker", "compose", "up", "-d"],
            cwd=str(build_path),
            capture_output=True,
            text=True,
        )

        if result.returncode != 0:
            raise RuntimeError(f"Docker compose up failed: {result.stderr}")

        # Wait a moment for container to be created
        await asyncio.sleep(2)

        # Connect to validation network
        # Container might have different name from compose (e.g., cve-2019-5418-web-1)
        container = None
        try:
            container = self.docker_client.containers.get(target_name)
        except:
            # Try finding by label or name pattern
            containers = self.docker_client.containers.list()
            for c in containers:
                # Match against various name patterns
                if (build_path.name.lower() in c.name.lower() or
                    target_name in c.name or
                    "web" in c.name.lower() and build_path.name.lower() in c.name.lower()):
                    container = c
                    self.logger.debug("found_container_by_pattern", pattern=build_path.name, actual_name=c.name)
                    break

        if not container:
            # List containers for debugging
            container_names = [c.name for c in self.docker_client.containers.list()]
            self.logger.error("could_not_find_container", target=target_name, available=container_names)
            raise RuntimeError(f"Could not find container for {target_name}. Available: {container_names}")

        # Connect to our validation network with alias
        try:
            network = self.docker_client.networks.get(self.network_name)
            network.connect(container, aliases=[target_name, config.get("name", target_name)])
            self.logger.info("container_connected_to_network", container=container.name, alias=target_name)
        except docker.errors.APIError as e:
            if "already exists" in str(e).lower():
                self.logger.debug("container_already_on_network")
            else:
                self.logger.warning("network_connection_failed", error=str(e))

        return container

    async def _pull_and_run(self, config: dict, target_name: str):
        """Pull image and run container."""
        image = config["image"]

        # Pull image if not exists
        try:
            self.docker_client.images.get(image)
            self.logger.debug("image_exists", image=image)
        except docker.errors.ImageNotFound:
            self.logger.info("pulling_image", image=image)
            self.docker_client.images.pull(image)

        # Run container
        container_params = {
            "image": image,
            "name": target_name,
            "network": self.network_name,
            "detach": True,
            "labels": {
                "poc-generator.target": target_name,
                "poc-generator.type": "vulnerable-target",
            },
        }

        if config.get("command"):
            container_params["command"] = config["command"]

        container = self.docker_client.containers.run(**container_params)

        return container

    async def _check_target_health(self, target_info: dict) -> bool:
        """Check if target is healthy and running."""
        try:
            container = target_info["container"]
            container.reload()
            return container.status == "running"
        except Exception as e:
            self.logger.warning("health_check_failed", error=str(e))
            return False

    async def get_target_url(self, vuln_type: str) -> Optional[str]:
        """Get target URL for vulnerability type."""
        vuln_type_key = vuln_type.lower()
        config = self.TARGET_CONFIGS.get(vuln_type_key, self.TARGET_CONFIGS["default"])
        return config.get("target_url")

    async def cleanup_target(self, target_name: str):
        """Cleanup a specific target."""
        try:
            if target_name in self.deployed_targets:
                target_info = self.deployed_targets[target_name]
                container = target_info["container"]
                container.stop(timeout=5)
                container.remove()
                del self.deployed_targets[target_name]
                self.logger.info("target_cleaned_up", target=target_name)
        except Exception as e:
            self.logger.warning("cleanup_failed", target=target_name, error=str(e))

    async def cleanup_all(self):
        """Cleanup all deployed targets."""
        self.logger.info("cleaning_up_all_targets", count=len(self.deployed_targets))
        for target_name in list(self.deployed_targets.keys()):
            await self.cleanup_target(target_name)
