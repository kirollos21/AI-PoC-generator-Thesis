"""
Validator Agent for exploit validation.

Executes exploits in isolated Docker environments and verifies success.
"""

import asyncio
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

import docker
import structlog

from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability
from src.communication.protocol import (
    ActionType,
    Message,
    RequestMessage,
    ResponseMessage,
)
from src.config.settings import settings
from src.data_ingestion.knowledge_module.repository import ExploitAttemptRepository
from src.data_ingestion.knowledge_module.database import Database
from src.utils.exceptions import ValidationException

logger = structlog.get_logger()


class ValidatorAgent(BaseAgent):
    """
    Validator agent for exploit validation.

    Creates isolated Docker environments and executes exploits
    to verify they work and collect evidence.
    """

    def __init__(
        self,
        agent_id: str = "validator-1",
        database: Optional[Database] = None,
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        """
        Initialize validator agent.

        Args:
            agent_id: Unique agent identifier
            database: Database instance
            redis_client: Shared Redis client instance
            agent_registry: Shared agent registry instance
        """
        super().__init__(
            agent_id=agent_id,
            agent_type="validator",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.settings = settings
        self.docker_client = None  # Initialized on start
        self.database = database or Database()
        self.exploit_repo: Optional[ExploitAttemptRepository] = None

        self.logger = logger.bind(
            component="validator_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return validator capabilities."""
        return [
            AgentCapability(
                action=ActionType.SETUP_ENVIRONMENT.value,
                description="Setup Docker environment for exploit testing",
                parameters={
                    "cve_id": "string (required)",
                    "vuln_type": "string (required)",
                    "image": "string (optional)",
                },
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.VALIDATE_EXPLOIT.value,
                description="Execute and validate exploit in isolated environment",
                parameters={
                    "cve_id": "string (required)",
                    "exploit": "dict (required)",
                    "environment_id": "string (optional)",
                    "workflow_id": "string (optional)",
                },
                timeout=600,
            ),
        ]

    async def start(self) -> None:
        """Start the agent and initialize Docker client."""
        try:
            self.docker_client = docker.from_env()
            self.logger.info("docker_client_initialized")

            # Test Docker connection
            self.docker_client.ping()
            self.logger.info("docker_connection_verified")

        except Exception as e:
            self.logger.error("docker_initialization_failed", error=str(e))
            raise ValidationException(f"Failed to initialize Docker: {e}")

        # Initialize database repository
        await self.database.init_async_db()
        async with self.database.get_async_session() as session:
            self.exploit_repo = ExploitAttemptRepository(session)

        await super().start()

    async def stop(self) -> None:
        """Stop the agent and cleanup."""
        # Cleanup any running containers
        try:
            containers = self.docker_client.containers.list(
                filters={"label": f"poc-generator.agent={self.agent_id}"}
            )
            for container in containers:
                self.logger.info("stopping_container", container_id=container.short_id)
                container.stop(timeout=5)
                container.remove()
        except Exception as e:
            self.logger.error("container_cleanup_failed", error=str(e))

        if self.docker_client:
            self.docker_client.close()

        await self.database.close_async()
        await super().stop()

    async def handle_message(self, message: RequestMessage) -> Optional[ResponseMessage]:
        """Handle incoming validation requests."""
        try:
            if message.action == ActionType.SETUP_ENVIRONMENT:
                return await self._handle_setup_environment(message)
            elif message.action == ActionType.VALIDATE_EXPLOIT:
                return await self._handle_validate_exploit(message)
            else:
                self.logger.warning("unknown_action", action=message.action)
                return message.create_response(
                    self.agent_id,
                    {},
                    error={"message": f"Unknown action: {message.action}"},
                )

        except Exception as e:
            self.logger.error(
                "message_handling_error",
                error=str(e),
                message_id=message.message_id,
            )
            return message.create_response(
                self.agent_id,
                {},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_setup_environment(self, message: RequestMessage) -> ResponseMessage:
        """Handle environment setup request."""
        cve_id = message.payload.get("cve_id")
        vuln_type = message.payload.get("vuln_type", "generic")
        image = message.payload.get("image")

        if not cve_id:
            raise ValidationException("cve_id is required")

        self.logger.info("setting_up_environment", cve_id=cve_id, vuln_type=vuln_type)

        try:
            # Determine appropriate Docker image
            if not image:
                image = self._get_default_image(vuln_type)

            # Pull image if not exists
            try:
                self.docker_client.images.get(image)
            except docker.errors.ImageNotFound:
                self.logger.info("pulling_image", image=image)
                self.docker_client.images.pull(image)

            # Create container
            container = self.docker_client.containers.create(
                image,
                command="sleep infinity",  # Keep alive
                detach=True,
                labels={
                    "poc-generator.agent": self.agent_id,
                    "poc-generator.cve": cve_id,
                },
                network_mode="none",  # Isolated network
                mem_limit="512m",  # Memory limit
                cpu_quota=50000,  # CPU limit (50%)
            )

            container.start()

            self.logger.info(
                "environment_created",
                cve_id=cve_id,
                container_id=container.short_id,
            )

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "environment_id": container.id,
                    "image": image,
                    "status": "ready",
                },
            )

        except Exception as e:
            self.logger.error("environment_setup_failed", error=str(e))
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_validate_exploit(self, message: RequestMessage) -> ResponseMessage:
        """Handle exploit validation request."""
        cve_id = message.payload.get("cve_id")
        exploit = message.payload.get("exploit")
        environment_id = message.payload.get("environment_id")
        workflow_id = message.payload.get("workflow_id")

        if not cve_id or not exploit:
            raise ValidationException("cve_id and exploit are required")

        self.logger.info(
            "validating_exploit",
            cve_id=cve_id,
            workflow_id=workflow_id,
        )

        start_time = time.time()

        try:
            # Create or get container
            if environment_id:
                try:
                    container = self.docker_client.containers.get(environment_id)
                except docker.errors.NotFound:
                    self.logger.warning("container_not_found", environment_id=environment_id)
                    # Create new one
                    container = await self._create_default_container(cve_id)
            else:
                container = await self._create_default_container(cve_id)

            # Execute exploit
            validation_result = await self._execute_exploit(
                container,
                exploit,
                cve_id,
            )

            execution_time = time.time() - start_time

            # Store attempt in database
            if self.exploit_repo:
                async with self.database.get_async_session() as session:
                    self.exploit_repo = ExploitAttemptRepository(session)

                    attempt_data = {
                        "cve_id": cve_id,
                        "exploit_code": exploit.get("code", ""),
                        "exploit_language": exploit.get("language", "unknown"),
                        "exploit_type": exploit.get("type", "unknown"),
                        "container_id": container.short_id,
                        "docker_image": container.image.tags[0] if container.image.tags else "unknown",
                        "validation_status": "success" if validation_result["success"] else "failed",
                        "validation_evidence": validation_result.get("evidence", {}),
                        "validation_logs": validation_result.get("logs", ""),
                        "execution_time_seconds": execution_time,
                        "is_successful": validation_result["success"],
                        "success_indicators": validation_result.get("success_indicators", {}),
                    }

                    await self.exploit_repo.create(attempt_data)
                    await session.commit()

            # Cleanup container
            try:
                container.stop(timeout=5)
                container.remove()
            except Exception as e:
                self.logger.warning("container_cleanup_warning", error=str(e))

            self.logger.info(
                "validation_complete",
                cve_id=cve_id,
                success=validation_result["success"],
                execution_time=execution_time,
            )

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "workflow_id": workflow_id,
                    "validation_result": validation_result,
                    "execution_time": execution_time,
                },
            )

        except Exception as e:
            execution_time = time.time() - start_time
            self.logger.error("validation_failed", error=str(e), cve_id=cve_id)

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "execution_time": execution_time,
                },
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _create_default_container(self, cve_id: str):
        """Create a default validation container."""
        container = self.docker_client.containers.run(
            "python:3.11-slim",  # Default image
            command="sleep infinity",
            detach=True,
            labels={
                "poc-generator.agent": self.agent_id,
                "poc-generator.cve": cve_id,
            },
            network_mode="none",
            mem_limit="512m",
            cpu_quota=50000,
        )

        # Wait for container to be ready
        await asyncio.sleep(1)

        return container

    async def _execute_exploit(
        self,
        container,
        exploit: dict,
        cve_id: str,
    ) -> dict:
        """Execute exploit in container and collect evidence."""
        exploit_code = exploit.get("code", "")
        language = exploit.get("language", "python")

        self.logger.debug("executing_exploit", container_id=container.short_id)

        try:
            # Write exploit to temp file
            with tempfile.NamedTemporaryFile(mode='w', suffix=f'.{language}', delete=False) as f:
                f.write(exploit_code)
                exploit_file = f.name

            # Copy to container
            with open(exploit_file, 'rb') as f:
                container.put_archive("/tmp", f.read())

            # Execute exploit
            if language == "python":
                exec_cmd = "python /tmp/exploit.py"
            elif language == "bash":
                exec_cmd = "bash /tmp/exploit.sh"
            else:
                exec_cmd = f"/tmp/exploit.{language}"

            exec_result = container.exec_run(
                exec_cmd,
                demux=True,
                timeout=self.settings.docker.execution_timeout,
            )

            exit_code = exec_result.exit_code
            stdout = exec_result.output[0].decode() if exec_result.output[0] else ""
            stderr = exec_result.output[1].decode() if exec_result.output[1] else ""

            # Analyze output for success indicators
            success_indicators = self._check_success_indicators(
                stdout,
                stderr,
                exit_code,
            )

            # Collect evidence
            evidence = {
                "exit_code": exit_code,
                "stdout_length": len(stdout),
                "stderr_length": len(stderr),
                "success_keywords_found": success_indicators["keywords_found"],
            }

            self.logger.debug(
                "exploit_executed",
                exit_code=exit_code,
                success=success_indicators["success"],
            )

            return {
                "success": success_indicators["success"],
                "evidence": evidence,
                "success_indicators": success_indicators,
                "logs": f"STDOUT:\n{stdout[:1000]}\n\nSTDERR:\n{stderr[:1000]}",
            }

        except docker.errors.ContainerError as e:
            self.logger.error("container_execution_error", error=str(e))
            return {
                "success": False,
                "evidence": {"error": str(e)},
                "logs": f"Container error: {e}",
            }
        except Exception as e:
            self.logger.error("execution_error", error=str(e))
            return {
                "success": False,
                "evidence": {"error": str(e)},
                "logs": f"Execution error: {e}",
            }

    def _check_success_indicators(
        self,
        stdout: str,
        stderr: str,
        exit_code: int,
    ) -> dict:
        """Check for exploit success indicators."""
        success_keywords = [
            "SUCCESSFUL",
            "SUCCESS",
            "EXPLOITATION SUCCESSFUL",
            "root",
            "uid=0",
            "admin",
        ]

        keywords_found = []
        for keyword in success_keywords:
            if keyword.lower() in stdout.lower() or keyword.lower() in stderr.lower():
                keywords_found.append(keyword)

        # Determine overall success
        success = (
            exit_code == 0 or
            len(keywords_found) > 0 or
            "SUCCESSFUL" in stdout.upper()
        )

        return {
            "success": success,
            "exit_code": exit_code,
            "keywords_found": keywords_found,
            "exit_code_zero": exit_code == 0,
        }

    def _get_default_image(self, vuln_type: str) -> str:
        """Get default Docker image for vulnerability type."""
        vuln_type_lower = vuln_type.lower()

        if "sql" in vuln_type_lower:
            return "mysql:latest"
        elif "web" in vuln_type_lower or "xss" in vuln_type_lower:
            return "nginx:alpine"
        elif "rce" in vuln_type_lower or "command" in vuln_type_lower:
            return "python:3.11-slim"
        else:
            return "ubuntu:latest"
