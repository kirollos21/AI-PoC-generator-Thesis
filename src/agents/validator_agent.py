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

# Import enhanced validator if available
try:
    from src.agents.validator_enhanced import EnhancedValidator
    ENHANCED_VALIDATOR_AVAILABLE = True
except ImportError:
    ENHANCED_VALIDATOR_AVAILABLE = False
    EnhancedValidator = None

# Import LLM validator
try:
    from src.agents.llm_validator import get_llm_validator, LLMValidator
    LLM_VALIDATOR_AVAILABLE = True
except ImportError:
    LLM_VALIDATOR_AVAILABLE = False
    LLMValidator = None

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
        self.validation_settings = settings.validation
        self.docker_client = None  # Initialized on start
        self.database = database or Database()
        self.exploit_repo: Optional[ExploitAttemptRepository] = None
        self.enhanced_validator = None  # Initialized on start if enabled
        self.llm_validator = None  # Initialized on start if enabled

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

        # Initialize enhanced validator if enabled
        if (self.validation_settings.enable_enhanced_monitoring and
            ENHANCED_VALIDATOR_AVAILABLE and
            EnhancedValidator is not None):
            self.enhanced_validator = EnhancedValidator(self)
            self.logger.info("enhanced_validator_initialized")
        elif self.validation_settings.enable_enhanced_monitoring:
            self.logger.warning("enhanced_monitoring_requested_but_unavailable")

        # Initialize LLM validator if available
        if LLM_VALIDATOR_AVAILABLE:
            self.llm_validator = get_llm_validator()
            if self.llm_validator.initialize():
                self.logger.info("llm_validator_initialized")
            else:
                self.logger.warning("llm_validator_initialization_failed")
                self.llm_validator = None
        else:
            self.logger.warning("llm_validator_not_available")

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
        raw_vuln_type = message.payload.get("vuln_type", "default")
        vuln_type = self._normalize_vuln_type(raw_vuln_type)

        if not cve_id or not exploit:
            raise ValidationException("cve_id and exploit are required")

        self.logger.info(
            "validating_exploit",
            cve_id=cve_id,
            workflow_id=workflow_id,
            vuln_type=vuln_type,
            vuln_type_raw=raw_vuln_type,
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
                    container = await self._create_default_container(cve_id, vuln_type)
            else:
                container = await self._create_default_container(cve_id, vuln_type)

            # Execute exploit
            validation_result = await self._execute_exploit(
                container,
                exploit,
                cve_id,
                vuln_type,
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

    async def _create_default_container(self, cve_id: str, vuln_type: str = "default"):
        """Create validation container with configurable network mode."""
        # Always use Python runtime for the exploit-runner container.
        # Vulnerable targets are deployed separately by TargetManager.
        image = "python:3.11-slim"

        # Get network mode from config
        network_mode = self.validation_settings.network_mode

        # Create validation network if using bridge
        network = None
        if network_mode == "bridge":
            network = await self._ensure_validation_network()

        # Build container parameters
        container_params = {
            "image": image,
            "command": "sleep infinity",
            "detach": True,
            "labels": {
                "poc-generator.agent": self.agent_id,
                "poc-generator.cve": cve_id,
            },
            "mem_limit": self.settings.docker.memory_limit,
            "cpu_quota": 50000,
        }

        # Add network configuration
        if network_mode == "bridge" and network:
            container_params["network"] = network
        elif network_mode in ["none", "host"]:
            container_params["network_mode"] = network_mode

        container = self.docker_client.containers.run(**container_params)

        # Wait for container to be ready
        await asyncio.sleep(1)

        self.logger.info(
            "container_created",
            container_id=container.short_id,
            image=image,
            network_mode=network_mode,
            vuln_type=vuln_type,
        )

        return container

    async def _ensure_validation_network(self):
        """Ensure validation network exists."""
        network_name = self.validation_settings.target_network_name

        try:
            network = self.docker_client.networks.get(network_name)
            self.logger.debug("validation_network_exists", network=network_name)
            return network.name
        except docker.errors.NotFound:
            self.logger.info("creating_validation_network", network=network_name)
            network = self.docker_client.networks.create(
                network_name,
                driver="bridge",
                check_duplicate=True,
            )
            return network.name

    async def _execute_exploit(
        self,
        container,
        exploit: dict,
        cve_id: str,
        vuln_type: str = None,
    ) -> dict:
        """Execute exploit with multi-stage validation."""

        # Stage 1: Pre-validation checks
        if self.validation_settings.pre_validation_checks:
            pre_check_result = await self._pre_validation_checks(exploit)
            if not pre_check_result["passed"]:
                self.logger.warning(
                    "pre_validation_failed",
                    errors=pre_check_result.get("errors"),
                )
                return {
                    "success": False,
                    "stage": "pre_validation",
                    "evidence": pre_check_result,
                    "success_indicators": {"errors_found": pre_check_result.get("errors", [])},
                    "logs": f"Pre-validation failed: {pre_check_result.get('errors')}",
                }

        # Stage 2: Execute with enhanced monitoring OR basic
        if (self.enhanced_validator and
            self.validation_settings.enable_enhanced_monitoring and
            hasattr(self.enhanced_validator, 'execute_with_monitoring')):
            self.logger.info("using_enhanced_monitoring")
            result = await self.enhanced_validator.execute_with_monitoring(
                container,
                exploit,
                cve_id,
                monitor_network=self.validation_settings.monitor_network,
                monitor_filesystem=self.validation_settings.monitor_filesystem,
                monitor_processes=self.validation_settings.monitor_processes,
            )
        else:
            self.logger.info("using_basic_execution")
            result = await self._basic_execute_exploit(container, exploit, cve_id, vuln_type)

        # Stage 3: LLM-driven validation analysis
        if self.validation_settings.post_validation_analysis:
            result = await self._llm_validation_analysis(result, exploit, cve_id, vuln_type)

        return result

    async def _basic_execute_exploit(
        self,
        container,
        exploit: dict,
        cve_id: str,
        vuln_type: str = None,
    ) -> dict:
        """Execute exploit in container and collect evidence (basic mode)."""
        exploit_code = exploit.get("code", "")
        language = exploit.get("language", "python")
        dependencies = exploit.get("dependencies", [])

        self.logger.debug("executing_exploit", container_id=container.short_id)

        try:
            # Install dependencies if specified
            if dependencies and language == "python":
                await self._install_python_dependencies(container, dependencies)

            # Create tar archive with exploit code
            import tarfile
            from io import BytesIO

            # Determine target filename
            if language == "python":
                target_name = "exploit.py"
            elif language == "bash":
                target_name = "exploit.sh"
            else:
                target_name = f"exploit.{language}"

            # Create tar archive in memory
            tar_stream = BytesIO()
            tar = tarfile.TarFile(fileobj=tar_stream, mode='w')

            # Add exploit code to tar
            exploit_data = exploit_code.encode('utf-8')
            tarinfo = tarfile.TarInfo(name=target_name)
            tarinfo.size = len(exploit_data)
            tarinfo.mode = 0o755  # Make executable
            tar.addfile(tarinfo, BytesIO(exploit_data))
            tar.close()

            # Upload to container
            tar_stream.seek(0)
            container.put_archive("/tmp", tar_stream.read())

            # Build execution command
            # Add target URL as argument if exploit supports it and we have a target_url
            target_url = exploit.get("target_url")

            if language == "python":
                base_cmd = "python3 /tmp/exploit.py"
                fallback_cmd = "python /tmp/exploit.py"

                # Add target URL argument if available and exploit expects it
                if target_url and "--target" in exploit_code:
                    base_cmd += f" --target {target_url}"
                    fallback_cmd += f" --target {target_url}"

                exec_cmd = f"{base_cmd} || {fallback_cmd}"
            elif language == "bash":
                exec_cmd = "bash /tmp/exploit.sh"
                if target_url and "$TARGET_URL" in exploit_code:
                    exec_cmd = f"TARGET_URL={target_url} {exec_cmd}"
            else:
                exec_cmd = f"/tmp/exploit.{language}"

            # Note: exec_run doesn't support timeout parameter
            # Timeout is handled at the container level
            exec_result = container.exec_run(
                exec_cmd,
                demux=True,
            )

            exit_code = exec_result.exit_code
            stdout = exec_result.output[0].decode() if exec_result.output[0] else ""
            stderr = exec_result.output[1].decode() if exec_result.output[1] else ""

            # Analyze output for success indicators (context-aware)
            success_indicators = self._check_success_indicators(
                stdout,
                stderr,
                exit_code,
                vuln_type=vuln_type,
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
                "logs": f"STDOUT:\n{stdout[:3000]}\n\nSTDERR:\n{stderr[:3000]}",
            }

        except docker.errors.ContainerError as e:
            self.logger.error("container_execution_error", error=str(e))
            return {
                "success": False,
                "evidence": {"error": str(e)},
                "success_indicators": {"errors_found": [str(e)]},
                "logs": f"Container error: {e}",
            }
        except Exception as e:
            self.logger.error("execution_error", error=str(e))
            return {
                "success": False,
                "evidence": {"error": str(e)},
                "success_indicators": {"errors_found": [str(e)]},
                "logs": f"Execution error: {e}",
            }

    def _check_success_indicators(
        self,
        stdout: str,
        stderr: str,
        exit_code: int,
        vuln_type: str = None,
    ) -> dict:
        """Check for exploit success indicators (context-aware)."""
        # Base keywords
        success_keywords = [
            "SUCCESSFUL",
            "SUCCESS",
            "EXPLOITATION SUCCESSFUL",
            "EXPLOITED",
            "PWNED",
        ]

        # Add type-specific keywords
        if vuln_type:
            type_keywords = self._get_type_specific_keywords(vuln_type)
            success_keywords.extend(type_keywords)

        # Find success keywords
        keywords_found = []
        for keyword in success_keywords:
            if keyword.lower() in stdout.lower() or keyword.lower() in stderr.lower():
                keywords_found.append(keyword)

        # Check for errors (negative signals)
        error_keywords = ["error", "exception", "failed", "timeout", "denied", "forbidden"]
        errors_found = [kw for kw in error_keywords if kw.lower() in stderr.lower()]

        # Determine success
        success = (exit_code == 0 or len(keywords_found) > 0) and len(errors_found) < 3

        # Calculate confidence
        confidence = min(1.0, len(keywords_found) * 0.3 + (0.2 if exit_code == 0 else 0))

        return {
            "success": success,
            "exit_code": exit_code,
            "keywords_found": keywords_found,
            "errors_found": errors_found,
            "exit_code_zero": exit_code == 0,
            "confidence": confidence,
        }

    def _get_type_specific_keywords(self, vuln_type: str) -> list[str]:
        """Get vulnerability-type specific success keywords."""
        type_keywords = {
            "sqli": [
                "sql", "database", "injection", "union", "select",
                "root@localhost", "information_schema", "table_name",
            ],
            "xss": [
                "<script>", "alert(", "xss", "executed",
                "document.cookie", "onerror",
            ],
            "rce": [
                "root", "uid=0", "uid=", "admin", "shell",
                "command executed", "whoami",
            ],
            "path_traversal": [
                "root:x:", "root:x:0", "/etc/passwd", "file contents",
                "daemon:x:", "bin:x:", "nobody:x:",
                "../", "directory traversal",
            ],
            "ssrf": [
                "response", "internal", "metadata",
                "169.254.169.254", "127.0.0.1",
            ],
            "deserialization": [
                "deserialized", "payload executed", "gadget",
            ],
        }
        return type_keywords.get(vuln_type.lower(), [])

    def _normalize_vuln_type(self, vuln_type: str) -> str:
        """Normalize vulnerability type string to canonical form."""
        if not vuln_type:
            return "default"
        vuln_lower = vuln_type.lower().strip()

        if "path" in vuln_lower and "travers" in vuln_lower:
            return "path_traversal"
        elif "file" in vuln_lower and ("read" in vuln_lower or "inclus" in vuln_lower or "disclos" in vuln_lower):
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

        known_types = ["sqli", "xss", "rce", "path_traversal", "ssrf", "deserialization"]
        for key in known_types:
            if key in vuln_lower:
                return key
        return "default"

    async def _pre_validation_checks(self, exploit: dict) -> dict:
        """Run pre-validation checks on exploit."""
        checks = {"passed": True, "errors": [], "warnings": []}

        # Check code not empty
        code = exploit.get("code", "").strip()
        if not code:
            checks["passed"] = False
            checks["errors"].append("Exploit code is empty")

        # Check language specified
        language = exploit.get("language")
        if not language:
            checks["warnings"].append("No language specified, assuming python")

        # Python syntax check
        if language == "python" and code:
            try:
                compile(code, '<string>', 'exec')
            except SyntaxError as e:
                checks["passed"] = False
                checks["errors"].append(f"Python syntax error: {e}")

        return checks

    async def _llm_validation_analysis(
        self,
        result: dict,
        exploit: dict,
        cve_id: str,
        vuln_type: str = None,
    ) -> dict:
        """Use LLM to analyze validation results intelligently."""

        # If LLM validator is not available, fall back to rule-based scoring
        if not self.llm_validator:
            self.logger.warning("llm_validator_unavailable_using_fallback")
            return await self._fallback_post_validation(result, exploit)

        try:
            # Extract execution details
            logs = result.get("logs", "")
            stdout = logs.split("\n\nSTDERR:\n")[0].replace("STDOUT:\n", "") if "STDOUT:" in logs else logs
            stderr = logs.split("\n\nSTDERR:\n")[1] if "\n\nSTDERR:\n" in logs else ""
            exit_code = result.get("evidence", {}).get("exit_code", result.get("success_indicators", {}).get("exit_code", -1))

            # Get monitoring data if available
            monitoring_data = result.get("monitoring")

            # Get CVE description from exploit metadata
            description = exploit.get("description", "No description available")

            # Analyze with LLM
            llm_result = self.llm_validator.analyze_execution_result(
                cve_id=cve_id,
                vulnerability_type=vuln_type or "unknown",
                description=description,
                exploit_code=exploit.get("code", ""),
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                monitoring_data=monitoring_data,
            )

            # Merge LLM analysis with existing result
            result["llm_analysis"] = llm_result
            result["success"] = llm_result.get("success", result.get("success", False))
            result["success_score"] = llm_result.get("confidence", 0.0)
            result["success_reason"] = "llm_analysis"

            # Add LLM-generated evidence and feedback
            result["success_indicators"]["llm_evidence"] = llm_result.get("evidence", [])
            result["success_indicators"]["llm_reasoning"] = llm_result.get("reasoning", "")

            if not llm_result.get("success"):
                result["failure_analysis"] = {
                    "reasons": llm_result.get("failure_reasons", []),
                    "suggestions": llm_result.get("suggested_improvements", []),
                }

            self.logger.info(
                "llm_validation_complete",
                success=result["success"],
                confidence=result["success_score"],
                method="llm",
            )

            return result

        except Exception as e:
            self.logger.error("llm_validation_error", error=str(e))
            # Fall back to rule-based
            return await self._fallback_post_validation(result, exploit)

    async def _fallback_post_validation(self, result: dict, exploit: dict) -> dict:
        """Fallback to rule-based validation when LLM is unavailable."""
        # exploit parameter kept for signature consistency
        analysis = {"confidence": 0.0, "evidence_quality": "low", "recommendations": []}

        evidence = result.get("evidence", {})

        # Evidence quality
        evidence_count = len([k for k, v in evidence.items() if v])
        if evidence_count >= 5:
            analysis["evidence_quality"] = "high"
        elif evidence_count >= 3:
            analysis["evidence_quality"] = "medium"

        # Confidence from monitoring
        monitoring = result.get("monitoring", {})
        if monitoring:
            if monitoring.get("network_traffic", {}).get("captured"):
                analysis["confidence"] += 0.3
            if monitoring.get("filesystem_changes", {}).get("total_changes", 0) > 0:
                analysis["confidence"] += 0.2
            if monitoring.get("process_activity", {}).get("total_new", 0) > 0:
                analysis["confidence"] += 0.2

        # Success indicators
        success_indicators = result.get("success_indicators", {})
        if success_indicators.get("exit_code_zero"):
            analysis["confidence"] += 0.1
        if success_indicators.get("keywords_found"):
            analysis["confidence"] += 0.2

        # Calculate success score
        score = self._calculate_success_score(result)

        # Update result
        result["post_validation_analysis"] = analysis
        result["success_score"] = score
        result["success_reason"] = "fallback_rules"

        # Determine final success
        indicator_success = result.get("success", False)
        score_success = score >= self.validation_settings.min_success_score

        if not indicator_success and score_success:
            result["success"] = True
            result["success_reason"] = "score_upgrade"
        elif indicator_success:
            result["success_reason"] = "indicator_match"

        return result

    def _calculate_success_score(self, result: dict) -> float:
        """Calculate comprehensive success score (0.0 to 1.0) - fallback method."""
        score = 0.0

        success_indicators = result.get("success_indicators", {})

        # Exit code (0.3)
        if success_indicators.get("exit_code_zero"):
            score += 0.3

        # Keywords (0.3)
        keywords = success_indicators.get("keywords_found", [])
        if keywords:
            score += min(0.3, len(keywords) * 0.1)

        # Enhanced evidence (0.25)
        enhanced = result.get("enhanced_evidence", {})
        if enhanced:
            if enhanced.get("network_activity_detected"):
                score += 0.1
            if enhanced.get("filesystem_modified"):
                score += 0.1
            if enhanced.get("new_processes_spawned"):
                score += 0.05

        # Evidence quality (0.15)
        evidence = result.get("evidence", {})
        evidence_count = len([k for k, v in evidence.items() if v])
        score += min(0.15, evidence_count * 0.05)

        return min(1.0, score)

    async def _install_python_dependencies(self, container, dependencies: list):
        """Install Python dependencies in container."""
        if not dependencies:
            return

        self.logger.info("installing_dependencies", count=len(dependencies))

        # Filter out argparse (it's built-in to Python)
        filtered_deps = [dep for dep in dependencies if dep.lower() != "argparse"]

        if not filtered_deps:
            self.logger.info("no_dependencies_to_install", note="argparse is built-in")
            return

        # Ensure pip is available (usually pre-installed in python:3.11-slim)
        pip_check = container.exec_run("python3 -m pip --version")
        if pip_check.exit_code != 0:
            self.logger.debug("installing_pip")
            # Try to install pip if missing
            container.exec_run(
                "apt-get update -qq && apt-get install -y -qq python3-pip 2>&1 || "
                "apk add --quiet py3-pip 2>&1 || "
                "true"
            )

        # Install dependencies one by one for better error handling
        for dep in filtered_deps:
            self.logger.debug("installing_dependency", dependency=dep)

            # Use a more robust installation command
            install_cmd = f"python3 -m pip install --quiet --no-warn-script-location {dep}"

            result = container.exec_run(install_cmd, demux=False)

            if result.exit_code == 0:
                self.logger.info("dependency_installed", dependency=dep)
            else:
                self.logger.warning(
                    "dependency_installation_failed",
                    dependency=dep,
                    exit_code=result.exit_code,
                    output=result.output.decode()[:300] if result.output else "No output"
                )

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
