"""
Analyzer Agent for vulnerability analysis using LLMs.

Analyzes CVE data and source code to understand attack surface
and identify exploitable entry points.
"""

import json
from typing import Any, Optional

import structlog
from pydantic import BaseModel, Field

from src.agents.base_agent import BaseAgent
from src.communication.agent_registry import AgentCapability
from src.communication.protocol import (
    ActionType,
    Message,
    ResponseMessage,
)
from src.config.settings import settings
from src.utils.exceptions import AnalysisException

logger = structlog.get_logger()


class AttackVector(BaseModel):
    """Attack vector model."""

    vector_type: str = Field(description="Type of attack vector")
    description: str = Field(description="Description of the attack")
    entry_point: str = Field(description="Entry point for exploitation")
    complexity: str = Field(description="LOW, MEDIUM, or HIGH")
    prerequisites: list[str] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    """Structured analysis result."""

    vulnerability_type: str = Field(description="Type of vulnerability")
    severity_assessment: str = Field(description="Severity assessment")
    attack_vectors: list[AttackVector] = Field(default_factory=list)
    exploitable_functions: list[str] = Field(default_factory=list)
    input_validation_gaps: list[str] = Field(default_factory=list)
    authentication_bypass_possible: bool = Field(default=False)
    exploit_strategy: str = Field(description="Recommended exploit strategy")
    code_analysis: Optional[str] = Field(default=None)
    confidence_score: float = Field(ge=0.0, le=1.0, description="Confidence 0-1")


class AnalyzerAgent(BaseAgent):
    """
    Analyzer agent for vulnerability analysis.

    Uses LLMs to analyze CVE data and source code to understand:
    - Attack surface
    - Exploitable entry points
    - Input validation gaps
    - Exploit strategy
    """

    def __init__(
        self,
        agent_id: str = "analyzer-1",
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        """
        Initialize analyzer agent.

        Args:
            agent_id: Unique agent identifier
            redis_client: Redis client instance
            agent_registry: Agent registry instance
        """
        super().__init__(
            agent_id=agent_id,
            agent_type="analyzer",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.settings = settings
        self.llm_client = None  # Will be initialized on start

        self.logger = logger.bind(
            component="analyzer_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return analyzer capabilities."""
        return [
            AgentCapability(
                action=ActionType.ANALYZE_VULNERABILITY.value,
                description="Analyze vulnerability to identify attack surface",
                parameters={
                    "cve_data": "dict (required)",
                    "workflow_id": "string (optional)",
                },
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.ANALYZE_SOURCE_CODE.value,
                description="Perform deep source code analysis",
                parameters={
                    "source_code": "string (required)",
                    "cve_id": "string (optional)",
                    "language": "string (optional)",
                },
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.IDENTIFY_ATTACK_SURFACE.value,
                description="Identify exploitable entry points",
                parameters={
                    "cve_data": "dict (required)",
                    "source_code": "string (optional)",
                },
                timeout=600,
            ),
        ]

    async def start(self) -> None:
        """Start the agent and initialize LLM client."""
        # Initialize LLM client (optional - can work without it using fallback analysis)
        try:
            if self.settings.llm.primary_provider == "openai":
                try:
                    from langchain_openai import ChatOpenAI
                    self.llm_client = ChatOpenAI(
                        model=self.settings.llm.openai_model,
                        temperature=0.3,  # Default temperature for analysis
                        max_tokens=4096,  # Default max tokens
                        api_key=self.settings.llm.openai_api_key,
                    )
                except ImportError:
                    self.logger.warning("langchain_openai_not_installed",
                                       message="Install with: pip install langchain-openai")
                    self.llm_client = None
            elif self.settings.llm.primary_provider == "anthropic":
                try:
                    from langchain_anthropic import ChatAnthropic
                    self.llm_client = ChatAnthropic(
                        model=self.settings.llm.anthropic_model,
                        temperature=0.3,  # Default temperature for analysis
                        max_tokens=4096,  # Default max tokens
                        api_key=self.settings.llm.anthropic_api_key,
                    )
                except ImportError:
                    self.logger.warning("langchain_anthropic_not_installed",
                                       message="Install with: pip install langchain-anthropic")
                    self.llm_client = None
            else:
                self.logger.warning("unsupported_llm_provider",
                                   provider=self.settings.llm.primary_provider)
                self.llm_client = None

            if self.llm_client:
                self.logger.info(
                    "llm_client_initialized",
                    provider=self.settings.llm.primary_provider,
                )
            else:
                self.logger.warning(
                    "llm_client_not_available",
                    message="Agent will use fallback analysis without LLM",
                )

        except Exception as e:
            self.logger.warning("llm_initialization_failed", error=str(e))
            self.llm_client = None

        # Start base agent
        await super().start()

    async def handle_message(self, message: Message) -> Optional[ResponseMessage]:
        """Handle incoming analysis requests."""
        try:
            if message.action == ActionType.ANALYZE_VULNERABILITY:
                return await self._handle_analyze_vulnerability(message)
            elif message.action == ActionType.ANALYZE_SOURCE_CODE:
                return await self._handle_analyze_source_code(message)
            elif message.action == ActionType.IDENTIFY_ATTACK_SURFACE:
                return await self._handle_identify_attack_surface(message)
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

    async def _handle_analyze_vulnerability(self, message: Message) -> ResponseMessage:
        """Handle vulnerability analysis request."""
        cve_data = message.payload.get("cve_data")
        workflow_id = message.payload.get("workflow_id")

        if not cve_data:
            raise AnalysisException("cve_data is required")

        cve_id = cve_data.get("cve_id", "unknown")

        self.logger.info(
            "analyzing_vulnerability",
            cve_id=cve_id,
            workflow_id=workflow_id,
        )

        try:
            # Perform analysis
            analysis = await self._analyze_with_llm(cve_data)

            self.logger.info(
                "vulnerability_analyzed",
                cve_id=cve_id,
                vulnerability_type=analysis.vulnerability_type,
                confidence=analysis.confidence_score,
            )

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "workflow_id": workflow_id,
                    "analysis": analysis.model_dump(),
                },
            )

        except Exception as e:
            self.logger.error("analysis_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_analyze_source_code(self, message: Message) -> ResponseMessage:
        """Handle source code analysis request."""
        source_code = message.payload.get("source_code")
        cve_id = message.payload.get("cve_id")
        language = message.payload.get("language", "unknown")

        if not source_code:
            raise AnalysisException("source_code is required")

        self.logger.info(
            "analyzing_source_code",
            cve_id=cve_id,
            language=language,
        )

        try:
            # Perform code analysis
            code_analysis = await self._analyze_code_with_llm(
                source_code,
                language,
                cve_id,
            )

            self.logger.info("source_code_analyzed", cve_id=cve_id)

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "code_analysis": code_analysis,
                },
            )

        except Exception as e:
            self.logger.error("code_analysis_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_identify_attack_surface(self, message: Message) -> ResponseMessage:
        """Handle attack surface identification request."""
        cve_data = message.payload.get("cve_data")
        source_code = message.payload.get("source_code")

        if not cve_data:
            raise AnalysisException("cve_data is required")

        cve_id = cve_data.get("cve_id", "unknown")

        self.logger.info("identifying_attack_surface", cve_id=cve_id)

        try:
            # Identify attack surface
            attack_surface = await self._identify_attack_surface_with_llm(
                cve_data,
                source_code,
            )

            self.logger.info(
                "attack_surface_identified",
                cve_id=cve_id,
                vectors_found=len(attack_surface.get("attack_vectors", [])),
            )

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "attack_surface": attack_surface,
                },
            )

        except Exception as e:
            self.logger.error("attack_surface_identification_failed", error=str(e))
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _analyze_with_llm(self, cve_data: dict) -> AnalysisResult:
        """Analyze vulnerability using LLM."""
        # Check if LLM client is available
        if not self.llm_client:
            self.logger.warning("llm_client_not_available", message="Using fallback analysis")
            return AnalysisResult(
                vulnerability_type=cve_data.get("vulnerability_type", "unknown"),
                severity_assessment=cve_data.get("severity", "unknown"),
                attack_vectors=[],
                exploitable_functions=[],
                input_validation_gaps=[],
                exploit_strategy="Requires manual analysis - LLM not available",
                confidence_score=0.3,
            )

        from langchain_core.prompts import ChatPromptTemplate
        from langchain_core.output_parsers import PydanticOutputParser

        parser = PydanticOutputParser(pydantic_object=AnalysisResult)

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are a security researcher analyzing vulnerabilities.
Given CVE data, analyze the vulnerability and provide structured insights.

{format_instructions}"""),
            ("user", """Analyze this CVE:

CVE ID: {cve_id}
Description: {description}
Vulnerability Type: {vuln_type}
CVSS Score: {cvss_score}
Severity: {severity}
CWE: {cwe_id}

Provide a comprehensive analysis including:
1. Attack vectors and entry points
2. Exploitable functions or components
3. Input validation gaps
4. Exploit strategy recommendations
5. Your confidence in the analysis (0-1)"""),
        ])

        chain = prompt | self.llm_client | parser

        try:
            result = await chain.ainvoke({
                "format_instructions": parser.get_format_instructions(),
                "cve_id": cve_data.get("cve_id", "unknown"),
                "description": cve_data.get("description", "No description"),
                "vuln_type": cve_data.get("vulnerability_type", "unknown"),
                "cvss_score": cve_data.get("cvss_score", "unknown"),
                "severity": cve_data.get("severity", "unknown"),
                "cwe_id": cve_data.get("cwe_id", "unknown"),
            })

            return result

        except Exception as e:
            self.logger.error("llm_analysis_failed", error=str(e))
            # Return fallback analysis
            return AnalysisResult(
                vulnerability_type=cve_data.get("vulnerability_type", "unknown"),
                severity_assessment=cve_data.get("severity", "unknown"),
                attack_vectors=[],
                exploitable_functions=[],
                input_validation_gaps=[],
                exploit_strategy="Requires manual analysis",
                confidence_score=0.3,
            )

    async def _analyze_code_with_llm(
        self,
        source_code: str,
        language: str,
        cve_id: Optional[str] = None,
    ) -> dict:
        """Analyze source code using LLM."""
        from langchain_core.prompts import ChatPromptTemplate

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are an expert code security auditor.
Analyze the provided source code for vulnerabilities and security issues."""),
            ("user", """Analyze this {language} code:

```{language}
{source_code}
```

Provide:
1. Vulnerable functions and lines
2. Security issues found
3. Potential exploits
4. Recommendations

Respond in JSON format."""),
        ])

        chain = prompt | self.llm_client

        try:
            result = await chain.ainvoke({
                "language": language,
                "source_code": source_code[:4000],  # Limit size
            })

            # Parse response
            content = result.content if hasattr(result, 'content') else str(result)

            return {
                "cve_id": cve_id,
                "language": language,
                "analysis": content,
                "vulnerable_functions": [],  # Would parse from content
                "security_issues": [],
            }

        except Exception as e:
            self.logger.error("code_analysis_llm_failed", error=str(e))
            return {
                "cve_id": cve_id,
                "language": language,
                "analysis": "Analysis failed",
                "error": str(e),
            }

    async def _identify_attack_surface_with_llm(
        self,
        cve_data: dict,
        source_code: Optional[str] = None,
    ) -> dict:
        """Identify attack surface using LLM."""
        from langchain_core.prompts import ChatPromptTemplate

        prompt = ChatPromptTemplate.from_messages([
            ("system", """You are a penetration tester identifying attack surfaces.
Given vulnerability details, identify all possible attack vectors and entry points."""),
            ("user", """Identify attack surface for:

CVE: {cve_id}
Type: {vuln_type}
Description: {description}

{source_context}

List all attack vectors with:
- Entry points
- Prerequisites
- Complexity (LOW/MEDIUM/HIGH)

Respond in JSON format."""),
        ])

        source_context = ""
        if source_code:
            source_context = f"\nSource code snippet:\n```\n{source_code[:2000]}\n```"

        chain = prompt | self.llm_client

        try:
            result = await chain.ainvoke({
                "cve_id": cve_data.get("cve_id", "unknown"),
                "vuln_type": cve_data.get("vulnerability_type", "unknown"),
                "description": cve_data.get("description", ""),
                "source_context": source_context,
            })

            content = result.content if hasattr(result, 'content') else str(result)

            return {
                "attack_vectors": [],  # Would parse from content
                "entry_points": [],
                "prerequisites": [],
                "analysis": content,
            }

        except Exception as e:
            self.logger.error("attack_surface_identification_failed", error=str(e))
            return {
                "attack_vectors": [],
                "error": str(e),
            }
