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
    # Fields consumed by agentic_generator and generator_agent prompts
    vulnerable_parameter: Optional[str] = Field(
        default=None,
        description=(
            "Exact HTTP header name, query parameter name, or request body field "
            "that carries the attack payload — e.g. 'Accept header', '?file= query param', "
            "'POST body: data field'. Be as specific as possible."
        ),
    )
    entry_points: list[str] = Field(
        default_factory=list,
        description="Specific URLs, routes, or endpoints that are exploitable",
    )
    vulnerability_description: Optional[str] = Field(
        default=None,
        description=(
            "Human-readable description of the vulnerability suitable for exploit code "
            "generation — includes what the bug is, how it is triggered, and what the "
            "attacker can achieve."
        ),
    )
    affected_components: list[str] = Field(
        default_factory=list,
        description="Affected software components, libraries, or modules",
    )
    recommendations: list[str] = Field(
        default_factory=list,
        description="Exploitation recommendations / things to try",
    )
    affected_versions: list[str] = Field(
        default_factory=list,
        description="Affected software versions",
    )
    # Fields for budget scaling and generator context
    cvss_score: Optional[float] = Field(default=None, description="CVSS base score")
    attack_complexity: Optional[str] = Field(
        default=None, description="LOW or HIGH from CVSS vector"
    )
    framework: Optional[str] = Field(
        default=None, description="Detected web framework (e.g. Flask, Django, Spring)"
    )
    language: Optional[str] = Field(
        default=None, description="Programming language of vulnerable code"
    )
    affected_product: Optional[str] = Field(
        default=None, description="Affected software product name"
    )
    affected_vendor: Optional[str] = Field(
        default=None, description="Affected software vendor"
    )
    # Source code passthrough for generator's SourceCodeContext
    source_code_snippet: Optional[str] = Field(
        default=None,
        description="Relevant vulnerable code snippet (max 2000 chars)",
    )
    vulnerable_file_path: Optional[str] = Field(
        default=None, description="Path of the most relevant vulnerable file"
    )
    vulnerable_function: Optional[str] = Field(
        default=None, description="Name of the most likely vulnerable function"
    )
    # Type-specific hints merged into response payload for generator fallback
    additional_config: Optional[dict] = Field(
        default=None, description="Type-specific config hints (database_type, xss_type, etc.)"
    )
    # Taint analysis: confirmed source-to-sink data flow paths
    taint_flow_summary: Optional[str] = Field(
        default=None,
        description=(
            "Confirmed source-to-sink data flow paths showing how user input "
            "reaches dangerous operations (e.g. request.args['file'] -> open())"
        ),
    )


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
        self.vffinder = None  # VFFinder analyzer (initialized on start if enabled)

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

        # Initialize VFFinder if enabled (ASE'24 research-backed analyzer)
        if self.settings.analyzer.enable_vffinder:
            try:
                from src.agents.specialized_exploits import VFFinderAnalyzer

                self.vffinder = VFFinderAnalyzer(
                    llm_provider=self.settings.llm.primary_provider,
                    use_taint_analysis=self.settings.analyzer.enable_taint_analysis,
                )

                self.logger.info(
                    "vffinder_initialized",
                    use_examples=self.settings.analyzer.vffinder_use_examples,
                    use_callgraph=self.settings.analyzer.vffinder_use_callgraph,
                    use_taint_analysis=self.settings.analyzer.enable_taint_analysis,
                    multi_file=self.settings.analyzer.vffinder_multi_file,
                    message="VFFinder provides 25% accuracy improvement (ASE'24)"
                )
            except Exception as e:
                self.logger.error(
                    "vffinder_initialization_failed",
                    error=str(e),
                    message="Falling back to standard LLM analysis"
                )
                self.vffinder = None
        else:
            self.logger.info("vffinder_disabled", message="Using standard LLM analysis")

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
        source_code = message.payload.get("source_code")  # Optional source code
        language = message.payload.get("language")  # Optional language
        source_files = message.payload.get("source_files")  # Optional multi-file data
        patch_diffs = message.payload.get("patch_diffs", [])  # Patch diffs from scraper
        reference_content = message.payload.get("reference_content", [])  # Reference content

        if not cve_data:
            raise AnalysisException("cve_data is required")

        cve_id = cve_data.get("cve_id", "unknown")

        # If we have patch diffs but no source code, extract vulnerable code from diffs
        if patch_diffs and not source_code and not source_files:
            source_code = self._extract_source_from_diffs(patch_diffs)
            if source_code:
                self.logger.info(
                    "source_code_extracted_from_patch_diffs",
                    cve_id=cve_id,
                    code_length=len(source_code),
                )

        has_data = bool(source_code or source_files or patch_diffs or reference_content)

        self.logger.info(
            "analyzing_vulnerability",
            cve_id=cve_id,
            workflow_id=workflow_id,
            has_source_code=bool(source_code or source_files),
            has_patch_diffs=bool(patch_diffs),
            has_reference_content=bool(reference_content),
            vffinder_enabled=self.vffinder is not None,
        )

        try:
            # Use VFFinder if enabled and any useful data is available
            if self.vffinder and has_data:
                self.logger.info(
                    "using_vffinder_analyzer",
                    cve_id=cve_id,
                    multi_file=bool(source_files),
                    data_sources=[
                        s for s, v in [
                            ("source_code", source_code),
                            ("source_files", source_files),
                            ("patch_diffs", patch_diffs),
                            ("reference_content", reference_content),
                        ] if v
                    ],
                )
                analysis = await self._analyze_with_vffinder(
                    cve_data,
                    source_code,
                    language,
                    source_files,
                    patch_diffs=patch_diffs,
                    reference_content=reference_content,
                )
            else:
                # Fall back to standard LLM analysis — pass through all
                # available data so the LLM can still leverage source code,
                # patch diffs, and reference content even without VFFinder.
                if not has_data:
                    self.logger.info(
                        "using_llm_analysis",
                        cve_id=cve_id,
                        reason="no_data_available"
                    )
                else:
                    self.logger.info(
                        "using_llm_analysis",
                        cve_id=cve_id,
                        reason="vffinder_disabled"
                    )
                analysis = await self._analyze_with_llm(
                    cve_data,
                    source_code=source_code,
                    patch_diffs=patch_diffs,
                    reference_content=reference_content,
                    language=language,
                )

            # Guarantee vulnerability_description is always populated — it is
            # consumed in multiple places in generator_agent and agentic_generator.
            if not analysis.vulnerability_description:
                analysis.vulnerability_description = cve_data.get("description", "")

            self.logger.info(
                "vulnerability_analyzed",
                cve_id=cve_id,
                vulnerability_type=analysis.vulnerability_type,
                confidence=analysis.confidence_score,
                analysis_method="vffinder" if self.vffinder and (source_code or source_files) else "llm",
                has_vulnerable_parameter=bool(analysis.vulnerable_parameter),
                has_entry_points=bool(analysis.entry_points),
            )

            # Merge additional_config into top-level analysis dict so
            # the generator can read type-specific fields like
            # ``analysis.get("database_type")`` directly.
            analysis_dict = analysis.model_dump()
            if analysis.additional_config:
                analysis_dict.update(analysis.additional_config)

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "workflow_id": workflow_id,
                    "analysis": analysis_dict,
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

    @staticmethod
    def _extract_source_from_diffs(patch_diffs: list[dict]) -> Optional[str]:
        """Extract pre-fix (vulnerable) source code from patch diffs.

        Parses unified diff format and collects removed lines (prefixed with '-')
        and context lines (prefixed with ' ') to reconstruct the vulnerable code.
        """
        vulnerable_lines: list[str] = []
        for pd in patch_diffs:
            diff_text = pd.get("diff", "")
            current_file = None
            for line in diff_text.splitlines():
                if line.startswith("--- a/"):
                    current_file = line[6:]
                    vulnerable_lines.append(f"\n# === {current_file} ===")
                elif line.startswith("@@"):
                    vulnerable_lines.append(f"\n# {line}")
                elif line.startswith("-") and not line.startswith("---"):
                    # Removed line = vulnerable code
                    vulnerable_lines.append(line[1:])
                elif line.startswith(" "):
                    # Context line
                    vulnerable_lines.append(line[1:])
        code = "\n".join(vulnerable_lines).strip()
        return code if code else None

    async def _analyze_with_vffinder(
        self,
        cve_data: dict,
        source_code: Optional[str] = None,
        language: Optional[str] = None,
        source_files: Optional[dict] = None,
        patch_diffs: Optional[list[dict]] = None,
        reference_content: Optional[list[dict]] = None,
    ) -> AnalysisResult:
        """
        Analyze vulnerability using VFFinder (ASE'24 research approach).

        VFFinder provides 25% accuracy improvement through:
        - Few-shot learning with CVE examples (14.2% improvement)
        - Call graph analysis with entity propagation (10.8% improvement)
        - Function-level vulnerability identification
        - Patch diff analysis for high-signal vulnerability data
        - Reference content analysis for PoC payloads and endpoints

        Args:
            cve_data: CVE information dictionary
            source_code: Optional single-file source code
            language: Programming language of source code
            source_files: Optional multi-file source code dict
            patch_diffs: Optional list of patch diff dicts
            reference_content: Optional list of reference content dicts

        Returns:
            AnalysisResult with VFFinder-enhanced analysis
        """
        cve_id = cve_data.get("cve_id", "unknown")
        description = cve_data.get("description", "")
        vuln_type = cve_data.get("vulnerability_type")

        self.logger.info(
            "vffinder_analysis_starting",
            cve_id=cve_id,
            has_source=bool(source_code or source_files),
            language=language,
        )

        try:
            # Decide between single-file and multi-file analysis
            if source_files and self.settings.analyzer.vffinder_multi_file:
                # Multi-file analysis with call graph
                self.logger.info(
                    "vffinder_multi_file_analysis",
                    cve_id=cve_id,
                    file_count=len(source_files),
                )
                vf_result = self.vffinder.analyze_multi_file(
                    cve_id=cve_id,
                    description=description,
                    file_contents=source_files,
                    vulnerability_type=vuln_type,
                    patch_diffs=patch_diffs,
                    reference_content=reference_content,
                )
            else:
                # Single-file analysis
                self.logger.info(
                    "vffinder_single_file_analysis",
                    cve_id=cve_id,
                )
                vf_result = self.vffinder.analyze(
                    cve_id=cve_id,
                    description=description,
                    source_code=source_code,
                    language=language,
                    vulnerability_type=vuln_type,
                    patch_diffs=patch_diffs,
                    reference_content=reference_content,
                )

            # Log VFFinder-specific features used
            self.logger.info(
                "vffinder_features_used",
                cve_id=cve_id,
                examples_used=self.settings.analyzer.vffinder_use_examples,
                callgraph_used=self.settings.analyzer.vffinder_use_callgraph and bool(source_files),
                has_patch_analysis=bool(vf_result.get("patch_analysis")),
                has_reference_analysis=bool(vf_result.get("reference_analysis")),
                matched_functions=vf_result.get("matched_functions", []),
                attack_vector=vf_result.get("attack_vector", "")[:100],
                root_cause=vf_result.get("root_cause", "")[:100],
            )

            # Convert VFFinder result to AnalysisResult format
            analysis_result = self._convert_vffinder_to_analysis_result(
                vf_result, cve_data, language=language, source_code=source_code,
            )

            self.logger.info(
                "vffinder_analysis_complete",
                cve_id=cve_id,
                vulnerability_type=analysis_result.vulnerability_type,
                confidence=analysis_result.confidence_score,
                exploitable_functions=len(analysis_result.exploitable_functions),
            )

            return analysis_result

        except Exception as e:
            self.logger.error(
                "vffinder_analysis_failed",
                cve_id=cve_id,
                error=str(e),
                fallback="standard_llm_analysis"
            )
            # Fall back to standard LLM analysis — pass through all data
            return await self._analyze_with_llm(
                cve_data,
                source_code=source_code,
                patch_diffs=patch_diffs,
                reference_content=reference_content,
                language=language,
            )

    def _convert_vffinder_to_analysis_result(
        self,
        vf_result: dict,
        cve_data: dict,
        language: Optional[str] = None,
        source_code: Optional[str] = None,
    ) -> AnalysisResult:
        """
        Convert VFFinder output format to AnalysisResult format.

        VFFinder provides rich structured data including:
        - attack_vector: How vulnerability is triggered
        - root_cause: Underlying security issue
        - impact: Exploitation consequence
        - matched_functions: Specific vulnerable functions identified
        - vulnerable_components: Affected components

        Args:
            vf_result: VFFinder analysis result dictionary
            cve_data: Original CVE data
            language: Programming language (passed through to result)
            source_code: Vulnerable source code (for snippet extraction)

        Returns:
            AnalysisResult compatible with the rest of the pipeline
        """
        # Extract VFFinder-specific fields
        attack_vector_str = vf_result.get("attack_vector", "")
        root_cause_str = vf_result.get("root_cause", "")
        impact_str = vf_result.get("impact", "")
        matched_functions = vf_result.get("matched_functions", [])
        vulnerable_components = vf_result.get("vulnerable_components", [])

        # Build attack vectors from VFFinder data
        attack_vectors = []

        # Primary attack vector from VFFinder
        if attack_vector_str:
            attack_vectors.append(AttackVector(
                vector_type="primary",
                description=attack_vector_str,
                entry_point=", ".join(matched_functions[:3]) if matched_functions else "unknown",
                complexity="MEDIUM",  # Could be derived from confidence
                prerequisites=[root_cause_str] if root_cause_str else [],
            ))

        # Additional vectors from VFFinder's attack_vectors field
        for av in vf_result.get("attack_vectors", []):
            if isinstance(av, dict):
                attack_vectors.append(AttackVector(
                    vector_type=av.get("type", "secondary"),
                    description=av.get("description", ""),
                    entry_point=av.get("entry_point", "unknown"),
                    complexity=av.get("complexity", "MEDIUM"),
                    prerequisites=av.get("prerequisites", []),
                ))

        # Build exploitable functions list
        exploitable_functions = []
        for func in matched_functions[:10]:  # Top 10 matched functions
            # Extract function name from "function_name (score: X)" format
            func_name = func.split("(")[0].strip() if "(" in func else func
            exploitable_functions.append(func_name)

        # Add vulnerable components as exploitable functions if no matches
        if not exploitable_functions and vulnerable_components:
            exploitable_functions = vulnerable_components[:5]

        # Build input validation gaps from root cause analysis
        input_validation_gaps = []
        if root_cause_str:
            input_validation_gaps.append(root_cause_str)

        # Add from VFFinder's specific field
        for gap in vf_result.get("input_validation_gaps", []):
            if gap and gap not in input_validation_gaps:
                input_validation_gaps.append(gap)

        # Build exploit strategy from VFFinder's structured analysis
        exploit_strategy_parts = []

        if attack_vector_str:
            exploit_strategy_parts.append(f"**Attack Vector**: {attack_vector_str}")

        if root_cause_str:
            exploit_strategy_parts.append(f"**Root Cause**: {root_cause_str}")

        if impact_str:
            exploit_strategy_parts.append(f"**Impact**: {impact_str}")

        if matched_functions:
            exploit_strategy_parts.append(
                f"**Vulnerable Functions**: {', '.join(matched_functions[:5])}"
            )

        # Add VFFinder's exploit strategy if available
        if vf_result.get("exploit_strategy"):
            exploit_strategy_parts.append(f"\n**Strategy**:\n{vf_result['exploit_strategy']}")

        exploit_strategy = "\n\n".join(exploit_strategy_parts) if exploit_strategy_parts else \
                          vf_result.get("exploit_strategy", "Exploit strategy based on VFFinder analysis")

        # Derive vulnerable_parameter — priority: patch > reference > attack vector string
        vf_vulnerable_param: Optional[str] = None
        patch_analysis = vf_result.get("patch_analysis") or {}
        reference_analysis = vf_result.get("reference_analysis") or {}

        # Priority 1: Patch diff analysis (highest signal)
        vuln_param_dict = patch_analysis.get("vulnerable_parameter", {})
        if isinstance(vuln_param_dict, dict) and vuln_param_dict.get("name"):
            param_name = vuln_param_dict["name"]
            param_type = vuln_param_dict.get("type", "")
            method = vuln_param_dict.get("method", "")
            if param_type == "query":
                vf_vulnerable_param = f"?{param_name}= query parameter ({method})"
            elif param_type == "header":
                vf_vulnerable_param = f"{param_name} header"
            elif param_type == "body":
                vf_vulnerable_param = f"POST body: {param_name} field"
            elif param_type == "cookie":
                vf_vulnerable_param = f"{param_name} cookie"
            else:
                vf_vulnerable_param = f"{param_name} ({param_type})"

        # Priority 2: Reference content analysis
        if not vf_vulnerable_param and reference_analysis.get("vulnerable_parameters"):
            vf_vulnerable_param = reference_analysis["vulnerable_parameters"][0]

        # Priority 3: Attack vector string parsing (fallback)
        if not vf_vulnerable_param and attack_vector_str:
            av_lower = attack_vector_str.lower()
            if "accept header" in av_lower:
                vf_vulnerable_param = "Accept header"
            elif "content-type" in av_lower:
                vf_vulnerable_param = "Content-Type header"
            elif "query param" in av_lower or "get param" in av_lower:
                import re as _re
                m = _re.search(r"['\"](\w+)['\"]", attack_vector_str)
                vf_vulnerable_param = f"?{m.group(1)}= query parameter" if m else "query parameter"
            else:
                vf_vulnerable_param = attack_vector_str.split(".")[0][:120]

        # Entry points — priority: reference > patch > VFFinder field > function names
        vf_entry_points = []

        # Priority 1: Endpoints from reference analysis
        if reference_analysis.get("attack_endpoints"):
            vf_entry_points = reference_analysis["attack_endpoints"][:5]

        # Priority 2: Existing VFFinder entry points
        if not vf_entry_points:
            vf_entry_points = vf_result.get("entry_points", [])

        # Priority 3: Function names as last resort
        if not vf_entry_points and matched_functions:
            vf_entry_points = [f"function: {fn}" for fn in matched_functions[:5]]

        # Build enriched code_analysis from patch context
        code_analysis = f"VFFinder Analysis: {len(matched_functions)} functions matched, " \
                       f"confidence: {vf_result.get('confidence_score', 0):.2f}"

        if patch_analysis.get("vulnerability_mechanism"):
            code_analysis += f"\n\nVulnerability Mechanism (from patch): {patch_analysis['vulnerability_mechanism']}"
        if patch_analysis.get("vulnerable_code"):
            _vc = patch_analysis["vulnerable_code"]
            _vc_str = "\n".join(_vc) if isinstance(_vc, list) else str(_vc)
            code_analysis += f"\n\nVulnerable Code:\n{_vc_str[:500]}"
        if patch_analysis.get("fix_code"):
            _fc = patch_analysis["fix_code"]
            _fc_str = "\n".join(_fc) if isinstance(_fc, list) else str(_fc)
            code_analysis += f"\n\nFix Applied:\n{_fc_str[:500]}"

        # Append taint flow summary to code_analysis if available
        taint_summary = vf_result.get("taint_flow_summary", "")
        if taint_summary:
            code_analysis += f"\n\nConfirmed Data Flow Paths:\n{taint_summary}"

        # Build recommendations from all sources
        recommendations = list(vf_result.get("recommendations", []))
        if reference_analysis.get("attack_steps"):
            for step in reference_analysis["attack_steps"]:
                if step not in recommendations:
                    recommendations.append(step)
        if reference_analysis.get("poc_payloads"):
            for payload in reference_analysis["poc_payloads"][:3]:
                rec = f"Try payload: {payload[:200]}"
                if rec not in recommendations:
                    recommendations.append(rec)

        # ── Synthesize patch-derived recommendations when references are sparse ──
        # This ensures patch analysis insights (triggering_input, vulnerability_mechanism,
        # missing_validation, vulnerable_parameter) reach generators as actionable
        # recommendations even when no reference/PoC content is available.
        if len(recommendations) < 3 and patch_analysis:
            if patch_analysis.get("triggering_input"):
                rec = f"Use triggering input: {patch_analysis['triggering_input']}"
                if rec not in recommendations:
                    recommendations.append(rec)
            if patch_analysis.get("vulnerability_mechanism"):
                rec = f"Exploit mechanism: {patch_analysis['vulnerability_mechanism']}"
                if rec not in recommendations:
                    recommendations.append(rec)
            if patch_analysis.get("missing_validation"):
                rec = f"Target missing validation: {patch_analysis['missing_validation']}"
                if rec not in recommendations:
                    recommendations.append(rec)
            if patch_analysis.get("vulnerable_parameter"):
                rec = f"Target parameter: {patch_analysis['vulnerable_parameter']}"
                if rec not in recommendations:
                    recommendations.append(rec)
            if patch_analysis.get("vulnerable_functions"):
                funcs = patch_analysis["vulnerable_functions"]
                if isinstance(funcs, list):
                    funcs = ", ".join(funcs[:5])
                rec = f"Target vulnerable functions: {funcs}"
                if rec not in recommendations:
                    recommendations.append(rec)

        # ── Parse CVSS fields ──────────────────────────────────────────
        raw_cvss = cve_data.get("cvss_score")
        parsed_cvss: Optional[float] = None
        if raw_cvss not in (None, "N/A", ""):
            try:
                parsed_cvss = float(raw_cvss)
            except (ValueError, TypeError):
                pass

        parsed_ac: Optional[str] = None
        cvss_vector = cve_data.get("cvss_vector") or ""
        if "AC:H" in cvss_vector:
            parsed_ac = "HIGH"
        elif "AC:L" in cvss_vector:
            parsed_ac = "LOW"

        # ── Synthesize vulnerability_description as exploit brief ─────
        vuln_type = vf_result.get("vulnerability_type", cve_data.get("vulnerability_type", "unknown"))
        product = cve_data.get("affected_product") or "the affected software"
        vendor = cve_data.get("affected_vendor") or ""
        version_info = ", ".join(cve_data.get("affected_versions", [])[:5])
        product_label = f"{vendor} {product}".strip()
        if version_info:
            product_label += f" ({version_info})"

        brief_parts: list[str] = [f"{product_label} is vulnerable to {vuln_type}."]
        if attack_vector_str:
            brief_parts.append(f"Attack Vector: {attack_vector_str}")
        if root_cause_str:
            brief_parts.append(f"Root Cause: {root_cause_str}")
        if impact_str:
            brief_parts.append(f"Impact: {impact_str}")

        if patch_analysis.get("triggering_input"):
            brief_parts.append(f"Triggering Input: {patch_analysis['triggering_input']}")
        if patch_analysis.get("missing_validation"):
            brief_parts.append(f"Missing Validation: {patch_analysis['missing_validation']}")
        if vf_vulnerable_param:
            brief_parts.append(f"Vulnerable Parameter: {vf_vulnerable_param}")

        if reference_analysis.get("poc_payloads"):
            brief_parts.append("Known PoC Payloads:")
            for p in reference_analysis["poc_payloads"][:3]:
                brief_parts.append(f"  - {p[:200]}")

        raw_desc = cve_data.get("description", "")
        if raw_desc:
            brief_parts.append(f"\nOriginal CVE Description: {raw_desc}")

        vulnerability_description = "\n".join(brief_parts)

        # ── Source code snippet for generator's SourceCodeContext ──────
        snippet: Optional[str] = None
        if patch_analysis.get("vulnerable_code"):
            _vc = patch_analysis["vulnerable_code"]
            snippet = ("\n".join(_vc) if isinstance(_vc, list) else str(_vc))[:2000]
        elif source_code:
            snippet = source_code[:2000]

        vuln_file_path: Optional[str] = None
        affected_files = patch_analysis.get("affected_files") or []
        if affected_files:
            vuln_file_path = affected_files[0]

        vuln_function: Optional[str] = None
        if exploitable_functions:
            vuln_function = exploitable_functions[0]

        # ── Infer type-specific hints (additional_config) ─────────────
        additional_config = self._infer_type_specific_config(
            vuln_type, cve_data, attack_vector_str, root_cause_str,
        )

        # ── Create AnalysisResult ─────────────────────────────────────
        return AnalysisResult(
            vulnerability_type=vuln_type,
            severity_assessment=vf_result.get("severity_assessment", cve_data.get("severity", "unknown")),
            attack_vectors=attack_vectors,
            exploitable_functions=exploitable_functions,
            input_validation_gaps=input_validation_gaps,
            authentication_bypass_possible="bypass" in root_cause_str.lower() or "authentication" in root_cause_str.lower(),
            exploit_strategy=exploit_strategy,
            code_analysis=code_analysis,
            confidence_score=vf_result.get("confidence_score", 0.5),
            vulnerable_parameter=vf_vulnerable_param or vf_result.get("vulnerable_parameter"),
            entry_points=vf_entry_points,
            vulnerability_description=vulnerability_description,
            affected_components=vulnerable_components[:10],
            recommendations=recommendations,
            affected_versions=cve_data.get("affected_versions", []),
            # New fields (Phase A)
            cvss_score=parsed_cvss,
            attack_complexity=parsed_ac,
            framework=vf_result.get("framework"),
            language=language,
            affected_product=cve_data.get("affected_product"),
            affected_vendor=cve_data.get("affected_vendor"),
            # Source code passthrough (Phase D)
            source_code_snippet=snippet,
            vulnerable_file_path=vuln_file_path,
            vulnerable_function=vuln_function,
            # Type-specific hints (Phase C)
            additional_config=additional_config,
            # Taint analysis
            taint_flow_summary=taint_summary or None,
        )

    @staticmethod
    def _infer_type_specific_config(
        vuln_type: str,
        cve_data: dict,
        attack_vector: str,
        root_cause: str,
    ) -> Optional[dict]:
        """Infer type-specific configuration hints from CVE metadata.

        These are merged into the response payload so the generator's fallback
        path can read them via ``analysis.get("database_type")`` etc.
        """
        desc = cve_data.get("description", "").lower()
        product = (cve_data.get("affected_product") or "").lower()
        combined = f"{desc} {product} {attack_vector} {root_cause}".lower()
        vt = vuln_type.lower().replace("-", "_").replace(" ", "_")

        config: dict = {}

        if vt == "sql_injection":
            for db, kws in [
                ("postgresql", ["postgresql", "postgres", "pgsql"]),
                ("mysql", ["mysql", "mariadb"]),
                ("sqlite", ["sqlite"]),
                ("oracle", ["oracle"]),
                ("mssql", ["mssql", "sql server", "sqlserver"]),
            ]:
                if any(kw in combined for kw in kws):
                    config["database_type"] = db
                    break
            config.setdefault("database_type", "mysql")

        elif vt == "xss":
            if "stored" in combined or "persistent" in combined:
                config["xss_type"] = "stored"
            elif "dom" in combined:
                config["xss_type"] = "dom"
            else:
                config["xss_type"] = "reflected"

        elif vt in ("command_injection", "path_traversal", "rce"):
            if "windows" in combined or "iis" in combined or ".net" in combined:
                config["os_type"] = "windows"
            else:
                config["os_type"] = "linux"

        elif vt == "ssrf":
            if "blind" in combined:
                config["ssrf_type"] = "blind"
            else:
                config["ssrf_type"] = "basic"

        elif vt == "auth_bypass":
            if "jwt" in combined or "token" in combined:
                config["bypass_type"] = "jwt"
            elif "sql" in combined:
                config["bypass_type"] = "sqli"
            else:
                config["bypass_type"] = "logic"

        return config if config else None

    def _enrich_analysis_from_cve_data(
        self, result: AnalysisResult, cve_data: dict,
    ) -> AnalysisResult:
        """Backfill AnalysisResult fields that come from cve_data, not the LLM."""
        # CVSS score
        if result.cvss_score is None:
            raw = cve_data.get("cvss_score")
            if raw not in (None, "N/A", ""):
                try:
                    result.cvss_score = float(raw)
                except (ValueError, TypeError):
                    pass

        # Attack complexity from CVSS vector
        if result.attack_complexity is None:
            vec = cve_data.get("cvss_vector") or ""
            if "AC:H" in vec:
                result.attack_complexity = "HIGH"
            elif "AC:L" in vec:
                result.attack_complexity = "LOW"

        # Product / vendor
        if not result.affected_product:
            result.affected_product = cve_data.get("affected_product")
        if not result.affected_vendor:
            result.affected_vendor = cve_data.get("affected_vendor")

        # Affected versions
        if not result.affected_versions:
            result.affected_versions = cve_data.get("affected_versions", [])

        # Type-specific hints
        if not result.additional_config:
            result.additional_config = self._infer_type_specific_config(
                result.vulnerability_type, cve_data,
                next((av.description for av in result.attack_vectors), ""),
                next(iter(result.input_validation_gaps), ""),
            )

        return result

    async def _analyze_with_llm(
        self,
        cve_data: dict,
        source_code: Optional[str] = None,
        patch_diffs: Optional[list[dict]] = None,
        reference_content: Optional[list[dict]] = None,
        language: Optional[str] = None,
    ) -> AnalysisResult:
        """Analyze vulnerability using LLM.

        When source_code, patch_diffs, or reference_content are provided
        they are included in the prompt so the LLM can produce richer,
        more targeted analysis — even when VFFinder is unavailable.
        """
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

        # ── Build supplementary context from available data sources ──
        extra_context_parts: list[str] = []

        if source_code:
            lang_label = language or "unknown"
            extra_context_parts.append(
                f"\n## Vulnerable Source Code ({lang_label})\n"
                f"```{lang_label}\n{source_code[:3000]}\n```"
            )

        if patch_diffs:
            diff_texts = []
            for pd in patch_diffs[:3]:
                diff_text = pd.get("diff", "")
                if diff_text:
                    diff_texts.append(diff_text[:1500])
            if diff_texts:
                extra_context_parts.append(
                    "\n## Patch Diffs (showing what was fixed)\n"
                    + "\n---\n".join(diff_texts)
                )

        if reference_content:
            ref_texts = []
            for rc in reference_content[:3]:
                text = rc.get("text", rc.get("content", ""))
                if text:
                    ref_texts.append(text[:1000])
            if ref_texts:
                extra_context_parts.append(
                    "\n## Reference / Advisory Content\n"
                    + "\n---\n".join(ref_texts)
                )

        extra_context = "\n".join(extra_context_parts)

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
{extra_context}

Provide a comprehensive analysis including:
1. Attack vectors and entry points (specific URLs/routes).
2. Exploitable functions or components.
3. Input validation gaps.
4. Exploit strategy recommendations.
5. Your confidence in the analysis (0-1).
6. vulnerable_parameter: Identify the EXACT HTTP header name (e.g. "Accept header"), query parameter name (e.g. "?file= query param"), or request body field that carries the attack payload. Be as specific as possible — this field is critical for exploit generation.
7. entry_points: List specific exploitable URLs or routes (e.g. "/robots.txt", "/api/v1/files").
8. vulnerability_description: Write a concise description of the vulnerability suitable for exploit code generation, explaining what the bug is, how it is triggered, and what the attacker can achieve.
9. affected_components: List affected software components, libraries, or modules.
10. recommendations: List actionable exploitation recommendations (specific techniques, encoding, depth variations, etc.). If patch diffs are provided, derive concrete recommendations from what the fix changes."""),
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
                "extra_context": extra_context,
            })

            # Populate source_code_snippet if we have source code but the LLM didn't set it
            if source_code and not result.source_code_snippet:
                result.source_code_snippet = source_code[:2000]
            if language and not result.language:
                result.language = language

            # Enrich with fields from cve_data that the LLM won't populate
            result = self._enrich_analysis_from_cve_data(result, cve_data)
            return result

        except Exception as e:
            self.logger.error("llm_analysis_failed", error=str(e))
            # Return fallback analysis with cve_data enrichment — preserve
            # source_code_snippet and language so downstream generators
            # still receive whatever data we have.
            fallback = AnalysisResult(
                vulnerability_type=cve_data.get("vulnerability_type", "unknown"),
                severity_assessment=cve_data.get("severity", "unknown"),
                attack_vectors=[],
                exploitable_functions=[],
                input_validation_gaps=[],
                exploit_strategy="Requires manual analysis",
                confidence_score=0.3,
                source_code_snippet=source_code[:2000] if source_code else None,
                language=language,
            )
            return self._enrich_analysis_from_cve_data(fallback, cve_data)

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

            # Parse JSON from LLM response
            vulnerable_functions = []
            security_issues = []
            try:
                import re as _re
                json_match = _re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', content)
                if json_match:
                    parsed = json.loads(json_match.group(1))
                else:
                    json_match = _re.search(r'\{[\s\S]*\}', content)
                    parsed = json.loads(json_match.group(0)) if json_match else {}

                vulnerable_functions = parsed.get("vulnerable_functions", [])
                security_issues = parsed.get("security_issues", [])
            except (json.JSONDecodeError, AttributeError):
                self.logger.debug("code_analysis_json_parse_failed")

            return {
                "cve_id": cve_id,
                "language": language,
                "analysis": content,
                "vulnerable_functions": vulnerable_functions,
                "security_issues": security_issues,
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

            # Parse JSON from LLM response
            attack_vectors = []
            entry_points = []
            prerequisites = []
            try:
                import re as _re
                json_match = _re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', content)
                if json_match:
                    parsed = json.loads(json_match.group(1))
                else:
                    json_match = _re.search(r'\{[\s\S]*\}', content)
                    parsed = json.loads(json_match.group(0)) if json_match else {}

                attack_vectors = parsed.get("attack_vectors", [])
                entry_points = parsed.get("entry_points", [])
                prerequisites = parsed.get("prerequisites", [])
            except (json.JSONDecodeError, AttributeError):
                self.logger.debug("attack_surface_json_parse_failed")

            return {
                "attack_vectors": attack_vectors,
                "entry_points": entry_points,
                "prerequisites": prerequisites,
                "analysis": content,
            }

        except Exception as e:
            self.logger.error("attack_surface_identification_failed", error=str(e))
            return {
                "attack_vectors": [],
                "error": str(e),
            }
