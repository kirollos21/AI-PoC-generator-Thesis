"""
Analyzer Agent for vulnerability analysis using LLMs.

Architecture: Evidence-gathering → LLM synthesis → deterministic enrichment.

1. Gather evidence from multiple sources (deterministic + focused LLM calls):
   - CVE entity extraction with few-shot learning
   - Patch diff analysis (3-stage pipeline)
   - Reference content analysis
   - Intra-procedural taint analysis (AST-based)
2. Synthesise all evidence into AnalysisResult via a single LLM call.
3. Deterministically enrich fields the LLM may not populate.
"""

import asyncio
import json
import os
import re
from dataclasses import dataclass, field as dc_field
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


# ═══════════════════════════════════════════════════════════════════════
# AnalysisResult — contract with generator agents (all fields consumed)
# ═══════════════════════════════════════════════════════════════════════


class AttackVector(BaseModel):
    """Attack vector model."""

    vector_type: str = Field(description="Type of attack vector")
    description: str = Field(description="Description of the attack")
    entry_point: str = Field(description="Entry point for exploitation")
    complexity: str = Field(description="LOW, MEDIUM, or HIGH")
    prerequisites: list[str] = Field(default_factory=list)


class AnalysisResult(BaseModel):
    """Structured analysis result — consumed by generator agents."""

    vulnerability_type: str = Field(description="Type of vulnerability")
    severity_assessment: str = Field(description="Severity assessment")
    attack_vectors: list[AttackVector] = Field(default_factory=list)
    exploitable_functions: list[str] = Field(default_factory=list)
    input_validation_gaps: list[str] = Field(default_factory=list)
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
        description="Relevant vulnerable code snippet — focused on suspect functions when localization is available",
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
    # Enhanced patch diff analysis fields
    exploit_primitives: Optional[list[dict[str, str]]] = Field(
        default=None,
        description=(
            "Exploit primitives derived from patch analysis — each with "
            "attacker_control, attacker_effect, bypass_hypothesis, payload_template"
        ),
    )
    patch_completeness: Optional[str] = Field(
        default=None,
        description="Patch completeness assessment: complete, partial, or uncertain",
    )
    detected_cwe: Optional[str] = Field(
        default=None,
        description="CWE ID detected from deterministic patch pattern matching",
    )
    # Multi-step exploit chain detection
    is_multi_step: bool = Field(
        default=False,
        description="Whether this CVE requires a multi-step exploit chain",
    )
    exploit_stages: list[dict[str, str]] = Field(
        default_factory=list,
        description=(
            "Ordered exploit stages for multi-step CVEs, each with: "
            "stage_name, objective, technique, output_feeds_next"
        ),
    )


# ═══════════════════════════════════════════════════════════════════════
# Evidence Bundle — all data gathered before synthesis
# ═══════════════════════════════════════════════════════════════════════


@dataclass
class EvidenceBundle:
    """Aggregated evidence for a single CVE analysis."""

    # CVE metadata
    cve_id: str = ""
    cve_description: str = ""
    vulnerability_type: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    severity: Optional[str] = None
    cwe_id: Optional[str] = None
    affected_product: Optional[str] = None
    affected_vendor: Optional[str] = None
    affected_versions: list = dc_field(default_factory=list)

    # From CVE entity extraction (LLM, few-shot)
    cve_entities: dict = dc_field(default_factory=dict)

    # From patch_diff_analyzer (deterministic + LLM)
    patch_analysis: Optional[dict] = None

    # From reference content analysis (LLM)
    reference_analysis: Optional[dict] = None

    # From taint analysis (deterministic, intra-procedural)
    taint_flow_summary: str = ""

    # From vulnerability localization (CVE-guided code focusing)
    localization_rationale: str = ""
    focused_source: Optional[dict] = None  # {function_name: source_code}
    suspect_functions: list = dc_field(default_factory=list)

    # Raw source code for context
    source_code: Optional[str] = None
    source_files: Optional[dict] = None
    language: Optional[str] = None
    framework: Optional[str] = None


# ═══════════════════════════════════════════════════════════════════════
# Unified LLM Client
# ═══════════════════════════════════════════════════════════════════════


class AnalyzerLLMClient:
    """Unified LLM client for all analyzer operations.

    Wraps either LangChain ChatModel (preferred for structured output) or
    falls back to the raw Anthropic/OpenAI SDK (for text-in/text-out calls
    like patch_diff_analyzer callbacks).
    """

    def __init__(self) -> None:
        self._chat_model = None  # LangChain ChatModel
        self._raw_client = None  # Raw SDK client
        self._raw_model: str = ""
        self._raw_provider: str = ""
        self._initialized = False
        self._logger = logger.bind(component="analyzer_llm")

    def initialize(self) -> bool:
        """Initialize LLM clients from settings. Returns True on success."""
        provider = settings.llm.primary_provider

        # Initialize LangChain chat model (for structured output)
        try:
            if provider == "anthropic":
                from langchain_anthropic import ChatAnthropic
                self._chat_model = ChatAnthropic(
                    model=settings.llm.anthropic_model,
                    temperature=0.2,
                    max_tokens=4096,
                    api_key=settings.llm.anthropic_api_key,
                )
            elif provider == "openai":
                from langchain_openai import ChatOpenAI
                self._chat_model = ChatOpenAI(
                    model=settings.llm.openai_model,
                    temperature=0.2,
                    max_tokens=4096,
                    api_key=settings.llm.openai_api_key,
                )
        except (ImportError, Exception) as e:
            self._logger.warning("langchain_init_failed", error=str(e))

        # Initialize raw SDK client (for text callbacks to patch_diff_analyzer)
        try:
            if provider == "anthropic":
                import anthropic
                api_key = (
                    os.getenv("LLM_ANTHROPIC_API_KEY")
                    or os.getenv("ANTHROPIC_API_KEY")
                    or settings.llm.anthropic_api_key
                )
                if api_key:
                    self._raw_client = anthropic.Anthropic(api_key=api_key)
                    self._raw_model = os.getenv("LLM_ANTHROPIC_MODEL", settings.llm.anthropic_model)
                    self._raw_provider = "anthropic"
            elif provider == "openai":
                from openai import OpenAI
                api_key = (
                    os.getenv("LLM_OPENAI_API_KEY")
                    or os.getenv("OPENAI_API_KEY")
                    or settings.llm.openai_api_key
                )
                if api_key and not api_key.startswith("sk-your"):
                    self._raw_client = OpenAI(api_key=api_key)
                    self._raw_model = os.getenv("LLM_OPENAI_MODEL", settings.llm.openai_model)
                    self._raw_provider = "openai"
        except (ImportError, Exception) as e:
            self._logger.warning("raw_sdk_init_failed", error=str(e))

        self._initialized = bool(self._chat_model or self._raw_client)
        self._logger.info(
            "llm_client_initialized",
            has_chat_model=self._chat_model is not None,
            has_raw_client=self._raw_client is not None,
            provider=provider,
        )
        return self._initialized

    @property
    def available(self) -> bool:
        return self._initialized

    @property
    def has_chat_model(self) -> bool:
        return self._chat_model is not None

    @property
    def chat_model(self):
        """LangChain chat model for structured output chains."""
        return self._chat_model

    async def synthesize(
        self,
        system_prompt: str,
        user_prompt: str,
        output_model: type[BaseModel],
    ) -> BaseModel:
        """LLM call with Pydantic structured output parsing."""
        from langchain_core.prompts import ChatPromptTemplate
        from langchain_core.output_parsers import PydanticOutputParser

        parser = PydanticOutputParser(pydantic_object=output_model)
        prompt = ChatPromptTemplate.from_messages([
            ("system", system_prompt + "\n\n{format_instructions}"),
            ("user", "{user_input}"),
        ])
        chain = prompt | self._chat_model | parser
        return await chain.ainvoke({
            "format_instructions": parser.get_format_instructions(),
            "user_input": user_prompt,
        })

    def call_text(self, prompt: str, system: str = "", max_tokens: int = 2000) -> str:
        """Text-in/text-out LLM call (for CVE entity extraction, reference analysis,
        and patch_diff_analyzer callbacks)."""
        if self._raw_provider == "anthropic":
            msg = self._raw_client.messages.create(
                model=self._raw_model,
                max_tokens=max_tokens,
                temperature=0.1,
                system=system or "You are a security researcher. Respond with precise, structured JSON.",
                messages=[{"role": "user", "content": prompt}],
            )
            return msg.content[0].text
        elif self._raw_provider == "openai":
            resp = self._raw_client.chat.completions.create(
                model=self._raw_model,
                max_tokens=max_tokens,
                temperature=0.1,
                messages=[
                    {"role": "system", "content": system or "You are a security researcher. Respond with precise, structured JSON."},
                    {"role": "user", "content": prompt},
                ],
            )
            return resp.choices[0].message.content

        # Fallback: use LangChain chat model synchronously via the async wrapper
        raise RuntimeError("No raw LLM client available for call_text")

    def parse_json(self, response: str) -> dict:
        """Extract JSON from LLM response text."""
        json_match = re.search(r'```(?:json)?\s*([\s\S]*?)\s*```', response)
        if json_match:
            json_str = json_match.group(1)
        else:
            json_match = re.search(r'\{[\s\S]*\}', response)
            json_str = json_match.group(0) if json_match else response

        try:
            return json.loads(json_str)
        except json.JSONDecodeError:
            return {}


# ═══════════════════════════════════════════════════════════════════════
# Analyzer Agent
# ═══════════════════════════════════════════════════════════════════════


class AnalyzerAgent(BaseAgent):
    """
    Analyzer agent for vulnerability analysis.

    Uses an evidence-gathering → LLM synthesis pipeline:
    1. Gather evidence (CVE entities, patch diffs, references, taint flows)
    2. Synthesise into AnalysisResult via a single LLM call
    3. Enrich with deterministic fields (CVSS, versions, type-specific hints)
    """

    MAX_DESCRIPTION_CHARS = 3000
    MAX_SOURCE_CODE_CHARS = 15000

    def __init__(
        self,
        agent_id: str = "analyzer-1",
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        super().__init__(
            agent_id=agent_id,
            agent_type="analyzer",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )
        self.settings = settings
        self.llm = AnalyzerLLMClient()
        self.example_db = None  # Few-shot CVE examples (initialized on start)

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
                parameters={"cve_data": "dict (required)", "workflow_id": "string (optional)"},
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.ANALYZE_SOURCE_CODE.value,
                description="Perform deep source code analysis",
                parameters={"source_code": "string (required)", "cve_id": "string (optional)", "language": "string (optional)"},
                timeout=600,
            ),
            AgentCapability(
                action=ActionType.IDENTIFY_ATTACK_SURFACE.value,
                description="Identify exploitable entry points",
                parameters={"cve_data": "dict (required)", "source_code": "string (optional)"},
                timeout=600,
            ),
        ]

    async def start(self) -> None:
        """Start the agent and initialize LLM client."""
        self.llm.initialize()

        if not self.llm.available:
            self.logger.warning("llm_not_available", message="Agent will use fallback analysis")

        # Initialize few-shot example database
        if self.settings.analyzer.use_few_shot_examples:
            try:
                from src.agents.specialized_exploits.vffinder_examples import CVEExampleDatabase
                self.example_db = CVEExampleDatabase()
                self.logger.info("few_shot_examples_loaded")
            except Exception as e:
                self.logger.warning("few_shot_examples_failed", error=str(e))

        await super().start()

    # ── Message Handling ──────────────────────────────────────────────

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
                    self.agent_id, {},
                    error={"message": f"Unknown action: {message.action}"},
                )
        except Exception as e:
            self.logger.error("message_handling_error", error=str(e), message_id=message.message_id)
            return message.create_response(
                self.agent_id, {},
                error={"message": str(e), "type": type(e).__name__},
            )

    async def _handle_analyze_vulnerability(self, message: Message) -> ResponseMessage:
        """Handle vulnerability analysis — the main pipeline."""
        cve_data = message.payload.get("cve_data")
        workflow_id = message.payload.get("workflow_id")
        source_code = message.payload.get("source_code")
        language = message.payload.get("language")
        source_files = message.payload.get("source_files")
        patch_diffs = message.payload.get("patch_diffs", [])
        reference_content = message.payload.get("reference_content", [])

        if not cve_data:
            raise AnalysisException("cve_data is required")

        cve_id = cve_data.get("cve_id", "unknown")

        # Extract source from diffs if no other source available
        if patch_diffs and not source_code and not source_files:
            source_code = self._extract_source_from_diffs(patch_diffs)

        self.logger.info(
            "analyzing_vulnerability",
            cve_id=cve_id,
            workflow_id=workflow_id,
            has_source_code=bool(source_code or source_files),
            has_patch_diffs=bool(patch_diffs),
            has_reference_content=bool(reference_content),
        )

        try:
            # Phase 1: Gather evidence
            bundle = await self._gather_evidence(
                cve_data, source_code, language, source_files,
                patch_diffs, reference_content,
            )

            # Phase 2: Synthesise into AnalysisResult
            analysis = await self._synthesize_analysis(bundle)

            # Phase 3: Deterministic enrichment
            analysis = self._enrich_from_evidence(analysis, bundle)

            # Guarantee vulnerability_description is populated
            if not analysis.vulnerability_description:
                analysis.vulnerability_description = cve_data.get("description", "")

            # Multi-step detection (if not already detected)
            if not analysis.is_multi_step and not analysis.exploit_stages:
                await self._detect_multi_step_if_missing(analysis, cve_data)

            self.logger.info(
                "vulnerability_analyzed",
                cve_id=cve_id,
                vulnerability_type=analysis.vulnerability_type,
                confidence=analysis.confidence_score,
                has_vulnerable_parameter=bool(analysis.vulnerable_parameter),
                has_entry_points=bool(analysis.entry_points),
            )

            # Merge additional_config and patch analysis into top-level dict for generator access
            analysis_dict = analysis.model_dump()
            if analysis.additional_config:
                analysis_dict.update(analysis.additional_config)
            # Pass through patch analysis fields that consumers read directly
            pa = bundle.patch_analysis or {}
            for key in ("vulnerable_code_blocks", "fixed_code_blocks", "residual_attack_surface"):
                if pa.get(key) and key not in analysis_dict:
                    analysis_dict[key] = pa[key]

            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id, "workflow_id": workflow_id, "analysis": analysis_dict},
            )

        except Exception as e:
            self.logger.error("analysis_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    # ── Phase 1: Evidence Gathering ───────────────────────────────────

    async def _gather_evidence(
        self,
        cve_data: dict,
        source_code: Optional[str],
        language: Optional[str],
        source_files: Optional[dict],
        patch_diffs: list[dict],
        reference_content: list[dict],
    ) -> EvidenceBundle:
        """Gather all available evidence for a CVE analysis."""
        cve_id = cve_data.get("cve_id", "unknown")
        description = cve_data.get("description", "")

        # Parse CVSS score
        raw_cvss = cve_data.get("cvss_score")
        parsed_cvss = None
        if raw_cvss not in (None, "N/A", ""):
            try:
                parsed_cvss = float(raw_cvss)
            except (ValueError, TypeError):
                pass

        bundle = EvidenceBundle(
            cve_id=cve_id,
            cve_description=description,
            vulnerability_type=cve_data.get("vulnerability_type"),
            cvss_score=parsed_cvss,
            cvss_vector=cve_data.get("cvss_vector"),
            severity=cve_data.get("severity"),
            cwe_id=cve_data.get("cwe_id"),
            affected_product=cve_data.get("affected_product"),
            affected_vendor=cve_data.get("affected_vendor"),
            affected_versions=cve_data.get("affected_versions", []),
            source_code=source_code,
            source_files=source_files,
            language=language,
        )

        if not self.llm.available:
            self.logger.warning("llm_not_available_for_evidence", cve_id=cve_id)
            return bundle

        # Step 1: CVE entity extraction (few-shot learning)
        # Run in thread — _extract_cve_entities calls self.llm.call_text() (sync HTTP).
        try:
            bundle.cve_entities = await asyncio.to_thread(
                self._extract_cve_entities,
                cve_id, description, cve_data.get("vulnerability_type"),
            )
        except Exception as e:
            self.logger.warning("cve_entity_extraction_failed", error=str(e))

        # Step 2: Patch diff analysis (3-stage pipeline)
        # Run in thread — pipeline calls self.llm.call_text() (sync HTTP).
        if patch_diffs:
            try:
                bundle.patch_analysis = await asyncio.to_thread(
                    self._run_patch_analysis,
                    patch_diffs, cve_id, source_files, cve_data.get("vulnerability_type"),
                )
                if bundle.patch_analysis:
                    self._merge_patch_into_entities(bundle.cve_entities, bundle.patch_analysis)
            except Exception as e:
                self.logger.warning("patch_analysis_failed", error=str(e))

        # Step 3: Reference content analysis
        # Run in thread — calls self.llm.call_text() (sync HTTP).
        if reference_content:
            try:
                bundle.reference_analysis = await asyncio.to_thread(
                    self._analyze_reference_content,
                    reference_content, cve_id,
                )
            except Exception as e:
                self.logger.warning("reference_analysis_failed", error=str(e))

        # Step 4: Vulnerability localization (CVE-guided code focusing)
        # When patches are available, the patch diff pipeline already identifies
        # vulnerable functions precisely — localization would be redundant.
        # When no patches exist, localization is the primary mechanism for
        # connecting CVE descriptions to specific code regions.
        # Runs regardless of whether references are present — localization and
        # reference analysis provide complementary signals.
        has_source = bool(source_code or source_files)
        has_patches = bool(bundle.patch_analysis)
        if has_source and not has_patches:
            # Run in thread — localization calls self.llm.call_text() (sync HTTP).
            try:
                await asyncio.to_thread(
                    self._run_vulnerability_localization,
                    bundle, source_code, source_files, language, cve_data,
                )
            except Exception as e:
                self.logger.warning("vulnerability_localization_failed", error=str(e))

        # Step 5: Taint analysis (intra-procedural, AST-based, CPU-bound)
        if source_code or source_files:
            try:
                taint_source_code = source_code
                taint_source_files = source_files

                # If we localized, run taint on focused source for better precision
                if bundle.focused_source:
                    taint_source_files = bundle.focused_source
                    taint_source_code = None

                bundle.taint_flow_summary = await asyncio.to_thread(
                    self._run_taint_analysis,
                    taint_source_code, taint_source_files, language,
                    cve_data.get("vulnerability_type"),
                )
            except Exception as e:
                self.logger.warning("taint_analysis_failed", error=str(e))

        # Step 6: Framework detection
        code_for_detection = source_code or ""
        if not code_for_detection and source_files:
            code_for_detection = "\n".join(list(source_files.values())[:3])
        if code_for_detection:
            bundle.framework = self._detect_framework(code_for_detection, language)

        self.logger.info(
            "evidence_gathered",
            cve_id=cve_id,
            has_entities=bool(bundle.cve_entities),
            has_patch=bool(bundle.patch_analysis),
            has_references=bool(bundle.reference_analysis),
            has_localization=bool(bundle.suspect_functions),
            has_focused_source=bool(bundle.focused_source),
            has_taint=bool(bundle.taint_flow_summary),
            framework=bundle.framework,
        )
        return bundle

    # ── Phase 2: LLM Synthesis ────────────────────────────────────────

    async def _synthesize_analysis(self, bundle: EvidenceBundle) -> AnalysisResult:
        """Synthesise all evidence into AnalysisResult via a single LLM call."""
        if not self.llm.has_chat_model:
            self.logger.warning("no_chat_model_for_synthesis")
            return self._fallback_analysis(bundle)

        # Build comprehensive prompt from evidence
        prompt_parts: list[str] = []
        prompt_parts.append(f"CVE ID: {bundle.cve_id}")
        prompt_parts.append(f"Description: {bundle.cve_description[:self.MAX_DESCRIPTION_CHARS]}")

        if bundle.vulnerability_type:
            prompt_parts.append(f"Vulnerability Type: {bundle.vulnerability_type}")
        if bundle.cvss_score is not None:
            prompt_parts.append(f"CVSS Score: {bundle.cvss_score}")
        if bundle.severity:
            prompt_parts.append(f"Severity: {bundle.severity}")
        if bundle.cwe_id:
            prompt_parts.append(f"CWE: {bundle.cwe_id}")

        # CVE entities from few-shot extraction
        if bundle.cve_entities:
            ent = bundle.cve_entities
            prompt_parts.append("\n## CVE Entity Analysis")
            if ent.get("attack_vector"):
                prompt_parts.append(f"Attack Vector: {ent['attack_vector']}")
            if ent.get("root_cause"):
                prompt_parts.append(f"Root Cause: {ent['root_cause']}")
            if ent.get("impact"):
                prompt_parts.append(f"Impact: {ent['impact']}")
            if ent.get("vulnerable_components"):
                prompt_parts.append(f"Vulnerable Components: {', '.join(ent['vulnerable_components'])}")
            if ent.get("key_indicators"):
                prompt_parts.append(f"Key Indicators: {', '.join(str(i) for i in ent['key_indicators'][:10])}")

        # Patch analysis (highest-signal data)
        if bundle.patch_analysis:
            pa = bundle.patch_analysis
            prompt_parts.append("\n## Patch Diff Analysis")
            if pa.get("vulnerability_mechanism"):
                prompt_parts.append(f"Vulnerability Mechanism: {pa['vulnerability_mechanism']}")
            if pa.get("triggering_input"):
                prompt_parts.append(f"Triggering Input: {pa['triggering_input']}")
            if pa.get("missing_validation"):
                prompt_parts.append(f"Missing Validation: {pa['missing_validation']}")
            vuln_param = pa.get("vulnerable_parameter", {})
            if isinstance(vuln_param, dict) and vuln_param.get("name"):
                prompt_parts.append(f"Vulnerable Parameter: {vuln_param['name']} ({vuln_param.get('type', '?')} via {vuln_param.get('method', '?')})")
            if pa.get("vulnerable_functions"):
                prompt_parts.append(f"Vulnerable Functions: {', '.join(pa['vulnerable_functions'][:5])}")
            if pa.get("data_flow_description"):
                prompt_parts.append(f"Data Flow: {pa['data_flow_description']}")
            for ep in (pa.get("exploit_primitives") or [])[:3]:
                if isinstance(ep, dict):
                    prompt_parts.append(f"Exploit Primitive: control={ep.get('attacker_control','?')}, effect={ep.get('attacker_effect','?')}, bypass={ep.get('bypass_hypothesis','?')}")
                    if ep.get("payload_template"):
                        prompt_parts.append(f"  Payload template: {ep['payload_template']}")
            # Include vulnerable code blocks
            for fn, code in list((pa.get("vulnerable_code_blocks") or {}).items())[:2]:
                prompt_parts.append(f"\nVulnerable Code ({fn}):\n```\n{code[:1000]}\n```")
            for fn, code in list((pa.get("fixed_code_blocks") or {}).items())[:2]:
                prompt_parts.append(f"\nFixed Code ({fn}):\n```\n{code[:800]}\n```")

        # Reference content analysis
        if bundle.reference_analysis:
            ra = bundle.reference_analysis
            prompt_parts.append("\n## Reference Content Analysis")
            if ra.get("poc_payloads"):
                prompt_parts.append(f"Known PoC Payloads: {ra['poc_payloads'][:3]}")
            if ra.get("attack_endpoints"):
                prompt_parts.append(f"Known Endpoints: {ra['attack_endpoints'][:5]}")
            if ra.get("vulnerable_parameters"):
                prompt_parts.append(f"Known Vulnerable Parameters: {ra['vulnerable_parameters'][:5]}")
            if ra.get("attack_steps"):
                prompt_parts.append(f"Attack Steps: {ra['attack_steps'][:5]}")

        # Taint analysis
        if bundle.taint_flow_summary:
            prompt_parts.append(f"\n## Confirmed Data Flow Paths\n{bundle.taint_flow_summary}")

        # Vulnerability localization results (when no patches available)
        if bundle.suspect_functions:
            prompt_parts.append("\n## Vulnerability Localization")
            if bundle.localization_rationale:
                prompt_parts.append(f"Assessment: {bundle.localization_rationale}")
            prompt_parts.append("Suspect functions (ranked by likelihood):")
            for sf in bundle.suspect_functions[:5]:
                prompt_parts.append(
                    f"- {sf['function_name']} (confidence: {sf['confidence']:.0%}): "
                    f"{sf['reason']}"
                )

        # Source code — prefer focused (localized) source over raw dump
        if bundle.focused_source:
            lang = bundle.language or "unknown"
            prompt_parts.append(f"\n## Focused Vulnerable Code ({lang})")
            prompt_parts.append(
                "These functions were identified as most likely vulnerable "
                "based on CVE description and code structure analysis:"
            )
            char_budget = self.MAX_SOURCE_CODE_CHARS
            for fn_name, fn_code in bundle.focused_source.items():
                if char_budget <= 0:
                    break
                snippet = fn_code[:char_budget]
                prompt_parts.append(f"\n### {fn_name}\n```{lang}\n{snippet}\n```")
                char_budget -= len(snippet)
        elif bundle.source_code:
            lang = bundle.language or "unknown"
            prompt_parts.append(f"\n## Source Code ({lang})\n```{lang}\n{bundle.source_code[:3000]}\n```")

        user_prompt = "\n".join(prompt_parts)

        system_prompt = (
            "You are a security researcher analyzing vulnerabilities for exploit generation. "
            "Given evidence about a CVE, produce a comprehensive, actionable analysis. "
            "Be specific — name exact parameters, endpoints, functions. "
            "If patch diffs are provided, derive your analysis from what the fix changes. "
            "If exploit primitives are provided, incorporate them into your strategy. "
            "If vulnerability localization identified suspect functions with focused code, "
            "analyze those functions in detail — they are the most likely vulnerable code."
        )

        try:
            result = await self.llm.synthesize(system_prompt, user_prompt, AnalysisResult)
            return result
        except Exception as e:
            self.logger.error("synthesis_failed", error=str(e))
            return self._fallback_analysis(bundle)

    def _fallback_analysis(self, bundle: EvidenceBundle) -> AnalysisResult:
        """Produce a minimal AnalysisResult when LLM synthesis fails."""
        ent = bundle.cve_entities
        return AnalysisResult(
            vulnerability_type=bundle.vulnerability_type or ent.get("inferred_vuln_type", "unknown"),
            severity_assessment=bundle.severity or "unknown",
            exploit_strategy=ent.get("attack_vector", "Requires manual analysis"),
            vulnerability_description=bundle.cve_description,
            confidence_score=0.3,
            source_code_snippet=bundle.source_code[:2000] if bundle.source_code else None,
            language=bundle.language,
        )

    # ── Phase 3: Deterministic Enrichment ─────────────────────────────

    def _enrich_from_evidence(
        self, result: AnalysisResult, bundle: EvidenceBundle,
    ) -> AnalysisResult:
        """Backfill AnalysisResult fields from evidence that the LLM may not populate."""

        # CVSS score
        if result.cvss_score is None and bundle.cvss_score is not None:
            result.cvss_score = bundle.cvss_score

        # Attack complexity from CVSS vector
        if result.attack_complexity is None and bundle.cvss_vector:
            if "AC:H" in bundle.cvss_vector:
                result.attack_complexity = "HIGH"
            elif "AC:L" in bundle.cvss_vector:
                result.attack_complexity = "LOW"

        # Product / vendor / versions
        if not result.affected_product:
            result.affected_product = bundle.affected_product
        if not result.affected_vendor:
            result.affected_vendor = bundle.affected_vendor
        if not result.affected_versions:
            result.affected_versions = bundle.affected_versions

        # Framework
        if not result.framework and bundle.framework:
            result.framework = bundle.framework

        # Language
        if not result.language and bundle.language:
            result.language = bundle.language

        # Source code snippet — prefer focused (localized) source
        # The snippet budget is generous when we have focused source (already
        # curated to the most relevant functions), smaller for raw dumps.
        if not result.source_code_snippet:
            if bundle.focused_source:
                # Focused source is already curated — pass through generously
                result.source_code_snippet = "\n\n".join(
                    f"# {fn}\n{code}" for fn, code in list(bundle.focused_source.items())[:5]
                )[:8000]
            else:
                pa = bundle.patch_analysis or {}
                vuln_blocks = pa.get("vulnerable_code_blocks", {})
                if vuln_blocks:
                    result.source_code_snippet = "\n\n".join(
                        f"# {fn}\n{code}" for fn, code in list(vuln_blocks.items())[:3]
                    )[:4000]
                elif pa.get("vulnerable_code"):
                    vc = pa["vulnerable_code"]
                    result.source_code_snippet = ("\n".join(vc) if isinstance(vc, list) else str(vc))[:4000]
                elif bundle.source_code:
                    result.source_code_snippet = bundle.source_code[:3000]

        # Vulnerable file path
        if not result.vulnerable_file_path:
            if bundle.patch_analysis:
                affected = bundle.patch_analysis.get("affected_files", [])
                if affected:
                    result.vulnerable_file_path = affected[0]
            elif bundle.suspect_functions:
                # Use the top suspect's file path from localization
                top = bundle.suspect_functions[0]
                if top.get("file_path") and top["file_path"] != "<source>":
                    result.vulnerable_file_path = top["file_path"]

        # Vulnerable function — use localization if no other source
        if not result.vulnerable_function:
            if result.exploitable_functions:
                result.vulnerable_function = result.exploitable_functions[0]
            elif bundle.suspect_functions:
                result.vulnerable_function = bundle.suspect_functions[0].get("function_name")

        # Taint flow summary
        if not result.taint_flow_summary and bundle.taint_flow_summary:
            result.taint_flow_summary = bundle.taint_flow_summary

        # Patch analysis fields
        pa = bundle.patch_analysis or {}
        if not result.exploit_primitives and pa.get("exploit_primitives"):
            result.exploit_primitives = pa["exploit_primitives"]
        if not result.patch_completeness and pa.get("patch_completeness"):
            result.patch_completeness = pa["patch_completeness"]
        if not result.detected_cwe and pa.get("primary_cwe"):
            result.detected_cwe = pa["primary_cwe"]

        # Type-specific hints (additional_config)
        if not result.additional_config:
            result.additional_config = self._infer_type_specific_config(
                result.vulnerability_type,
                bundle,
            )

        return result

    # ── Multi-Step Detection ──────────────────────────────────────────

    async def _detect_multi_step_if_missing(
        self,
        analysis: AnalysisResult,
        cve_data: dict,
    ) -> None:
        """Lightweight LLM pass to detect multi-step exploitation chains.

        Updates ``analysis`` in-place. Silently no-ops if LLM unavailable.
        """
        if not self.llm.has_chat_model:
            return

        from langchain_core.prompts import ChatPromptTemplate

        description = analysis.vulnerability_description or cve_data.get("description", "")
        exploit_strategy = analysis.exploit_strategy or ""
        entry_points = ", ".join(analysis.entry_points[:5]) or "unknown"
        vuln_type = analysis.vulnerability_type or cve_data.get("vulnerability_type", "unknown")

        prompt = ChatPromptTemplate.from_messages([
            ("system",
             "You are a security expert specialising in exploit chain analysis. "
             "Respond ONLY with a valid JSON object — no markdown, no prose."),
            ("user",
             """Determine if exploiting this CVE requires MULTIPLE SEQUENTIAL STEPS.

CVE: {cve_id}
Vulnerability type: {vuln_type}
Description: {description}
Exploit strategy: {exploit_strategy}
Known entry points: {entry_points}

Multi-step examples: SSRF -> internal credential extraction -> authenticated RCE;
deserialization gadget chain construction; race condition with timed parallel requests;
auth bypass requiring multiple HTTP operations before achieving the objective.

Respond with ONLY this JSON (no markdown fences):
{{
  "is_multi_step": true | false,
  "reasoning": "one sentence",
  "exploit_stages": [
    {{
      "stage_name": "short label",
      "objective": "what this step achieves",
      "technique": "how to accomplish it",
      "output_feeds_next": "data/access passed to the next stage"
    }}
  ]
}}

If is_multi_step is false, set exploit_stages to [].
"""),
        ])

        chain = prompt | self.llm.chat_model

        try:
            result = await chain.ainvoke({
                "cve_id": cve_data.get("cve_id", "unknown"),
                "vuln_type": vuln_type,
                "description": description[:1500],
                "exploit_strategy": exploit_strategy[:500],
                "entry_points": entry_points[:300],
            })

            content = result.content if hasattr(result, "content") else str(result)
            content = re.sub(r"```(?:json)?\s*", "", content).replace("```", "").strip()

            parsed = json.loads(content)
            if parsed.get("is_multi_step"):
                analysis.is_multi_step = True
                raw_stages = parsed.get("exploit_stages", [])
                if isinstance(raw_stages, list):
                    analysis.exploit_stages = [s for s in raw_stages if isinstance(s, dict)]
                self.logger.info(
                    "multi_step_detected",
                    cve_id=cve_data.get("cve_id"),
                    num_stages=len(analysis.exploit_stages),
                )

        except (json.JSONDecodeError, Exception) as exc:
            self.logger.debug("multi_step_detection_failed", error=str(exc))

    # ── Evidence Gathering Helpers ────────────────────────────────────

    def _extract_cve_entities(
        self, cve_id: str, description: str, vulnerability_type: Optional[str] = None,
    ) -> dict:
        """Extract entities from CVE description using LLM with few-shot learning."""
        truncated = description[:self.MAX_DESCRIPTION_CHARS]

        # Build few-shot examples
        few_shot = ""
        if self.example_db:
            if vulnerability_type:
                examples = self.example_db.get_examples_by_type(vulnerability_type, 3)
            else:
                examples = self.example_db.get_similar_examples(description, 3)
            if examples:
                few_shot = "\n\nHere are example CVEs with correctly extracted entities:\n"
                few_shot += self.example_db.format_examples_for_prompt(examples)
                few_shot += "\nNow extract entities from the target CVE using the same format:\n"

        prompt = f"""Analyze this CVE description and extract key entities:{few_shot}

Target CVE:
CVE ID: {cve_id}
Description: {truncated}

Extract the following information in JSON format:
{{
    "vendor_product_version": ["list of vendor, product, and version info"],
    "attack_vector": "how the vulnerability is triggered (e.g., crafted HTTP request, malicious input)",
    "root_cause": "underlying cause (e.g., missing input validation, improper bounds checking)",
    "impact": "what happens when exploited (e.g., arbitrary code execution, information disclosure)",
    "vulnerable_components": ["specific components, classes, functions, or modules mentioned"],
    "class_names": ["Java/C# class names or similar identifiers"],
    "inferred_vuln_type": "vulnerability type (sql_injection, xss, path_traversal, command_injection, etc.)",
    "key_indicators": ["important keywords or patterns that indicate how to exploit"]
}}

Focus on concrete, actionable information that would help identify the vulnerable code."""

        response = self.llm.call_text(prompt)
        return self.llm.parse_json(response)

    def _run_patch_analysis(
        self, patch_diffs: list[dict], cve_id: str,
        source_files: Optional[dict], vulnerability_type: Optional[str],
    ) -> Optional[dict]:
        """Run the 3-stage patch diff pipeline."""
        from src.agents.specialized_exploits.patch_diff_analyzer import PatchDiffAnalyzer

        pipeline = PatchDiffAnalyzer(
            llm_caller=self.llm.call_text if self.llm.available else None,
            json_parser=self.llm.parse_json if self.llm.available else None,
        )
        result = pipeline.analyze(
            patch_diffs=patch_diffs,
            cve_id=cve_id,
            source_files=source_files,
            vulnerability_type=vulnerability_type,
        )
        analysis = result.to_legacy_dict()

        # Quality gate: discard if no meaningful data
        if not analysis.get("vulnerable_functions"):
            return None
        return analysis

    @staticmethod
    def _merge_patch_into_entities(cve_entities: dict, patch_analysis: dict) -> None:
        """Merge patch analysis results into CVE entities for richer synthesis."""
        if not patch_analysis or not cve_entities:
            return

        # Enrich vulnerable_components
        existing = cve_entities.get("vulnerable_components", [])
        for fn in patch_analysis.get("vulnerable_functions", []):
            if fn not in existing:
                existing.append(fn)
        cve_entities["vulnerable_components"] = existing

        # Enrich key_indicators
        indicators = cve_entities.get("key_indicators", [])
        if patch_analysis.get("triggering_input"):
            indicators.append(f"triggering_input: {patch_analysis['triggering_input']}")
        if patch_analysis.get("missing_validation"):
            indicators.append(f"missing_validation: {patch_analysis['missing_validation']}")
        for ep in (patch_analysis.get("exploit_primitives") or [])[:3]:
            if isinstance(ep, dict) and ep.get("bypass_hypothesis"):
                indicators.append(f"exploit_bypass: {ep['bypass_hypothesis']}")
        if patch_analysis.get("primary_cwe"):
            indicators.append(f"detected_cwe: {patch_analysis['primary_cwe']}")
        cve_entities["key_indicators"] = indicators

        # Update root_cause if patch has more detail
        mechanism = patch_analysis.get("vulnerability_mechanism", "")
        if mechanism and len(mechanism) > len(cve_entities.get("root_cause", "")):
            cve_entities["root_cause"] = mechanism

    def _analyze_reference_content(
        self, reference_content: list[dict], cve_id: str,
    ) -> Optional[dict]:
        """Analyze reference content for PoC payloads, endpoints, parameters."""
        # Prioritize references with exploit info
        exploit_refs = [r for r in reference_content if r.get("vuln_info", {}).get("has_exploit_info")]
        other_refs = [r for r in reference_content if not r.get("vuln_info", {}).get("has_exploit_info")]
        ordered = (exploit_refs + other_refs)[:3]

        ref_text = ""
        all_code_blocks: list[str] = []
        for rc in ordered:
            ref_text += f"\n\n--- Reference: {rc.get('url', 'unknown')} ---\n"
            ref_text += rc.get("content", "")[:3000]
            all_code_blocks.extend(rc.get("code_blocks", []))

        if not ref_text.strip() and not all_code_blocks:
            return None

        code_block_text = ""
        if all_code_blocks:
            code_block_text = "\n\nCODE BLOCKS FROM REFERENCES:\n"
            for i, cb in enumerate(all_code_blocks[:5], 1):
                code_block_text += f"\n```\n# Block {i}\n{cb[:1000]}\n```\n"

        prompt = f"""Analyze these security references about {cve_id} and extract exploitation details.

REFERENCE CONTENT:
{ref_text[:6000]}
{code_block_text}

Extract in JSON format:
{{
    "poc_payloads": ["list of actual exploit payloads or attack strings found"],
    "attack_endpoints": ["list of specific URLs/routes/API endpoints mentioned as targets"],
    "vulnerable_parameters": ["list of parameter/header/field names mentioned as attack vectors"],
    "exploit_code_blocks": ["any PoC code snippets that demonstrate the exploit"],
    "attack_steps": ["ordered list of steps to exploit this vulnerability"],
    "expected_response": "what response indicates successful exploitation"
}}

Only include items explicitly mentioned in the references. Do not fabricate payloads."""

        response = self.llm.call_text(prompt)
        return self.llm.parse_json(response)

    def _run_taint_analysis(
        self,
        source_code: Optional[str],
        source_files: Optional[dict],
        language: Optional[str],
        vulnerability_type: Optional[str],
    ) -> str:
        """Run intra-procedural taint analysis and return formatted summary."""
        from src.agents.specialized_exploits.taint_analyzer import TaintAnalyzer

        analyzer = TaintAnalyzer()
        lang = language or "unknown"

        if source_files and len(source_files) > 1:
            flows = analyzer.analyze_multi_file(
                file_contents=source_files,
                language=lang,
                vulnerability_type=vulnerability_type,
            )
        elif source_code:
            flows = analyzer.analyze(
                source_code=source_code,
                language=lang,
                vulnerability_type=vulnerability_type,
            )
        else:
            return ""

        if flows:
            self.logger.info("taint_flows_found", num_flows=len(flows))
            return TaintAnalyzer.format_for_prompt(flows)
        return ""

    def _run_vulnerability_localization(
        self,
        bundle: EvidenceBundle,
        source_code: Optional[str],
        source_files: Optional[dict],
        language: Optional[str],
        cve_data: dict,
    ) -> None:
        """Run CVE-guided vulnerability localization on source code.

        Uses a compact structural code map + CVE entities to identify
        which functions are most likely vulnerable, replacing the old
        keyword-matching approach with semantic understanding.

        Updates bundle in-place with:
          - suspect_functions: ranked list of suspect function dicts
          - focused_source: extracted source code for suspect functions
          - localization_rationale: explanation of why these functions
        """
        from src.agents.specialized_exploits.vulnerability_localizer import (
            CodeMapExtractor,
            VulnerabilityLocalizer,
        )

        lang = language or "unknown"
        extractor = CodeMapExtractor()

        # Build source files dict for the extractor
        files_for_map = source_files or {}
        if not files_for_map and source_code:
            files_for_map = {"<source>": source_code}

        # Step 1: Extract structural code map (deterministic, fast)
        code_map = extractor.extract(files_for_map, lang)

        if not code_map.all_functions():
            self.logger.debug("no_functions_in_code_map", num_files=len(code_map.files))
            return

        # Step 2: Localize vulnerability (LLM-guided or heuristic fallback)
        localizer = VulnerabilityLocalizer(
            llm_caller=self.llm.call_text if self.llm.available else None,
            json_parser=self.llm.parse_json if self.llm.available else None,
        )
        result = localizer.localize(
            code_map=code_map,
            cve_id=bundle.cve_id,
            cve_description=bundle.cve_description,
            vulnerability_type=cve_data.get("vulnerability_type"),
            cve_entities=bundle.cve_entities,
            source_files=files_for_map,
            reference_analysis=bundle.reference_analysis,
        )

        # Store results in bundle
        bundle.localization_rationale = result.localization_rationale
        bundle.focused_source = result.focused_source if result.focused_source else None
        bundle.suspect_functions = [
            {
                "file_path": s.file_path,
                "function_name": s.function_name,
                "reason": s.reason,
                "confidence": s.confidence,
            }
            for s in result.suspects
        ]

        self.logger.info(
            "vulnerability_localized",
            cve_id=bundle.cve_id,
            num_suspects=len(result.suspects),
            has_focused_source=bool(bundle.focused_source),
            top_suspect=result.suspects[0].function_name if result.suspects else "none",
        )

    # ── Utility Methods ───────────────────────────────────────────────

    @staticmethod
    def _extract_source_from_diffs(patch_diffs: list[dict]) -> Optional[str]:
        """Extract pre-fix (vulnerable) source code from patch diffs."""
        lines: list[str] = []
        for pd in patch_diffs:
            diff_text = pd.get("diff", "")
            for line in diff_text.splitlines():
                if line.startswith("--- a/"):
                    lines.append(f"\n# === {line[6:]} ===")
                elif line.startswith("@@"):
                    lines.append(f"\n# {line}")
                elif line.startswith("-") and not line.startswith("---"):
                    lines.append(line[1:])
                elif line.startswith(" "):
                    lines.append(line[1:])
        code = "\n".join(lines).strip()
        return code if code else None

    @staticmethod
    def _detect_framework(source_code: str, language: Optional[str] = None) -> Optional[str]:
        """Detect web framework from source code imports/patterns."""
        code_lower = source_code.lower()
        checks = [
            # Python
            ("from flask import", "Flask"), ("from flask ", "Flask"), ("import flask", "Flask"),
            ("from django", "Django"), ("import django", "Django"),
            ("from fastapi", "FastAPI"), ("import fastapi", "FastAPI"),
            ("from werkzeug", "Flask/Werkzeug"),
            ("import odoo", "Odoo"), ("from odoo", "Odoo"),
            # JavaScript / TypeScript
            ("require('express')", "Express"), ('require("express")', "Express"),
            ("from 'express'", "Express"), ("import express", "Express"),
            ("require('koa')", "Koa"), ("require('fastify')", "Fastify"),
            ("from 'next", "Next.js"),
            # Java
            ("@springbootapplication", "Spring Boot"),
            ("@requestmapping", "Spring"), ("@restcontroller", "Spring"),
            ("import javax.servlet", "Java Servlet"), ("import jakarta.servlet", "Jakarta Servlet"),
            ("@path", "JAX-RS"),
            # Ruby
            ("class applicationcontroller", "Rails"), ("rails.application", "Rails"),
            ("sinatra", "Sinatra"),
            # PHP
            ("use illuminate\\", "Laravel"), ("route::", "Laravel"),
            ("symfony\\", "Symfony"), ("codeigniter", "CodeIgniter"),
            # Go
            ("net/http", "Go net/http"),
            ("github.com/gin-gonic", "Gin"), ("github.com/gorilla/mux", "Gorilla"),
            # C#
            ("microsoft.aspnetcore", "ASP.NET Core"),
            ("[apicontroller]", "ASP.NET Core"), ("[httpget]", "ASP.NET Core"),
        ]
        for pattern, framework in checks:
            if pattern in code_lower:
                return framework
        return None

    @staticmethod
    def _infer_type_specific_config(
        vuln_type: str, bundle: EvidenceBundle,
    ) -> Optional[dict]:
        """Infer type-specific configuration hints from CVE metadata."""
        desc = bundle.cve_description.lower()
        product = (bundle.affected_product or "").lower()
        attack_vector = bundle.cve_entities.get("attack_vector", "")
        root_cause = bundle.cve_entities.get("root_cause", "")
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
            config["os_type"] = "windows" if any(k in combined for k in ("windows", "iis", ".net")) else "linux"
        elif vt == "ssrf":
            config["ssrf_type"] = "blind" if "blind" in combined else "basic"
        elif vt == "auth_bypass":
            if "jwt" in combined or "token" in combined:
                config["bypass_type"] = "jwt"
            elif "sql" in combined:
                config["bypass_type"] = "sqli"
            else:
                config["bypass_type"] = "logic"

        return config if config else None

    # ── Secondary Message Handlers ────────────────────────────────────

    async def _handle_analyze_source_code(self, message: Message) -> ResponseMessage:
        """Handle source code analysis request."""
        source_code = message.payload.get("source_code")
        cve_id = message.payload.get("cve_id")
        language = message.payload.get("language", "unknown")

        if not source_code:
            raise AnalysisException("source_code is required")

        try:
            if not self.llm.has_chat_model:
                return message.create_response(
                    self.agent_id,
                    {"cve_id": cve_id, "code_analysis": {"error": "LLM not available"}},
                )

            from langchain_core.prompts import ChatPromptTemplate
            prompt = ChatPromptTemplate.from_messages([
                ("system", "You are an expert code security auditor. Analyze the provided source code for vulnerabilities."),
                ("user", "Analyze this {language} code:\n\n```{language}\n{source_code}\n```\n\nProvide:\n1. Vulnerable functions and lines\n2. Security issues found\n3. Potential exploits\n4. Recommendations\n\nRespond in JSON format."),
            ])
            chain = prompt | self.llm.chat_model
            result = await chain.ainvoke({"language": language, "source_code": source_code[:4000]})
            content = result.content if hasattr(result, "content") else str(result)

            parsed = self.llm.parse_json(content)
            return message.create_response(self.agent_id, {
                "cve_id": cve_id,
                "code_analysis": {
                    "language": language, "analysis": content,
                    "vulnerable_functions": parsed.get("vulnerable_functions", []),
                    "security_issues": parsed.get("security_issues", []),
                },
            })
        except Exception as e:
            self.logger.error("code_analysis_failed", error=str(e))
            return message.create_response(
                self.agent_id, {"cve_id": cve_id}, error={"message": str(e)},
            )

    async def _handle_identify_attack_surface(self, message: Message) -> ResponseMessage:
        """Handle attack surface identification request."""
        cve_data = message.payload.get("cve_data")
        source_code = message.payload.get("source_code")
        if not cve_data:
            raise AnalysisException("cve_data is required")

        cve_id = cve_data.get("cve_id", "unknown")

        try:
            if not self.llm.has_chat_model:
                return message.create_response(self.agent_id, {"cve_id": cve_id, "attack_surface": {}})

            from langchain_core.prompts import ChatPromptTemplate
            source_ctx = f"\nSource code snippet:\n```\n{source_code[:2000]}\n```" if source_code else ""
            prompt = ChatPromptTemplate.from_messages([
                ("system", "You are a penetration tester identifying attack surfaces."),
                ("user", "Identify attack surface for:\nCVE: {cve_id}\nType: {vuln_type}\nDescription: {description}\n{source_context}\n\nList attack vectors with entry points, prerequisites, and complexity. Respond in JSON."),
            ])
            chain = prompt | self.llm.chat_model
            result = await chain.ainvoke({
                "cve_id": cve_id,
                "vuln_type": cve_data.get("vulnerability_type", "unknown"),
                "description": cve_data.get("description", ""),
                "source_context": source_ctx,
            })
            content = result.content if hasattr(result, "content") else str(result)
            parsed = self.llm.parse_json(content)
            return message.create_response(self.agent_id, {
                "cve_id": cve_id,
                "attack_surface": {
                    "attack_vectors": parsed.get("attack_vectors", []),
                    "entry_points": parsed.get("entry_points", []),
                    "prerequisites": parsed.get("prerequisites", []),
                    "analysis": content,
                },
            })
        except Exception as e:
            self.logger.error("attack_surface_failed", error=str(e))
            return message.create_response(
                self.agent_id, {"cve_id": cve_id}, error={"message": str(e)},
            )
