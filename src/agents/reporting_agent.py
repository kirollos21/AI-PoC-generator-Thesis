"""
Reporting Agent for generating security reports.

Creates professional penetration-testing-style reports documenting the entire
exploit development and validation process — useful whether the exploit
succeeded or not.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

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
from src.data_ingestion.knowledge_module.repository import ReportRepository
from src.data_ingestion.knowledge_module.database import Database
from src.utils.exceptions import ReportingException

logger = structlog.get_logger()


class ReportingAgent(BaseAgent):
    """
    Reporting agent for generating security reports.

    Produces pentest-grade reports that document findings, attack surface
    reconnaissance, exploit development iterations, and validation evidence.
    """

    def __init__(
        self,
        agent_id: str = "reporter-1",
        database: Optional[Database] = None,
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        super().__init__(
            agent_id=agent_id,
            agent_type="reporter",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.settings = settings
        self.database = database or Database()
        self.report_repo: Optional[ReportRepository] = None

        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)

        self.logger = logger.bind(
            component="reporting_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        return [
            AgentCapability(
                action=ActionType.GENERATE_REPORT.value,
                description="Generate comprehensive security report",
                parameters={
                    "cve_id": "string (required)",
                    "workflow_data": "dict (required)",
                    "workflow_id": "string (optional)",
                    "output_format": "string (optional, default: markdown)",
                },
                timeout=300,
            ),
        ]

    async def start(self) -> None:
        await self.database.init_async_db()
        async with self.database.get_async_session() as session:
            self.report_repo = ReportRepository(session)
        await super().start()

    async def stop(self) -> None:
        await self.database.close_async()
        await super().stop()

    async def handle_message(self, message: RequestMessage) -> Optional[ResponseMessage]:
        try:
            if message.action == ActionType.GENERATE_REPORT:
                return await self._handle_generate_report(message)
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

    async def _handle_generate_report(self, message: RequestMessage) -> ResponseMessage:
        cve_id = message.payload.get("cve_id")
        workflow_data = message.payload.get("workflow_data")
        workflow_id = message.payload.get("workflow_id", "unknown")
        output_format = message.payload.get("output_format", "markdown")

        if not cve_id or not workflow_data:
            raise ReportingException("cve_id and workflow_data are required")

        self.logger.info(
            "generating_report",
            cve_id=cve_id,
            workflow_id=workflow_id,
            format=output_format,
        )

        try:
            report_content = self._generate_markdown_report(cve_id, workflow_data)

            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            filename = f"{cve_id}_{timestamp}.md"
            report_path = self.reports_dir / filename

            with open(report_path, 'w') as f:
                f.write(report_content)

            # Write structured JSON alongside markdown for the GUI report viewer.
            # Augment the raw workflow_data with pre-computed report fields so the
            # frontend can render them directly without re-deriving them.
            data_path = self.reports_dir / f"{workflow_id}_{timestamp}_data.json"
            try:
                augmented = dict(workflow_data)
                augmented["executive_summary"] = self._generate_executive_summary(workflow_data)
                augmented["remediation_data"] = self._generate_remediation_data(workflow_data)
                with open(data_path, 'w') as f:
                    json.dump(augmented, f, default=str, indent=2)
            except Exception as _e:
                self.logger.warning("gui_data_write_failed", error=str(_e))

            if self.report_repo:
                async with self.database.get_async_session() as session:
                    self.report_repo = ReportRepository(session)

                    report_data = {
                        "cve_id": cve_id,
                        "report_type": "full",
                        "title": f"Security Report - {cve_id}",
                        "executive_summary": self._generate_executive_summary(workflow_data),
                        "vulnerability_details": json.dumps(workflow_data.get("vulnerability_data", {})),
                        "exploit_documentation": workflow_data.get("exploit", {}).get("code", ""),
                        "validation_evidence": json.dumps(workflow_data.get("validation_result", {})),
                        "remediation_guidance": self._generate_remediation_guidance(workflow_data),
                        "file_path": str(report_path),
                        "file_size_bytes": report_path.stat().st_size,
                        "generation_metadata": {
                            "workflow_id": workflow_id,
                            "format": output_format,
                            "timestamp": timestamp,
                        },
                    }

                    report = await self.report_repo.create(report_data)
                    await session.commit()

                    self.logger.info(
                        "report_stored_in_database",
                        report_id=report.id,
                    )

            self.logger.info(
                "report_generated",
                cve_id=cve_id,
                path=str(report_path),
            )

            return message.create_response(
                self.agent_id,
                {
                    "cve_id": cve_id,
                    "workflow_id": workflow_id,
                    "report_path": str(report_path),
                    "report_data_path": str(data_path) if data_path.exists() else None,
                    "report_size": report_path.stat().st_size,
                    "format": output_format,
                },
            )

        except Exception as e:
            self.logger.error("report_generation_failed", error=str(e), cve_id=cve_id)
            return message.create_response(
                self.agent_id,
                {"cve_id": cve_id},
                error={"message": str(e), "type": type(e).__name__},
            )

    # =====================================================================
    # Report generation
    # =====================================================================

    def _generate_markdown_report(self, cve_id: str, workflow_data: dict) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        vuln_data = workflow_data.get("vulnerability_data", {})
        analysis = workflow_data.get("analysis", {})
        exploit = workflow_data.get("exploit", {})
        validation = workflow_data.get("validation_result", {})
        session_summary = _resolve_session_summary(workflow_data)
        refinement_history = workflow_data.get("refinement_history", [])
        dimensional_scores = workflow_data.get("dimensional_scores", [])

        validated = validation.get("success", False)
        target_url = workflow_data.get("target_url", "N/A")
        generation_method = exploit.get("generation_method", "unknown")
        total_iterations = workflow_data.get("refinement_iteration", 0)

        # Determine overall outcome for the report framing
        outcome = self._determine_outcome(
            validated, validation, session_summary,
            environment_handle=workflow_data.get("environment_handle"),
        )

        sections = []

        # ── Header ──
        sections.append(f"# Penetration Test Report: {cve_id}\n")
        sections.append(f"**Generated**: {timestamp}  ")
        sections.append(f"**Workflow ID**: {workflow_data.get('workflow_id', 'N/A')}  ")
        sections.append(f"**Target**: {target_url}  ")
        sections.append(f"**Outcome**: {outcome['label']}  ")
        sections.append("")

        # ── Executive Summary ──
        sections.append("---\n")
        sections.append("## Executive Summary\n")
        sections.append(self._generate_executive_summary(workflow_data))

        # ── 1. Vulnerability Profile ──
        sections.append("---\n")
        sections.append("## 1. Vulnerability Profile\n")
        sections.append(self._build_vulnerability_profile(cve_id, vuln_data, analysis))

        # ── 2. Attack Surface Analysis ──
        sections.append("---\n")
        sections.append("## 2. Attack Surface Analysis\n")
        sections.append(self._build_attack_surface_section(analysis, session_summary))

        # ── 3. Patch & Source Code Analysis ──
        patch_section = self._build_patch_analysis_section(analysis)
        if patch_section:
            sections.append("---\n")
            sections.append("## 3. Patch & Source Code Analysis\n")
            sections.append(patch_section)

        # ── 4. Exploitation Narrative ──
        sections.append("---\n")
        sections.append("## 4. Exploitation Narrative\n")
        sections.append(self._build_exploitation_narrative(
            exploit, session_summary, refinement_history,
            dimensional_scores, generation_method, total_iterations, outcome,
        ))

        # ── 5. Exploit Code ──
        sections.append("---\n")
        sections.append("## 5. Exploit Artifact\n")
        sections.append(self._build_exploit_artifact_section(exploit))

        # ── 6. Environment Provisioning ──
        env_section = self._build_environment_section(workflow_data)
        if env_section:
            sections.append("---\n")
            sections.append("## 6. Environment Provisioning\n")
            sections.append(env_section)

        # ── 7. Validation Evidence ──
        sections.append("---\n")
        sections.append("## 7. Validation Evidence\n")
        sections.append(self._build_validation_section(validation, outcome))

        # ── 8. Remediation Guidance ──
        sections.append("---\n")
        sections.append("## 8. Remediation Guidance\n")
        sections.append(self._generate_remediation_guidance(workflow_data))

        # ── 9. References ──
        sections.append("---\n")
        sections.append("## 9. References\n")
        sections.append(self._format_references(vuln_data.get("references", [])))

        # ── Footer ──
        sections.append("---\n")
        sections.append("## Appendix: Workflow Metadata\n")
        sections.append(self._build_metadata_appendix(workflow_data, outcome))

        sections.append("---\n")
        sections.append(
            "*This report was generated by the PoC Generator system for "
            "authorized security research and educational purposes only. "
            "Exploit code should only be used in authorized testing environments.*"
        )

        return "\n".join(sections)

    # ------------------------------------------------------------------
    # Outcome determination
    # ------------------------------------------------------------------

    def _determine_outcome(
        self, validated: bool, validation: dict, session_summary: dict,
        environment_handle: Optional[dict] = None,
    ) -> dict:
        # Environment provisioning failure precedes every other consideration:
        # if we never stood up a vulnerable target, no exploit can be graded.
        if environment_handle and str(environment_handle.get("status", "")).lower() not in ("ready", ""):
            return {
                "label": "NO TARGET - Environment Provisioning Failed",
                "severity": "info",
                "exploited": False,
                "partial": False,
                "env_failed": True,
            }

        if validated:
            return {
                "label": "EXPLOITED - Vulnerability Confirmed",
                "severity": "critical",
                "exploited": True,
                "partial": False,
            }

        partial_details = ""
        if isinstance(session_summary, dict):
            partial_details = session_summary.get("partial_success_details", "")

        evidence = validation.get("evidence", {})
        reasoning = evidence.get("reasoning", "")

        if partial_details:
            return {
                "label": "PARTIALLY EXPLOITED - Vulnerability Triggered but Exploit Incomplete",
                "severity": "high",
                "exploited": False,
                "partial": True,
                "partial_details": partial_details,
            }

        if "target" in reasoning.lower() and ("unreachable" in reasoning.lower() or "connection" in reasoning.lower()):
            return {
                "label": "INCONCLUSIVE - Target Unreachable During Validation",
                "severity": "medium",
                "exploited": False,
                "partial": False,
                "infra_issue": True,
            }

        return {
            "label": "NOT EXPLOITED - Exploit Did Not Achieve Confirmed Impact",
            "severity": "info",
            "exploited": False,
            "partial": False,
        }

    # ------------------------------------------------------------------
    # Executive Summary
    # ------------------------------------------------------------------

    def _generate_executive_summary(self, workflow_data: dict) -> str:
        vuln_data = workflow_data.get("vulnerability_data", {})
        analysis = workflow_data.get("analysis", {})
        validation = workflow_data.get("validation_result", {})
        exploit = workflow_data.get("exploit", {})
        session_summary = _resolve_session_summary(workflow_data)

        validated = validation.get("success", False)
        severity = vuln_data.get("severity", "Unknown")
        cvss = vuln_data.get("cvss_score", "N/A")
        vuln_type = analysis.get("vulnerability_type") or vuln_data.get("vulnerability_type", "Unknown")
        description = vuln_data.get("description", "")
        total_iterations = workflow_data.get("refinement_iteration", 0)
        generation_method = exploit.get("generation_method", "unknown")
        cve_id = cve_id_or(vuln_data)

        handle = workflow_data.get("environment_handle") or {}
        env_failed = (
            bool(handle)
            and str(handle.get("status", "")).lower() not in ("ready", "")
        )

        paragraphs = []

        # ── Paragraph 1: Lead sentence — outcome, CVE, type, severity, CVSS ──
        if env_failed:
            paragraphs.append(
                f"This report covers a security assessment of {cve_id}, a {vuln_type} "
                f"vulnerability rated {severity} with a CVSS score of {cvss}. "
                f"The pipeline was unable to complete end-to-end exploitation because "
                f"environment provisioning failed before a PoC could be generated or "
                f"validated. The assessment outcome is therefore INCONCLUSIVE — not "
                f"because the vulnerability was not present, but because no live target "
                f"could be confirmed ready within the configured budget."
            )
        elif validated:
            evidence = validation.get("evidence", {})
            confidence = evidence.get("confidence", None)
            conf_str = f" (confidence: {confidence:.0%})" if isinstance(confidence, float) else ""
            keywords = validation.get("success_indicators", {}).get("keywords_found", [])
            kw_str = (
                f" The validator matched {len(keywords)} success indicator(s): "
                + ", ".join(f"'{k}'" for k in keywords[:5])
                + ("." if len(keywords) <= 5 else f" and {len(keywords)-5} more.")
            ) if keywords else "."
            paragraphs.append(
                f"This report documents a CONFIRMED exploitation of {cve_id}, a {vuln_type} "
                f"vulnerability rated {severity} (CVSS {cvss}). A proof-of-concept "
                f"exploit was developed and validated successfully against a live "
                f"target environment{conf_str}.{kw_str}"
            )
        else:
            paragraphs.append(
                f"This report documents a security assessment of {cve_id}, a {vuln_type} "
                f"vulnerability rated {severity} (CVSS {cvss}). A proof-of-concept "
                f"exploit was developed and executed against a live target, but validation "
                f"did not confirm successful exploitation. The vulnerability may still be "
                f"present; the outcome reflects the limits of this automated assessment "
                f"rather than a definitive proof of unexploitability."
            )

        # ── Paragraph 2: Vulnerability context ──
        vendor = vuln_data.get("affected_vendor", "")
        product = vuln_data.get("affected_product", "")
        versions = vuln_data.get("affected_versions", [])
        affected_str = " ".join(filter(None, [vendor, product]))
        version_str = (
            f" Affected versions include: {', '.join(str(v) for v in versions[:4])}"
            + ("." if len(versions) <= 4 else f" and others.")
        ) if versions else ""
        attack_vector_str = ""
        vectors = analysis.get("attack_vectors", [])
        if vectors:
            v0 = vectors[0]
            if isinstance(v0, dict):
                vtype_str = v0.get("vector_type", "") or v0.get("type", "")
                vdesc = v0.get("description", "")
                if vtype_str and vdesc:
                    attack_vector_str = f" The primary attack vector is {vtype_str}: {vdesc}"
                elif vdesc:
                    attack_vector_str = f" The primary attack vector: {vdesc}"
        param = analysis.get("vulnerable_parameter", "")
        param_str = f" The vulnerable parameter is `{param}`." if param else ""
        if description or affected_str or version_str:
            desc_excerpt = description[:400].rsplit(" ", 1)[0] + "..." if len(description) > 400 else description
            ctx_parts = []
            if desc_excerpt:
                ctx_parts.append(desc_excerpt)
            if affected_str:
                ctx_parts.append(f"This affects {affected_str}.{version_str}")
            if attack_vector_str:
                ctx_parts.append(attack_vector_str.strip() + param_str)
            if ctx_parts:
                paragraphs.append(" ".join(ctx_parts))

        # ── Paragraph 3: Pipeline activity ──
        env_strategy = handle.get("strategy_used") or handle.get("strategy", "")
        env_wallclock = handle.get("wallclock_seconds", 0)
        env_attempts = handle.get("attempts_made", 0)
        tool_calls = 0
        approaches = []
        if isinstance(session_summary, dict):
            tool_calls = session_summary.get("tool_call_count", 0)
            approaches = session_summary.get("approaches_tried", [])
        activity_parts = []
        if env_strategy and not env_failed:
            time_str = f" in {env_wallclock:.0f}s" if env_wallclock else ""
            attempts_str = f" ({env_attempts} attempt(s))" if env_attempts > 1 else ""
            activity_parts.append(
                f"The vulnerable target was provisioned via the {env_strategy} "
                f"strategy{time_str}{attempts_str}."
            )
        method_desc = _humanize_method(generation_method)
        activity_parts.append(f"Exploit generation used: {method_desc}.")
        if tool_calls > 0:
            activity_parts.append(f"The exploit agent made {tool_calls} tool call(s) during the session.")
        if total_iterations > 0:
            activity_parts.append(f"The exploit went through {total_iterations} refinement iteration(s).")
        if approaches:
            activity_parts.append(
                f"Approaches attempted: {'; '.join(approaches[:3])}"
                + ("." if len(approaches) <= 3 else f"; and {len(approaches)-3} more.")
            )
        if activity_parts:
            paragraphs.append(" ".join(activity_parts))

        # ── Paragraph 4: Outcome details ──
        outcome_parts = []
        evidence = validation.get("evidence", {})
        reasoning = evidence.get("reasoning", "")
        exit_code = evidence.get("exit_code")
        if validated:
            if exit_code is not None:
                outcome_parts.append(f"The exploit exited with code {exit_code}.")
            success_score = validation.get("success_score")
            if success_score is not None:
                outcome_parts.append(f"Success score: {success_score:.2f}.")
            if reasoning:
                # Trim the reasoning to a concise excerpt for the summary
                reasoning_excerpt = reasoning[:400].rsplit(" ", 1)[0] + "..." if len(reasoning) > 400 else reasoning
                outcome_parts.append(f"Validator assessment: {reasoning_excerpt}")
        else:
            failure_reason = ""
            if isinstance(session_summary, dict):
                failure_reason = session_summary.get("failure_reason", "")
            if exit_code is not None:
                outcome_parts.append(f"The exploit exited with code {exit_code}.")
            if reasoning:
                reasoning_excerpt = reasoning[:400].rsplit(" ", 1)[0] + "..." if len(reasoning) > 400 else reasoning
                outcome_parts.append(f"Validator assessment: {reasoning_excerpt}")
            if failure_reason and failure_reason not in reasoning:
                outcome_parts.append(f"Session stopped because: {failure_reason}")
            if not env_failed and not exploit.get("code"):
                outcome_parts.append("No exploit code was produced by the generation stage.")
        if outcome_parts:
            paragraphs.append(" ".join(outcome_parts))

        # ── Paragraph 5: Defender takeaway ──
        if env_failed:
            paragraphs.append(
                f"Defenders should treat {cve_id} as unverified but potentially exploitable. "
                f"Patching to the fixed version remains the recommended action regardless "
                f"of this assessment outcome."
            )
        elif validated:
            patch_comp = analysis.get("patch_completeness", "")
            if patch_comp == "partial":
                paragraphs.append(
                    f"{cve_id} is confirmed exploitable in this environment. The vendor "
                    f"patch is assessed as INCOMPLETE — additional mitigations beyond "
                    f"patching are required. Prioritize immediate remediation and review "
                    f"the Remediation tab for specific technical controls."
                )
            else:
                paragraphs.append(
                    f"{cve_id} is confirmed exploitable in this environment. "
                    f"Organizations running affected {affected_str or 'software'} versions "
                    f"should apply the vendor patch immediately and review the Remediation "
                    f"tab for detection indicators and technical mitigations."
                )
        else:
            paragraphs.append(
                f"While exploitation was not confirmed in this run, {cve_id} carries a "
                f"{severity} rating (CVSS {cvss}) and should be patched promptly. "
                f"The failure to confirm exploitation does not imply the vulnerability "
                f"is unexploitable in all environments."
            )

        return "\n\n".join(paragraphs) + "\n"

    # ------------------------------------------------------------------
    # 1. Vulnerability Profile
    # ------------------------------------------------------------------

    def _build_vulnerability_profile(
        self, cve_id: str, vuln_data: dict, analysis: dict,
    ) -> str:
        parts = []

        parts.append("### CVE Information\n")
        parts.append(f"| Field | Value |")
        parts.append(f"|---|---|")
        parts.append(f"| **CVE ID** | {cve_id} |")
        parts.append(f"| **Severity** | {vuln_data.get('severity', 'Unknown')} |")
        parts.append(f"| **CVSS Score** | {vuln_data.get('cvss_score', 'N/A')} |")
        parts.append(f"| **CVSS Vector** | {vuln_data.get('cvss_vector', 'N/A')} |")
        parts.append(f"| **CWE** | {vuln_data.get('cwe_id', 'Unknown')} - {vuln_data.get('cwe_name', '')} |")
        parts.append(f"| **Published** | {vuln_data.get('published_date', 'Unknown')} |")
        parts.append(f"| **Product** | {vuln_data.get('affected_vendor', 'Unknown')} {vuln_data.get('affected_product', 'Unknown')} |")
        parts.append("")

        # Detected CWE from patch analysis (may differ from NVD)
        detected_cwe = analysis.get("detected_cwe")
        if detected_cwe:
            nvd_cwe = vuln_data.get("cwe_id", "")
            if detected_cwe != nvd_cwe:
                parts.append(
                    f"> **Note**: Patch diff analysis detected **{detected_cwe}** which "
                    f"{'supplements' if nvd_cwe and nvd_cwe != 'Unknown' else 'provides'} "
                    f"the NVD classification ({nvd_cwe or 'not assigned'}).\n"
                )

        # Affected versions
        versions = vuln_data.get("affected_versions", [])
        if versions:
            if isinstance(versions, list) and versions:
                parts.append("### Affected Versions\n")
                for v in versions[:10]:
                    parts.append(f"- {v}")
                parts.append("")

        # Description
        desc = vuln_data.get("description", "")
        if desc:
            parts.append(f"### Description\n\n{desc}\n")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 2. Attack Surface Analysis
    # ------------------------------------------------------------------

    def _build_attack_surface_section(self, analysis: dict, session_summary: dict) -> str:
        parts = []

        # Attack vectors from analyzer
        vectors = analysis.get("attack_vectors", [])
        if vectors:
            parts.append("### Identified Attack Vectors\n")
            for i, v in enumerate(vectors, 1):
                if isinstance(v, dict):
                    desc = v.get("description", str(v))
                    vtype = v.get("vector_type", "")
                    entry = v.get("entry_point", "")
                    complexity = v.get("complexity", "")
                    parts.append(f"**{i}. {vtype or 'Vector'}**")
                    parts.append(f"- Description: {desc}")
                    if entry:
                        parts.append(f"- Entry Point: {entry}")
                    if complexity:
                        parts.append(f"- Complexity: {complexity}")
                    parts.append("")
                else:
                    parts.append(f"{i}. {v}")
            parts.append("")

        # Exploit strategy
        strategy = analysis.get("exploit_strategy", "")
        if strategy:
            parts.append(f"### Exploit Strategy\n\n{strategy}\n")

        # Exploitable functions
        funcs = analysis.get("exploitable_functions", [])
        if funcs:
            parts.append("### Exploitable Functions\n")
            parts.append("\n".join(f"- `{f}`" for f in funcs[:15]))
            parts.append("")

        # Entry points
        entry_points = analysis.get("entry_points", [])
        if entry_points:
            parts.append("### Entry Points\n")
            parts.append("\n".join(f"- {ep}" for ep in entry_points[:10]))
            parts.append("")

        # Vulnerable parameter
        param = analysis.get("vulnerable_parameter", "")
        if param:
            parts.append(f"### Vulnerable Parameter\n\n`{param}`\n")

        # Input validation gaps
        gaps = analysis.get("input_validation_gaps", [])
        if gaps:
            parts.append("### Input Validation Gaps\n")
            parts.append("\n".join(f"- {g}" for g in gaps[:10]))
            parts.append("")

        # Reconnaissance findings from agentic session
        if isinstance(session_summary, dict):
            recon = session_summary.get("reconnaissance", [])
            env_facts = session_summary.get("environment_facts", {})

            if recon:
                parts.append("### Live Reconnaissance Findings\n")
                parts.append(
                    "*The following was discovered by probing the target during "
                    "the exploit development session:*\n"
                )
                for r in recon:
                    parts.append(f"- {r}")
                parts.append("")

            if env_facts:
                parts.append("### Discovered Environment Details\n")
                parts.append("| Property | Value |")
                parts.append("|---|---|")
                for k, v in env_facts.items():
                    parts.append(f"| {k} | {v} |")
                parts.append("")

        # Taint flow
        taint = analysis.get("taint_flow_summary", "")
        if taint:
            parts.append(f"### Confirmed Data Flow (Source to Sink)\n\n{taint}\n")

        if not parts:
            parts.append("No attack surface analysis available.\n")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 3. Patch & Source Code Analysis
    # ------------------------------------------------------------------

    def _build_patch_analysis_section(self, analysis: dict) -> str:
        """Only rendered when patch diff analysis produced results."""
        parts = []

        # Exploit primitives
        primitives = analysis.get("exploit_primitives", [])
        if primitives:
            parts.append("### Exploit Primitives\n")
            parts.append(
                "Each primitive describes a concrete attack vector derived from "
                "analyzing the security patch:\n"
            )
            for i, ep in enumerate(primitives[:5], 1):
                if not isinstance(ep, dict):
                    continue
                parts.append(f"**Primitive {i}:**\n")
                parts.append(f"| Aspect | Detail |")
                parts.append(f"|---|---|")
                parts.append(f"| Attacker controls | {ep.get('attacker_control', 'N/A')} |")
                parts.append(f"| Security effect | {ep.get('attacker_effect', 'N/A')} |")
                parts.append(f"| Bypass strategy | {ep.get('bypass_hypothesis', 'N/A')} |")
                if ep.get("payload_template"):
                    parts.append(f"| Payload template | `{ep['payload_template']}` |")
                parts.append("")

        # Patch completeness
        patch_comp = analysis.get("patch_completeness")
        if patch_comp:
            parts.append("### Patch Completeness Assessment\n")
            if patch_comp == "partial":
                parts.append(
                    "**Status: INCOMPLETE** - The security patch does not fully "
                    "address the vulnerability. Residual attack surface remains:\n"
                )
                residual = analysis.get("residual_attack_surface", [])
                for r in residual:
                    parts.append(f"- {r}")
            else:
                parts.append("**Status: Complete** - The patch appears to address the vulnerability.\n")
            parts.append("")

        # Vulnerable code blocks
        vuln_blocks = analysis.get("vulnerable_code_blocks")
        if isinstance(vuln_blocks, dict) and vuln_blocks:
            parts.append("### Vulnerable Code (Pre-Fix)\n")
            for fn, code in list(vuln_blocks.items())[:3]:
                parts.append(f"**{fn}:**\n")
                parts.append(f"```\n{code[:1000]}\n```\n")

        # Fixed code blocks
        fix_blocks = analysis.get("fixed_code_blocks")
        if isinstance(fix_blocks, dict) and fix_blocks:
            parts.append("### Applied Fix (Post-Fix)\n")
            for fn, code in list(fix_blocks.items())[:3]:
                parts.append(f"**{fn}:**\n")
                parts.append(f"```\n{code[:1000]}\n```\n")

        # Code analysis narrative
        code_analysis = analysis.get("code_analysis", "")
        if code_analysis:
            parts.append(f"### Code Analysis\n\n{code_analysis[:2000]}\n")

        return "\n".join(parts) if parts else ""

    # ------------------------------------------------------------------
    # 4. Exploitation Narrative
    # ------------------------------------------------------------------

    def _build_exploitation_narrative(
        self,
        exploit: dict,
        session_summary: dict,
        refinement_history: list,
        dimensional_scores: list,
        generation_method: str,
        total_iterations: int,
        outcome: dict,
    ) -> str:
        parts = []

        parts.append(f"### Generation Method\n\n{_humanize_method(generation_method)}\n")

        if total_iterations > 0:
            parts.append(f"### Iteration Summary\n")
            parts.append(
                f"The exploit went through **{total_iterations}** refinement "
                f"iteration(s) before reaching the final state.\n"
            )

        # Refinement history timeline
        if refinement_history:
            parts.append("### Refinement Timeline\n")
            parts.append("| Attempt | Error Type | Score | Execution Time |")
            parts.append("|---|---|---|---|")
            for attempt in refinement_history:
                num = attempt.get("attempt_number", "?")
                err = attempt.get("error_type", "unknown").replace("_", " ")
                score = attempt.get("score", 0)
                exec_time = attempt.get("execution_time", 0)
                success = attempt.get("success", False)
                status = "pass" if success else err
                parts.append(
                    f"| {num} | {status} | {score:.2f} | {exec_time:.1f}s |"
                )
            parts.append("")

        # Dimensional progress scores
        if dimensional_scores:
            latest = dimensional_scores[-1]
            parts.append("### Exploit Progress Assessment\n")
            parts.append(
                "Multi-dimensional scoring shows progress along independent axes:\n"
            )
            parts.append("| Dimension | Score |")
            parts.append("|---|---|")
            dims = [
                ("Attack Surface", "correct_attack_surface"),
                ("Mechanism", "correct_mechanism"),
                ("Payload Format", "correct_payload_format"),
                ("Server Response", "server_response_quality"),
                ("Evidence Quality", "evidence_quality"),
            ]
            for label, key in dims:
                val = latest.get(key, 0)
                bar = _score_bar(val)
                parts.append(f"| {label} | {bar} {val:.2f} |")
            parts.append("")

        # Agentic session details
        if isinstance(session_summary, dict) and session_summary:
            tool_count = session_summary.get("tool_call_count", 0)
            turns = session_summary.get("conversation_turns", 0)

            if tool_count > 0:
                parts.append("### Agentic Session Activity\n")
                parts.append(f"- Tool calls executed: **{tool_count}**")
                parts.append(f"- Conversation turns: **{turns}**")
                parts.append("")

            # Approaches tried
            approaches = session_summary.get("approaches_tried", [])
            if approaches:
                parts.append("### Approaches Attempted\n")
                for a in approaches:
                    parts.append(f"- {a}")
                parts.append("")

            # Key observations
            observations = session_summary.get("observations", [])
            if observations:
                parts.append("### Key Observations\n")
                for o in observations:
                    parts.append(f"- {o}")
                parts.append("")

            # Hypotheses tested
            hypotheses = session_summary.get("hypotheses_tested", [])
            if hypotheses:
                parts.append("### Hypotheses Tested\n")
                parts.append("| Hypothesis | Result |")
                parts.append("|---|---|")
                for h in hypotheses[:10]:
                    if isinstance(h, dict):
                        parts.append(
                            f"| {h.get('hypothesis', 'N/A')} | {h.get('result', 'N/A')} |"
                        )
                parts.append("")

            # Partial success details
            partial = session_summary.get("partial_success_details", "")
            if partial:
                parts.append("### Partial Success Evidence\n")
                parts.append(
                    "The vulnerability was triggered but the exploit did not "
                    "achieve full confirmed impact:\n"
                )
                parts.append(f"```\n{partial[:2000]}\n```\n")

            # Failure reason
            failure = session_summary.get("failure_reason", "")
            if failure and not outcome.get("exploited"):
                parts.append(f"### Why the Session Stopped\n\n{failure}\n")

            # Suggested next direction (useful for follow-up)
            suggestion = session_summary.get("suggested_next_direction", "")
            if suggestion and not outcome.get("exploited"):
                parts.append(
                    f"### Suggested Next Direction\n\n"
                    f"*For follow-up investigation*: {suggestion}\n"
                )

            # Tool call log (compact)
            tool_history = session_summary.get("tool_call_history", [])
            if tool_history:
                parts.append("### Tool Call Log\n")
                parts.append(
                    "<details>\n<summary>Expand to see all tool calls "
                    f"({len(tool_history)} total)</summary>\n"
                )
                parts.append("| Step | Tool | Input | HTTP Status | Result |")
                parts.append("|---|---|---|---|---|")
                for rec in tool_history[:30]:
                    if isinstance(rec, dict):
                        step = rec.get("step", "?")
                        tool = rec.get("tool_name", "?")
                        inp = _escape_md(rec.get("input_summary", "")[:80])
                        status = rec.get("http_status", "")
                        out = _escape_md(rec.get("output_summary", "")[:80])
                        parts.append(f"| {step} | {tool} | {inp} | {status or '-'} | {out} |")
                parts.append("\n</details>\n")

        if not parts:
            parts.append("No exploitation narrative available.\n")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 5. Exploit Artifact
    # ------------------------------------------------------------------

    def _build_exploit_artifact_section(self, exploit: dict) -> str:
        parts = []

        code = exploit.get("code", "")
        language = exploit.get("language", "python")
        usage = exploit.get("usage", "")
        deps = exploit.get("dependencies", [])
        notes = exploit.get("notes", "")
        exploit_type = exploit.get("type", "")

        if exploit_type:
            parts.append(f"**Type**: {exploit_type}  ")
        if language:
            parts.append(f"**Language**: {language}  ")
        if notes:
            parts.append(f"**Notes**: {notes}  ")
        parts.append("")

        if usage:
            parts.append(f"### Usage\n\n```\n{usage}\n```\n")

        if deps:
            parts.append("### Dependencies\n")
            parts.append("\n".join(f"- `{d}`" for d in deps))
            parts.append("")

        if code:
            parts.append(f"### Source Code\n")
            parts.append(f"```{language}\n{code}\n```\n")
        else:
            parts.append("*No exploit code was produced.*\n")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 6. Environment Provisioning
    # ------------------------------------------------------------------

    def _build_environment_section(self, workflow_data: dict) -> str:
        """
        Describe how the vulnerable target was provisioned (or why it failed).

        When provisioning succeeded, document the strategy used, the readiness
        proof, and the endpoints the exploit targeted. When it failed, surface
        honest diagnostics — attempts tried, error types, root-cause hypothesis,
        and a candidate compose excerpt the user can inspect manually.
        """
        handle = workflow_data.get("environment_handle")
        if not handle:
            return ""

        status = str(handle.get("status", "")).lower()
        strategy = handle.get("strategy_used") or "(unknown)"
        attempts = handle.get("attempts_made", 0)
        wallclock = handle.get("wallclock_seconds", 0.0)
        llm_calls = handle.get("llm_calls_made", 0)

        parts = [
            "| Field | Value |",
            "|---|---|",
            f"| **Status** | `{status or 'unknown'}` |",
            f"| **Strategy used** | `{strategy}` |",
            f"| **Attempts made** | {attempts} |",
            f"| **LLM calls** | {llm_calls} |",
            f"| **Wallclock** | {wallclock}s |",
        ]
        if handle.get("target_url_internal"):
            parts.append(f"| **Internal URL (runner)** | `{handle['target_url_internal']}` |")
        if handle.get("target_url_external"):
            parts.append(f"| **External URL (host)** | `{handle['target_url_external']}` |")
        if handle.get("workflow_network_name"):
            parts.append(f"| **Workflow network** | `{handle['workflow_network_name']}` |")
        parts.append("")

        if status == "ready":
            parts.append("### Readiness Proof\n")
            proof = handle.get("readiness_proof") or {}
            if proof:
                parts.append(f"- reachability_ok: `{proof.get('reachability_ok')}`")
                parts.append(f"- version_ok: `{proof.get('version_ok')}`")
                parts.append(
                    f"- version_match_required: `{proof.get('version_match_required')}`, "
                    f"version_match_satisfied: `{proof.get('version_match_satisfied')}`"
                )
                parts.append(f"- surface_ok: `{proof.get('surface_ok')}`")
                parts.append(f"- surface_status_code: `{proof.get('surface_status_code')}`")
                if proof.get("version_observed"):
                    parts.append(
                        f"- version_observed (first 200 chars): "
                        f"`{str(proof['version_observed'])[:200]}`"
                    )
                excerpt = str(proof.get("raw_response_excerpt") or "")[:500]
                if excerpt:
                    parts.append("\n```\n" + excerpt + "\n```")
            else:
                parts.append("*No structured readiness proof captured.*")
            setup = handle.get("setup_hints") or []
            if setup:
                parts.append("\n### Source description\n")
                for s in setup:
                    parts.append(f"- {s}")
            setup_flow_md = _render_setup_flow_section(handle)
            if setup_flow_md:
                parts.append("")
                parts.append(setup_flow_md)
            parts.append("")
            return "\n".join(parts)

        # Failure path — honest diagnostics
        diag = handle.get("diagnostics") or {}
        parts.append(
            "> **Environment provisioning did not succeed.** "
            "The report below distinguishes this from an exploit that was developed "
            "but failed — no exploit could be validated because we could not stand up "
            "a vulnerable target within the budget.\n"
        )
        parts.append("### Diagnostics\n")
        if diag.get("reason"):
            parts.append(f"- **Stop reason**: `{diag['reason']}`")
        if diag.get("strategies_tried"):
            parts.append(
                f"- **Strategies tried**: {', '.join(f'`{s}`' for s in diag['strategies_tried'])}"
            )
        if diag.get("final_failure_type"):
            parts.append(f"- **Final failure type**: `{diag['final_failure_type']}`")
        if diag.get("final_error_summary"):
            parts.append(f"- **Final error**: {diag['final_error_summary']}")
        if diag.get("final_root_cause"):
            parts.append(f"- **Root-cause hypothesis**: {diag['final_root_cause']}")
        refinements = diag.get("final_suggested_refinements") or []
        if refinements:
            parts.append("\n### Suggested manual fixes\n")
            for s in refinements:
                parts.append(f"- {s}")

        setup_flow_md = _render_setup_flow_section(handle)
        if setup_flow_md:
            parts.append("")
            parts.append(setup_flow_md)

        history = handle.get("attempt_history") or []
        if history:
            parts.append(f"\n### Attempt history ({len(history)})\n")
            for i, att in enumerate(history, 1):
                parts.append(
                    f"**Attempt {i}** — strategy=`{att.get('strategy')}`, "
                    f"progress=`{att.get('progress_score')}`, "
                    f"hard_success=`{att.get('hard_success')}`, "
                    f"probe_success=`{att.get('probe_success')}`"
                )
                if att.get("probe_error"):
                    parts.append(f"  - probe_error: `{att['probe_error']}`")
                stderr_tail = (att.get("hard_stderr_tail") or "").strip()
                if stderr_tail:
                    parts.append("  - stderr tail:")
                    parts.append("    ```")
                    for line in stderr_tail.splitlines()[-6:]:
                        parts.append(f"    {line}")
                    parts.append("    ```")
                # Setup-flow per-attempt fields (show only when relevant)
                if (
                    att.get("setup_flow_ran")
                    or att.get("setup_flow_skip_reason")
                    or att.get("setup_flow_error")
                ):
                    parts.append(
                        f"  - setup_flow: ran=`{att.get('setup_flow_ran')}`, "
                        f"completed=`{att.get('setup_flow_completed')}`, "
                        f"refinements=`{att.get('setup_flow_refinements', 0)}`"
                    )
                    if att.get("setup_flow_skip_reason"):
                        parts.append(
                            f"    - skip_reason: `{att['setup_flow_skip_reason']}`"
                        )
                    if att.get("setup_flow_error"):
                        parts.append(
                            f"    - error: {str(att['setup_flow_error'])[:200]}"
                        )

        compose_excerpt = (diag.get("last_compose_excerpt") or "").strip()
        if compose_excerpt:
            parts.append("\n### Last compose attempted (excerpt)\n")
            parts.append("```yaml")
            parts.append(compose_excerpt[:2000])
            parts.append("```")

        parts.append("")
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 7. Validation Evidence
    # ------------------------------------------------------------------

    def _build_validation_section(self, validation: dict, outcome: dict) -> str:
        parts = []

        success = validation.get("success", False)
        evidence = validation.get("evidence", {})
        indicators = validation.get("success_indicators", {})
        logs = validation.get("logs", "")
        exec_time = validation.get("execution_time")
        enhanced = validation.get("enhanced_evidence", {})
        monitoring = validation.get("monitoring", {})
        post_analysis = validation.get("post_validation_analysis", {})

        # Outcome badge
        if success:
            parts.append("### Result: PASS\n")
            parts.append("The exploit was validated successfully against the target.\n")
        elif outcome.get("partial"):
            parts.append("### Result: PARTIAL\n")
            parts.append(
                "The vulnerability was triggered but the exploit did not "
                "achieve full confirmed impact.\n"
            )
        elif outcome.get("infra_issue"):
            parts.append("### Result: INCONCLUSIVE\n")
            parts.append(
                "The target was unreachable during validation. The exploit "
                "could not be tested against a live target.\n"
            )
        else:
            parts.append("### Result: FAIL\n")
            parts.append("The exploit did not demonstrate the vulnerability.\n")

        if validation.get("skipped"):
            parts.append(
                f"> **Validation was skipped**: {validation.get('reason', 'Unknown reason')}\n"
            )

        # Exit code and timing
        exit_code = evidence.get("exit_code")
        parts.append("### Execution Details\n")
        if exit_code is not None:
            parts.append(f"- **Exit Code**: {exit_code}")
        if exec_time is not None:
            parts.append(f"- **Execution Time**: {exec_time:.1f}s")
        validation_mode = validation.get("validation_status", "")
        if validation_mode:
            parts.append(f"- **Validation Mode**: {validation_mode}")
        score = validation.get("success_score")
        if score is not None:
            parts.append(f"- **Success Score**: {score:.2f}")
        iteration = validation.get("iteration")
        if iteration:
            parts.append(f"- **Iteration**: {iteration}")
        parts.append("")

        # LLM reasoning (from LLM validator)
        reasoning = evidence.get("reasoning", "")
        if reasoning:
            parts.append(f"### Validator Analysis\n\n{reasoning}\n")

        # Success indicators
        if indicators:
            keywords = indicators.get("keywords_found", [])
            if keywords:
                parts.append("### Success Indicators Found\n")
                for kw in keywords:
                    parts.append(f"- `{kw}`")
                parts.append("")

        # Enhanced evidence
        if enhanced:
            net = enhanced.get("network_activity_detected", False)
            fs = enhanced.get("filesystem_modified", False)
            proc = enhanced.get("new_processes_spawned", False)
            suspicious = enhanced.get("suspicious_indicators", [])

            if net or fs or proc or suspicious:
                parts.append("### System-Level Evidence\n")
                parts.append(f"- Network activity detected: {'Yes' if net else 'No'}")
                parts.append(f"- Filesystem modified: {'Yes' if fs else 'No'}")
                parts.append(f"- New processes spawned: {'Yes' if proc else 'No'}")
                if suspicious:
                    parts.append("\n**Suspicious indicators:**")
                    for ind in suspicious:
                        parts.append(f"- {ind}")
                parts.append("")

        # Monitoring data
        if monitoring:
            mon_parts = self._format_monitoring_data(monitoring)
            if mon_parts:
                parts.append(mon_parts)

        # Post-validation analysis
        if post_analysis:
            parts.append(self._format_post_validation_analysis(post_analysis))

        # Execution logs
        if logs:
            parts.append("### Execution Output\n")
            parts.append(
                "<details>\n<summary>Expand execution logs</summary>\n"
            )
            parts.append(f"```\n{logs[:5000]}\n```\n")
            parts.append("</details>\n")

        # Raw evidence (stderr etc)
        stderr = evidence.get("stderr", "")
        if stderr and stderr != logs:
            parts.append("### Standard Error Output\n")
            parts.append(
                "<details>\n<summary>Expand stderr</summary>\n"
            )
            parts.append(f"```\n{stderr[:3000]}\n```\n")
            parts.append("</details>\n")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # 7. Remediation Guidance
    # ------------------------------------------------------------------

    def _generate_remediation_guidance(self, workflow_data: dict) -> str:
        analysis = workflow_data.get("analysis", {})
        vuln_data = workflow_data.get("vulnerability_data", {})
        vuln_type = (
            analysis.get("vulnerability_type")
            or vuln_data.get("vulnerability_type", "")
        ).lower()

        parts = []

        # Analyzer recommendations (these are CVE-specific, not generic)
        recommendations = analysis.get("recommendations", [])
        if recommendations:
            parts.append("### Specific Recommendations\n")
            parts.append(
                "*These recommendations were derived from analysis of the "
                "specific vulnerability and its patch:*\n"
            )
            for r in recommendations:
                parts.append(f"- {r}")
            parts.append("")

        # Patch status
        patch_comp = analysis.get("patch_completeness")
        if patch_comp == "partial":
            parts.append("### Patch Status Warning\n")
            parts.append(
                "The vendor patch is assessed as **incomplete**. Additional "
                "hardening beyond the official patch may be required.\n"
            )

        # Immediate actions
        parts.append("### Immediate Actions\n")
        parts.append("1. Apply the latest security patches from the vendor")
        parts.append("2. Review and update all dependencies")
        parts.append("3. Audit access controls on affected components")
        parts.append("4. Enable monitoring for exploitation indicators")
        parts.append("")

        # Vuln-type-specific guidance
        type_guidance = _vuln_type_guidance(vuln_type)
        if type_guidance:
            parts.append(type_guidance)

        # Detection guidance
        parts.append("### Detection\n")
        parts.append("- Monitor application logs for anomalous patterns related to this vulnerability")
        parts.append("- Implement IDS/IPS rules targeting the identified attack vectors")
        parts.append("- Deploy WAF rules specific to the vulnerability type")
        parts.append("")

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Remediation Data (structured dict for GUI)
    # ------------------------------------------------------------------

    def _generate_remediation_data(self, workflow_data: dict) -> dict:
        """
        Return a structured remediation dict suitable for the GUI report viewer.

        This is stored alongside the workflow JSON and surfaced in the
        Remediation tab with typed sections (urgency, immediate actions,
        detection indicators derived from what the exploit actually did, etc.).
        """
        analysis = workflow_data.get("analysis", {})
        vuln_data = workflow_data.get("vulnerability_data", {})
        validation = workflow_data.get("validation_result", {})
        exploit = workflow_data.get("exploit", {})
        session_summary = _resolve_session_summary(workflow_data)

        validated = validation.get("success", False)
        cvss_raw = vuln_data.get("cvss_score", "N/A")
        try:
            cvss_val = float(cvss_raw)
        except (TypeError, ValueError):
            cvss_val = 0.0
        severity = vuln_data.get("severity", "Unknown").lower()
        vuln_type = (
            analysis.get("vulnerability_type")
            or vuln_data.get("vulnerability_type", "")
        ).lower()
        cve_id = cve_id_or(vuln_data)
        vendor = vuln_data.get("affected_vendor", "")
        product = vuln_data.get("affected_product", "")
        affected_str = " ".join(filter(None, [vendor, product])) or "the affected component"
        patch_comp = analysis.get("patch_completeness", "")

        # ── Urgency: derived from CVSS + confirmed exploitation ──
        if validated or cvss_val >= 9.0:
            urgency = "critical"
        elif cvss_val >= 7.0:
            urgency = "high"
        elif cvss_val >= 4.0:
            urgency = "medium"
        else:
            urgency = "low"

        # ── Outcome context ──
        if validated:
            outcome_context = (
                f"{cve_id} was confirmed exploitable in this assessment. A working "
                f"proof-of-concept was executed against a live target, demonstrating "
                f"real-world exploitability. This vulnerability requires immediate attention."
            )
        else:
            outcome_context = (
                f"{cve_id} was assessed but exploitation was not confirmed in this run. "
                f"The vulnerability carries a CVSS score of {cvss_raw} ({vuln_data.get('severity','Unknown')}) "
                f"and should be patched regardless of this outcome."
            )

        # ── Immediate actions ──
        immediate_actions = [
            f"Apply the vendor security patch for {affected_str} immediately — do not wait for scheduled maintenance.",
            "Identify all instances of the affected component in your environment (check version with: vendor advisory).",
            "Isolate or restrict network access to exposed instances until patching is complete.",
            "Enable enhanced logging on affected services to detect exploitation attempts.",
        ]
        if validated:
            immediate_actions.insert(0,
                f"URGENT: {cve_id} exploitation was confirmed — escalate to incident response if any "
                f"affected instances are internet-facing or handle sensitive data."
            )
        if patch_comp == "partial":
            immediate_actions.append(
                "The vendor patch is assessed as INCOMPLETE — apply the patch AND implement "
                "the additional technical mitigations listed below."
            )

        # ── Patching guidance ──
        versions = vuln_data.get("affected_versions", [])
        version_str = (
            f" Affected versions: {', '.join(str(v) for v in versions[:5])}."
            if versions else ""
        )
        patching = (
            f"Upgrade {affected_str} to a version that includes the security fix for {cve_id}.{version_str} "
            f"Consult the vendor advisory and the References section for the exact fixed version. "
        )
        if patch_comp == "partial":
            patching += (
                "Note: the vendor patch is assessed as PARTIAL — residual attack surface "
                "may remain even after patching. Review the technical mitigations below."
            )
        elif patch_comp == "complete":
            patching += "The vendor patch is assessed as complete for this vulnerability."

        # ── Technical mitigations (vuln-type specific) ──
        technical_mitigations = _vuln_type_mitigations_list(vuln_type)
        # Add specific recommendations from analyzer if available
        recommendations = analysis.get("recommendations", [])
        for r in recommendations[:5]:
            if r not in technical_mitigations:
                technical_mitigations.append(r)

        # ── Detection indicators (derived from what the exploit actually did) ──
        detection_indicators = []

        # From attack surface analysis
        vectors = analysis.get("attack_vectors", [])
        param = analysis.get("vulnerable_parameter", "")
        entry_points = analysis.get("entry_points", [])
        if param:
            detection_indicators.append(
                f"Monitor HTTP requests containing unusual values in the '{param}' parameter."
            )
        if entry_points:
            for ep in entry_points[:3]:
                detection_indicators.append(
                    f"Watch for anomalous traffic patterns on endpoint: {ep}"
                )
        for v in vectors[:2]:
            if isinstance(v, dict) and v.get("description"):
                detection_indicators.append(
                    f"Indicator of attack vector — look for: {v['description'][:150]}"
                )

        # From session reconnaissance
        if isinstance(session_summary, dict):
            recon = session_summary.get("reconnaissance", [])
            for r in recon[:3]:
                if any(kw in str(r).lower() for kw in ["path", "endpoint", "url", "header", "param"]):
                    detection_indicators.append(f"Reconnaissance pattern observed: {str(r)[:150]}")

        # From confirmed exploit evidence (keywords matched during validation)
        if validated:
            evidence = validation.get("evidence", {})
            keywords = validation.get("success_indicators", {}).get("keywords_found", [])
            for kw in keywords[:5]:
                detection_indicators.append(
                    f"Success indicator '{kw}' appeared in exploit output — "
                    f"alert if this string appears in application logs."
                )
            evidence_text = evidence.get("reasoning", "")
            if evidence_text and len(evidence_text) > 50:
                detection_indicators.append(
                    f"Validator evidence summary: {evidence_text[:200]}"
                )

        # Vuln-type specific detection patterns
        detection_indicators.extend(_vuln_type_detection_patterns(vuln_type))

        # ── Monitoring recommendations ──
        monitoring = [
            f"Set up alerts for repeated failed authentication or authorization errors on {affected_str} endpoints.",
            "Enable application-layer logging (access logs, error logs) with sufficient verbosity.",
            "Consider deploying a WAF rule targeting the specific parameter or endpoint identified in this assessment.",
            "Periodically re-run this pipeline against patched instances to confirm the fix is effective.",
        ]
        if validated:
            monitoring.insert(0,
                "Immediately review recent access logs for exploitation patterns matching the "
                "detection indicators listed above — compromise may have already occurred."
            )

        return {
            "urgency": urgency,
            "outcome_context": outcome_context,
            "immediate_actions": immediate_actions,
            "patching": patching,
            "technical_mitigations": technical_mitigations,
            "detection_indicators": detection_indicators,
            "monitoring": monitoring,
        }

    # ------------------------------------------------------------------
    # Appendix: Workflow Metadata
    # ------------------------------------------------------------------

    def _build_metadata_appendix(self, workflow_data: dict, outcome: dict) -> str:
        parts = []
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        parts.append(f"- **Report Generated**: {timestamp}")
        parts.append(f"- **Agent**: {self.agent_id}")
        parts.append(f"- **Workflow ID**: {workflow_data.get('workflow_id', 'N/A')}")
        parts.append(f"- **Workflow Status**: {workflow_data.get('status', 'Unknown')}")
        parts.append(f"- **Workflow Started**: {workflow_data.get('created_at', 'N/A')}")
        parts.append(f"- **Total Execution Time**: {workflow_data.get('execution_time', 'N/A')}s")

        refinement_iter = workflow_data.get("refinement_iteration", 0)
        if refinement_iter:
            parts.append(f"- **Refinement Iterations**: {refinement_iter}")

        improvement_scores = workflow_data.get("improvement_scores", [])
        if improvement_scores:
            parts.append(f"- **Validation Score Progression**: {' -> '.join(f'{s:.2f}' for s in improvement_scores)}")

        errors = workflow_data.get("errors", [])
        if errors:
            parts.append(f"\n### Workflow Errors\n")
            for err in errors[:5]:
                if isinstance(err, dict):
                    parts.append(f"- [{err.get('type', 'error')}] {err.get('message', str(err))}")
                else:
                    parts.append(f"- {err}")

        retry_counts = workflow_data.get("retry_counts", {})
        if retry_counts:
            parts.append(f"\n### Retry Counts\n")
            for phase, count in retry_counts.items():
                if count > 0:
                    parts.append(f"- {phase}: {count}")

        parts.append("")
        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Formatting helpers
    # ------------------------------------------------------------------

    def _format_references(self, references: list) -> str:
        if not references:
            return "No references available.\n"

        formatted = []
        for i, ref in enumerate(references, 1):
            if isinstance(ref, dict):
                url = ref.get("url", "N/A")
                formatted.append(f"{i}. <{url}>")
            else:
                formatted.append(f"{i}. <{ref}>")

        return "\n".join(formatted) + "\n"

    def _format_monitoring_data(self, monitoring: dict) -> str:
        if not monitoring:
            return ""

        sections = []

        network = monitoring.get("network_traffic", {})
        if network and network.get("captured"):
            sections.append(
                f"- Network: {network.get('packet_count', 0)} packets captured "
                f"({network.get('file_size_bytes', 0)} bytes)"
            )

        fs = monitoring.get("filesystem_changes", {})
        if fs and fs.get("total_changes", 0) > 0:
            new_files = fs.get("new_files", [])[:5]
            modified = fs.get("modified_files", [])[:5]
            sections.append(
                f"- Filesystem: {fs.get('total_changes', 0)} changes "
                f"({len(new_files)} new, {len(modified)} modified)"
            )
            for f in new_files:
                sections.append(f"  - New: {f}")
            for f in modified:
                sections.append(f"  - Modified: {f}")

        proc = monitoring.get("process_activity", {})
        if proc and proc.get("total_new", 0) > 0:
            sections.append(
                f"- Processes: {proc.get('total_new', 0)} new, "
                f"{proc.get('total_terminated', 0)} terminated"
            )

        if sections:
            return "### Runtime Monitoring\n\n" + "\n".join(sections) + "\n"
        return ""

    def _format_post_validation_analysis(self, analysis: dict) -> str:
        if not analysis:
            return ""

        recs = analysis.get("recommendations", [])
        rec_text = "\n".join(f"- {r}" for r in recs) if recs else ""

        parts = ["### Post-Validation Analysis\n"]
        confidence = analysis.get("confidence")
        if confidence is not None:
            parts.append(f"- **Confidence**: {confidence:.2f}")
        quality = analysis.get("evidence_quality")
        if quality:
            parts.append(f"- **Evidence Quality**: {quality}")
        if rec_text:
            parts.append(f"\n{rec_text}")
        parts.append("")
        return "\n".join(parts)


# =====================================================================
# Module-level helpers (no self, no state)
# =====================================================================

def _resolve_session_summary(workflow_data: dict) -> dict:
    """Pick the richest session summary from available sources."""
    candidates = [
        workflow_data.get("session_summary"),
        workflow_data.get("generation_result", {}).get("session_summary"),
    ]
    for c in candidates:
        if c and isinstance(c, dict) and c.get("tool_call_count", 0) > 0:
            return c
    # Return whatever is non-empty, or empty dict
    for c in candidates:
        if c and isinstance(c, dict):
            return c
    return {}


def cve_id_or(vuln_data: dict) -> str:
    return vuln_data.get("cve_id", "the target CVE")


def _humanize_method(method: str) -> str:
    mapping = {
        "agentic": "Multi-turn agentic LLM session with live target interaction",
        "agentic_refinement": "Agentic LLM session (refinement iteration with prior learnings)",
        "llm": "Single-shot LLM generation with domain knowledge injection",
        "iterative_feedback": "Iterative LLM refinement with failure analysis feedback",
        "template": "Template-based generation (LLM unavailable)",
        "fallback": "Fallback generation",
    }
    return mapping.get(method, method)


def _score_bar(val: float) -> str:
    filled = int(val * 10)
    return "\u2588" * filled + "\u2591" * (10 - filled)


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def _vuln_type_mitigations_list(vuln_type: str) -> list:
    """Return a list of technical mitigation strings for the vuln type."""
    guides: dict[str, list] = {
        "sql": [
            "Use parameterized queries / prepared statements exclusively — never concatenate user input into SQL.",
            "Apply principle of least privilege to database accounts used by the application.",
            "Implement input validation (allowlist expected values) at the application boundary.",
            "Deploy WAF rules targeting common SQL injection patterns.",
        ],
        "xss": [
            "Implement context-aware output encoding for all user-supplied data rendered in HTML.",
            "Deploy a Content-Security-Policy (CSP) header to restrict script execution origins.",
            "Set HttpOnly and Secure flags on all session cookies.",
            "Sanitize and validate user input on both client and server side.",
        ],
        "rce": [
            "Eliminate all dynamic command construction that incorporates user input.",
            "Apply strict allowlisting for permitted operations and restrict execution contexts.",
            "Use sandboxing or containerization to isolate execution environments.",
            "Restrict process execution permissions via seccomp / AppArmor profiles.",
        ],
        "command": [
            "Use language-native APIs instead of shell commands wherever possible.",
            "If shell commands are unavoidable, use parameterized execution (not string interpolation).",
            "Apply strict input validation — allowlist expected values, reject everything else.",
            "Run services with minimal OS-level privileges.",
        ],
        "path": [
            "Canonicalize all file paths and validate them against an allowed base directory.",
            "Reject any input containing '../', null bytes, or URL-encoded variants.",
            "Use chroot / jail environments for file-serving components.",
            "Apply OS-level access controls to restrict access to sensitive directories.",
        ],
        "directory": [
            "Canonicalize all file paths and validate them against an allowed base directory.",
            "Reject any input containing '../', null bytes, or URL-encoded variants.",
            "Use chroot / jail environments for file-serving components.",
            "Apply OS-level access controls to restrict access to sensitive directories.",
        ],
        "ssrf": [
            "Implement strict URL allowlisting for all outbound HTTP requests made by the application.",
            "Block requests to internal/private IP ranges (RFC 1918) and metadata endpoints (169.254.x.x).",
            "Disable unnecessary URL schemes (file://, gopher://, dict://, etc.).",
            "Use network segmentation to prevent the application server from reaching internal services.",
        ],
        "deserial": [
            "Avoid deserializing untrusted data in any format that supports arbitrary object instantiation.",
            "Use safe serialization formats (JSON with a schema) instead of native object serialization.",
            "Implement type allowlists for deserialization — reject unexpected class types.",
            "Run deserialization in isolated, sandboxed environments with minimal permissions.",
        ],
        "auth": [
            "Implement centralized authentication and authorization checks that cannot be bypassed.",
            "Apply defense-in-depth — multiple auth verification layers at different tiers.",
            "Audit all endpoints for missing or bypassable authorization gates.",
            "Implement secure session management and rotate tokens on privilege escalation.",
        ],
        "bypass": [
            "Implement centralized security checks that cannot be circumvented by alternative paths.",
            "Apply defense-in-depth with multiple verification layers.",
            "Audit all code paths for security bypass opportunities.",
            "Use framework-level security middleware rather than ad-hoc per-endpoint checks.",
        ],
    }
    for key, items in guides.items():
        if key in vuln_type:
            return list(items)
    return [
        "Apply the vendor-recommended security patch immediately.",
        "Review input handling code for unvalidated user-controlled data.",
        "Implement principle of least privilege across all application components.",
        "Conduct a targeted code review of the affected component.",
    ]


def _vuln_type_detection_patterns(vuln_type: str) -> list:
    """Return detection indicators specific to a vulnerability type."""
    patterns: dict[str, list] = {
        "sql": [
            "Watch for SQL error strings in HTTP responses: 'syntax error', 'ORA-', 'MySQL server has gone away'.",
            "Alert on anomalous query patterns in database slow-query logs (e.g. UNION SELECT, SLEEP, BENCHMARK).",
            "Monitor for excessively long parameter values or values containing single quotes.",
        ],
        "xss": [
            "Watch for <script>, javascript:, onerror=, or base64-encoded payloads in request parameters.",
            "Monitor Content-Security-Policy violation reports from browsers.",
            "Alert on responses that reflect user-supplied HTML tags back to the client.",
        ],
        "rce": [
            "Watch for unexpected child processes spawned by the web application worker (e.g. /bin/sh, cmd.exe).",
            "Monitor for outbound connections from the application server to unusual external hosts.",
            "Alert on new files created in system directories or application temp paths during request handling.",
        ],
        "command": [
            "Watch for unexpected child processes spawned by the web application worker.",
            "Monitor system calls for exec(), popen(), or similar APIs called from the application process.",
            "Alert on shell metacharacters (;, |, &&, ``, $()) in request parameters.",
        ],
        "ssrf": [
            "Monitor outbound HTTP connections from the application server to internal IP ranges.",
            "Watch for requests to cloud metadata endpoints (169.254.169.254, fd00:ec2::254).",
            "Alert on DNS lookups for internal hostnames originating from the application server.",
        ],
        "path": [
            "Watch for '../', '%2e%2e', or '..%2f' patterns in request paths or parameters.",
            "Monitor file system access logs for reads outside the expected application document root.",
            "Alert on requests for sensitive system files (/etc/passwd, /etc/shadow, web.config).",
        ],
        "deserial": [
            "Watch for unusually large or binary-encoded request bodies.",
            "Monitor for unexpected class instantiation or reflection API calls in application logs.",
            "Alert on Java serialized object magic bytes (0xACED 0x0005) or pickled Python data in requests.",
        ],
    }
    for key, items in patterns.items():
        if key in vuln_type:
            return list(items)
    return [
        "Monitor application error logs for anomalous patterns coinciding with incoming requests.",
        "Alert on repeated 4xx/5xx responses that may indicate probing or fuzzing activity.",
    ]


def _vuln_type_guidance(vuln_type: str) -> str:
    guides = {
        "sql": (
            "### SQL Injection Mitigations\n\n"
            "- Use parameterized queries / prepared statements exclusively\n"
            "- Apply principle of least privilege to database accounts\n"
            "- Implement input validation at the application boundary\n"
            "- Deploy WAF rules for SQL injection patterns\n"
        ),
        "xss": (
            "### XSS Mitigations\n\n"
            "- Implement context-aware output encoding\n"
            "- Deploy Content-Security-Policy headers\n"
            "- Set HttpOnly and Secure flags on session cookies\n"
            "- Sanitize user input on both client and server\n"
        ),
        "rce": (
            "### Remote Code Execution Mitigations\n\n"
            "- Eliminate dynamic command construction from user input\n"
            "- Apply strict allowlisting for permitted operations\n"
            "- Use sandboxing / containerization for execution contexts\n"
            "- Restrict process execution permissions via seccomp/AppArmor\n"
        ),
        "command": (
            "### Command Injection Mitigations\n\n"
            "- Use language-native APIs instead of shell commands\n"
            "- If shell commands are unavoidable, use parameterized execution\n"
            "- Apply strict input validation (allowlist, not denylist)\n"
            "- Run services with minimal OS-level privileges\n"
        ),
        "path": (
            "### Path Traversal Mitigations\n\n"
            "- Canonicalize paths and validate against an allowed base directory\n"
            "- Reject input containing `..`, null bytes, or encoded variants\n"
            "- Use chroot / jail for file-serving components\n"
            "- Apply OS-level access controls to sensitive directories\n"
        ),
        "directory": (
            "### Directory Traversal Mitigations\n\n"
            "- Canonicalize paths and validate against an allowed base directory\n"
            "- Reject input containing `..`, null bytes, or encoded variants\n"
            "- Use chroot / jail for file-serving components\n"
            "- Apply OS-level access controls to sensitive directories\n"
        ),
        "ssrf": (
            "### SSRF Mitigations\n\n"
            "- Implement URL allowlisting for outbound requests\n"
            "- Block requests to internal/private IP ranges\n"
            "- Disable unnecessary URL schemes (file://, gopher://, etc.)\n"
            "- Use network segmentation to limit blast radius\n"
        ),
        "deserial": (
            "### Deserialization Mitigations\n\n"
            "- Avoid deserializing untrusted data\n"
            "- Use safe serialization formats (JSON) instead of native object serialization\n"
            "- Implement type allowlists for deserialization\n"
            "- Run deserialization in isolated, sandboxed environments\n"
        ),
        "auth": (
            "### Authentication/Authorization Mitigations\n\n"
            "- Implement centralized authentication checks\n"
            "- Apply defense-in-depth with multiple auth verification layers\n"
            "- Audit all endpoints for missing authorization\n"
            "- Implement session management best practices\n"
        ),
        "bypass": (
            "### Security Bypass Mitigations\n\n"
            "- Implement centralized security checks that cannot be circumvented\n"
            "- Apply defense-in-depth with multiple verification layers\n"
            "- Audit all code paths for bypass opportunities\n"
            "- Use framework-level security middleware\n"
        ),
    }

    for key, guidance in guides.items():
        if key in vuln_type:
            return guidance
    return ""


def _render_setup_flow_section(handle: dict) -> str:
    """Render a ``### Setup Flow`` subsection when any attempt ran or
    skipped a setup flow, else ``""``.

    Success path summarizes the final flow + refinement trajectory and
    lists captured credential keys (values masked). Failure path shows
    the final flow's steps with errors plus the round-by-round
    trajectory so the reader can tell "stuck" from "converging".
    """
    history = handle.get("attempt_history") or []
    creds = handle.get("credentials") or {}
    relevant = [
        att
        for att in history
        if att.get("setup_flow_ran")
        or att.get("setup_flow_skip_reason")
        or att.get("setup_flow_error")
        or (att.get("setup_flow_refinements") or 0) > 0
    ]
    if not relevant and not creds:
        return ""

    out: list[str] = ["### Setup Flow\n"]

    last = relevant[-1] if relevant else None
    if last:
        ran = last.get("setup_flow_ran")
        completed = last.get("setup_flow_completed")
        refinements = last.get("setup_flow_refinements", 0)
        steps = last.get("setup_flow_steps") or []
        total = len(steps)
        completed_steps = sum(
            1 for s in steps if (s.get("status") or "").lower() == "success"
        )

        out.append(
            f"- ran=`{ran}`, completed=`{completed}`, "
            f"refinements=`{refinements}`, steps=`{completed_steps}/{total}`"
        )
        if last.get("setup_flow_skip_reason"):
            out.append(f"- skip_reason: `{last['setup_flow_skip_reason']}`")
        if not completed and last.get("setup_flow_error"):
            out.append(f"- error: {str(last['setup_flow_error'])[:240]}")

        # Per-step failure detail on the failure path.
        if not completed and steps:
            out.append("\n**Steps (last attempt):**\n")
            for s in steps:
                status = s.get("status") or ""
                line = (
                    f"- [{s.get('index')}] {s.get('kind')} — `{status}`"
                    + (f" — {s.get('label')}" if s.get("label") else "")
                )
                out.append(line)
                if s.get("error_message"):
                    out.append(f"    - error: {str(s['error_message'])[:200]}")
                excerpt = s.get("http_response_excerpt") or s.get("exec_stderr_excerpt")
                if excerpt:
                    out.append(f"    - excerpt: `{str(excerpt)[:200]}`")

        flow_history = last.get("setup_flow_flow_history") or []
        if flow_history:
            traj_bits: list[str] = []
            for i, round_summary in enumerate(flow_history, 1):
                if round_summary.get("completed"):
                    traj_bits.append(f"#{i} completed")
                else:
                    idx = round_summary.get("failed_step_index")
                    kind = round_summary.get("failed_step_kind") or "?"
                    traj_bits.append(f"#{i} stuck at step {idx} ({kind})")
            out.append(
                "\n- refinement trajectory: " + ", ".join(traj_bits)
            )

    if creds:
        out.append("\n**Captured credentials (values masked):**\n")
        for k in sorted(creds.keys()):
            out.append(f"- `{k}`: `***`")

    return "\n".join(out)
