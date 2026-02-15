"""
Reporting Agent for generating security reports.

Creates professional security reports documenting the entire
exploit development and validation process.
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

    Creates comprehensive reports including:
    - Executive summary
    - Vulnerability details
    - Exploit documentation
    - Validation evidence
    - Remediation guidance
    """

    def __init__(
        self,
        agent_id: str = "reporter-1",
        database: Optional[Database] = None,
        redis_client: Optional[Any] = None,
        agent_registry: Optional[Any] = None,
    ):
        """
        Initialize reporting agent.

        Args:
            agent_id: Unique agent identifier
            database: Database instance
            redis_client: Shared Redis client instance
            agent_registry: Shared agent registry instance
        """
        super().__init__(
            agent_id=agent_id,
            agent_type="reporter",
            redis_client=redis_client,
            agent_registry=agent_registry,
        )

        self.settings = settings
        self.database = database or Database()
        self.report_repo: Optional[ReportRepository] = None

        # Reports output directory
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)

        self.logger = logger.bind(
            component="reporting_agent",
            agent_id=self.agent_id,
        )

    def get_capabilities(self) -> list[AgentCapability]:
        """Return reporting capabilities."""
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
        """Start the agent."""
        # Initialize database repository
        await self.database.init_async_db()
        async with self.database.get_async_session() as session:
            self.report_repo = ReportRepository(session)

        await super().start()

    async def stop(self) -> None:
        """Stop the agent."""
        await self.database.close_async()
        await super().stop()

    async def handle_message(self, message: RequestMessage) -> Optional[ResponseMessage]:
        """Handle incoming reporting requests."""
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
        """Handle report generation request."""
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
            # Generate report
            report_content = self._generate_markdown_report(cve_id, workflow_data)

            # Save to file
            timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            filename = f"{cve_id}_{timestamp}.md"
            report_path = self.reports_dir / filename

            with open(report_path, 'w') as f:
                f.write(report_content)

            # Store in database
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

    def _generate_markdown_report(self, cve_id: str, workflow_data: dict) -> str:
        """Generate a markdown report."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        # Extract data
        vuln_data = workflow_data.get("vulnerability_data", {})
        analysis = workflow_data.get("analysis", {})
        exploit = workflow_data.get("exploit", {})
        validation = workflow_data.get("validation_result", {})

        report = f"""# Security Report: {cve_id}

**Generated**: {timestamp}
**Workflow ID**: {workflow_data.get("workflow_id", "N/A")}
**Status**: {workflow_data.get("status", "Unknown")}

---

## Executive Summary

{self._generate_executive_summary(workflow_data)}

---

## 1. Vulnerability Details

### CVE Information

- **CVE ID**: {cve_id}
- **Severity**: {vuln_data.get("severity", "Unknown")}
- **CVSS Score**: {vuln_data.get("cvss_score", "N/A")}
- **CVSS Vector**: {vuln_data.get("cvss_vector", "N/A")}
- **CWE**: {vuln_data.get("cwe_id", "Unknown")} - {vuln_data.get("cwe_name", "")}

### Description

{vuln_data.get("description", "No description available")}

### Affected Systems

- **Product**: {vuln_data.get("affected_product", "Unknown")}
- **Vendor**: {vuln_data.get("affected_vendor", "Unknown")}
- **Versions**: {json.dumps(vuln_data.get("affected_versions", []))}

### Published Date

{vuln_data.get("published_date", "Unknown")}

---

## 2. Vulnerability Analysis

### Vulnerability Type

{analysis.get("vulnerability_type", "Unknown")}

### Attack Vectors

{self._format_attack_vectors(analysis.get("attack_vectors", []))}

### Exploitable Functions

{self._format_list(analysis.get("exploitable_functions", []))}

### Exploit Strategy

{analysis.get("exploit_strategy", "No strategy documented")}

### Confidence Score

{analysis.get("confidence_score", "N/A")}

---

## 3. Exploit Documentation

### Exploit Type

{exploit.get("type", "Unknown")}

### Language

{exploit.get("language", "Unknown")}

### Usage Instructions

```
{exploit.get("usage", "No usage instructions provided")}
```

### Dependencies

{self._format_list(exploit.get("dependencies", []))}

### Exploit Code

```{exploit.get("language", "python")}
{exploit.get("code", "No exploit code available")}
```

### Notes

{exploit.get("notes", "No additional notes")}

---

## 4. Validation Evidence

### Validation Status

**Success**: {validation.get("success", False)}
**Validation Mode**: {validation.get("validation_status", "Unknown")}
{f"**Success Score**: {validation.get('success_score', 'N/A')}" if validation.get('success_score') else ""}
{f"**Refinement Iteration**: {validation.get('iteration', 1)}" if validation.get('iteration') else ""}

{self._format_validation_skipped_warning(validation) if validation.get("skipped") else ""}

### Success Indicators

```json
{json.dumps(validation.get("success_indicators", {}), indent=2)}
```

### Evidence Collected

```json
{json.dumps(validation.get("evidence", {}), indent=2)}
```

{self._format_enhanced_evidence(validation.get("enhanced_evidence", {})) if validation.get("enhanced_evidence") else ""}

{self._format_monitoring_data(validation.get("monitoring", {})) if validation.get("monitoring") else ""}

### Execution Logs

```
{validation.get("logs", "No logs available")[:3000]}
```

{self._format_post_validation_analysis(validation.get("post_validation_analysis", {})) if validation.get("post_validation_analysis") else ""}

### Execution Time

{validation.get("execution_time", workflow_data.get("execution_time", "N/A"))} seconds

---

## 5. Remediation Guidance

{self._generate_remediation_guidance(workflow_data)}

---

## 6. References

{self._format_references(vuln_data.get("references", []))}

---

## Disclaimer

This report was generated automatically by the PoC Generator system for security research and educational purposes only. The exploit code should only be used in authorized testing environments. Unauthorized use of this information may be illegal.

---

**Report Generation Details**

- Generated by: PoC Generator v1.0
- Agent: {self.agent_id}
- Generation Time: {timestamp}
- Workflow Phases Completed: {len([k for k, v in workflow_data.items() if v])}

---
"""

        return report

    def _generate_executive_summary(self, workflow_data: dict) -> str:
        """Generate executive summary."""
        vuln_data = workflow_data.get("vulnerability_data", {})
        validation = workflow_data.get("validation_result", {})

        severity = vuln_data.get("severity", "Unknown")
        cvss_score = vuln_data.get("cvss_score", "N/A")
        validated = validation.get("success", False)

        summary = f"""This report documents the analysis and proof-of-concept exploit development for {vuln_data.get("cve_id", "unknown CVE")}.

**Severity**: {severity} (CVSS: {cvss_score})

**Key Findings**:
- Vulnerability Type: {vuln_data.get("vulnerability_type", "Unknown")}
- Exploit Successfully Generated: Yes
- Exploit Successfully Validated: {"Yes" if validated else "No"}
- Risk Level: {severity}

**Impact**: This vulnerability allows attackers to {vuln_data.get("description", "exploit the system")[:200]}...

**Recommendation**: Immediate patching is recommended for systems running affected versions. See remediation guidance below for detailed mitigation steps.
"""
        return summary

    def _generate_remediation_guidance(self, workflow_data: dict) -> str:
        """Generate remediation guidance."""
        vuln_data = workflow_data.get("vulnerability_data", {})
        vuln_type = vuln_data.get("vulnerability_type", "").lower()

        # Base recommendations
        guidance = """### Immediate Actions

1. **Patch Application**: Apply the latest security patches from the vendor
2. **Update Dependencies**: Ensure all dependencies are up to date
3. **Review Access Controls**: Verify authentication and authorization mechanisms
4. **Monitor Systems**: Implement logging and monitoring for exploitation attempts

"""

        # Type-specific guidance
        if "sqli" in vuln_type or "sql injection" in vuln_type:
            guidance += """### SQL Injection Specific Mitigations

- Use parameterized queries or prepared statements
- Implement input validation and sanitization
- Apply principle of least privilege to database accounts
- Use Web Application Firewall (WAF) rules
- Enable query logging and monitoring

"""
        elif "xss" in vuln_type:
            guidance += """### XSS Specific Mitigations

- Implement proper output encoding
- Use Content Security Policy (CSP) headers
- Validate and sanitize all user input
- Use HTTPOnly and Secure flags on cookies
- Apply context-aware escaping

"""
        elif "rce" in vuln_type:
            guidance += """### RCE Specific Mitigations

- Disable unnecessary system functions
- Implement strict input validation
- Use sandboxing and containerization
- Apply system-level security controls
- Restrict command execution permissions

"""

        guidance += """### Long-term Recommendations

1. Implement Security Development Lifecycle (SDL)
2. Conduct regular security audits and penetration testing
3. Provide security training for developers
4. Establish vulnerability disclosure program
5. Maintain security monitoring and incident response capabilities

### Detection Methods

- Monitor for unusual patterns in logs
- Implement intrusion detection systems (IDS)
- Use security information and event management (SIEM)
- Deploy application security monitoring
"""

        return guidance

    def _format_attack_vectors(self, vectors: list) -> str:
        """Format attack vectors list."""
        if not vectors:
            return "No attack vectors documented"

        formatted = []
        for i, vector in enumerate(vectors, 1):
            if isinstance(vector, dict):
                formatted.append(f"{i}. **{vector.get('vector_type', 'Unknown')}**")
                formatted.append(f"   - Description: {vector.get('description', 'N/A')}")
                formatted.append(f"   - Entry Point: {vector.get('entry_point', 'N/A')}")
                formatted.append(f"   - Complexity: {vector.get('complexity', 'N/A')}")
            else:
                formatted.append(f"{i}. {vector}")

        return "\n".join(formatted)

    def _format_list(self, items: list) -> str:
        """Format a list of items."""
        if not items:
            return "None documented"

        return "\n".join([f"- {item}" for item in items])

    def _format_references(self, references: list) -> str:
        """Format references list."""
        if not references:
            return "No references available"

        formatted = []
        for i, ref in enumerate(references, 1):
            if isinstance(ref, dict):
                formatted.append(f"{i}. [{ref.get('url', 'N/A')}]({ref.get('url', '#')})")
            else:
                formatted.append(f"{i}. {ref}")

        return "\n".join(formatted)

    def _format_validation_skipped_warning(self, validation: dict) -> str:
        """Format warning when validation is skipped."""
        reason = validation.get("reason", "Unknown reason")
        return f"""
> **WARNING**: Validation was skipped!
> **Reason**: {reason}
> **Impact**: Exploit effectiveness has not been verified
"""

    def _format_enhanced_evidence(self, enhanced: dict) -> str:
        """Format enhanced evidence section."""
        if not enhanced:
            return ""

        indicators = enhanced.get("suspicious_indicators", [])
        indicators_text = "\n".join([f"- {ind}" for ind in indicators]) if indicators else "- None"

        return f"""
### Enhanced Evidence Analysis

- **Network Activity Detected**: {enhanced.get("network_activity_detected", False)}
- **Filesystem Modified**: {enhanced.get("filesystem_modified", False)}
- **New Processes Spawned**: {enhanced.get("new_processes_spawned", False)}

**Suspicious Indicators**:
{indicators_text}
"""

    def _format_monitoring_data(self, monitoring: dict) -> str:
        """Format monitoring data section."""
        if not monitoring:
            return ""

        sections = []

        # Network traffic
        network = monitoring.get("network_traffic", {})
        if network and network.get("captured"):
            sections.append(f"""
#### Network Traffic Capture

- **Packets Captured**: {network.get('packet_count', 0)}
- **File Size**: {network.get('file_size_bytes', 0)} bytes
""")

        # Filesystem changes
        fs = monitoring.get("filesystem_changes", {})
        if fs and fs.get("total_changes", 0) > 0:
            new_files = fs.get("new_files", [])[:5]
            modified = fs.get("modified_files", [])[:5]
            sections.append(f"""
#### Filesystem Changes

- **Total Changes**: {fs.get('total_changes', 0)}
- **New Files**: {", ".join(new_files) if new_files else "None"}
- **Modified Files**: {", ".join(modified) if modified else "None"}
""")

        # Process activity
        proc = monitoring.get("process_activity", {})
        if proc and proc.get("total_new", 0) > 0:
            sections.append(f"""
#### Process Activity

- **New Processes**: {proc.get('total_new', 0)}
- **Terminated**: {proc.get('total_terminated', 0)}
""")

        if sections:
            return "### Monitoring Data\n" + "\n".join(sections)
        return ""

    def _format_post_validation_analysis(self, analysis: dict) -> str:
        """Format post-validation analysis section."""
        if not analysis:
            return ""

        recs = analysis.get("recommendations", [])
        rec_text = "\n".join([f"- {r}" for r in recs]) if recs else "- None"

        return f"""
### Post-Validation Analysis

- **Confidence**: {analysis.get('confidence', 0.0):.2f}
- **Evidence Quality**: {analysis.get('evidence_quality', 'unknown')}

**Recommendations**:
{rec_text}
"""
